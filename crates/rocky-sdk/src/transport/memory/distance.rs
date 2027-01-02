use rocky_platform::time::{Instant, sleep_until};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    sync::{Semaphore, mpsc},
};

const CHUNK: usize = 64 * 1024;
const BYTES_IN_FLIGHT: usize = 4 * CHUNK;

pub(super) type Flights = Arc<Mutex<(bool, usize)>>;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Traffic {
    pub(crate) bytes: [usize; 2],
    delivered: [usize; 2],
    pub(crate) last_arrival: Option<Instant>,
}

impl Traffic {
    pub(crate) fn round_trips(&self) -> usize {
        self.delivered[0].max(self.delivered[1]).div_ceil(2)
    }
}

struct Queue {
    free: [Instant; 2],
    traffic: Traffic,
    frames: Option<[Vec<usize>; 2]>,
}

struct Stamp {
    hop: usize,
    bytes: usize,
}

#[derive(Clone)]
pub(super) struct Writes {
    path: Path,
    direction: usize,
    buffered: Arc<Mutex<VecDeque<Stamp>>>,
}

impl Writes {
    pub(super) fn record(
        &self,
        write: impl FnOnce() -> Poll<std::io::Result<usize>>,
    ) -> Poll<std::io::Result<usize>> {
        let mut buffered = self.buffered.lock().unwrap();
        let hop = self.path.next_hop(self.direction);
        let result = write();
        if let Poll::Ready(Ok(bytes)) = result
            && bytes != 0
        {
            if let Some(previous) = buffered.back_mut()
                && previous.hop == hop
            {
                previous.bytes += bytes;
            } else {
                buffered.push_back(Stamp { hop, bytes });
            }
        }
        result
    }

    fn consume(&self, mut read: usize) -> usize {
        let mut buffered = self.buffered.lock().unwrap();
        let mut hop = 0;
        while read > 0 {
            let stamp = buffered.front_mut().expect("socket bytes were written");
            let consumed = read.min(stamp.bytes);
            hop = hop.max(stamp.hop);
            read -= consumed;
            stamp.bytes -= consumed;
            if stamp.bytes == 0 {
                buffered.pop_front();
            }
        }
        hop
    }
}

#[derive(Clone)]
pub(crate) struct Path {
    origin: String,
    one_way: Duration,
    bits_per_second: Option<u64>,
    queue: Arc<Mutex<Queue>>,
}

impl Path {
    pub(super) fn new(origin: &str, one_way: Duration, bits_per_second: Option<u64>) -> Self {
        Self {
            origin: origin.into(),
            one_way,
            bits_per_second,
            queue: Arc::new(Mutex::new(Queue {
                free: [Instant::now(); 2],
                traffic: Traffic::default(),
                frames: std::env::var_os("ROCKY_LINK_FRAMES").map(|_| Default::default()),
            })),
        }
    }

    pub(crate) fn take(&self) -> Traffic {
        let mut queue = self.queue.lock().unwrap();
        if let Some(frames) = &mut queue.frames {
            println!("frame bytes from {} and back {:?}", self.origin, frames);
            frames.iter_mut().for_each(Vec::clear);
        }
        std::mem::take(&mut queue.traffic)
    }

    fn next_hop(&self, from: usize) -> usize {
        self.queue.lock().unwrap().traffic.delivered[from] + 1
    }

    fn depart(&self, from: usize, bytes: usize) -> Instant {
        let mut queue = self.queue.lock().unwrap();
        let serialization = self.bits_per_second.map_or(Duration::ZERO, |rate| {
            Duration::from_nanos((bytes as u64 * 8_000_000_000).div_ceil(rate))
        });
        queue.free[from] = queue.free[from].max(Instant::now()) + serialization;
        queue.traffic.bytes[from] += bytes;
        queue.free[from] + self.one_way
    }

    fn arrive(&self, at: usize, hops: usize) {
        let mut queue = self.queue.lock().unwrap();
        queue.traffic.delivered[at] = queue.traffic.delivered[at].max(hops);
        queue.traffic.last_arrival = Some(Instant::now());
    }

    pub(super) fn across(
        &self,
        near: DuplexStream,
        dialer: &str,
        flights: Flights,
    ) -> (DuplexStream, [Writes; 2]) {
        let (carried, far) = tokio::io::duplex(CHUNK);
        let direction = usize::from(dialer != self.origin);
        let writes = [direction, 1 - direction].map(|direction| Writes {
            path: self.clone(),
            direction,
            buffered: Default::default(),
        });
        let [near_writes, far_writes] = writes.clone();
        let path = self.clone();
        rocky_platform::task::spawn(async move {
            let (from_near, to_near) = tokio::io::split(near);
            let (from_far, to_far) = tokio::io::split(carried);
            tokio::join!(
                path.travel(
                    from_near,
                    to_far,
                    direction,
                    (&flights, true),
                    Some(&near_writes)
                ),
                path.travel(
                    from_far,
                    to_near,
                    1 - direction,
                    (&flights, false),
                    Some(&far_writes)
                )
            );
        });
        (far, writes)
    }

    async fn travel(
        &self,
        mut from: impl AsyncRead + Unpin,
        mut to: impl AsyncWrite + Unpin,
        direction: usize,
        (flights, forward): (&Flights, bool),
        writes: Option<&Writes>,
    ) {
        let (depart, mut under_way) = mpsc::unbounded_channel();
        let room = Arc::new(Semaphore::new(BYTES_IN_FLIGHT));
        let departures = async move {
            let mut messages = super::MessageCounter::default();
            let mut chunk = vec![0; CHUNK];
            loop {
                let read = from.read(&mut chunk).await.unwrap_or(0);
                let hops =
                    writes.map_or_else(|| self.next_hop(direction), |writes| writes.consume(read));
                let Ok(carried) = room.clone().acquire_many_owned(read as u32).await else {
                    return;
                };
                if read != 0 {
                    let mut last = flights.lock().unwrap();
                    if last.1 == 0 || last.0 != forward {
                        last.0 = forward;
                        last.1 += 1;
                    }
                }
                if let Some(frames) = &mut self.queue.lock().unwrap().frames {
                    messages.record(&chunk[..read], |size| frames[direction].push(size));
                }
                let bytes = chunk[..read].to_vec();
                let arrives = self.depart(direction, read);
                if depart.send((arrives, hops, bytes, carried)).is_err() || read == 0 {
                    return;
                }
            }
        };
        let arrivals = async move {
            while let Some((arrives, hops, bytes, carried)) = under_way.recv().await {
                sleep_until(arrives).await;
                if bytes.is_empty() {
                    let _ = to.shutdown().await;
                    return;
                }
                self.arrive(1 - direction, hops);
                if to.write_all(&bytes).await.is_err() {
                    return;
                }
                drop(carried);
            }
        };
        tokio::join!(departures, arrivals);
    }
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(start_paused = true)]
async fn paced_departures_stop_while_the_first_chunk_is_in_flight() {
    let path = Path::new("source", Duration::from_millis(50), Some(1_000_000));
    let bytes = vec![1; 16 * CHUNK];
    let flights = Flights::default();
    let transfer = path.travel(&bytes[..], tokio::io::sink(), 0, (&flights, true), None);
    tokio::pin!(transfer);
    tokio::select! {
        biased;
        () = &mut transfer => panic!("delivered before the first arrival"),
        () = std::future::ready(()) => {}
    }
    let started = path.take().bytes[0];
    assert_eq!(started, BYTES_IN_FLIGHT);
    transfer.await;
    assert_eq!(started + path.take().bytes[0], bytes.len());
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(start_paused = true)]
async fn many_small_departures_share_one_flight() {
    const ONE_WAY: Duration = Duration::from_secs(1);
    let path = Path::new("source", ONE_WAY, None);
    let (mut near, from) = tokio::io::duplex(CHUNK);
    let flights = Flights::default();
    let started = Instant::now();
    let writes = async {
        for _ in 0..32 {
            near.write_all(&[1; 64]).await.unwrap();
            tokio::task::yield_now().await;
        }
        drop(near);
    };
    tokio::join!(
        writes,
        path.travel(from, tokio::io::sink(), 0, (&flights, true), None)
    );
    assert_eq!(started.elapsed(), ONE_WAY);
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(start_paused = true)]
async fn an_arrival_can_only_influence_bytes_read_after_it() {
    for (extra, trips) in [(1, 1), (2, 2)] {
        let path = Path::new("source", Duration::from_millis(50), Some(1_000_000));
        let bytes = vec![1; BYTES_IN_FLIGHT + extra * CHUNK];
        let flights = Flights::default();
        let transfer = path.travel(&bytes[..], tokio::io::sink(), 0, (&flights, true), None);
        tokio::pin!(transfer);
        tokio::select! {
            biased;
            () = &mut transfer => panic!("delivered before the first arrival"),
            () = std::future::ready(()) => {}
        }
        path.arrive(0, 2);
        transfer.await;
        assert_eq!(path.take().round_trips(), trips);
    }
}

#[cfg(not(target_family = "wasm"))]
#[tokio::test(start_paused = true)]
async fn bytes_already_written_to_the_socket_cannot_reply_to_a_later_arrival()
-> Result<(), super::Failure> {
    use super::{Connector, Hub, Incoming, Protocol};

    for (after, trips) in [(0, 1), (1, 2)] {
        let hub = Arc::new(Hub::default());
        let path = hub.set_distance(
            "caller",
            "server",
            Duration::from_millis(150),
            Some(1_000_000),
        );
        let server = hub.connector("server").start(true, [1; 32]).await?;
        let caller = hub.connector("caller").start(false, [2; 32]).await?;
        server.listen(None, true)?;
        let mut writer = caller
            .connect("memory:server", Protocol::Link, None)
            .await?;
        let Some(Incoming::Stream(_, mut reader)) = server.accept().await else {
            panic!("expected a link");
        };
        writer.write_all(&[1]).await?;
        path.arrive(0, 2);
        if after != 0 {
            writer.write_all(&[2]).await?;
        }
        let mut bytes = [0; 2];
        reader.read_exact(&mut bytes[..1 + after]).await?;
        assert_eq!(path.take().round_trips(), trips);
        tokio::join!(caller.close(), server.close());
    }
    Ok(())
}
