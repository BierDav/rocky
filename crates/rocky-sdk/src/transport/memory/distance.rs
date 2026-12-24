use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    sync::mpsc,
};

const CHUNK: usize = 64 * 1024;

pub(super) fn across(near: DuplexStream, one_way: Duration) -> DuplexStream {
    let (carried, far) = tokio::io::duplex(CHUNK);
    rocky_platform::task::spawn(async move {
        let (from_near, to_near) = tokio::io::split(near);
        let (from_far, to_far) = tokio::io::split(carried);
        tokio::join!(
            travel(from_near, to_far, one_way),
            travel(from_far, to_near, one_way)
        );
    });
    far
}

async fn travel(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    one_way: Duration,
) {
    let (depart, mut under_way) = mpsc::unbounded_channel();
    let departures = async move {
        let mut chunk = vec![0; CHUNK];
        loop {
            let read = from.read(&mut chunk).await.unwrap_or(0);
            let bytes: Vec<u8> = chunk.iter().take(read).copied().collect();
            let arrives = rocky_platform::time::Instant::now() + one_way;
            if depart.send((arrives, bytes)).is_err() || read == 0 {
                return;
            }
        }
    };
    let arrivals = async move {
        while let Some((arrives, bytes)) = under_way.recv().await {
            rocky_platform::time::sleep_until(arrives).await;
            let delivered = match bytes.is_empty() {
                true => to.shutdown().await,
                false => to.write_all(&bytes).await,
            };
            if delivered.is_err() {
                return;
            }
        }
    };
    tokio::join!(departures, arrivals);
}
