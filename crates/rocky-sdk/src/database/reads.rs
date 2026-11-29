use crate::{connection::Registry, node::Node};
use std::sync::{Arc, Mutex, Weak};

#[cfg(not(target_family = "wasm"))]
pub(crate) trait ReadOutput: Send + 'static {}
#[cfg(not(target_family = "wasm"))]
impl<T: Send + 'static> ReadOutput for T {}
#[cfg(target_family = "wasm")]
pub(crate) trait ReadOutput: 'static {}
#[cfg(target_family = "wasm")]
impl<T: 'static> ReadOutput for T {}

#[cfg(test)]
type Skew = Option<Arc<std::sync::atomic::AtomicU64>>;

#[derive(Default)]
pub(crate) struct Reads {
    served: Mutex<Option<(Weak<Node>, Weak<Registry>)>>,
    active: tokio::sync::watch::Sender<usize>,
    #[cfg(not(target_family = "wasm"))]
    home: std::sync::OnceLock<rocky_platform::task::Home>,
    #[cfg(test)]
    ahead: Mutex<Skew>,
    #[cfg(test)]
    held: Mutex<Option<Hold>>,
}
#[cfg(test)]
type Hold = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);
pub(crate) struct Reader {
    pub(crate) node: Arc<Node>,
    pub(crate) registry: Arc<Registry>,
}
struct Counted(tokio::sync::watch::Sender<usize>);
impl Drop for Counted {
    fn drop(&mut self) {
        self.0
            .send_modify(|active| *active = active.saturating_sub(1));
    }
}
impl Reads {
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn run_on(&self, home: Option<rocky_platform::task::Home>) {
        if let Some(home) = home {
            let _ = self.home.set(home);
        }
    }
    pub(crate) fn serve(&self, node: &Arc<Node>, registry: &Arc<Registry>) {
        if let Ok(mut served) = self.served.lock() {
            *served = Some((Arc::downgrade(node), Arc::downgrade(registry)));
        }
    }
    fn enter(&self) -> Option<(Reader, Counted)> {
        let served = self.served.lock().ok()?;
        let (node, registry) = served.as_ref()?;
        let (node, registry) = (node.upgrade()?, registry.upgrade()?);
        self.active.send_modify(|active| *active += 1);
        Some((Reader { node, registry }, Counted(self.active.clone())))
    }
    pub(crate) fn stop(&self) {
        if let Ok(mut served) = self.served.lock() {
            *served = None;
        }
    }
    pub(crate) async fn finished(&self) {
        let mut active = self.active.subscribe();
        let _no_reader_left = active.wait_for(|active| *active == 0).await;
    }
    pub(crate) async fn read<T, Kept, F, A>(
        &self,
        read: impl FnOnce(Reader) -> F,
        abandoned: impl FnOnce(Kept) -> A + ReadOutput,
    ) -> Option<T>
    where
        T: ReadOutput,
        Kept: ReadOutput,
        F: Future<Output = (T, Kept)> + ReadOutput,
        A: Future<Output = ()> + ReadOutput,
    {
        let (reader, counted) = self.enter()?;
        let (reply, answer) = tokio::sync::oneshot::channel();
        #[cfg(test)]
        let ahead = self.skew();
        #[cfg(test)]
        let held = self.held.lock().ok().and_then(|mut held| held.take());
        let read = read(reader);
        let served = async move {
            #[cfg(test)]
            if let Some((reached, release)) = held {
                let _ = reached.send(());
                let _ = release.await;
            }
            #[cfg(test)]
            let (value, kept) = on_node_clock(ahead.clone(), read).await;
            #[cfg(not(test))]
            let (value, kept) = read.await;
            if reply.send(value).is_err() {
                #[cfg(test)]
                on_node_clock(ahead, abandoned(kept)).await;
                #[cfg(not(test))]
                abandoned(kept).await;
            } else {
                drop(kept);
            }
            drop(counted);
        };
        #[cfg(not(target_family = "wasm"))]
        match self.home.get() {
            Some(home) => drop(home.spawn(served)),
            None => drop(rocky_platform::task::spawn_local(served)),
        }
        #[cfg(target_family = "wasm")]
        drop(rocky_platform::task::spawn_local(served));
        answer.await.ok()
    }
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn release_off_the_database_thread<F>(
        &self,
        release: impl FnOnce(Reader) -> F,
    ) -> bool
    where
        F: Future<Output = ()> + ReadOutput,
    {
        let Some(home) = self.home.get() else {
            return false;
        };
        let Some((reader, counted)) = self.enter() else {
            return false;
        };
        let released = release(reader);
        drop(home.spawn(async move {
            released.await;
            drop(counted);
        }));
        true
    }
    #[cfg(target_family = "wasm")]
    pub(crate) fn release_off_the_database_thread<F>(
        &self,
        _release: impl FnOnce(Reader) -> F,
    ) -> bool
    where
        F: Future<Output = ()> + ReadOutput,
    {
        false
    }
    #[cfg(test)]
    pub(crate) fn skew_with(&self, ahead: Arc<std::sync::atomic::AtomicU64>) {
        if let Ok(mut skewed) = self.ahead.lock() {
            *skewed = Some(ahead);
        }
    }
    #[cfg(test)]
    pub(crate) fn hold_next_read(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached, reaching) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        if let Ok(mut held) = self.held.lock() {
            *held = Some((reached, released));
        }
        (reaching, release)
    }
    #[cfg(test)]
    pub(crate) fn in_flight(&self) -> usize {
        *self.active.borrow()
    }
    #[cfg(test)]
    fn skew(&self) -> Skew {
        self.ahead.lock().ok().and_then(|ahead| ahead.clone())
    }
}
#[cfg(test)]
async fn on_node_clock<T>(ahead: Skew, read: impl Future<Output = T>) -> T {
    let Some(ahead) = ahead else {
        return read.await;
    };
    let mut read = std::pin::pin!(read);
    std::future::poll_fn(|cx| {
        let seconds = ahead.load(std::sync::atomic::Ordering::Relaxed);
        let prior = rocky_secure::skew_clock(seconds);
        let polled = read.as_mut().poll(cx);
        rocky_secure::skew_clock(prior);
        polled
    })
    .await
}
