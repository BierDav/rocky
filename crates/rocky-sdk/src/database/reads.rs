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
}
pub(crate) struct Reader {
    pub(crate) node: Arc<Node>,
    pub(crate) registry: Arc<Registry>,
    _counted: Counted,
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
    fn enter(&self) -> Option<Reader> {
        let served = self.served.lock().ok()?;
        let (node, registry) = served.as_ref()?;
        let (node, registry) = (node.upgrade()?, registry.upgrade()?);
        self.active.send_modify(|active| *active += 1);
        Some(Reader {
            node,
            registry,
            _counted: Counted(self.active.clone()),
        })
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
    pub(crate) async fn read<T: ReadOutput, F>(&self, read: impl FnOnce(Reader) -> F) -> Option<T>
    where
        F: std::future::Future<Output = T> + ReadOutput,
    {
        let reader = self.enter()?;
        let (reply, answer) = tokio::sync::oneshot::channel();
        #[cfg(test)]
        let read = on_node_clock(self.skew(), read(reader));
        #[cfg(not(test))]
        let read = read(reader);
        let served = async move {
            let _unread_reply_drops_its_connection = reply.send(read.await);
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
    #[cfg(test)]
    pub(crate) fn skew_with(&self, ahead: Arc<std::sync::atomic::AtomicU64>) {
        if let Ok(mut skewed) = self.ahead.lock() {
            *skewed = Some(ahead);
        }
    }
    #[cfg(test)]
    fn skew(&self) -> Skew {
        self.ahead.lock().ok().and_then(|ahead| ahead.clone())
    }
}
#[cfg(test)]
async fn on_node_clock<T>(ahead: Skew, read: impl std::future::Future<Output = T>) -> T {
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
