use super::{Failure, SessionStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const MAX_MESSAGE: usize = 12 * 1024 * 1024;

pub async fn write(
    stream: &mut (impl SessionStream + ?Sized),
    bytes: &[u8],
) -> Result<(), Failure> {
    if bytes.is_empty() || bytes.len() > MAX_MESSAGE {
        return Err("message quota".into());
    }
    stream.write_u32(u32::try_from(bytes.len())?).await?;
    stream.write_all(bytes).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn read(stream: &mut (impl SessionStream + ?Sized)) -> Result<Vec<u8>, Failure> {
    read_bounded(stream, MAX_MESSAGE).await
}

pub async fn read_bounded(
    stream: &mut (impl SessionStream + ?Sized),
    limit: usize,
) -> Result<Vec<u8>, Failure> {
    let length = stream.read_u32().await? as usize;
    if length == 0 || length > limit {
        return Err("message quota".into());
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub async fn serve(
    stream: &mut super::Stream,
    incoming: &tokio::sync::mpsc::Sender<super::Incoming>,
) -> Result<(), Failure> {
    let answered = answer(stream, incoming).await;
    let shut = stream.shutdown().await;
    let _ = drain(stream).await;
    let delivered = answered?;
    shut?;
    let _ = delivered.send(());
    Ok(())
}

pub async fn close(stream: &mut (impl SessionStream + ?Sized)) -> Result<(), Failure> {
    stream.shutdown().await?;
    drain(stream).await
}

async fn drain(stream: &mut (impl SessionStream + ?Sized)) -> Result<(), Failure> {
    let mut drained = 0;
    let mut rest = [0; 1024];
    loop {
        let read = stream.read(&mut rest).await?;
        if read == 0 {
            return Ok(());
        }
        drained += read;
        if drained > MAX_MESSAGE {
            return Err("the peer kept writing after its request".into());
        }
    }
}

async fn answer(
    stream: &mut super::Stream,
    incoming: &tokio::sync::mpsc::Sender<super::Incoming>,
) -> Result<tokio::sync::oneshot::Sender<()>, Failure> {
    let bytes = read(stream).await?;
    let (request, answer, delivered) = super::Request::channel(bytes);
    incoming
        .try_send(super::Incoming::Request(request))
        .map_err(|_| "RPC admission queue is closed or full")?;
    let reply = answer
        .await
        .map_err(|_| "the RPC handler dropped the request without a reply")?;
    write(stream, &reply).await?;
    Ok(delivered)
}
