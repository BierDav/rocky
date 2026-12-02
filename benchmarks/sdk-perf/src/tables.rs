use crate::{Context, Failure, measure::Samples, workload};
use rocky_sdk::{Affinity, Column, Configuration, Network, Schema, SyncMode, Table};
use serde_json::json;
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        TcpListener, TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::mpsc,
};

const TABLES: usize = 50;
const ONE_WAY: Duration = Duration::from_millis(10);

fn schema() -> Result<Schema, rocky_sdk::Error> {
    (0..TABLES)
        .fold(Schema::builder("sdkperf_tables", 1), |schema, n| {
            schema.table(
                Table::replayed(format!("table_{n:02}"))
                    .column(Column::new("label", Affinity::Text).required()),
            )
        })
        .build()
}

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

async fn delayed(listener: TcpListener, issuer: SocketAddr) {
    while let Ok((inbound, _)) = listener.accept().await {
        tokio::spawn(async move {
            let Ok(outbound) = TcpStream::connect(issuer).await else {
                return;
            };
            if inbound.set_nodelay(true).is_err() || outbound.set_nodelay(true).is_err() {
                return;
            }
            let (inbound_read, inbound_write) = inbound.into_split();
            let (outbound_read, outbound_write) = outbound.into_split();
            tokio::join!(
                pump(inbound_read, outbound_write),
                pump(outbound_read, inbound_write)
            );
        });
    }
}

async fn pump(mut from: OwnedReadHalf, mut to: OwnedWriteHalf) {
    let (send, mut receive) = mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
    let read = async move {
        let mut buffer = vec![0; 64 * 1024];
        while let Ok(read @ 1..) = from.read(&mut buffer).await {
            let due = tokio::time::Instant::now() + ONE_WAY;
            if send.send((due, buffer[..read].to_vec())).is_err() {
                break;
            }
        }
    };
    let write = async move {
        while let Some((due, bytes)) = receive.recv().await {
            tokio::time::sleep_until(due).await;
            if to.write_all(&bytes).await.is_err() {
                return;
            }
        }
        let _ = to.shutdown().await;
    };
    tokio::join!(read, write);
}

pub fn bootstrap_tables(context: &Context) -> Result<(), Failure> {
    let schema = schema()?;
    let proxy = context.block_on(TcpListener::bind(loopback()))?;
    let route = proxy.local_addr()?;
    let attachment = context.block_on(
        rocky_tcp::Options::new(loopback())
            .advertise(format!("tcp://{route}"))
            .start(),
    )?;
    let listening = attachment
        .local_addr()
        .ok_or("the issuer attachment has no listener")?;
    let forwarding = context.runtime.spawn(delayed(proxy, listening));
    let created = context.block_on(
        Configuration::new(context.directory("issuer"), &schema)?
            .network(Network::Borrowed(attachment.transport()))
            .sync(SyncMode::Live)
            .create(),
    )?;
    let issuer = created.database;
    let mut join = Samples::default();
    for sample in 0..context.scaled(10).max(2) {
        let directory = context.directory(&format!("joiner-{sample}"));
        let joining = context.block_on(workload::Joining::prepare_with(
            &issuer,
            &directory,
            SyncMode::Live,
            &schema,
        ))?;
        let started = Instant::now();
        let joiner = context.block_on(joining.join())?;
        join.push(started.elapsed());
        context.block_on(joiner.close())?;
        std::fs::remove_dir_all(directory)?;
    }
    context.report.emit(
        "bootstrap_tables",
        "default",
        "join",
        &join,
        json!({ "tables": TABLES, "one_way_ms": ONE_WAY.as_millis() }),
    );
    context.block_on(issuer.close())?;
    context.block_on(attachment.close());
    forwarding.abort();
    Ok(())
}
