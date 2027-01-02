use super::Failure;
use rocky_credentials::{PublicKey, RevocationSet, TipGraph};
use rocky_secure::TipStatement;
use std::{
    path::Path,
    time::{Duration, Instant},
};

const LARGEST_STATEMENT: usize = 256 * 1024;

struct TableSize {
    name: String,
    rows: i64,
    allocated: i64,
}

fn read_only(file: &Path) -> Result<rusqlite::Connection, Failure> {
    Ok(rusqlite::Connection::open_with_flags(
        file,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?)
}

fn table_sizes(connection: &rusqlite::Connection) -> Result<Vec<TableSize>, Failure> {
    let allocated = connection
        .prepare(
            "SELECT s.tbl_name,sum(d.pgsize) FROM dbstat d JOIN sqlite_schema s ON s.name=d.name
             WHERE d.aggregate=TRUE GROUP BY s.tbl_name ORDER BY s.tbl_name",
        )?
        .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    allocated
        .into_iter()
        .map(|(name, allocated)| {
            let quoted = name.replace('"', "\"\"");
            let rows =
                connection.query_row(&format!("SELECT count(*) FROM \"{quoted}\""), [], |row| {
                    row.get(0)
                })?;
            Ok(TableSize {
                name,
                rows,
                allocated,
            })
        })
        .collect()
}

pub(super) fn print_tables(file: &Path, transactions: usize) -> Result<(), Failure> {
    let connection = read_only(file)?;
    let mut sizes = table_sizes(&connection)?;
    sizes.sort_by_key(|table| std::cmp::Reverse(table.allocated));
    for table in sizes {
        println!(
            "fleet-table tx={transactions} rows={} bytes={} table={}",
            table.rows, table.allocated, table.name
        );
    }
    Ok(())
}

pub(super) struct Trusted {
    pub(super) publisher: PublicKey,
    pub(super) removals: RevocationSet,
    pub(super) genesis_schema: rocky_core::Commitment,
}

pub(super) struct OpeningSplit {
    read: Duration,
    decode: Duration,
    index: Duration,
    verify: Duration,
    removals: Duration,
}

impl OpeningSplit {
    pub(super) fn measure(file: &Path, trusted: &Trusted) -> Result<Self, Failure> {
        let connection = read_only(file)?;
        let started = Instant::now();
        let stored = connection
            .prepare("SELECT statement FROM secure_tip_statements ORDER BY digest")?
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let read = started.elapsed();
        let started = Instant::now();
        let statements = stored
            .iter()
            .map(|bytes| {
                let statement: TipStatement =
                    rocky_credentials::decode_bounded(bytes, LARGEST_STATEMENT)?;
                statement.id()?;
                Ok(statement)
            })
            .collect::<Result<Vec<_>, Failure>>()?;
        let decode = started.elapsed();
        let scope = statements.first().ok_or("no statements")?.scope();
        let started = Instant::now();
        let mut graph = TipGraph::new(scope, trusted.genesis_schema);
        for statement in &statements {
            assert_eq!(statement.scope(), scope, "the fleet has one domain");
            statement.append(&mut graph);
        }
        let order = graph.seal_verification_order()?;
        let index = started.elapsed();
        let started = Instant::now();
        for position in order {
            graph.seals()[position].verify_historic(trusted.publisher, &graph)?;
        }
        for opening in graph.openings() {
            opening.verify_historic(trusted.publisher, &graph)?;
        }
        for movement in graph.moves() {
            movement.verify_historic(trusted.publisher, &graph)?;
        }
        for listing in graph.checkpoints() {
            listing.verify_historic(trusted.publisher, &graph)?;
        }
        let verify = started.elapsed();
        let started = Instant::now();
        graph.exclude_revoked(&trusted.removals)?;
        let removals = started.elapsed();
        Ok(Self {
            read,
            decode,
            index,
            verify,
            removals,
        })
    }

    pub(super) fn print(
        &self,
        transactions: usize,
        opening: Duration,
        cost: &rocky_secure::HistoryCost,
    ) {
        let read = self.read * u32::try_from(cost.raw_scans).unwrap_or(u32::MAX);
        let measured = read + self.decode + self.index + self.verify + self.removals;
        println!(
            "fleet-open tx={transactions} open_us={} read_us={} scans={} decode_us={} verify_us={} checks={} index_us={} removals_us={} base_us={}",
            opening.as_micros(),
            read.as_micros(),
            cost.raw_scans,
            self.decode.as_micros(),
            self.verify.as_micros(),
            cost.historic_checks,
            self.index.as_micros(),
            self.removals.as_micros(),
            opening.saturating_sub(measured).as_micros(),
        );
    }
}

pub(super) fn print_kinds(graph: &TipGraph, transactions: usize) -> Result<(), Failure> {
    let bytes = |sizes: Vec<Vec<u8>>| sizes.iter().map(Vec::len).sum::<usize>();
    macro_rules! kind {
        ($name:literal, $signed:expr) => {
            println!(
                "fleet-kind tx={transactions} kind={} statements={} bytes={}",
                $name,
                $signed.len(),
                bytes(
                    $signed
                        .iter()
                        .map(|signed| signed.to_bytes())
                        .collect::<Result<_, _>>()?
                )
            );
        };
    }
    kind!("seal", graph.seals());
    kind!("move", graph.moves());
    kind!("opening", graph.openings());
    kind!("listing", graph.checkpoints());
    Ok(())
}
