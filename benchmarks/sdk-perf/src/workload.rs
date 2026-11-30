use crate::Failure;
use rocky_sdk::{
    Access, Affinity, Column, Configuration, Database, IdentityKey, Index, IntoSqlValue,
    InvitationCode, Invite, Network, RowIdentity, Schema, SqlValue, SyncMode, Table,
};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

pub const ACCOUNTS: u64 = 50;
const SEEDED_AMOUNTS: u64 = 1_000_000;
static NEXT_AMOUNT: AtomicU64 = AtomicU64::new(SEEDED_AMOUNTS);
pub const ROWS_PER_SEED_TRANSACTION: u64 = 500;
const INSERT_COLUMNS: &str = "account, booked, amount, label, memo, flag, n";
const LABELS: [&str; 8] = [
    "rent", "salary", "travel", "food", "tax", "office", "transfer", "refund",
];

pub struct SplitMix(u64);

impl SplitMix {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }
    pub fn index(&mut self, len: usize) -> usize {
        usize::try_from(self.below(len as u64)).unwrap_or(0)
    }
}

pub fn schema() -> Result<Schema, rocky_sdk::Error> {
    Schema::builder("sdkperf", 1).table(entries()).build()
}

pub fn entries() -> Table {
    Table::replayed("entries")
        .column(Column::new("account", Affinity::Integer).required())
        .column(Column::new("booked", Affinity::Integer).required())
        .column(Column::new("amount", Affinity::Integer).required())
        .column(Column::new("label", Affinity::Text).required())
        .column(Column::new("memo", Affinity::Text).required())
        .column(Column::new("flag", Affinity::Integer).required())
        .column(Column::new("n", Affinity::Integer).required())
        .index(Index::new("entries_by_account", ["account"]).descending("booked"))
        .index(Index::new("entries_by_n", ["n"]))
}

pub fn row(seed: u64, n: u64) -> [SqlValue; 7] {
    let mut rng = SplitMix::new(seed ^ n.wrapping_mul(0xa076_1d64_78bd_642f));
    let memo: String = (0..32)
        .map(|_| char::from(b'a' + u8::try_from(rng.below(26)).unwrap_or(0)))
        .collect();
    [
        integer(rng.below(ACCOUNTS)),
        integer(1_700_000_000 + n * 37 + rng.below(37)),
        integer(rng.below(SEEDED_AMOUNTS)),
        SqlValue::Text(LABELS[rng.index(LABELS.len())].into()),
        SqlValue::Text(memo),
        integer(rng.below(2)),
        integer(n),
    ]
}

pub fn integer(value: u64) -> SqlValue {
    SqlValue::Integer(i64::try_from(value).unwrap_or(i64::MAX))
}

pub fn insert_statement(rows: u64) -> String {
    let tuple = "(?,?,?,?,?,?,?)";
    let tuples = vec![tuple; usize::try_from(rows).unwrap_or(0)].join(",");
    format!("INSERT INTO entries({INSERT_COLUMNS}) VALUES {tuples}")
}

pub async fn insert_range(
    database: &Database,
    seed: u64,
    start: u64,
    end: u64,
) -> Result<(), Failure> {
    let mut first = start;
    while first < end {
        let last = (first + ROWS_PER_SEED_TRANSACTION).min(end);
        let statement = insert_statement(last - first);
        let params: Vec<SqlValue> = (first..last).flat_map(|n| row(seed, n)).collect();
        database
            .write(async |tx| tx.execute(&statement, params).await)
            .await?;
        first = last;
    }
    Ok(())
}

pub async fn insert_one(database: &Database, seed: u64, n: u64) -> Result<(), Failure> {
    let statement = insert_statement(1);
    let params = row(seed, n).to_vec();
    database
        .write(async |tx| tx.execute(&statement, params).await)
        .await?;
    Ok(())
}

pub fn fresh_amount() -> u64 {
    NEXT_AMOUNT.fetch_add(1, Ordering::Relaxed)
}

pub async fn update(database: &Database, id: &RowIdentity, amount: u64) -> Result<(), Failure> {
    let params = vec![integer(amount), id.into_sql_value()];
    let changed = database
        .write(async |tx| {
            tx.execute("UPDATE entries SET amount = ? WHERE id = ?", params)
                .await
        })
        .await?;
    if changed == 1 {
        Ok(())
    } else {
        Err(format!("update changed {changed} rows").into())
    }
}

pub async fn read_point(database: &Database, id: &RowIdentity) -> Result<(), Failure> {
    let rows = database
        .query(
            "SELECT id, account, booked, amount, label, memo, flag FROM entries WHERE id = ?",
            vec![id.into_sql_value()],
        )
        .await?
        .collect()
        .await?;
    if rows.len() == 1 {
        Ok(())
    } else {
        Err(format!("point read returned {} rows", rows.len()).into())
    }
}

pub async fn read_list(database: &Database, account: u64) -> Result<usize, Failure> {
    let rows = database
        .query(
            "SELECT id, booked, amount, label, flag FROM entries WHERE account = ? ORDER BY booked DESC LIMIT 50",
            vec![integer(account)],
        )
        .await?
        .collect()
        .await?;
    Ok(rows.len())
}

pub async fn count(database: &Database) -> Result<u64, Failure> {
    let rows = database
        .query("SELECT count(*) AS c FROM entries", vec![])
        .await?
        .collect()
        .await?;
    let count: i64 = rows.first().ok_or("count returned no row")?.get("c")?;
    Ok(u64::try_from(count)?)
}

pub async fn has_row(database: &Database, n: u64) -> Result<bool, Failure> {
    let rows = database
        .query("SELECT 1 FROM entries WHERE n = ?", vec![integer(n)])
        .await?
        .collect()
        .await?;
    Ok(!rows.is_empty())
}

pub async fn ids(database: &Database) -> Result<Vec<RowIdentity>, Failure> {
    let rows = database
        .query("SELECT id FROM entries ORDER BY n", vec![])
        .await?
        .collect()
        .await?;
    rows.iter()
        .map(|row| row.get::<RowIdentity>("id").map_err(Failure::from))
        .collect()
}

pub fn loopback() -> Network {
    rocky_tcp::Options::new(SocketAddr::from(([127, 0, 0, 1], 0))).into()
}

pub struct Fixture {
    pub root: PathBuf,
    pub rows: u64,
    pub seed: u64,
}

impl Fixture {
    pub fn load(root: &Path) -> Result<Self, Failure> {
        let meta: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(root.join("fixture.json"))?)?;
        let field = |name: &str| {
            meta[name]
                .as_u64()
                .ok_or_else(|| Failure::from(format!("fixture.json lacks {name}")))
        };
        Ok(Self {
            root: root.to_path_buf(),
            rows: field("rows")?,
            seed: field("seed")?,
        })
    }

    pub async fn create(root: &Path, rows: u64, seed: u64) -> Result<Self, Failure> {
        if root.exists() {
            return Err(format!("{} exists", root.display()).into());
        }
        std::fs::create_dir_all(root)?;
        let schema = schema()?;
        let created = Configuration::new(root.join("replica"), &schema)?
            .sync(SyncMode::Off)
            .create()
            .await?;
        std::fs::write(root.join("owner-phrase"), created.owner.phrase())?;
        insert_range(&created.database, seed, 0, rows).await?;
        created.database.flush().await?;
        created.database.close().await?;
        std::fs::write(
            root.join("fixture.json"),
            serde_json::json!({ "rows": rows, "seed": seed }).to_string(),
        )?;
        Self::load(root)
    }

    pub fn owner(&self) -> Result<Arc<IdentityKey>, Failure> {
        let phrase = std::fs::read_to_string(self.root.join("owner-phrase"))?;
        Ok(Arc::new(IdentityKey::from_phrase(phrase.trim())?))
    }

    pub fn copy_to(&self, target: &Path) -> Result<PathBuf, Failure> {
        if target.exists() {
            std::fs::remove_dir_all(target)?;
        }
        copy_tree(&self.root.join("replica"), target)?;
        Ok(target.to_path_buf())
    }

    pub async fn open_copy(
        &self,
        target: &Path,
        network: Option<Network>,
        mode: SyncMode,
    ) -> Result<Database, Failure> {
        let directory = self.copy_to(target)?;
        let mut configuration = Configuration::new(directory, &schema()?)?
            .identity(self.owner()?)
            .sync(mode);
        if let Some(network) = network {
            configuration = configuration.network(network);
        }
        Ok(configuration.open().await?)
    }
}

pub struct Joining {
    configuration: Configuration,
    code: InvitationCode,
}

impl Joining {
    pub async fn prepare(
        issuer: &Database,
        directory: &Path,
        mode: SyncMode,
    ) -> Result<Self, Failure> {
        Self::prepare_with(issuer, directory, mode, &schema()?).await
    }
    pub async fn prepare_with(
        issuer: &Database,
        directory: &Path,
        mode: SyncMode,
        schema: &Schema,
    ) -> Result<Self, Failure> {
        let invitation = issuer.invite(Invite::new(Access::Full)).await?;
        if directory.exists() {
            std::fs::remove_dir_all(directory)?;
        }
        let configuration = Configuration::new(directory, schema)?
            .network(loopback())
            .identity(Arc::new(IdentityKey::generate()))
            .sync(mode);
        Ok(Self {
            configuration,
            code: invitation.code,
        })
    }
    pub async fn join(&self) -> Result<Database, Failure> {
        Ok(self.configuration.join(&self.code).await?)
    }
}

pub async fn join(
    issuer: &Database,
    directory: &Path,
    mode: SyncMode,
) -> Result<Database, Failure> {
    join_with(issuer, directory, mode, &schema()?).await
}

pub async fn join_with(
    issuer: &Database,
    directory: &Path,
    mode: SyncMode,
    schema: &Schema,
) -> Result<Database, Failure> {
    Joining::prepare_with(issuer, directory, mode, schema)
        .await?
        .join()
        .await
}

fn copy_tree(source: &Path, target: &Path) -> Result<(), Failure> {
    std::fs::create_dir_all(target)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let destination = target.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &destination)?;
        } else {
            std::fs::copy(entry.path(), destination)?;
        }
    }
    Ok(())
}
