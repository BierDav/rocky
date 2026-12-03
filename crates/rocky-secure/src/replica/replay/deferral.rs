use super::*;

const BUILT_IN_FOREIGN_KEY_CHILD: &str = "secure_migration_frames";

#[derive(Default)]
pub(in crate::replica) struct PragmaFreeDeferral(AtomicBool);

struct PragmaFreeRegion<'a>(&'a AtomicBool);

impl PragmaFreeDeferral {
    fn active(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
    fn enter(&self) -> PragmaFreeRegion<'_> {
        self.0.store(true, Ordering::Relaxed);
        PragmaFreeRegion(&self.0)
    }
}

impl Drop for PragmaFreeRegion<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

impl<A: RowApplication> Inner<A> {
    pub(in crate::replica) async fn is_deferring_foreign_keys(&self) -> Result<bool, Error> {
        if self.pragma_free_deferral.active() {
            return Ok(true);
        }
        let deferring = rows(&self.conn, "PRAGMA defer_foreign_keys").await?;
        Ok(matches!(
            deferring.first().map(Vec::as_slice),
            Some([SqlValue::Integer(1)])
        ))
    }
    pub(in crate::replica) async fn has_foreign_key_violation(&self) -> Result<bool, Error> {
        Ok(
            !rows(&self.conn, "SELECT 1 FROM pragma_foreign_key_check LIMIT 1")
                .await?
                .is_empty(),
        )
    }
    async fn check_deferred_foreign_keys(&self) -> Result<(), Error> {
        if let Some([SqlValue::Text(table), _, SqlValue::Text(parent), ..]) =
            rows(&self.conn, "SELECT * FROM pragma_foreign_key_check LIMIT 1")
                .await?
                .first()
                .map(Vec::as_slice)
        {
            return Err(Error::Corrupt(missing_parent(table, parent)));
        }
        Ok(())
    }
    async fn schema_without_foreign_keys_beyond_built_in(&self) -> Result<Option<i64>, Error> {
        match collect_rows(
            self.conn
                .query(
                    "SELECT schema_version FROM pragma_schema_version WHERE NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name<>? AND sql LIKE '%references%')",
                    [BUILT_IN_FOREIGN_KEY_CHILD],
                )
                .await?,
        )
        .await?
        .first()
        .map(Vec::as_slice)
        {
            Some([SqlValue::Integer(version)]) => Ok(Some(*version)),
            Some(_) => Err(Error::Corrupt("schema version".into())),
            None => Ok(None),
        }
    }
    async fn schema_version(&self) -> Result<i64, Error> {
        match rows(&self.conn, "PRAGMA schema_version")
            .await?
            .first()
            .map(Vec::as_slice)
        {
            Some([SqlValue::Integer(version)]) => Ok(*version),
            _ => Err(Error::Corrupt("schema version".into())),
        }
    }
    pub(in crate::replica) async fn deferring_foreign_keys<T>(
        &self,
        work: impl AsyncFnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        if self.is_deferring_foreign_keys().await? {
            return Box::pin(work()).await;
        }
        self.conn
            .execute("PRAGMA defer_foreign_keys=ON", ())
            .await?;
        let result = Box::pin(work()).await;
        let checked = match &result {
            Ok(_) => self.check_deferred_foreign_keys().await,
            Err(_) => Ok(()),
        };
        let enforced = self.conn.execute("PRAGMA defer_foreign_keys=OFF", ()).await;
        let value = result?;
        checked?;
        enforced?;
        Ok(value)
    }
    pub(in crate::replica) async fn deferring_foreign_keys_or_rollback<T, R>(
        &self,
        work: impl AsyncFnOnce() -> Result<Result<T, R>, Error>,
    ) -> Result<Result<T, R>, Error> {
        if self.is_deferring_foreign_keys().await? {
            return Box::pin(work()).await;
        }
        self.conn
            .execute("PRAGMA defer_foreign_keys=ON", ())
            .await?;
        let result = Box::pin(work()).await;
        let checked = match &result {
            Ok(Ok(_)) => self.check_deferred_foreign_keys().await,
            Ok(Err(_)) | Err(_) => Ok(()),
        };
        let enforced = self.conn.execute("PRAGMA defer_foreign_keys=OFF", ()).await;
        let value = result?;
        checked?;
        enforced?;
        Ok(value)
    }
    pub(super) async fn deferring_foreign_keys_without_schema_changes<T>(
        &self,
        work: impl AsyncFnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        let schema = match self.is_deferring_foreign_keys().await? {
            true => None,
            false => self.schema_without_foreign_keys_beyond_built_in().await?,
        };
        let Some(schema) = schema else {
            return self.deferring_foreign_keys(work).await;
        };
        let region = self.pragma_free_deferral.enter();
        let result = Box::pin(work()).await;
        drop(region);
        let value = result?;
        if self.schema_version().await? != schema {
            return Err(Error::Corrupt(
                "the schema changed while foreign keys were deferred without the pragma".into(),
            ));
        }
        self.check_deferred_foreign_keys().await?;
        Ok(value)
    }
}

#[cfg(test)]
mod deferral_tests {
    use super::*;
    use crate::tests::{Fixture, revocations};
    use rocky_platform::fs::Scratch;

    async fn open(
        name: &str,
    ) -> (
        Scratch,
        EncryptedReplica<crate::tests::employees_app::Employees>,
    ) {
        let f = Fixture::new();
        let dir = Scratch::new().await;
        let replica = revocations::open(&f, &dir, name, &PrivateKey::new()).await;
        (dir, replica)
    }

    async fn deferring<A: RowApplication>(inner: &Inner<A>) -> bool {
        matches!(
            rows(&inner.conn, "PRAGMA defer_foreign_keys")
                .await
                .unwrap()
                .first()
                .map(Vec::as_slice),
            Some([SqlValue::Integer(1)])
        )
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn a_nested_deferral_keeps_the_outer_region_deferred_and_every_exit_enforces_keys_again()
    {
        let f = Fixture::new();
        let dir = Scratch::new().await;
        let replica = revocations::open(&f, &dir, "deferral.db", &PrivateKey::new()).await;
        let inner = replica.inner.lock(Class::Background).await;
        for sql in [
            "BEGIN IMMEDIATE",
            "CREATE TABLE deferral_parent(id INTEGER PRIMARY KEY)",
            "CREATE TABLE deferral_child(parent INTEGER REFERENCES deferral_parent(id))",
        ] {
            inner.conn.execute(sql, ()).await.unwrap();
        }
        inner
            .deferring_foreign_keys(async || {
                inner.deferring_foreign_keys(async || Ok(())).await?;
                inner
                    .conn
                    .execute("INSERT INTO deferral_child VALUES(1)", ())
                    .await?;
                inner
                    .conn
                    .execute("INSERT INTO deferral_parent VALUES(1)", ())
                    .await?;
                Ok(())
            })
            .await
            .expect("a child written before its parent inside the outer region");
        assert!(!deferring(&inner).await);
        let failed: Result<(), Error> = inner
            .deferring_foreign_keys(async || Err(Error::Corrupt("the work failed".into())))
            .await;
        assert!(
            matches!(&failed, Err(Error::Corrupt(reason)) if reason == "the work failed"),
            "{failed:?}"
        );
        assert!(!deferring(&inner).await);
        inner.conn.execute("ROLLBACK", ()).await.unwrap();
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn an_unresolved_orphan_fails_when_leaving_deferral_and_leaves_foreign_keys_enforced() {
        let f = Fixture::new();
        let dir = Scratch::new().await;
        let replica = revocations::open(&f, &dir, "deferral-orphan.db", &PrivateKey::new()).await;
        let inner = replica.inner.lock(Class::Background).await;
        for sql in [
            "BEGIN IMMEDIATE",
            "CREATE TABLE deferral_parent(id INTEGER PRIMARY KEY)",
            "CREATE TABLE deferral_child(parent INTEGER REFERENCES deferral_parent(id))",
        ] {
            inner.conn.execute(sql, ()).await.unwrap();
        }
        let leaked = inner
            .deferring_foreign_keys(async || {
                inner
                    .conn
                    .execute("INSERT INTO deferral_child VALUES(99)", ())
                    .await?;
                Ok(())
            })
            .await;
        assert!(
            matches!(&leaked, Err(Error::Corrupt(reason)) if reason.contains("deferral_child") && reason.contains("deferral_parent")),
            "{leaked:?}"
        );
        assert!(!deferring(&inner).await);
        inner.conn.execute("ROLLBACK", ()).await.unwrap();
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn the_only_built_in_foreign_keys_are_the_migration_frame_references() {
        let (_dir, replica) = open("deferral-built-in.db").await;
        let inner = replica.inner.lock(Class::Background).await;
        let children = rows(
            &inner.conn,
            "SELECT DISTINCT s.name FROM sqlite_schema s, pragma_foreign_key_list(s.name) WHERE s.type='table' ORDER BY s.name",
        )
        .await
        .unwrap();
        assert_eq!(
            children,
            vec![vec![SqlValue::Text(BUILT_IN_FOREIGN_KEY_CHILD.into())]]
        );
        assert!(
            inner
                .schema_without_foreign_keys_beyond_built_in()
                .await
                .unwrap()
                .is_some()
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn an_arrival_without_declared_foreign_keys_defers_them_without_expiring_statements() {
        let (_dir, replica) = open("deferral-pragma-free.db").await;
        let inner = replica.inner.lock(Class::Background).await;
        inner.conn.execute("BEGIN IMMEDIATE", ()).await.unwrap();
        let inside = inner
            .deferring_foreign_keys_without_schema_changes(async || {
                let nested = inner
                    .deferring_foreign_keys(async || Ok(deferring(&inner).await))
                    .await?;
                Ok((
                    inner.is_deferring_foreign_keys().await?,
                    deferring(&inner).await,
                    nested,
                ))
            })
            .await
            .unwrap();
        assert_eq!(inside, (true, false, false));
        assert!(!inner.is_deferring_foreign_keys().await.unwrap());
        inner.conn.execute("ROLLBACK", ()).await.unwrap();
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn an_arrival_with_a_declared_foreign_key_defers_it_through_the_pragma() {
        let (_dir, replica) = open("deferral-declared.db").await;
        let inner = replica.inner.lock(Class::Background).await;
        for sql in [
            "BEGIN IMMEDIATE",
            "CREATE TABLE deferral_parent(id INTEGER PRIMARY KEY)",
            "CREATE TABLE deferral_child(parent INTEGER REFERENCES deferral_parent(id))",
        ] {
            inner.conn.execute(sql, ()).await.unwrap();
        }
        assert_eq!(
            inner
                .schema_without_foreign_keys_beyond_built_in()
                .await
                .unwrap(),
            None
        );
        let inside = inner
            .deferring_foreign_keys_without_schema_changes(async || {
                inner
                    .conn
                    .execute("INSERT INTO deferral_child VALUES(1)", ())
                    .await?;
                inner
                    .conn
                    .execute("INSERT INTO deferral_parent VALUES(1)", ())
                    .await?;
                Ok(deferring(&inner).await)
            })
            .await
            .expect("a child written before its parent inside the arrival");
        assert!(inside);
        assert!(!deferring(&inner).await);
        inner.conn.execute("ROLLBACK", ()).await.unwrap();
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn a_pragma_free_deferral_ends_when_its_work_fails_or_is_dropped() {
        let (_dir, replica) = open("deferral-pragma-free-exit.db").await;
        let inner = replica.inner.lock(Class::Background).await;
        let failed: Result<(), Error> = inner
            .deferring_foreign_keys_without_schema_changes(async || {
                Err(Error::Corrupt("the work failed".into()))
            })
            .await;
        assert!(
            matches!(&failed, Err(Error::Corrupt(reason)) if reason == "the work failed"),
            "{failed:?}"
        );
        assert!(!inner.is_deferring_foreign_keys().await.unwrap());
        let (entered, inside) = tokio::sync::oneshot::channel();
        let abandoned = inner.deferring_foreign_keys_without_schema_changes(async move || {
            let _ = entered.send(());
            std::future::pending::<Result<(), Error>>().await
        });
        tokio::select! {
            _ = abandoned => panic!("pending work finished"),
            _ = inside => {}
        }
        assert!(!inner.is_deferring_foreign_keys().await.unwrap());
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
    async fn a_schema_change_inside_a_pragma_free_deferral_fails() {
        let (_dir, replica) = open("deferral-pragma-free-ddl.db").await;
        let inner = replica.inner.lock(Class::Background).await;
        inner.conn.execute("BEGIN IMMEDIATE", ()).await.unwrap();
        let changed = inner
            .deferring_foreign_keys_without_schema_changes(async || {
                inner
                    .conn
                    .execute("CREATE TABLE deferral_late(id INTEGER PRIMARY KEY)", ())
                    .await?;
                Ok(())
            })
            .await;
        assert!(
            matches!(&changed, Err(Error::Corrupt(reason)) if reason.contains("schema changed")),
            "{changed:?}"
        );
        inner.conn.execute("ROLLBACK", ()).await.unwrap();
    }
}
