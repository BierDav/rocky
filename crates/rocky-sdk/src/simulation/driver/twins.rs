use super::{Fixture, Member, Simulation, relational};
use crate::Failure;
use std::{fmt::Write, time::Instant};

pub(super) struct Opened {
    pub(super) micros: u128,
    pub(super) cost: rocky_secure::HistoryCost,
}

impl Simulation {
    pub(super) async fn same_answers_without_proven_history(&self) -> Result<(), Failure> {
        for member in &self.members {
            let file = member.directory.join(crate::enrollment::REPLICA_FILE);
            if !member.revoked && member.running.is_none() && file.exists() {
                self.same_answers_of(member).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn same_answers_of(&self, member: &Member) -> Result<[Opened; 2], Failure> {
        let mut opened = Vec::new();
        let mut answers = Vec::new();
        for keeps_proven_history in [true, false] {
            let root = tempfile::tempdir()?;
            let mut twin = member.copy_closed(root.path())?;
            if !keeps_proven_history {
                twin.forget_proven_history()?;
            }
            rocky_secure::HistoryCost::take();
            let started = Instant::now();
            let opening = twin.open_offline().await;
            opened.push(Opened {
                micros: started.elapsed().as_micros(),
                cost: rocky_secure::HistoryCost::take(),
            });
            if let Err(error) = opening {
                answers.push(format!("refused: {error}"));
                continue;
            }
            let described = self.answers(&twin).await;
            twin.close().await?;
            answers.push(described?);
        }
        if answers[0] != answers[1] {
            let differing: Vec<_> = answers[0]
                .lines()
                .zip(answers[1].lines())
                .filter(|(with, without)| with != without)
                .take(4)
                .collect();
            return Err(format!("{} differs: {differing:#?}", member.name).into());
        }
        opened.try_into().map_err(|_| Failure::from("two openings"))
    }

    async fn answers(&self, twin: &Member) -> Result<String, Failure> {
        let database = twin.database()?;
        let node = twin
            .running
            .as_ref()
            .and_then(|running| running.node.upgrade())
            .ok_or("the twin is not running")?;
        let mut answers = String::new();
        let graph = node.replica.tip_graph(node.domain().scope).await?;
        writeln!(answers, "tips {:?}", database.inspect_tips().await?)?;
        writeln!(answers, "compaction {:?}", database.compaction().await?)?;
        writeln!(
            answers,
            "blockers {:?}",
            database.status().await?.blockers()
        )?;
        writeln!(answers, "revoked {:?}", graph.revoked())?;
        writeln!(answers, "past cut {:?}", graph.past_cut)?;
        for (tip, _) in graph.bookmark_path("main")? {
            writeln!(answers, "tip {tip:?} schema {:?}", graph.schema(tip).ok())?;
            if let Some(seal) = graph.seal(tip)? {
                writeln!(answers, "marks {:?}", graph.seal_frontier(seal)?)?;
            }
        }
        for authored in &self.authored {
            writeln!(
                answers,
                "outcome {} {:?}",
                authored.step,
                database.transaction_outcome(authored.token).await?
            )?;
        }
        match self.fixture {
            Fixture::Items => writeln!(answers, "keys {:?}", twin.keys().await?)?,
            Fixture::Relational => {
                for list in &self.lists {
                    writeln!(
                        answers,
                        "list {list} {:?}",
                        relational::list_rows(database, list)
                            .await
                            .map_err(|error| error.to_string())
                    )?;
                }
            }
        }
        Ok(answers)
    }
}
