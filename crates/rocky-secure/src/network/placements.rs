use super::*;
use crate::replica::{PlacementAnswer, PlacementPage, PlacementRequest};

#[derive(Serialize, Deserialize)]
pub(super) enum PlacementMessage {
    Request(PlacementRequest),
    Page(PlacementPage),
}

impl NativeSession {
    pub async fn pull_placements<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
    ) -> Result<usize, Error> {
        let answers = self.ask_for_placements(replica, &[]).await?;
        Ok(answers.iter().map(|answer| answer.stored).sum())
    }
    pub(super) async fn ask_for_placements<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        after_bases_at: &[Commitment],
    ) -> Result<Vec<PlacementAnswer>, Error> {
        let mut answers = Vec::new();
        for request in replica.wanted_placements_after(after_bases_at).await? {
            if self.budget_low(MAX_SECURE_FRAME) {
                break;
            }
            self.send(PlacementMessage::Request(request)).await?;
            let PlacementMessage::Page(page) = self.reply::<PlacementMessage>().await? else {
                return Err(denied("unexpected placement response"));
            };
            answers.push(
                replica
                    .receive_placements_from(self.peer, request, page)
                    .await?,
            );
        }
        Ok(answers)
    }
    pub(super) async fn answer_placements<A: RowApplication>(
        &mut self,
        replica: &EncryptedReplica<A>,
        message: PlacementMessage,
    ) -> Result<(), Error> {
        let PlacementMessage::Request(request) = message else {
            return Err(denied("unexpected placement request"));
        };
        let page = replica
            .placement_page(self.peer, &self.credentials, request)
            .await?;
        self.send(PlacementMessage::Page(page)).await
    }
}
