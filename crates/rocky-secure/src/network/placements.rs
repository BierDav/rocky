use super::*;
use crate::replica::{PlacementPage, PlacementRequest};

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
        let mut stored = 0;
        let requests = replica.wanted_placements().await?;
        if requests.is_empty() {
            return Ok(stored);
        }
        for request in requests {
            if self.budget_low(MAX_SECURE_FRAME) {
                break;
            }
            self.send(PlacementMessage::Request(request)).await?;
            let PlacementMessage::Page(page) = self.reply::<PlacementMessage>().await? else {
                return Err(denied("unexpected placement response"));
            };
            stored += replica
                .receive_placements_from(self.peer, request, page)
                .await?;
        }
        Ok(stored)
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
