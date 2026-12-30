use super::*;
use crate::HistoryCost;

const VISITS_PER_SEAL: usize = 60;

async fn settle_at_once(
    lineage: &Lineage,
    device: &Replica,
    seals: std::ops::Range<usize>,
) -> HistoryCost {
    for n in seals.clone() {
        insert(device, &n.to_string(), "sealed").await;
        seal(lineage, device).await;
    }
    let last = seal(lineage, device).await.id().unwrap();
    HistoryCost::take();
    device.finalize_path(lineage.domain).await.unwrap();
    let cost = HistoryCost::take();
    assert!(
        device
            .finalized_through(lineage.domain, last)
            .await
            .unwrap()
    );
    assert_eq!(titles(device).await.len(), seals.end);
    cost
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = tokio::test)]
async fn settling_a_seal_visits_as_much_on_a_long_path_as_on_a_short_one() {
    let mut visits = Vec::new();
    for seals in [20, 160] {
        for compacted in [false, true] {
            let lineage = Lineage::pinned(161);
            let dir = Scratch::new().await;
            let key = PrivateKey::from_bytes(&[162; 32]);
            let device = open(&lineage, &dir, "device", &key).await;
            follow_main(&lineage, &device).await;
            device
                .inner
                .lock(crate::replica::Class::Background)
                .await
                .compare_finalization = false;
            let before = if compacted {
                settle_at_once(&lineage, &device, 0..seals).await;
                device.compact(lineage.domain, 0).await.unwrap();
                seals
            } else {
                0
            };
            let cost = settle_at_once(&lineage, &device, before..before + seals).await;
            visits.push((
                seals,
                compacted,
                cost.settled_visits / seals,
                cost.path_visits / seals,
            ));
        }
    }
    println!("settled-visits (seals, compacted, settled, path) {visits:?}");
    assert!(
        visits
            .iter()
            .all(|(_, _, settled, path)| settled + path <= VISITS_PER_SEAL),
        "{visits:?}"
    );
}
