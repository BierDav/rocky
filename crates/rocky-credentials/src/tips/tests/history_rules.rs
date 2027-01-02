use crate::testing::SourceRules;

const CHECKS: [&str; 10] = [
    include_str!("../../tips.rs"),
    include_str!("../frontier.rs"),
    include_str!("../advances.rs"),
    include_str!("../schema.rs"),
    include_str!("../../checkpoint_record.rs"),
    include_str!("../../signed.rs"),
    include_str!("../../possession.rs"),
    include_str!("../../extension.rs"),
    include_str!("../../memo.rs"),
    include_str!("../../lib.rs"),
];
const LIMITS: [&str; 4] = [
    include_str!("../../revocation.rs"),
    include_str!("../../issue.rs"),
    include_str!("../../../../rocky-core/src/roles.rs"),
    include_str!("../../../../rocky-core/src/manifest.rs"),
];
const RECORDED: [(u32, &str); 1] = [(
    1,
    "68904d4b92723ca25e61b8259ec9796e5cc021bd2812292a22cbc654c544d0a4",
)];

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn changed_verification_rules_need_a_new_number() {
    SourceRules {
        functions: &CHECKS,
        constants: &[CHECKS.as_slice(), &LIMITS].concat(),
        entry_points: &["verify_historic", "check", "check_graph"],
        needed: &[
            "links",
            "attested",
            "check_predecessor",
            "fold_authors",
            "MAX_CHAIN_LIFETIME",
            "LIFETIME_SKEW",
            "DAY",
            "NEVER",
            "MAX_CREDENTIAL_DEPTH",
            "MAX_CREDENTIAL_BYTES",
            "MAX_GRANTS",
            "MAX_MANIFEST_BYTES",
        ],
    }
    .check_recorded(&RECORDED);
}
