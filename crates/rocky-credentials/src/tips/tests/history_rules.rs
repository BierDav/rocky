use crate::HISTORY_RULES;
use std::collections::{BTreeMap, BTreeSet};

const SOURCES: [&str; 10] = [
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
const ENTRY_POINTS: [&str; 3] = ["verify_historic", "check", "check_graph"];
const RECORDED: [(u32, &str); 1] = [(
    1,
    "e1c5d3c220a721efa151094807dab41d32cb24f43943612d63c278433c0df741",
)];

fn is_name(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

fn name_at(source: &str) -> &str {
    let end = source
        .find(|character| !is_name(character))
        .unwrap_or(source.len());
    &source[..end]
}

fn body_after(source: &str) -> Option<&str> {
    let mut nested = 0_usize;
    let mut braces = 0_usize;
    for (at, character) in source.char_indices() {
        match character {
            '(' | '[' => nested += 1,
            ')' | ']' => nested -= 1,
            ';' if nested == 0 && braces == 0 => return None,
            '{' => braces += 1,
            '}' => {
                braces -= 1;
                if braces == 0 {
                    return Some(&source[..=at]);
                }
            }
            _ => {}
        }
    }
    None
}

fn functions() -> BTreeMap<&'static str, Vec<&'static str>> {
    let mut found = BTreeMap::<_, Vec<_>>::new();
    for source in SOURCES {
        let production = source
            .find("#[cfg(test)]\nmod tests")
            .map_or(source, |tests| &source[..tests]);
        for (at, keyword) in production.match_indices("fn ") {
            if production[..at].ends_with(is_name) {
                continue;
            }
            let signature = &production[at + keyword.len()..];
            if let Some(body) = body_after(signature) {
                found.entry(name_at(signature)).or_default().push(body);
            }
        }
    }
    found
}

fn names(body: &str) -> BTreeSet<&str> {
    body.char_indices()
        .filter(|(at, character)| is_name(*character) && !body[..*at].ends_with(is_name))
        .map(|(at, _)| name_at(&body[at..]))
        .collect()
}

fn fingerprint() -> String {
    let functions = functions();
    let mut reached = BTreeSet::new();
    let mut waiting = Vec::from(ENTRY_POINTS);
    while let Some(name) = waiting.pop() {
        let Some(bodies) = functions.get(name).filter(|_| reached.insert(name)) else {
            continue;
        };
        waiting.extend(bodies.iter().flat_map(|body| names(body)));
    }
    for needed in ["links", "attested", "check_predecessor", "fold_authors"] {
        assert!(reached.contains(needed), "{needed} takes part in a check");
    }
    let rules: String = reached
        .iter()
        .filter_map(|name| functions.get(name))
        .flatten()
        .flat_map(|body| body.chars())
        .filter(|character| !character.is_whitespace())
        .collect();
    rocky_core::commitment("rocky.history-rules", rules.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
fn changed_verification_rules_need_a_new_number() {
    assert!(RECORDED.windows(2).all(|pair| pair[0].0 < pair[1].0));
    let current = fingerprint();
    assert_eq!(
        RECORDED.last(),
        Some(&(HISTORY_RULES, current.as_str())),
        "the code that verifies stored statements changed: raise HISTORY_RULES, so that every device checks its history again, and record the new number with {current}"
    );
}
