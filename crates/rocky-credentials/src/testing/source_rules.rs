use std::collections::{BTreeMap, BTreeSet};

pub struct SourceRules<'a> {
    pub functions: &'a [&'static str],
    pub constants: &'a [&'static str],
    pub entry_points: &'a [&'static str],
    pub needed: &'a [&'static str],
}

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

fn value_after(source: &str) -> Option<&str> {
    let mut nested = 0_usize;
    for (at, character) in source.char_indices() {
        match character {
            '(' | '[' | '{' => nested += 1,
            ')' | ']' | '}' => nested = nested.saturating_sub(1),
            ';' if nested == 0 => return Some(&source[..at]),
            _ => {}
        }
    }
    None
}

fn production(source: &'static str) -> &'static str {
    source
        .find("#[cfg(test)]\nmod tests")
        .map_or(source, |tests| &source[..tests])
}

fn definitions(
    sources: &[&'static str],
    keyword: &str,
    text: impl Fn(&'static str) -> Option<&'static str>,
) -> BTreeMap<&'static str, Vec<&'static str>> {
    let mut found = BTreeMap::<_, Vec<_>>::new();
    for source in sources.iter().copied().map(production) {
        for (at, keyword) in source.match_indices(keyword) {
            let definition = &source[at + keyword.len()..];
            if !source[..at].ends_with(is_name)
                && !name_at(definition).is_empty()
                && let Some(text) = text(definition)
            {
                found.entry(name_at(definition)).or_default().push(text);
            }
        }
    }
    found
}

fn names(body: &'static str) -> BTreeSet<&'static str> {
    body.char_indices()
        .filter(|(at, character)| is_name(*character) && !body[..*at].ends_with(is_name))
        .map(|(at, _)| name_at(&body[at..]))
        .collect()
}

impl SourceRules<'_> {
    pub fn fingerprint(&self) -> String {
        let functions = definitions(self.functions, "fn ", body_after);
        let constants = definitions(self.constants, "const ", value_after);
        let texts = |name: &str| {
            [&functions, &constants]
                .into_iter()
                .filter_map(|defined| defined.get(name))
                .flatten()
                .copied()
                .collect::<Vec<_>>()
        };
        let mut reached = BTreeSet::new();
        let mut waiting = self.entry_points.to_vec();
        while let Some(name) = waiting.pop() {
            let found = texts(name);
            if !found.is_empty() && reached.insert(name) {
                waiting.extend(found.into_iter().flat_map(names));
            }
        }
        for needed in self.entry_points.iter().chain(self.needed) {
            assert!(reached.contains(needed), "{needed} takes part in a check");
        }
        let rules: String = reached
            .into_iter()
            .flat_map(texts)
            .flat_map(str::chars)
            .filter(|character| !character.is_whitespace())
            .collect();
        rocky_core::commitment("rocky.history-rules", rules.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn check_recorded(&self, recorded: &[(u32, &str)]) {
        assert!(recorded.windows(2).all(|pair| pair[0].0 < pair[1].0));
        let current = self.fingerprint();
        assert_eq!(
            recorded.last(),
            Some(&(crate::HISTORY_RULES, current.as_str())),
            "the code that verifies stored statements changed: raise HISTORY_RULES, so that every device checks its history again, and record the new number with {current}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fingerprint(source: &'static str) -> String {
        SourceRules {
            functions: &[source],
            constants: &[source],
            entry_points: &["check"],
            needed: &["LIMIT"],
        }
        .fingerprint()
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_changed_constant_behind_a_check_changes_the_fingerprint() {
        let before = fingerprint(
            "const DAY: u64 = 1; const LIMIT: u64 = 2 * DAY; const OTHER: u64 = 3; fn check() { LIMIT }",
        );
        assert_ne!(
            before,
            fingerprint(
                "const DAY: u64 = 5; const LIMIT: u64 = 2 * DAY; const OTHER: u64 = 3; fn check() { LIMIT }"
            )
        );
        assert_eq!(
            before,
            fingerprint(
                "const DAY: u64 = 1;\nconst LIMIT: u64 = 2 * DAY;\nconst OTHER: u64 = 4;\nfn check() { LIMIT }"
            )
        );
    }

    #[wasm_bindgen_test::wasm_bindgen_test(unsupported = test)]
    fn a_changed_list_behind_a_check_changes_the_fingerprint() {
        let before = fingerprint("const LIMIT: [u8; 2] = [1, 2]; fn check() { LIMIT }");
        for changed in [
            "const LIMIT: [u8; 2] = [1, 3]; fn check() { LIMIT }",
            "const LIMIT: [u8; 3] = [1, 2, 3]; fn check() { LIMIT }",
        ] {
            assert_ne!(fingerprint(changed), before);
        }
    }
}
