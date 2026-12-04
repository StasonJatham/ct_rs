use aho_corasick::AhoCorasick;
use anyhow::{Context, Result};
use regex::RegexSet;
use std::collections::HashSet;

// Bound the number of patterns sharing one lazy DFA cache. Large mixed sets
// can exhaust that cache and fall back to the much slower PikeVM.
const REGEX_GROUP_SIZE: usize = 64;

pub struct Rules {
    domains: HashSet<String>,
    literals: Option<AhoCorasick>,
    regexes: Vec<RegexSet>,
}

pub fn rule_lines(source: &str) -> impl Iterator<Item = (usize, &str)> {
    source.lines().enumerate().filter_map(|(index, line)| {
        let line = line.trim();
        (!line.is_empty() && !line.starts_with('#')).then_some((index + 1, line))
    })
}

impl Rules {
    pub fn compile(source: &str) -> Result<Self> {
        let mut domains = HashSet::new();
        let mut literals = Vec::new();
        let mut regexes = Vec::new();
        for (_, line) in rule_lines(source) {
            if let Some(pattern) = line.strip_prefix("re:") {
                anyhow::ensure!(!pattern.is_empty(), "empty regex rule");
                regexes.push(pattern);
            } else if let Some(domain) = line.strip_prefix("domain:") {
                let domain = domain.trim_end_matches('.');
                anyhow::ensure!(
                    !domain.is_empty()
                        && domain.len() <= 253
                        && domain.split('.').all(|label| {
                            !label.is_empty()
                                && label.len() <= 63
                                && label.as_bytes()[0] != b'-'
                                && !label.ends_with('-')
                                && label
                                    .bytes()
                                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                        }),
                    "invalid ASCII DNS domain {domain:?}"
                );
                domains.insert(domain.to_ascii_lowercase());
            } else {
                literals.push(line);
            }
        }
        Ok(Self {
            domains,
            literals: if literals.is_empty() {
                None
            } else {
                Some(
                    AhoCorasick::builder()
                        .ascii_case_insensitive(true)
                        .build(literals)
                        .context("compile literal rules")?,
                )
            },
            regexes: regexes
                .chunks(REGEX_GROUP_SIZE)
                .map(RegexSet::new)
                .collect::<std::result::Result<_, _>>()
                .context("compile regex rules")?,
        })
    }

    pub fn len(&self) -> usize {
        self.domains.len()
            + self.literals.as_ref().map_or(0, AhoCorasick::patterns_len)
            + self.regexes.iter().map(RegexSet::len).sum::<usize>()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty() && self.literals.is_none() && self.regexes.is_empty()
    }

    /// Match an ASCII-lowercase hostname without a terminal dot.
    pub fn matches(&self, host: &str) -> bool {
        if !self.domains.is_empty()
            && std::iter::once(host)
                .chain(host.match_indices('.').map(|(index, _)| &host[index + 1..]))
                .any(|suffix| self.domains.contains(suffix))
        {
            return true;
        }
        self.literals.as_ref().is_some_and(|set| set.is_match(host))
            || self.regexes.iter().any(|set| set.is_match(host))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regex_groups_match_the_same_hosts_as_a_single_set() {
        let patterns: Vec<_> = (0..=REGEX_GROUP_SIZE)
            .map(|index| format!(r"^node{index}\.[a-z]+$"))
            .chain([r"\bβeta\.example$".to_owned(), "^(a|b)*$".to_owned()])
            .collect();
        let source = patterns
            .iter()
            .map(|pattern| format!("re:{pattern}"))
            .collect::<Vec<_>>()
            .join("\n");
        let grouped = Rules::compile(&source).unwrap();
        let single = RegexSet::new(&patterns).unwrap();
        for host in [
            "node0.net",
            "node64.dev",
            "node65.com",
            "βeta.example",
            "abba",
            "",
        ] {
            assert_eq!(grouped.matches(host), single.is_match(host), "{host}");
        }
    }

    #[test]
    fn domain_rules_match_only_complete_labels() {
        let rules = Rules::compile("domain:EXAMPLE.org.\nteam-\nre:^edge\\d+").unwrap();
        for host in [
            "example.org",
            "*.example.org",
            "www.example.org",
            "a.team-42.net",
            "edge9.net",
        ] {
            assert!(rules.matches(host), "{host}");
        }
        for host in ["otherexample.org", "example.org.evil", "org"] {
            assert!(!rules.matches(host), "{host}");
        }
        assert!(Rules::compile("domain:-invalid.org").is_err());
    }
}
