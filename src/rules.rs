use aho_corasick::AhoCorasick;
use anyhow::{Context, Result};
use regex::RegexSet;
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
};

// Bound the number of patterns sharing one lazy DFA cache. Large mixed sets
// can exhaust that cache and fall back to the much slower PikeVM.
const REGEX_GROUP_SIZE: usize = 64;

pub struct Rules {
    domains: HashSet<String>,
    literals: Option<AhoCorasick>,
    regexes: Vec<RegexSet>,
    match_unicode: bool,
}

fn nonempty_rule_lines(source: &str) -> impl Iterator<Item = (usize, &str)> {
    source.lines().enumerate().filter_map(|(index, line)| {
        let line = line.trim();
        (!line.is_empty() && !line.starts_with('#')).then_some((index + 1, line))
    })
}

fn is_ip_rule(rule: &str) -> bool {
    let candidate = rule.strip_prefix("domain:").unwrap_or(rule);
    let (address, prefix) = candidate
        .split_once('/')
        .map_or((candidate, None), |(ip, bits)| (ip, Some(bits)));
    let address = address.strip_suffix('.').unwrap_or(address);
    let address = address
        .strip_prefix('[')
        .and_then(|ip| ip.strip_suffix(']'))
        .unwrap_or(address);
    if let Ok(ip) = address.parse::<IpAddr>() {
        return prefix.is_none_or(|bits| {
            bits.parse::<u8>()
                .is_ok_and(|bits| bits <= if ip.is_ipv4() { 32 } else { 128 })
        });
    }
    prefix.is_none() && address.parse::<SocketAddr>().is_ok()
}

pub fn skipped_ip_rules(source: &str) -> impl Iterator<Item = (usize, &str)> {
    nonempty_rule_lines(source).filter(|(_, rule)| is_ip_rule(rule))
}

pub fn rule_lines(source: &str) -> impl Iterator<Item = (usize, &str)> {
    nonempty_rule_lines(source).filter(|(_, rule)| !is_ip_rule(rule))
}

fn hostname_rule(domain: &str) -> Result<String> {
    let ascii = idna::domain_to_ascii(domain)
        .with_context(|| format!("invalid internationalized hostname {domain:?}"))?;
    let ascii = ascii.strip_suffix('.').unwrap_or(&ascii);
    anyhow::ensure!(
        ascii.len() <= 253,
        "hostname exceeds 253 ASCII characters after IDNA conversion"
    );
    anyhow::ensure!(
        ascii.parse::<IpAddr>().is_err(),
        "use a hostname instead of an IP address"
    );
    for label in ascii.split('.') {
        anyhow::ensure!(!label.is_empty(), "hostname contains an empty DNS label");
        anyhow::ensure!(
            label.len() <= 63,
            "DNS label {label:?} exceeds 63 ASCII characters after IDNA conversion"
        );
        anyhow::ensure!(
            !label.starts_with('-') && !label.ends_with('-'),
            "DNS label {label:?} starts or ends with a hyphen"
        );
        anyhow::ensure!(
            label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "DNS label {label:?} must contain only letters, digits, or interior hyphens after IDNA conversion"
        );
    }
    Ok(ascii.to_owned())
}

impl Rules {
    pub fn compile(source: &str) -> Result<Self> {
        let mut domains = HashSet::new();
        let mut literals = Vec::new();
        let mut regexes = Vec::new();
        for (number, line) in rule_lines(source) {
            if let Some(pattern) = line.strip_prefix("re:") {
                anyhow::ensure!(!pattern.is_empty(), "line {number}: empty regex rule");
                regexes.push((number, pattern));
            } else if let Some(domain) = line.strip_prefix("domain:") {
                domains.insert(
                    hostname_rule(domain)
                        .with_context(|| format!("line {number}: invalid domain rule {line:?}"))?,
                );
            } else {
                literals.push(if line.is_ascii() {
                    line.to_owned()
                } else {
                    let (normalized, status) = idna::domain_to_unicode(line);
                    if status.is_ok() {
                        normalized
                    } else {
                        line.to_lowercase()
                    }
                });
            }
        }
        let match_unicode = !regexes.is_empty() || literals.iter().any(|rule| !rule.is_ascii());
        Ok(Self {
            domains,
            match_unicode,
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
                .map(|group| {
                    RegexSet::new(group.iter().map(|(_, pattern)| pattern)).or_else(|error| {
                        for (line, pattern) in group {
                            RegexSet::new([pattern]).with_context(|| {
                                format!("line {line}: invalid regex rule {pattern:?}")
                            })?;
                        }
                        Err(error).with_context(|| {
                            format!(
                                "compile regex rules from lines {}–{}",
                                group[0].0,
                                group[group.len() - 1].0
                            )
                        })
                    })
                })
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

    /// Validate and normalize a supplied hostname before applying the live matcher.
    pub fn check_hostname(&self, host: &str) -> Result<bool> {
        if let Some(name) = host.strip_prefix("*.") {
            let ascii = hostname_rule(name)?;
            return Ok(self.matches(&format!("*.{ascii}")));
        }
        Ok(self.matches(&hostname_rule(host)?))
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
        if self.matches_patterns(host) {
            return true;
        }
        if !self.match_unicode || !host.contains("xn--") {
            return false;
        }
        let name = host.strip_prefix("*.").unwrap_or(host);
        let (unicode, status) = idna::domain_to_unicode(name);
        if status.is_err() || unicode == name {
            return false;
        }
        if name == host {
            self.matches_patterns(&unicode)
        } else {
            self.matches_patterns(&format!("*.{unicode}"))
        }
    }

    fn matches_patterns(&self, host: &str) -> bool {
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

    #[test]
    fn literal_rules_cover_ascii_and_idna_substrings() {
        let rules = Rules::compile("  # comment\n\nkarl-fail\nu8293rhufbn\nÖRSA.de\n").unwrap();
        let host = idna::domain_to_ascii("örsa.de").unwrap();
        assert_eq!(rules.len(), 3);
        assert!(rules.matches("a.karl-fail.example"));
        assert!(rules.matches("u8293rhufbn.example"));
        assert!(rules.matches(&host));
        assert!(rules.matches(&format!("*.{host}")));
        assert!(!rules.matches("karlfail.example"));

        let decomposed = Rules::compile("o\u{308}rsa").unwrap();
        assert!(decomposed.matches(&host));
    }

    #[test]
    fn idna_domains_keep_dns_label_boundaries() {
        let host = idna::domain_to_ascii("örsa.de").unwrap();
        for source in [String::from("domain:ÖRSA。DE."), format!("domain:{host}")] {
            let rules = Rules::compile(&source).unwrap();
            assert!(rules.matches(&host));
            assert!(rules.matches(&format!("*.{host}")));
            assert!(rules.matches(&format!("www.{host}")));
            assert!(!rules.matches(&format!("other-{host}")));
            assert!(!rules.matches(&format!("{host}.example")));
        }
        for domain in ["xn--.de", "*.örsa.de", "örsa..de", "https://örsa.de"] {
            assert!(Rules::compile(&format!("domain:{domain}")).is_err());
        }
    }

    #[test]
    fn regexes_preserve_anchors_and_wildcards_in_both_idna_forms() {
        let host = idna::domain_to_ascii("örsa.de").unwrap();
        let anchored = Rules::compile(r"re:^örsa\.de$").unwrap();
        assert!(anchored.matches(&host));
        assert!(!anchored.matches(&format!("www.{host}")));
        assert!(!anchored.matches(&format!("*.{host}")));
        assert!(!anchored.matches("xn--.de"));

        let wildcard = Rules::compile(r"re:^\*\.\p{L}+\.de$").unwrap();
        assert!(wildcard.matches(&format!("*.{host}")));
        assert!(!wildcard.matches(&host));
        assert!(
            Rules::compile(&format!(r"re:^{host}$"))
                .unwrap()
                .matches(&host)
        );

        for bad in ["re:", "re:[", r"re:(foo)\1", "re:(?=foo)"] {
            assert!(Rules::compile(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn multilingual_domains_match_published_dns_forms() {
        for (unicode, ascii) in [
            ("例子.中国", "xn--fsqu00a.xn--fiqs8s"),
            ("пример.рф", "xn--e1afmkfd.xn--p1ai"),
            ("üäö.de", "xn--4ca0bq.de"),
        ] {
            assert_eq!(hostname_rule(unicode).unwrap(), ascii);
            for line in [
                unicode.to_owned(),
                format!("domain:{unicode}"),
                format!(r"re:^{}$", regex::escape(unicode)),
            ] {
                assert!(Rules::compile(&line).unwrap().matches(ascii), "{line}");
            }
            assert!(
                Rules::compile(&format!("domain:{ascii}"))
                    .unwrap()
                    .matches(&format!("www.{ascii}"))
            );
        }
    }

    #[test]
    fn domain_limits_and_errors_include_the_rule_line() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(longest.len(), 253);
        assert!(hostname_rule(&format!("{longest}.")).is_ok());
        assert!(hostname_rule(&format!("{longest}b")).is_err());
        assert!(hostname_rule(&"a".repeat(64)).is_err());
        assert!(hostname_rule("9-host.example").is_ok());
        for domain in [
            "a..example",
            "example..",
            "a_.example",
            "-a.example",
            "a-.example",
            "*.example",
            "例\u{200d}子.中国",
            "a/b.example",
            "host:443",
        ] {
            let error = Rules::compile(&format!("# example\nlogin\ndomain:{domain}"))
                .err()
                .unwrap();
            assert!(
                format!("{error:#}").contains("line 3: invalid domain rule"),
                "{error:#}"
            );
        }
        let error = Rules::compile("re:^ok$\n# comment\nre:[").err().unwrap();
        assert!(
            format!("{error:#}").contains("line 3: invalid regex rule"),
            "{error:#}"
        );
    }

    #[test]
    fn ip_rules_are_skipped_with_original_line_numbers() {
        let source = "# first\n192.0.2.1\ndomain:2001:db8::1\n[2001:db8::1]:443\n192.0.2.0/24\n2001:db8::/32\nnode-192.0.2.1\nre:^192\\.0";
        assert_eq!(
            skipped_ip_rules(source)
                .map(|(line, _)| line)
                .collect::<Vec<_>>(),
            [2, 3, 4, 5, 6]
        );
        let rules = Rules::compile(source).unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules.matches("node-192.0.2.1.example"));
        assert!(!rules.matches("2001:db8::1"));
    }
}
