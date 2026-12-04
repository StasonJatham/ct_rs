use crate::rules::Rules;
use anyhow::{Result, ensure};
use std::borrow::Cow;
use x509_parser::{
    asn1_rs::{Any, BitString, Sequence},
    nom::Parser,
    oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME,
    prelude::*,
};

// Common v3 certificates can be read without allocating an extension vector
// or a big integer for the serial. The standard parser handles other encodings.
fn borrowed_san(der: &[u8]) -> Option<&[u8]> {
    let ([], certificate) = element(der, 0x30)? else {
        return None;
    };
    let (signature, tbs) = element(certificate, 0x30)?;
    let (signature, _) = AlgorithmIdentifier::from_der(signature).ok()?;
    let ([], _) = BitString::from_der(signature).ok()? else {
        return None;
    };
    let tbs = tbs.strip_prefix(&[0xa0, 3, 2, 1, 2])?;
    let (tbs, _) = element(tbs, 0x02)?;
    let (tbs, _) = AlgorithmIdentifier::from_der(tbs).ok()?;
    let tbs = validate_name(tbs)?;
    let (tbs, _) = Validity::from_der(tbs).ok()?;
    let tbs = validate_name(tbs)?;
    let (tbs, _) = SubjectPublicKeyInfo::from_der(tbs).ok()?;
    let ([], extensions) = element(tbs, 0xa3)? else {
        return None;
    };
    let ([], mut extensions) = element(extensions, 0x30)? else {
        return None;
    };
    let mut parser = X509ExtensionParser::new().with_deep_parse_extensions(false);
    let mut san = None;
    while !extensions.is_empty() {
        let (rest, extension) = parser.parse(extensions).ok()?;
        extensions = rest;
        if extension.oid == OID_X509_EXT_SUBJECT_ALT_NAME && san.replace(extension.value).is_some()
        {
            return None;
        }
    }
    san
}

fn validate_name(input: &[u8]) -> Option<&[u8]> {
    let (rest, mut rdns) = element(input, 0x30)?;
    while !rdns.is_empty() {
        let (next, mut attrs) = element(rdns, 0x31)?;
        rdns = next;
        if attrs.is_empty() {
            return None;
        }
        while !attrs.is_empty() {
            let (next, _) = AttributeTypeAndValue::from_der(attrs).ok()?;
            attrs = next;
        }
    }
    Some(rest)
}

fn element(input: &[u8], identifier: u8) -> Option<(&[u8], &[u8])> {
    if input.first().copied()? != identifier {
        return None;
    }
    let (rest, element) = Any::from_der(input).ok()?;
    Some((rest, element.data))
}

pub fn matching_hosts(der: &[u8], rules: &Rules) -> Result<Vec<String>> {
    matching_hosts_by(der, |host| rules.matches(host))
}

/// Apply a matcher to each normalized DNS name exposed by the certificate.
pub fn matching_hosts_by(der: &[u8], mut matches: impl FnMut(&str) -> bool) -> Result<Vec<String>> {
    if let Some(san) = borrowed_san(der) {
        return matching_dns_hosts(san, &mut matches);
    }
    let (rest, cert) = X509CertificateParser::new()
        .with_deep_parse_extensions(false)
        .parse(der)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    ensure!(rest.is_empty(), "trailing certificate data");
    if let Some(extension) = cert.get_extension_unique(&OID_X509_EXT_SUBJECT_ALT_NAME)? {
        return matching_dns_hosts(extension.value, &mut matches);
    }
    let mut hosts = Vec::new();
    for cn in cert
        .subject()
        .iter_common_name()
        .filter_map(|cn| cn.as_str().ok())
    {
        add_host(cn, &mut matches, &mut hosts);
    }
    hosts.sort_unstable();
    hosts.dedup();
    Ok(hosts)
}

fn matching_dns_hosts(san: &[u8], matches: &mut impl FnMut(&str) -> bool) -> Result<Vec<String>> {
    let (rest, san) = Sequence::from_der(san).map_err(|error| anyhow::anyhow!("{error}"))?;
    ensure!(rest.is_empty(), "trailing SAN data");
    let mut names = san.content.as_ref();
    ensure!(!names.is_empty(), "empty SAN sequence");
    let mut hosts = Vec::new();
    while !names.is_empty() {
        let (rest, name) =
            GeneralName::from_der(names).map_err(|error| anyhow::anyhow!("{error}"))?;
        names = rest;
        match name {
            GeneralName::DNSName(host) => add_host(host, matches, &mut hosts),
            GeneralName::Invalid(_, _) => anyhow::bail!("invalid X.509 SAN entry"),
            _ => {}
        }
    }
    hosts.sort_unstable();
    hosts.dedup();
    Ok(hosts)
}

fn add_host(host: &str, matches: &mut impl FnMut(&str) -> bool, hosts: &mut Vec<String>) {
    let host = host.strip_suffix('.').unwrap_or(host);
    let name = host.strip_prefix("*.").unwrap_or(host);
    if host.len() > 253 {
        return;
    }
    let mut uppercase = false;
    let mut all_numeric = true;
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return;
        }
        for byte in label.bytes() {
            match byte {
                b'0'..=b'9' => {}
                b'A'..=b'Z' => {
                    uppercase = true;
                    all_numeric = false;
                }
                b'a'..=b'z' | b'-' => all_numeric = false,
                _ => return,
            }
        }
        if label
            .as_bytes()
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"xn--"))
            && idna::domain_to_ascii(label).is_err()
        {
            return;
        }
    }
    if all_numeric && name.parse::<std::net::Ipv4Addr>().is_ok() {
        return;
    }
    let host = if uppercase {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    };
    if matches(&host) {
        hosts.push(host.into_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_valid_dns_names_reach_the_matcher() {
        let cases = [
            ("*.XN--RSA-RNA.DE.", Some("*.xn--rsa-rna.de")),
            ("WWW.Example.NET", Some("www.example.net")),
            ("login*.example.net", None),
            ("*.*.example.net", None),
            ("service._tcp.example.net", None),
            ("www.example.net..", None),
            ("www..example.net", None),
            ("xn--.example.net", None),
            ("192.0.2.1", None),
            ("a\n.example.net", None),
            ("-a.example.net", None),
            ("a-.example.net", None),
            ("örsa.de", None), // DNS SANs carry ASCII A-labels.
        ];
        for (host, expected) in cases {
            let mut called = false;
            let mut output = Vec::new();
            add_host(
                host,
                &mut |_| {
                    called = true;
                    true
                },
                &mut output,
            );
            assert_eq!(output.first().map(String::as_str), expected, "{host:?}");
            assert_eq!(called, expected.is_some(), "{host:?}");
        }
    }
}
