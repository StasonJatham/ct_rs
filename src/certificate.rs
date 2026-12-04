use crate::rules::Rules;
use anyhow::{Result, ensure};
use std::borrow::Cow;
use x509_parser::{nom::Parser, oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME, prelude::*};

pub fn matching_hosts(der: &[u8], rules: &Rules) -> Result<Vec<String>> {
    let (rest, cert) = X509CertificateParser::new()
        .with_deep_parse_extensions(false)
        .parse(der)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    ensure!(rest.is_empty(), "trailing certificate data");
    let mut hosts = Vec::new();
    let mut has_dns_san = false;
    if let Some(extension) = cert.get_extension_unique(&OID_X509_EXT_SUBJECT_ALT_NAME)? {
        let (rest, san) = SubjectAlternativeName::from_der(extension.value)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        ensure!(rest.is_empty(), "trailing SAN data");
        for name in &san.general_names {
            if let GeneralName::DNSName(host) = name {
                has_dns_san = true;
                add_host(host, rules, &mut hosts);
            }
        }
    }
    if !has_dns_san {
        for cn in cert
            .subject()
            .iter_common_name()
            .filter_map(|cn| cn.as_str().ok())
        {
            add_host(cn, rules, &mut hosts);
        }
    }
    hosts.sort_unstable();
    hosts.dedup();
    Ok(hosts)
}

fn add_host(host: &str, rules: &Rules, hosts: &mut Vec<String>) {
    let host = host.trim_end_matches('.');
    let host = if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    };
    if rules.matches(&host) {
        hosts.push(host.into_owned());
    }
}
