//! Structural validation for RFC 6962 and Static CT monitoring responses.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;

#[derive(Deserialize)]
pub(crate) struct TreeHead {
    tree_size: u64,
    #[serde(rename = "timestamp")]
    _timestamp: u64,
    sha256_root_hash: String,
    tree_head_signature: String,
}

impl TreeHead {
    pub(crate) fn size(self) -> Result<u64> {
        check_hash(&self.sha256_root_hash)?;
        let signature = STANDARD
            .decode(self.tree_head_signature)
            .context("invalid STH signature base64")?;
        check_tls_signature(&signature)?;
        check_size(self.tree_size)
    }
}

fn check_hash(encoded: &str) -> Result<()> {
    let mut hash = [0; 32];
    ensure!(
        STANDARD
            .decode_slice(encoded, &mut hash)
            .context("invalid Merkle root hash")?
            == hash.len(),
        "Merkle root hash must contain 32 bytes"
    );
    Ok(())
}

fn check_tls_signature(mut signature: &[u8]) -> Result<()> {
    let algorithms = take(&mut signature, 2)?;
    // RFC 6962 uses SHA-256 with RSA or ECDSA.
    ensure!(
        matches!(algorithms, [4, 1 | 3]),
        "unsupported CT signature algorithms"
    );
    let payload = vector(&mut signature, 2)?;
    ensure!(
        !payload.is_empty() && signature.is_empty(),
        "invalid CT signature length"
    );
    Ok(())
}

fn check_size(size: u64) -> Result<u64> {
    ensure!(
        i64::try_from(size).is_ok(),
        "CT tree size exceeds the storage index limit"
    );
    Ok(size)
}

pub(crate) fn checkpoint_size(bytes: &[u8]) -> Result<u64> {
    let text = std::str::from_utf8(bytes).context("checkpoint is not UTF-8")?;
    ensure!(
        text.bytes()
            .all(|byte| byte == b'\n' || !byte.is_ascii_control()),
        "checkpoint contains control characters"
    );
    let (body, signatures) = text
        .split_once("\n\n")
        .context("missing checkpoint signature separator")?;
    let mut lines = body.split('\n');
    let origin = lines.next().unwrap_or_default();
    let (size, hash) = (
        lines.next().context("missing checkpoint size")?,
        lines.next().context("missing checkpoint root hash")?,
    );
    ensure!(
        !origin.is_empty()
            && !origin.contains(char::is_whitespace)
            && !origin.contains("://")
            && !origin.ends_with('/'),
        "invalid checkpoint origin"
    );
    ensure!(
        lines.next().is_none(),
        "unexpected checkpoint extension lines"
    );
    ensure!(
        !size.is_empty()
            && (size == "0" || !size.starts_with('0'))
            && size.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid checkpoint size"
    );
    let size = check_size(size.parse().context("invalid checkpoint size")?)?;
    check_hash(hash)?;

    let signatures = signatures
        .strip_suffix('\n')
        .context("checkpoint signature line lacks a newline")?;
    let mut has_ct_signature = false;
    for line in signatures.split('\n') {
        let (key, signature) = line
            .strip_prefix("— ")
            .and_then(|line| line.split_once(' '))
            .context("invalid checkpoint signature line")?;
        ensure!(
            !key.is_empty() && !key.contains(char::is_whitespace) && !key.contains('+'),
            "invalid checkpoint key name"
        );
        let signature = STANDARD
            .decode(signature)
            .context("invalid checkpoint signature base64")?;
        ensure!(
            signature.len() > 4,
            "checkpoint signature is missing its key ID or payload"
        );
        // Other signatures can share the origin name and use different key formats.
        has_ct_signature |= key == origin
            && signature
                .get(12..)
                .is_some_and(|sig| check_tls_signature(sig).is_ok());
    }
    ensure!(
        has_ct_signature,
        "checkpoint lacks a structurally valid RFC 6962 signature"
    );
    Ok(size)
}

pub(crate) enum Entry<'a> {
    Certificate(&'a [u8]),
    Precertificate,
}

pub(crate) fn timestamped_entry<'a>(input: &mut &'a [u8]) -> Result<Entry<'a>> {
    take(input, 8)?; // Timestamp
    let precert = match take(input, 2)? {
        [0, 0] => false,
        [0, 1] => {
            take(input, 32)?; // Issuer key hash
            true
        }
        _ => anyhow::bail!("unsupported CT entry type"),
    };
    let signed_entry = certificate(input)?;
    vector(input, 2)?; // Opaque RFC 6962 extensions
    Ok(if precert {
        Entry::Precertificate
    } else {
        Entry::Certificate(signed_entry)
    })
}

pub(crate) fn certificate<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let der = vector(input, 3)?;
    ensure!(!der.is_empty(), "empty CT certificate vector");
    Ok(der)
}

pub(crate) fn certificate_chain(input: &mut &[u8]) -> Result<()> {
    let mut chain = vector(input, 3)?;
    while !chain.is_empty() {
        certificate(&mut chain)?;
    }
    ensure!(input.is_empty(), "trailing CT chain data");
    Ok(())
}

pub(crate) fn take<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8]> {
    let (value, rest) = input
        .split_at_checked(count)
        .context("truncated CT entry")?;
    *input = rest;
    Ok(value)
}

pub(crate) fn vector<'a>(input: &mut &'a [u8], length_bytes: usize) -> Result<&'a [u8]> {
    let length = take(input, length_bytes)?
        .iter()
        .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
    take(input, length)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_noncanonical_checkpoint_fields_and_allows_witness_signatures() {
        let hash = STANDARD.encode([0; 32]);
        let ct_signature = STANDARD.encode([vec![0; 12], vec![4, 3, 0, 1, 0]].concat());
        let signed_note = |size: &str, hash: &str, signature: &str| {
            format!(
                "log.example\n{size}\n{hash}\n\n— witness.example AAAAAAA=\n— log.example {signature}\n"
            )
        };
        assert_eq!(
            checkpoint_size(signed_note("42", &hash, &ct_signature).as_bytes()).unwrap(),
            42
        );
        for invalid in [
            signed_note("042", &hash, &ct_signature),
            signed_note("9223372036854775808", &hash, &ct_signature),
            signed_note("42", "AA==", &ct_signature),
            signed_note("42", &hash, "AAAA"),
            signed_note("42", &hash, &ct_signature)
                .trim_end()
                .to_owned(),
        ] {
            assert!(checkpoint_size(invalid.as_bytes()).is_err(), "{invalid:?}");
        }
    }
}
