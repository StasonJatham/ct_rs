use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::blocking::Client;
use serde::Deserialize;

pub const TILE_SIZE: u64 = 256;

#[derive(Clone, Debug)]
pub struct Log {
    pub url: String,
    pub tiled: bool,
}

#[derive(Deserialize)]
struct TreeHead {
    tree_size: u64,
}

#[derive(Deserialize)]
struct LegacyBatch {
    entries: Vec<LegacyEntry>,
}

#[derive(Deserialize)]
struct LegacyEntry {
    leaf_input: String,
    extra_data: String,
}

impl Log {
    pub fn new(url: &str, tiled: bool) -> Self {
        Self {
            url: format!("{}/", url.trim_end_matches('/')),
            tiled,
        }
    }

    pub fn head(&self, client: &Client) -> Result<u64> {
        if self.tiled {
            let body = client
                .get(format!("{}checkpoint", self.url))
                .send()?
                .error_for_status()?
                .text()?;
            Ok(body
                .lines()
                .nth(1)
                .context("missing checkpoint size")?
                .parse()?)
        } else {
            let head: TreeHead = client
                .get(format!("{}ct/v1/get-sth", self.url))
                .send()?
                .error_for_status()?
                .json()?;
            Ok(head.tree_size)
        }
    }

    pub fn batch(
        &self,
        client: &Client,
        start: u64,
        head: u64,
        mut visit: impl FnMut(u64, &[u8]),
    ) -> Result<u64> {
        if self.tiled {
            let offset = start % TILE_SIZE;
            let number = start / TILE_SIZE;
            let width = (head - start + offset).min(TILE_SIZE);
            let url = format!("{}tile/data/{}", self.url, tile_path(number));
            let (response, count) = if width == TILE_SIZE {
                (client.get(url).send()?.error_for_status()?, width)
            } else {
                let partial = client.get(format!("{url}.p/{width}")).send()?;
                if matches!(partial.status().as_u16(), 404 | 410) {
                    (client.get(url).send()?.error_for_status()?, TILE_SIZE)
                } else {
                    (partial.error_for_status()?, width)
                }
            };
            let bytes = response.bytes()?;
            let mut input = bytes.as_ref();
            for index in 0..count {
                let (der, precert) = timestamped_entry(&mut input)?;
                let der = if precert { vector(&mut input, 3)? } else { der };
                let chain = vector(&mut input, 2)?;
                ensure!(chain.len() % 32 == 0, "invalid tile chain length");
                if (offset..width).contains(&index) {
                    visit(start + index - offset, der);
                }
            }
            ensure!(input.is_empty(), "trailing tile data");
            Ok(start + width - offset)
        } else {
            let end = start + (head - start).min(TILE_SIZE) - 1;
            let batch: LegacyBatch = client
                .get(format!(
                    "{}ct/v1/get-entries?start={start}&end={end}",
                    self.url
                ))
                .send()?
                .error_for_status()?
                .json()?;
            let count = batch.entries.len() as u64;
            ensure!(
                count > 0 && count <= end - start + 1,
                "invalid get-entries count"
            );
            for (offset, entry) in batch.entries.into_iter().enumerate() {
                let leaf = STANDARD.decode(entry.leaf_input)?;
                let mut input = leaf.as_slice();
                ensure!(take(&mut input, 2)? == [0, 0], "unsupported CT leaf type");
                let (der, precert) = timestamped_entry(&mut input)?;
                ensure!(input.is_empty(), "trailing CT leaf data");
                let index = start + offset as u64;
                if precert {
                    let extra = STANDARD.decode(entry.extra_data)?;
                    visit(index, vector(&mut extra.as_slice(), 3)?);
                } else {
                    visit(index, der);
                }
            }
            Ok(start + count)
        }
    }
}

fn tile_path(number: u64) -> String {
    if number < 1000 {
        format!("{number:03}")
    } else {
        format!("{}/{:03}", tile_prefix(number / 1000), number % 1000)
    }
}

fn tile_prefix(number: u64) -> String {
    if number < 1000 {
        format!("x{number:03}")
    } else {
        format!("{}/x{:03}", tile_prefix(number / 1000), number % 1000)
    }
}

fn take<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8]> {
    let (value, rest) = input
        .split_at_checked(count)
        .context("truncated CT entry")?;
    *input = rest;
    Ok(value)
}

fn vector<'a>(input: &mut &'a [u8], length_bytes: usize) -> Result<&'a [u8]> {
    let length = take(input, length_bytes)?
        .iter()
        .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
    take(input, length)
}

fn timestamped_entry<'a>(input: &mut &'a [u8]) -> Result<(&'a [u8], bool)> {
    take(input, 8)?;
    let precert = match take(input, 2)? {
        [0, 0] => false,
        [0, 1] => {
            take(input, 32)?;
            true
        }
        _ => bail!("unsupported CT entry type"),
    };
    let der = vector(input, 3)?;
    vector(input, 2)?;
    Ok((der, precert))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tile_paths_and_entry_framing() {
        assert_eq!(tile_path(1_234_067), "x001/x234/067");
        let mut leaf = vec![0; 10];
        leaf.extend([0, 0, 2, 0xaa, 0xbb, 0, 0]);
        assert_eq!(
            timestamped_entry(&mut leaf.as_slice()).unwrap(),
            (&[0xaa, 0xbb][..], false)
        );
        assert!(timestamped_entry(&mut &leaf[..leaf.len() - 1]).is_err());
    }
}
