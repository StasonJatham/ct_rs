use crate::retry::{Backoff, RetryPolicy};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{
    StatusCode, Url,
    blocking::{Client, Response},
    header::RETRY_AFTER,
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex, OnceLock, Weak},
    thread,
    time::{Duration, Instant, SystemTime},
};

pub const TILE_SIZE: u64 = 256;
static COOLDOWNS: OnceLock<Mutex<HashMap<String, Weak<Mutex<Cooldown>>>>> = OnceLock::new();

#[derive(Debug, Default)]
struct Cooldown {
    until: Option<(Instant, StatusCode)>,
    backoff: Option<Backoff>,
    owner: Option<String>,
    gap: Duration,
    next_request: Option<Instant>,
    waiting: [usize; 2],
    last_lane: usize,
    clean: u8,
    requests: [u64; 2],
    limited: [u64; 2],
}

#[derive(Debug)]
pub struct RateLimited {
    pub delay: Duration,
    pub upstream: bool,
    status: StatusCode,
    request: Option<Url>,
}

impl fmt::Display for RateLimited {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "HTTP {} cooldown ({} ms remaining)",
            self.status.as_u16(),
            self.delay.as_millis()
        )?;
        if let Some(request) = &self.request {
            write!(out, " for {request}")?;
        }
        Ok(())
    }
}

impl std::error::Error for RateLimited {}

#[derive(Debug)]
pub struct PublicationGap(&'static str);

impl fmt::Display for PublicationGap {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.0)
    }
}

impl std::error::Error for PublicationGap {}

fn entry_response(response: Response) -> Result<Response> {
    if response.status() == StatusCode::NOT_FOUND {
        return Err(
            anyhow::Error::new(PublicationGap("HTTP 404")).context(response.url().to_string())
        );
    }
    Ok(response.error_for_status()?)
}

type SharedBudget = Arc<Mutex<Cooldown>>;

fn budgets_for(url: &str) -> (SharedBudget, SharedBudget, String, Duration) {
    let parsed = Url::parse(url).ok();
    let host = parsed.as_ref().and_then(Url::host_str).unwrap_or(url);
    let origin = parsed
        .as_ref()
        .map_or_else(|| url.to_owned(), |url| url.origin().ascii_serialization());
    // Pace these operators together, but only apply an HTTP response's
    // cooldown to requests addressed to the same host.
    let provider = ["skylight.geomys.org", "trustasia.com", "mon.ct.ipng.ch"]
        .into_iter()
        .find(|scope| {
            host == *scope
                || host
                    .strip_suffix(scope)
                    .is_some_and(|part| part.ends_with('.'))
        });
    let mut scopes = COOLDOWNS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    scopes.retain(|_, cooldown| cooldown.strong_count() > 0);
    let mut budget = |scope: &str, gap| {
        if let Some(cooldown) = scopes.get(scope).and_then(Weak::upgrade) {
            return cooldown;
        }
        let cooldown = Arc::new(Mutex::new(Cooldown {
            gap,
            ..Cooldown::default()
        }));
        scopes.insert(scope.to_owned(), Arc::downgrade(&cooldown));
        cooldown
    };
    let cooldown = budget(&origin, Duration::ZERO);
    let floor = provider.map_or(Duration::ZERO, |_| Duration::from_millis(150));
    let pacing = provider
        .map(|provider| budget(&format!("operator:{provider}"), floor))
        .unwrap_or_else(|| cooldown.clone());
    (
        cooldown,
        pacing,
        provider.unwrap_or(&origin).to_owned(),
        floor,
    )
}

fn retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    Some(
        httpdate::parse_http_date(value)
            .ok()?
            .duration_since(now)
            .unwrap_or_default(),
    )
}

#[derive(Clone, Debug)]
pub struct Log {
    pub url: String,
    pub tiled: bool,
    cooldown: SharedBudget,
    pacing: SharedBudget,
    provider: String,
    floor: Duration,
    retry: RetryPolicy,
    checkpoint_timeout: Option<Duration>,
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
        let (cooldown, pacing, provider, floor) = budgets_for(url);
        Self {
            url: format!("{}/", url.trim_end_matches('/')),
            tiled,
            cooldown,
            pacing,
            provider,
            floor,
            retry: RetryPolicy::default(),
            checkpoint_timeout: None,
        }
    }

    pub fn with_retry_policy(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    pub fn with_checkpoint_timeout(mut self, timeout: Duration) -> Self {
        self.checkpoint_timeout = Some(timeout);
        self
    }

    pub fn clear_recovered_cooldown(&self) {
        if let Ok(mut cooldown) = self.cooldown.lock()
            && cooldown.owner.as_deref() == Some(&self.url)
            && cooldown
                .until
                .is_some_and(|(until, _)| until <= Instant::now())
        {
            cooldown.until = None;
            cooldown.owner = None;
            cooldown.backoff = None;
        }
    }

    pub fn paced(&self) -> bool {
        self.pacing.lock().is_ok_and(|pacing| !pacing.gap.is_zero())
    }

    pub fn provider_stats(&self) -> Option<(&str, [u64; 2], [u64; 2], Duration)> {
        let pace = self.pacing.lock().ok()?;
        Some((&self.provider, pace.requests, pace.limited, pace.gap))
    }

    fn admit(&self, lane: usize) -> Result<()> {
        self.pacing.lock().unwrap().waiting[lane] += 1;
        let result = self.wait_for_slot(lane);
        self.pacing.lock().unwrap().waiting[lane] -= 1;
        result
    }

    fn wait_for_slot(&self, lane: usize) -> Result<()> {
        loop {
            {
                let cooldown = self.cooldown.lock().unwrap();
                if let Some((until, status)) = cooldown.until
                    && let Some(delay) = until.checked_duration_since(Instant::now())
                {
                    return Err(RateLimited {
                        delay,
                        upstream: false,
                        status,
                        request: None,
                    }
                    .into());
                }
            }
            let wait = {
                let mut pacing = self.pacing.lock().unwrap();
                let now = Instant::now();
                let delay = pacing
                    .next_request
                    .map_or(Duration::ZERO, |next| next.saturating_duration_since(now));
                if !delay.is_zero() {
                    delay
                } else if !pacing.gap.is_zero()
                    && pacing.last_lane == lane
                    && pacing.waiting[1 - lane] > 0
                {
                    // Give the other lane the next slot while both have work.
                    pacing.gap.min(Duration::from_millis(20))
                } else {
                    pacing.last_lane = lane;
                    pacing.next_request = now.checked_add(pacing.gap);
                    pacing.requests[lane] += 1;
                    return Ok(());
                }
            };
            thread::sleep(wait);
        }
    }

    fn get(&self, client: &Client, url: String, checkpoint: bool) -> Result<Response> {
        let lane = usize::from(checkpoint);
        self.admit(lane)?;
        let mut request = client.get(url);
        if checkpoint && let Some(timeout) = self.checkpoint_timeout {
            request = request.timeout(timeout);
        }
        let response = request.send()?;
        let status = response.status();
        let hinted = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|value| retry_after(value.to_str().ok()?, SystemTime::now()));
        if status != StatusCode::TOO_MANY_REQUESTS
            && !(status == StatusCode::SERVICE_UNAVAILABLE && hinted.is_some())
        {
            if status.is_success() {
                let mut pacing = self.pacing.lock().unwrap();
                if pacing.gap > self.floor {
                    pacing.clean += 1;
                    if pacing.clean == 32 {
                        pacing.clean = 0;
                        pacing.gap = (pacing.gap * 7 / 8).max(self.floor);
                    }
                }
            }
            return Ok(response);
        }
        let mut cooldown = self
            .cooldown
            .lock()
            .map_err(|_| anyhow::anyhow!("HTTP cooldown lock poisoned"))?;
        let now = Instant::now();
        let existing = cooldown
            .until
            .and_then(|(until, _)| until.checked_duration_since(now));
        let local = if let Some(remaining) = existing {
            remaining
        } else {
            cooldown.owner = Some(self.url.clone());
            cooldown
                .backoff
                .get_or_insert_with(|| self.retry.backoff())
                .step()
        };
        let delay = local.max(hinted.unwrap_or_default());
        // A header beyond the platform's clock range still leaves the local deadline in force.
        let delay = if now.checked_add(delay).is_some() {
            delay
        } else {
            local
        };
        cooldown.until = now.checked_add(delay).map(|until| (until, status));
        drop(cooldown);
        {
            let mut pacing = self.pacing.lock().unwrap();
            pacing.clean = 0;
            if status == StatusCode::TOO_MANY_REQUESTS {
                pacing.limited[lane] += 1;
                if existing.is_none() {
                    pacing.gap = pacing
                        .gap
                        .saturating_mul(2)
                        .max(Duration::from_millis(200))
                        .min(self.retry.initial().max(self.floor));
                    let next = now.checked_add(pacing.gap);
                    pacing.next_request = pacing.next_request.max(next);
                }
            }
        }
        Err(RateLimited {
            delay,
            upstream: true,
            status,
            request: Some(response.url().clone()),
        }
        .into())
    }

    pub fn head(&self, client: &Client) -> Result<u64> {
        if self.tiled {
            let body = self
                .get(client, format!("{}checkpoint", self.url), true)?
                .error_for_status()?
                .text()?;
            Ok(body
                .lines()
                .nth(1)
                .context("missing checkpoint size")?
                .parse()?)
        } else {
            let head: TreeHead = self
                .get(client, format!("{}ct/v1/get-sth", self.url), true)?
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
        ensure!(start < head, "empty or reversed CT entry range");
        if self.tiled {
            let offset = start % TILE_SIZE;
            let number = start / TILE_SIZE;
            let width = (head - start + offset).min(TILE_SIZE);
            let url = format!("{}tile/data/{}", self.url, tile_path(number));
            let (response, count) = if width == TILE_SIZE {
                (entry_response(self.get(client, url, false)?)?, width)
            } else {
                let partial_url = format!("{url}.p/{width}");
                let partial = self.get(client, partial_url.clone(), false)?;
                if matches!(partial.status().as_u16(), 404 | 410) {
                    let status = partial.status();
                    let full =
                        entry_response(self.get(client, url, false)?).with_context(|| {
                            format!("partial tile {partial_url} returned HTTP {status}")
                        })?;
                    (full, TILE_SIZE)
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
            let batch: LegacyBatch = entry_response(self.get(
                client,
                format!("{}ct/v1/get-entries?start={start}&end={end}", self.url),
                false,
            )?)?
            .json()?;
            let count = batch.entries.len() as u64;
            if count == 0 {
                return Err(PublicationGap("empty get-entries page").into());
            }
            ensure!(
                count <= end - start + 1,
                "invalid get-entries count {count} for {start}..={end}"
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
    fn http_429_holds_back_sibling_requests() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            thread,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut method = [0; 4];
            stream.read_exact(&mut method).unwrap();
            assert_eq!(&method, b"GET ");
            stream.write_all(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 4\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let retry =
            RetryPolicy::new(Duration::from_millis(100), Duration::from_millis(400)).unwrap();
        let first = Log::new(&format!("{base}/a"), false).with_retry_policy(retry);
        let sibling = Log::new(&format!("{base}/b"), true).with_retry_policy(retry);
        let error = first.head(&client).unwrap_err();
        let limited = error.downcast_ref::<RateLimited>().unwrap();
        assert!(limited.upstream);
        assert_eq!(limited.delay, Duration::from_secs(4));
        server.join().unwrap();

        let error = sibling.head(&client).unwrap_err();
        let limited = error.downcast_ref::<RateLimited>().unwrap();
        assert!(!limited.upstream);
        assert!(!limited.delay.is_zero());
        let (_, requests, limited, _) = sibling.provider_stats().unwrap();
        assert_eq!(requests, [0, 1]);
        assert_eq!(limited, [0, 1]);
    }

    #[test]
    fn slow_checkpoint_does_not_block_healthy_sibling() {
        use std::{
            io::{BufRead, BufReader, Write},
            net::TcpListener,
            thread,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let log = Log::new(&format!("{base}/slow"), false)
            .with_checkpoint_timeout(Duration::from_millis(250));
        let sibling = Log::new(&format!("{base}/healthy"), false);
        let (ready, accepted) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let (first, _) = listener.accept().unwrap();
            ready.send(()).unwrap();
            let (mut second, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&second);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                line.clear();
            }
            second.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"tree_size\":9}").unwrap();
            thread::sleep(Duration::from_millis(350));
            drop(first);
        });
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        thread::scope(|scope| {
            let failing = scope.spawn(|| log.head(&client).unwrap_err());
            // The first accepted connection is guaranteed to be the slow shard.
            accepted.recv().unwrap();
            assert_eq!(sibling.head(&client).unwrap(), 9);
            let error = failing.join().unwrap();
            assert!(error.downcast_ref::<reqwest::Error>().unwrap().is_timeout());
        });
        server.join().unwrap();
    }

    #[test]
    fn retry_after_accepts_seconds_and_http_dates() {
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        let time = httpdate::parse_http_date(date).unwrap();
        assert_eq!(retry_after(" 12 ", time), Some(Duration::from_secs(12)));
        assert_eq!(
            retry_after(date, time - Duration::from_secs(10)),
            Some(Duration::from_secs(10)),
        );
        assert_eq!(retry_after("invalid", time), None);
    }

    #[test]
    fn shards_share_pacing_but_have_separate_cooldowns() {
        let first = Log::new("https://tuscolo2027h1.skylight.geomys.org/a/", true);
        let same_provider = Log::new("https://trastevere2028h2.skylight.geomys.org/", true);
        let other_provider = Log::new("https://log.trustasia.com/", false);
        assert!(Arc::ptr_eq(&first.pacing, &same_provider.pacing));
        assert!(!Arc::ptr_eq(&first.pacing, &other_provider.pacing));
        assert!(!Arc::ptr_eq(&first.cooldown, &same_provider.cooldown));
    }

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
