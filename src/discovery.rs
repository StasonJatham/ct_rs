use anyhow::{Context, Result};
use ct_rs::logs::Log;
use reqwest::{Url, blocking::Client};
use serde::Deserialize;
use std::{collections::HashSet, sync::mpsc::SyncSender, thread, time::Duration};

pub const SOURCES: &[&str] = &[
    "https://www.gstatic.com/ct/log_list/v3/log_list.json",
    "https://valid.apple.com/ct/log_list/current_log_list.json",
];

#[derive(Deserialize)]
struct LogList {
    operators: Vec<Operator>,
}

#[derive(Deserialize)]
struct Operator {
    #[serde(default)]
    logs: Vec<ListEntry>,
    #[serde(default)]
    tiled_logs: Vec<ListEntry>,
}

#[derive(Deserialize)]
struct ListEntry {
    log_id: Option<String>,
    url: Option<String>,
    monitoring_url: Option<String>,
    state: Option<serde_json::Value>,
}

fn fetch(client: &Client, url: &str) -> Result<Vec<(Option<String>, Log)>> {
    let list: LogList = client.get(url).send()?.error_for_status()?.json()?;
    Ok(list
        .operators
        .into_iter()
        .flat_map(|operator| operator.logs.into_iter().chain(operator.tiled_logs))
        .filter(|entry| {
            entry.state.as_ref().is_some_and(|state| {
                state.get("usable").is_some() || state.get("qualified").is_some()
            })
        })
        .filter_map(|entry| {
            let tiled = entry.monitoring_url.is_some();
            let url = entry.monitoring_url.or(entry.url)?;
            let url = Url::parse(&url).ok()?;
            if !matches!(url.scheme(), "http" | "https")
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return None;
            }
            Some((entry.log_id, Log::new(url.as_str(), tiled)))
        })
        .collect())
}

pub fn refresh(
    client: Client,
    sources: Vec<String>,
    interval: Duration,
    updates: SyncSender<Vec<Log>>,
) {
    let mut snapshots = vec![Vec::new(); sources.len()];
    loop {
        let mut failed = false;
        for (url, snapshot) in sources.iter().zip(&mut snapshots) {
            match fetch(&client, url).with_context(|| format!("load CT log list {url}")) {
                Ok(logs) => *snapshot = logs,
                Err(error) => {
                    failed = true;
                    crate::console::notice(format_args!("{error:#}"));
                }
            }
        }
        let mut ids = HashSet::new();
        let mut urls = HashSet::new();
        let selected = snapshots
            .iter()
            .flatten()
            .filter_map(|(id, log)| {
                if urls.contains(&log.url) || id.as_ref().is_some_and(|id| ids.contains(id)) {
                    return None;
                }
                urls.insert(&log.url);
                if let Some(id) = id {
                    ids.insert(id);
                }
                Some(log.clone())
            })
            .collect();
        if updates.send(selected).is_err() {
            return;
        }
        thread::sleep(if failed {
            interval.min(Duration::from_secs(30))
        } else {
            interval
        });
    }
}
