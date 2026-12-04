use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{Connection, OpenFlags};
use serde_json::json;
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    thread,
    time::{Duration, Instant},
};

// Self-signed test leaf with mixed-case, duplicate, wildcard, and IP SANs.
const CERT: &[u8] = include_bytes!("fixtures/ct-leaf.der");

struct Server {
    url: String,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Server {
    fn new(mut respond: impl FnMut(&str) -> (u16, Vec<u8>) + Send + 'static) -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let url = format!("http://{}/", socket.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let shutdown = stop.clone();
        let worker = thread::spawn(move || {
            while !shutdown.load(SeqCst) {
                let (mut stream, _) = match socket.accept() {
                    Ok(connection) => connection,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => panic!("fixture accept error: {e}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_millis(100)))
                    .unwrap();
                let mut lines = BufReader::new(&stream).lines().map_while(Result::ok);
                let Some(request) = lines.next() else {
                    continue;
                };
                let Some(target) = request.split_whitespace().nth(1) else {
                    continue;
                };
                if !lines.any(|header| header.is_empty()) {
                    continue;
                }
                let (code, body) = respond(target);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {code} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .and_then(|_| stream.write_all(&body));
            }
        });
        Self {
            url,
            stop,
            worker: Some(worker),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, SeqCst);
        let result = self.worker.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap();
        }
    }
}

struct Monitor {
    child: Child,
    diagnostics: PathBuf,
}

impl Monitor {
    fn start(dir: &Path, args: &[&str]) -> Self {
        let diagnostics = dir.join("monitor.log");
        let child = Command::new(env!("CARGO_BIN_EXE_ct_rs"))
            .current_dir(dir)
            .args([
                "--no-ui",
                "--rules",
                "rules.txt",
                "--retry-base-ms",
                "50",
                "--retry-max-ms",
                "200",
            ])
            .args(args)
            .env("NO_PROXY", "127.0.0.1")
            .stdout(File::create(dir.join("stdout.jsonl")).unwrap())
            .stderr(File::create(&diagnostics).unwrap())
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        Self { child, diagnostics }
    }

    fn wait<T>(&mut self, probe: impl Fn() -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("monitor exited {status}: {}", self.log());
            }
            if let Some(result) = probe() {
                return result;
            }
            assert!(Instant::now() < deadline, "timed out: {}", self.log());
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_for_exit(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "{}", self.log());
                return;
            }
            assert!(Instant::now() < deadline, "timed out: {}", self.log());
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn log(&self) -> String {
        fs::read_to_string(&self.diagnostics).unwrap()
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn position(dir: &Path, url: &str) -> Option<i64> {
    let db = Connection::open_with_flags(dir.join("test.sqlite"), OpenFlags::SQLITE_OPEN_READ_ONLY)
        .ok()?;
    db.query_row(
        "SELECT next_index FROM positions WHERE log = ?1",
        [url],
        |row| row.get(0),
    )
    .ok()
}

type Observation = (String, Vec<u8>, i64);

fn observations(dir: &Path) -> Vec<Observation> {
    let db = Connection::open(dir.join("test.sqlite")).unwrap();
    let mut statement = db
        .prepare("SELECT host, cert_sha256, created FROM observations ORDER BY host, cert_sha256")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

fn observed_hosts(dir: &Path) -> Vec<String> {
    observations(dir)
        .into_iter()
        .map(|(host, _, _)| host)
        .collect()
}

fn test_host(index: usize) -> String {
    format!("h{index:04x}.example.net")
}

fn indexed_certificate(index: usize) -> Vec<u8> {
    // Change the two five-byte labels without altering DER framing. The test log
    // exercises parsing, and ct_rs does not verify X.509 signatures.
    let mut der = CERT.to_vec();
    for label in [b"LOGIN", b"login"] {
        let start = der
            .windows(label.len())
            .position(|window| window == label)
            .unwrap();
        der[start..start + label.len()].copy_from_slice(format!("h{index:04x}").as_bytes());
    }
    der
}

fn timestamped(der: &[u8]) -> Vec<u8> {
    let size = u32::try_from(der.len()).unwrap().to_be_bytes();
    [vec![0; 10], size[1..].to_vec(), der.to_vec(), vec![0; 2]].concat()
}

fn tree_head(size: usize) -> serde_json::Value {
    json!({
        "tree_size": size,
        "timestamp": 1,
        "sha256_root_hash": STANDARD.encode([0; 32]),
        "tree_head_signature": STANDARD.encode([4, 3, 0, 1, 0]),
    })
}

fn checkpoint(size: usize) -> String {
    let signature = STANDARD.encode([vec![0; 12], vec![4, 3, 0, 1, 0]].concat());
    format!(
        "fixture.example\n{size}\n{}\n\n— fixture.example {signature}\n",
        STANDARD.encode([0; 32])
    )
}

fn legacy_entry(der: &[u8]) -> serde_json::Value {
    json!({ "leaf_input": STANDARD.encode([vec![0; 2], timestamped(der)].concat()), "extra_data": "AAAA" })
}

#[test]
fn legacy_short_pages_recover_and_reload_without_replaying_saved_matches() {
    let stage = Arc::new(AtomicUsize::new(3));
    let state = stage.clone();
    let gaps = Arc::new(AtomicUsize::new(0));
    let gap_requests = gaps.clone();
    let server = Server::new(move |path| {
        if path == "/ct/v1/get-sth" {
            return (
                200,
                tree_head(state.load(SeqCst).min(9))
                    .to_string()
                    .into_bytes(),
            );
        }
        let start = path
            .split_once("start=")
            .unwrap()
            .1
            .split('&')
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap();
        let entries = if start == 3 && gap_requests.fetch_add(1, SeqCst) == 0 {
            vec![]
        } else {
            // The server deliberately returns one entry even when many were requested.
            vec![match start {
                4 => legacy_entry(b"invalid DER"),
                6 => legacy_entry(&indexed_certificate(start)),
                _ => legacy_entry(CERT),
            }]
        };
        (200, json!({"entries": entries}).to_string().into_bytes())
    });
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("rules.txt");
    fs::write(&rules, "domain:example.net\n").unwrap();
    let mut monitor = Monitor::start(
        dir.path(),
        &["-l", &server.url, "-m", "100", "-d", "test.sqlite"],
    );
    monitor.wait(|| (position(dir.path(), &server.url) == Some(3)).then_some(()));
    assert!(observations(dir.path()).is_empty());

    stage.store(6, SeqCst);
    monitor.wait(|| (position(dir.path(), &server.url) == Some(6)).then_some(()));
    let first = observations(dir.path());
    assert_eq!(observed_hosts(dir.path()), ["login.example.net"]);
    let hash: String = first[0]
        .1
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        hash,
        "482e489d15e523f32a3585191d1b82cdbae501fa87391e3acbbdb3584f48c4f0"
    );
    assert!(first[0].2 > 0);
    assert!(gaps.load(SeqCst) >= 2);
    assert!(monitor.log().contains("publication pending"));
    assert!(monitor.log().contains("unparseable certificates"));

    fs::write(&rules, "re:[\n").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !monitor.log().contains("keeping previous rules") {
        assert!(Instant::now() < deadline, "{}", monitor.log());
        thread::sleep(Duration::from_millis(10));
    }
    stage.store(7, SeqCst);
    monitor.wait(|| (position(dir.path(), &server.url) == Some(7)).then_some(()));
    assert_eq!(
        observed_hosts(dir.path()),
        ["h0006.example.net", "login.example.net"]
    );

    fs::write(&rules, "domain:örsa.de\n").unwrap();
    while !monitor.log().contains("reloaded rules.txt") {
        assert!(Instant::now() < deadline, "{}", monitor.log());
        thread::sleep(Duration::from_millis(10));
    }
    stage.store(8, SeqCst);
    monitor.wait(|| (position(dir.path(), &server.url) == Some(8)).then_some(()));
    assert_eq!(
        observed_hosts(dir.path()),
        ["*.xn--rsa-rna.de", "h0006.example.net", "login.example.net"]
    );
    drop(monitor);

    // Restart below the saved head and then recover. The committed index stays unique.
    stage.store(7, SeqCst);
    let mut resumed = Monitor::start(
        dir.path(),
        &[
            "-l",
            &server.url,
            "-m",
            "100",
            "-d",
            "test.sqlite",
            "--resume",
        ],
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !resumed.log().contains("trails position 8") {
        assert!(Instant::now() < deadline, "{}", resumed.log());
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(position(dir.path(), &server.url), Some(8));
    stage.store(9, SeqCst);
    resumed.wait(|| (position(dir.path(), &server.url) == Some(9)).then_some(()));
    assert_eq!(
        observed_hosts(dir.path()),
        ["*.xn--rsa-rna.de", "h0006.example.net", "login.example.net"]
    );
    let db = Connection::open(dir.path().join("test.sqlite")).unwrap();
    // Five valid entries with four DNS names each reached the audit sampler.
    let sampled: i64 = db
        .query_row("SELECT max(sequence) FROM audit_samples", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(sampled, 20);
}

#[test]
fn static_tile_fallback_obeys_checkpoint_boundary_and_reports_pending_gap() {
    let head = Arc::new(AtomicUsize::new(2));
    let tree_size = head.clone();
    let published = Arc::new(AtomicBool::new(false));
    let tile_published = published.clone();
    let seen_gap = Arc::new(AtomicBool::new(false));
    let gap = seen_gap.clone();
    let tile: Vec<u8> = (0..256)
        .flat_map(|index| [timestamped(&indexed_certificate(index)), vec![0; 2]].concat())
        .collect();
    let server = Server::new(move |path| match path {
        "/checkpoint" => (200, checkpoint(tree_size.load(SeqCst)).into_bytes()),
        "/tile/data/000.p/4" | "/tile/data/000.p/5" => (404, vec![]),
        "/tile/data/000" if tile_published.load(SeqCst) => (200, tile.clone()),
        "/tile/data/000" => {
            gap.store(true, SeqCst);
            (404, vec![])
        }
        _ => (400, path.as_bytes().to_vec()),
    });
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("rules.txt"), "domain:example.net\n").unwrap();
    let mut monitor = Monitor::start(
        dir.path(),
        &["-t", &server.url, "-m", "100", "-d", "test.sqlite"],
    );
    monitor.wait(|| (position(dir.path(), &server.url) == Some(2)).then_some(()));
    head.store(4, SeqCst);
    monitor.wait(|| seen_gap.load(SeqCst).then_some(()));
    assert_eq!(position(dir.path(), &server.url), Some(2));
    assert!(observations(dir.path()).is_empty());
    published.store(true, SeqCst);
    monitor.wait(|| (position(dir.path(), &server.url) == Some(4)).then_some(()));
    assert_eq!(observed_hosts(dir.path()), [2, 3].map(test_host));
    head.store(5, SeqCst);
    monitor.wait(|| (position(dir.path(), &server.url) == Some(5)).then_some(()));
    assert_eq!(observed_hosts(dir.path()), [2, 3, 4].map(test_host));
    assert!(monitor.log().contains("publication pending"));
}

#[test]
fn discovery_filters_rosters_and_keeps_last_snapshot_during_outage() {
    let head = Arc::new(AtomicUsize::new(0));
    let state = head.clone();
    let roster = Arc::new(AtomicUsize::new(0));
    let requests = roster.clone();
    // Absolute fixture URLs can be reconstructed from a separately bound upstream.
    let upstream = Server::new(move |path| {
        if path == "/primary/ct/v1/get-sth" {
            return (200, tree_head(state.load(SeqCst)).to_string().into_bytes());
        }
        if path.starts_with("/primary/ct/v1/get-entries?") {
            return (
                200,
                json!({"entries":[legacy_entry(CERT)]})
                    .to_string()
                    .into_bytes(),
            );
        }
        (404, vec![])
    });
    let upstream_url = upstream.url.clone();
    let sources = Server::new(move |path| {
        let base = &upstream_url;
        let usable =
            |id, suffix| json!({"log_id":id,"url":format!("{base}{suffix}"),"state":{"usable":{}}});
        match path {
            "/one" if requests.fetch_add(1, SeqCst) == 0 => (
                200,
                json!({"operators":[{"logs":[
                    usable("same-log", "primary"), usable("other-id", "primary/"),
                    {"url": format!("{base}retired"), "state":{"retired":{}}},
                    {"url": format!("{base}invalid?query=yes"), "state":{"usable":{}}}
                ]}]})
                .to_string()
                .into_bytes(),
            ),
            "/one" => (503, vec![]),
            "/two" => (
                200,
                json!({"operators":[{"logs":[usable("same-log","duplicate/")]}]})
                    .to_string()
                    .into_bytes(),
            ),
            _ => (404, vec![]),
        }
    });
    let first = format!("{}one", sources.url);
    let second = format!("{}two", sources.url);
    let primary = format!("{}primary/", upstream.url);
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("rules.txt"), "domain:example.net\n").unwrap();
    let mut monitor = Monitor::start(
        dir.path(),
        &[
            "-L",
            &first,
            "-L",
            &second,
            "-s",
            "1",
            "-p",
            "1",
            "-d",
            "test.sqlite",
        ],
    );
    monitor.wait(|| (position(dir.path(), &primary) == Some(0)).then_some(()));
    monitor.wait(|| (roster.load(SeqCst) >= 2).then_some(()));
    head.store(1, SeqCst);
    monitor.wait(|| (position(dir.path(), &primary) == Some(1)).then_some(()));
    assert_ne!(
        position(dir.path(), &format!("{}duplicate/", upstream.url)),
        Some(0)
    );
    let log = monitor.log();
    assert!(log.contains("503"), "{log}");
    assert!(
        !log.contains("/duplicate/") && !log.contains("/retired/") && !log.contains("/invalid?"),
        "{log}"
    );
}

#[test]
fn json_lines_omit_der_and_preserve_host_order_and_indices() {
    let head = Arc::new(AtomicUsize::new(0));
    let state = head.clone();
    let server = Server::new(move |path| {
        let response = if path == "/ct/v1/get-sth" {
            tree_head(state.load(SeqCst))
        } else {
            json!({"entries":[legacy_entry(CERT)]})
        };
        (200, response.to_string().into_bytes())
    });
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("rules.txt"),
        "domain:example.net\nre:^edge[0-9]+\\.example\\.org$\ndomain:örsa.de\n",
    )
    .unwrap();
    let mut monitor = Monitor::start(dir.path(), &["-l", &server.url, "-m", "100"]);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !monitor.log().contains("following from entry 0") {
        assert!(Instant::now() < deadline, "{}", monitor.log());
        thread::sleep(Duration::from_millis(10));
    }
    head.store(1, SeqCst);
    let stdout = dir.path().join("stdout.jsonl");
    let row = monitor.wait(|| {
        serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&stdout).ok()?).ok()
    });
    assert_eq!(
        row,
        json!({
            "log":server.url,"index":0,
            "hosts":["*.xn--rsa-rna.de","edge99.example.org","login.example.net"]
        })
    );
}

#[test]
fn rule_audit_falls_back_to_live_and_prefers_a_complete_saved_sample() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("rules.txt");
    fs::write(
        &rules,
        "domain:example.net\nre:^edge[0-9]+\\.example\\.org$\n",
    )
    .unwrap();
    let database = dir.path().join("audit.sqlite");
    let db = Connection::open(&database).unwrap();
    db.execute_batch(
        "CREATE TABLE audit_samples (sequence INTEGER PRIMARY KEY, hosts TEXT NOT NULL)",
    )
    .unwrap();
    db.execute(
        "INSERT INTO audit_samples VALUES (1, '[\"only-one.example\"]')",
        [],
    )
    .unwrap();

    let polls = Arc::new(AtomicUsize::new(0));
    let checkpoint = polls.clone();
    let requests = Arc::new(AtomicUsize::new(0));
    let entry_requests = requests.clone();
    let server = Server::new(move |path| {
        let response = if path == "/ct/v1/get-sth" {
            let count = checkpoint.fetch_add(1, SeqCst);
            tree_head(if count == 0 { 0 } else { 350 })
        } else {
            entry_requests.fetch_add(1, SeqCst);
            let (_, range) = path.split_once("start=").unwrap();
            let (start, end) = range.split_once("&end=").unwrap();
            let size = end.parse::<usize>().unwrap() - start.parse::<usize>().unwrap() + 1;
            json!({"entries":vec![legacy_entry(CERT); size]})
        };
        (200, response.to_string().into_bytes())
    });

    let mut audit = Monitor::start(
        dir.path(),
        &["-l", &server.url, "-m", "100", "-a", "-d", "audit.sqlite"],
    );
    audit.wait_for_exit();
    let report = fs::read_to_string(dir.path().join("stdout.jsonl")).unwrap();
    assert!(report.starts_with("Rule audit · 1000 hostnames from live CT logs"));
    let rates: Vec<_> = report
        .lines()
        .skip(3)
        .map(|row| {
            row.split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u64>()
                .unwrap()
        })
        .collect();
    assert_eq!(rates.len(), 2);
    assert!(rates.is_sorted());
    assert!(requests.load(SeqCst) > 0);
    assert_eq!(
        db.query_row("SELECT count(*) FROM audit_samples", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    drop(audit);

    let hosts = serde_json::to_string(&vec!["login.example.net"; 1_000]).unwrap();
    db.execute("INSERT INTO audit_samples VALUES (1001, ?1)", [hosts])
        .unwrap();
    let before = polls.load(SeqCst);
    let mut audit = Monitor::start(
        dir.path(),
        &["-l", &server.url, "-m", "100", "-a", "-d", "audit.sqlite"],
    );
    audit.wait_for_exit();
    assert_eq!(polls.load(SeqCst), before);
    let report = fs::read_to_string(dir.path().join("stdout.jsonl")).unwrap();
    assert!(report.starts_with("Rule audit · 1000 hostnames from SQLite"));
    let domain_row = report
        .lines()
        .find(|line| line.ends_with("domain:example.net"))
        .unwrap();
    assert_eq!(domain_row.split_whitespace().nth(3), Some("1000"));
}

#[test]
fn precertificate_decoders_use_leaf_der_and_reject_truncated_payloads() {
    use ct_rs::logs::Log;
    use reqwest::blocking::Client;

    fn vector24(bytes: &[u8]) -> Vec<u8> {
        [
            u32::try_from(bytes.len()).unwrap().to_be_bytes()[1..].to_vec(),
            bytes.to_vec(),
        ]
        .concat()
    }
    let mut precert = vec![0; 10];
    precert[9] = 1;
    precert.extend([0; 32]); // Issuer key hash.
    precert.extend(vector24(b"tbs, not the leaf certificate"));
    precert.extend([0; 2]); // CT extensions.
    let mut tile = precert.clone();
    tile.extend(vector24(CERT));
    tile.extend(32_u16.to_be_bytes());
    tile.extend([0; 32]); // One issuer fingerprint.
    let truncated = tile[..tile.len() - 1].to_vec();
    let mut extra = vector24(CERT);
    extra.extend([0; 3]); // Empty precertificate chain.
    let leaf_input = STANDARD.encode([vec![0; 2], precert].concat());
    let server = Server::new(move |path| match path {
        "/tiled/tile/data/000.p/1" => (200, tile.clone()),
        "/broken/tile/data/000.p/1" => (200, truncated.clone()),
        "/legacy/ct/v1/get-entries?start=0&end=0" => (
            200,
            json!({
                "entries":[{"leaf_input": leaf_input, "extra_data": STANDARD.encode(&extra)}]
            })
            .to_string()
            .into_bytes(),
        ),
        _ => (404, vec![]),
    });
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    for (path, tiled) in [("tiled", true), ("legacy", false)] {
        let log = Log::new(&format!("{}{path}", server.url), tiled);
        let mut results = Vec::new();
        assert_eq!(
            log.batch(&client, 0, 1, |index, der| results
                .push((index, der.to_vec())))
                .unwrap(),
            1
        );
        assert_eq!(results, [(0, CERT.to_vec())]);
    }
    let corrupt = Log::new(&format!("{}broken", server.url), true);
    let error = corrupt
        .batch(&client, 0, 1, |_, _| panic!("malformed entry emitted"))
        .unwrap_err();
    assert!(error.to_string().contains("truncated"), "{error:#}");
}

#[test]
fn parallel_catchup_cannot_commit_a_later_window_across_an_earlier_gap() {
    let head = Arc::new(AtomicUsize::new(0));
    let state = head.clone();
    let first_ready = Arc::new(AtomicBool::new(false));
    let first_window = first_ready.clone();
    let later_seen = Arc::new(AtomicBool::new(false));
    let later_window = later_seen.clone();
    let server = Server::new(move |path| {
        if path == "/ct/v1/get-sth" {
            return (200, tree_head(state.load(SeqCst)).to_string().into_bytes());
        }
        let range = if path == "/ct/v1/get-entries?start=0&end=255" {
            if first_window.load(SeqCst) {
                0..256
            } else {
                0..0
            }
        } else if path == "/ct/v1/get-entries?start=256&end=511" {
            later_window.store(true, SeqCst);
            256..512
        } else {
            return (400, path.as_bytes().to_vec());
        };
        let entries: Vec<_> = range
            .map(|index| legacy_entry(&indexed_certificate(index)))
            .collect();
        (200, json!({"entries": entries}).to_string().into_bytes())
    });
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("rules.txt"), "domain:example.net\n").unwrap();
    let mut monitor = Monitor::start(
        dir.path(),
        &[
            "-l",
            &server.url,
            "-m",
            "100",
            "-w",
            "2",
            "-d",
            "test.sqlite",
        ],
    );
    monitor.wait(|| (position(dir.path(), &server.url) == Some(0)).then_some(()));
    head.store(512, SeqCst);
    monitor.wait(|| later_seen.load(SeqCst).then_some(()));
    assert_eq!(position(dir.path(), &server.url), Some(0));
    assert!(observations(dir.path()).is_empty());
    first_ready.store(true, SeqCst);
    monitor.wait(|| (position(dir.path(), &server.url) == Some(512)).then_some(()));
    assert_eq!(
        observed_hosts(dir.path()),
        (0..512).map(test_host).collect::<Vec<_>>()
    );
}

#[test]
fn rejects_bad_heads_and_whole_pages_before_visiting_any_record() {
    use ct_rs::logs::Log;
    use reqwest::blocking::Client;

    let leaf = legacy_entry(CERT);
    let mut tile = [timestamped(CERT), vec![0; 2]].concat().repeat(2);
    tile.pop(); // A valid first record followed by an incomplete second record.
    let server = Server::new(move |path| match path {
        "/legacy/ct/v1/get-sth" => (200, br#"{"tree_size":123}"#.to_vec()),
        "/static/checkpoint" => (200, b"example.net\n123\nnot-a-root\n".to_vec()),
        "/static/tile/data/000.p/2" => (200, tile.clone()),
        "/legacy/ct/v1/get-entries?start=0&end=1" => (
            200,
            json!({"entries": [leaf, {"leaf_input": leaf["leaf_input"], "extra_data": "AAAB"}]})
                .to_string()
                .into_bytes(),
        ),
        "/legacy/ct/v1/get-entries?start=0&end=255" => (
            200,
            json!({"entries": vec![leaf.clone(); 257]})
                .to_string()
                .into_bytes(),
        ),
        _ => (404, vec![]),
    });
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let legacy = Log::new(&format!("{}legacy", server.url), false);
    let static_log = Log::new(&format!("{}static", server.url), true);

    assert!(format!("{:#}", legacy.head(&client).unwrap_err()).contains("timestamp"));
    assert!(format!("{:#}", static_log.head(&client).unwrap_err()).contains("signature separator"));
    for (log, size, error) in [
        (&static_log, 2, "truncated CT entry"),
        (&legacy, 2, "truncated CT entry"),
        (&legacy, 256, "exceeds 256 entries"),
    ] {
        let result = log.batch(&client, 0, size, |_, _| {
            panic!("malformed page emitted a record")
        });
        assert!(format!("{:#}", result.unwrap_err()).contains(error));
    }
}

#[test]
fn response_limits_apply_to_content_length_chunked_and_gzip_bodies() {
    use ct_rs::logs::bounded_body;
    use reqwest::blocking::Client;

    let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhelloworld";
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n";
    // The compressed response is below the limit, but expands past it.
    let gzip = [
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 115, 116, 28, 5, 163, 96, 20, 140, 84, 0, 0, 26, 251,
        55, 183, 0, 4, 0, 0,
    ];
    let compressed = [
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n", gzip.len()).into_bytes(),
        gzip.to_vec(),
    ].concat();

    let client = Client::builder()
        .no_proxy()
        .gzip(true)
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    for (response, limit, declared) in [
        (plain.as_slice(), 8, Some(10)),
        (chunked.as_slice(), 8, None),
        (compressed.as_slice(), 64, None),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let response = response.to_vec();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut lines = BufReader::new(&socket).lines().map_while(Result::ok);
            assert!(lines.any(|header| header.is_empty()));
            socket.write_all(&response).unwrap();
        });
        let response = client.get(format!("http://{address}/")).send().unwrap();
        assert_eq!(response.content_length(), declared);
        assert!(
            bounded_body(response, limit)
                .unwrap_err()
                .to_string()
                .contains(&format!("exceeds {limit} bytes"))
        );
        server.join().unwrap();
    }
}
