#!/usr/bin/env python3
"""Measure SQLite output latency and static-tile catch-up against a local CT fixture."""
import os
from pathlib import Path
import random
import re
import sqlite3
import statistics
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from run import ROOT, corpus

TILE = 256
BACKLOG = 16 * TILE
REQUEST_DELAY = 0.020


def main():
    cargo = os.environ.get("CARGO", "cargo")
    subprocess.run([cargo, "build", "--release", "--locked", "--bin", "ct_rs"], cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        rule = directory / "rules"
        rule.write_text(
            "".join(f"domain:tenant{i}.example\n" for i in range(499))
            + "domain:target.example\n"
        )
        der = corpus(directory)[0].read_bytes()
        leaf = bytes(10) + len(der).to_bytes(3, "big") + der + bytes(4)
        head = 0

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/checkpoint":
                    body = f"synthetic\n{head}\nplaceholder\n".encode()
                else:
                    tile = re.fullmatch(r"/tile/data/(\d{3})(?:\.p/(\d+))?", self.path)
                    if tile is None:
                        self.send_error(404)
                        return
                    number, partial = tile.groups()
                    width = int(partial) if partial else TILE
                    if int(number) * TILE + width > head:
                        self.send_error(404)
                        return
                    time.sleep(REQUEST_DELAY)
                    body = leaf * width
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{server.server_port}"
            try:
                for workers in (1, 4):
                    head = 0
                    database = directory / f"workers{workers}.sqlite"
                    monitor = subprocess.Popen([
                        ROOT / "target/release/ct_rs", "--rules", rule, "--db", database,
                        "--tiled-log", url, "--poll-ms", "100", "--tile-workers", str(workers),
                    ])

                    def wait(index):
                        deadline = time.monotonic() + 10
                        while time.monotonic() < deadline:
                            if monitor.poll() is not None:
                                raise RuntimeError(f"monitor exited with status {monitor.returncode}")
                            try:
                                with sqlite3.connect(database) as db:
                                    row = db.execute("SELECT next_index FROM positions").fetchone()
                                    if row and row[0] == index:
                                        return
                            except sqlite3.OperationalError as error:
                                if "no such table" not in str(error):
                                    raise
                            time.sleep(0.001)
                        raise RuntimeError(f"timed out waiting for cursor {index}")

                    try:
                        wait(0)
                        start = time.perf_counter()
                        head = BACKLOG
                        wait(head)
                        elapsed = time.perf_counter() - start
                        with sqlite3.connect(database) as db:
                            count, first, last = db.execute(
                                "SELECT count(*), min(entry_index), max(entry_index) FROM matches"
                            ).fetchone()
                        assert (count, first, last) == (BACKLOG, 0, BACKLOG - 1)
                        print(f"{workers} tile worker(s): {BACKLOG / elapsed:,.0f} entries/s",
                              flush=True)
                        if workers == 4:
                            rng = random.Random(0)
                            timings = []
                            for index in range(BACKLOG + 1, BACKLOG + 51):
                                time.sleep(rng.random() * 0.1)
                                start = time.perf_counter()
                                head = index
                                wait(index)
                                timings.append((time.perf_counter() - start) * 1000)
                            print(f"SQLite publication-to-output latency: median "
                                  f"{statistics.median(timings):.1f} ms, "
                                  f"p95 {sorted(timings)[47]:.1f} ms (50 events)", flush=True)
                    finally:
                        monitor.terminate()
                        monitor.wait()
            finally:
                server.shutdown()


if __name__ == "__main__":
    main()
