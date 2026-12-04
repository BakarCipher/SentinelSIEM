"""Read-only SentinelSIEM collector with an on-disk delivery queue."""

import argparse
import ipaddress
import json
import logging
import os
import signal
import socket
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

LOG = logging.getLogger("collector")
MAX_LINE = 16384


def spool(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    os.close(descriptor)
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS queue (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS cursor (name TEXT PRIMARY KEY, value TEXT NOT NULL);
    """)
    return db


def cursor(db, name, fallback):
    row = db.execute("SELECT value FROM cursor WHERE name=?", (name,)).fetchone()
    return json.loads(row[0]) if row else fallback


def enqueue(db, rows, checkpoint=None):
    with db:
        db.executemany("INSERT INTO queue(payload) VALUES (?)", ((json.dumps(row),) for row in rows))
        if checkpoint:
            name, value = checkpoint
            db.execute(
                "INSERT INTO cursor VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                (name, json.dumps(value)),
            )


class FileReader:
    def __init__(self, path):
        self.path = path
        self.key = "file:" + str(path.resolve())
        self.stream = None

    def close(self):
        if self.stream is not None:
            self.stream.close()
            self.stream = None

    def read(self, db, capacity):
        if self.stream is None:
            self.stream = self.path.open("rb")
        stream = self.stream
        stat = os.fstat(stream.fileno())
        identity = [stat.st_dev, stat.st_ino]
        try:
            current = self.path.stat()
            rotated = [current.st_dev, current.st_ino] != identity
        except FileNotFoundError:
            rotated = True
        saved = cursor(db, self.key, {"identity": identity, "offset": 0, "generation": uuid.uuid4().hex})
        if saved["identity"] != identity or saved["offset"] > stat.st_size:
            saved = {"identity": identity, "offset": 0, "generation": uuid.uuid4().hex}
        stream.seek(saved["offset"])
        rows = []
        drained = False
        for _ in range(capacity):
            offset = stream.tell()
            line = stream.readline(MAX_LINE + 1)
            if not line:
                drained = True
                break
            if len(line) > MAX_LINE:
                while line and not line.endswith(b"\n"):
                    line = stream.readline(MAX_LINE + 1)
                LOG.warning("Skipped oversized line in configured log file")
            elif not line.endswith(b"\n") and not rotated:
                stream.seek(offset)
                break
            elif line.strip():
                rows.append(
                    {
                        "syslog_line": line.decode("utf-8", errors="replace").strip(),
                        "record_id": f"{saved['generation']}:{offset}",
                    }
                )
        saved["offset"] = stream.tell()
        enqueue(db, rows, (self.key, saved))
        if rotated and drained:
            self.close()


def read_windows(db, channel, capacity):
    key = "windows:" + channel
    last = cursor(db, key, 0)
    script = Path(__file__).with_name("windows-events.ps1")
    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(script),
            "-Channel",
            channel,
            "-After",
            str(last),
            "-Limit",
            str(capacity),
        ],
        capture_output=True,
        encoding="utf-8",
        timeout=35,
        check=True,
    )
    payload = json.loads(result.stdout or "[]")
    if payload:
        enqueue(db, payload, (key, max(int(row["RecordId"]) for row in payload)))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


class Forwarder:
    def __init__(self, base, token):
        parsed = urllib.parse.urlsplit(base)
        try:
            loopback = ipaddress.ip_address(parsed.hostname or "").is_loopback
        except ValueError:
            loopback = parsed.hostname == "localhost"
        if (
            parsed.scheme not in ("https", "http")
            or not parsed.hostname
            or (parsed.scheme == "http" and not loopback)
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Collector API URL must use HTTPS except on loopback")
        self.base = base.rstrip("/")
        self.token = token
        self.opener = urllib.request.build_opener(NoRedirect())

    def post(self, endpoint, data):
        request = urllib.request.Request(
            f"{self.base}/api/collector/{endpoint}",
            data=json.dumps(data).encode(),
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"},
        )
        with self.opener.open(request, timeout=8) as response:
            return json.load(response)

    def flush(self, db, batch):
        rows = db.execute("SELECT id, payload FROM queue ORDER BY id LIMIT ?", (batch,)).fetchall()
        if not rows:
            return False
        # Keep requests beneath the API's byte limit even with escaped non-ASCII.
        while len(rows) > 1 and sum(len(row[1]) + 2 for row in rows) > 1800000:
            rows = rows[: len(rows) // 2]
        result = self.post("ingest", [json.loads(row[1]) for row in rows])
        if result["errors"]:
            LOG.warning("API rejected %d malformed records", len(result["errors"]))
        with db:
            db.execute("DELETE FROM queue WHERE id <= ?", (rows[-1][0],))
        return True


def listener(address):
    host, port = address.rsplit(":", 1)
    endpoint = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    endpoint.bind((host, int(port)))
    endpoint.settimeout(1)
    return endpoint


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--spool", type=Path, required=True)
    parser.add_argument("--batch", type=int, default=100)
    parser.add_argument("--max-spool-records", type=int, default=10000)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--file", type=Path, help="Read an authorized Linux authentication or syslog file")
    source.add_argument("--windows", choices=["Security", "System"], help="Read selected Windows event IDs")
    source.add_argument(
        "--syslog-listen", metavar="HOST:PORT", help="Explicitly bind an IPv4 UDP syslog listener"
    )
    args = parser.parse_args()
    token = os.environ.get("SENTINEL_COLLECTOR_TOKEN", "")
    if not token or not 1 <= args.batch <= 500 or args.max_spool_records < args.batch:
        parser.error("Set SENTINEL_COLLECTOR_TOKEN and provide valid queue bounds")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        forwarder = Forwarder(args.api, token)
    except ValueError as exc:
        parser.error(str(exc))
    stop = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stop.set())
    db = spool(args.spool)
    sock = listener(args.syslog_listen) if args.syslog_listen else None
    file_reader = FileReader(args.file) if args.file else None
    heartbeat = 0.0
    reported_health = None
    retry_at = 0.0
    try:
        while not stop.is_set():
            capacity = min(
                args.batch, args.max_spool_records - db.execute("SELECT count(*) FROM queue").fetchone()[0]
            )
            reader_health = "paused" if capacity <= 0 else "ok"
            if capacity > 0:
                try:
                    if file_reader:
                        file_reader.read(db, capacity)
                    elif args.windows:
                        read_windows(db, args.windows, capacity)
                    elif sock:
                        data, _sender = sock.recvfrom(MAX_LINE + 1)
                        if len(data) <= MAX_LINE and data.strip():
                            enqueue(
                                db,
                                [
                                    {
                                        "syslog_line": data.decode("utf-8", errors="replace").strip(),
                                        "record_id": uuid.uuid4().hex,
                                    }
                                ],
                            )
                except TimeoutError:
                    if not sock:
                        reader_health = "error"
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    reader_health = "error"
                    LOG.warning("Could not read configured source (%s)", type(exc).__name__)
            current = time.monotonic()
            if current >= retry_at:
                try:
                    if current >= heartbeat or reader_health != reported_health:
                        forwarder.post("heartbeat", {"reader_health": reader_health})
                        heartbeat = current + 30
                        reported_health = reader_health
                    forwarder.flush(db, args.batch)
                except (OSError, ValueError) as exc:
                    LOG.warning("Forwarding unavailable (%s); queued records retained", type(exc).__name__)
                    retry_at = current + 10
            if not sock or capacity <= 0:
                stop.wait(2)
    finally:
        if file_reader:
            file_reader.close()
        if sock:
            sock.close()
        db.close()


if __name__ == "__main__":
    main()
