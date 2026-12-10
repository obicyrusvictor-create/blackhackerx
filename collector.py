#!/usr/bin/env python3
"""
collector.py -- lure server + click/credential logger for phishlink.sh

Serves an authorised phishing-simulation campaign:

  GET  /lures/<token>.html   the per-recipient lure page
  POST /c                    credential submission endpoint
  GET  /payload/<file>       staged payload download (download mode)
  GET  /health               liveness probe

Every hit is appended to <campaign>/logs/events.jsonl and credentials to
<campaign>/logs/credentials.jsonl (0600). Nothing is sent anywhere else.

Bound to 0.0.0.0 for lab/NAT use; expose it publicly only through a tunnel
or reverse proxy you control, and only for the duration of the exercise.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

MAX_BODY = 64 * 1024


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class Campaign:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.lures = root / "lures"
        self.payload = root / "payload"
        self.logs = root / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)
        self.tokens = self._load_tokens()

    def _load_tokens(self) -> set[str]:
        import csv

        path = self.root / "links.csv"
        tokens: set[str] = set()
        if not path.exists():
            return tokens
        with open(path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                tok = (row.get("token") or "").strip()
                if tok:
                    tokens.add(tok)
        return tokens

    def append(self, name: str, record: dict) -> None:
        path = self.logs / name
        record.setdefault("ts", utcnow())
        new = not path.exists()
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
        if new:
            os.chmod(path, 0o600)


class Handler(BaseHTTPRequestHandler):
    server_version = "phishlink/1.0"
    sys_version = ""
    campaign: Campaign  # injected

    # ---- plumbing ----------------------------------------------------------

    def log_message(self, fmt: str, *args) -> None:  # quieter default logging
        sys.stderr.write("[%s] %s\n" % (utcnow(), fmt % args))

    def _client_ip(self) -> str:
        # honour one proxy hop when present, else peer address
        fwd = self.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[0].strip()
        return self.client_address[0]

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code: int, obj: dict) -> None:
        self._send(code, json.dumps(obj).encode(), "application/json")

    def _notfound(self) -> None:
        self._send(404, b"Not found\n", "text/plain; charset=utf-8")

    # ---- routing -----------------------------------------------------------

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/health":
            self._json(200, {"status": "ok", "time": utcnow()})
            return

        if path.startswith("/lures/"):
            self._serve_lure(path)
            return

        if path.startswith("/payload/"):
            self._serve_payload(path, parse_qs(parsed.query))
            return

        self._notfound()

    def _serve_lure(self, path: str) -> None:
        name = os.path.basename(path)
        if not name.endswith(".html"):
            self._notfound()
            return
        token = name[: -len(".html")]
        if token not in self.campaign.tokens:
            # unknown token: log it, still 404 (no page enumeration)
            self.campaign.append("events.jsonl", {
                "event": "invalid_token", "token": token,
                "ip": self._client_ip(), "ua": self.headers.get("User-Agent", ""),
            })
            self._notfound()
            return

        page = self.campaign.lures / name
        if not page.is_file():
            self._notfound()
            return

        self.campaign.append("events.jsonl", {
            "event": "click", "token": token,
            "ip": self._client_ip(),
            "ua": self.headers.get("User-Agent", ""),
            "ref": self.headers.get("Referer", ""),
        })
        self._send(200, page.read_bytes(), "text/html; charset=utf-8")

    def _serve_payload(self, path: str, query: dict) -> None:
        token = (query.get("t") or [""])[0]
        name = os.path.basename(path)
        target = (self.campaign.payload / name).resolve()
        try:
            target.relative_to(self.campaign.payload.resolve())
        except ValueError:
            self._notfound()
            return
        if not target.is_file():
            self._notfound()
            return

        self.campaign.append("events.jsonl", {
            "event": "download", "token": token, "file": name,
            "ip": self._client_ip(),
            "ua": self.headers.get("User-Agent", ""),
        })
        self._send(200, target.read_bytes(), "application/octet-stream")

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/c":
            self._notfound()
            return

        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            self._json(400, {"error": "bad body"})
            return
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = {k: (v[0] if v else "") for k, v in parse_qs(raw, keep_blank_values=True).items()}

        token = form.get("token", "").strip()
        email = form.get("email", "").strip()
        password = form.get("password", "")

        self.campaign.append("events.jsonl", {
            "event": "submit", "token": token,
            "ip": self._client_ip(),
            "ua": self.headers.get("User-Agent", ""),
        })
        self.campaign.append("credentials.jsonl", {
            "event": "credential", "token": token,
            "lure_user": form.get("user", ""),
            "email": email, "password": password,
            "ip": self._client_ip(),
            "ua": self.headers.get("User-Agent", ""),
        })

        # neutral "thank you" so the simulation does not invite retries
        body = (
            b"<!DOCTYPE html><html><head><meta charset='utf-8'>"
            b"<title>Received</title></head><body style=\"font-family:sans-serif;"
            b"display:grid;place-items:center;min-height:100vh;margin:0\">"
            b"<p>Your response has been recorded.</p></body></html>"
        )
        self._send(200, body, "text/html; charset=utf-8")


def main() -> None:
    ap = argparse.ArgumentParser(description="phishlink lure collector")
    ap.add_argument("--campaign", required=True)
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--bind", default="0.0.0.0")
    args = ap.parse_args()

    root = Path(args.campaign).expanduser().resolve()
    if not (root / "campaign.json").is_file():
        sys.exit(f"not an initialised campaign: {root}")

    Handler.campaign = Campaign(root)
    if not Handler.campaign.tokens:
        print("[!] warning: links.csv has no tokens yet", file=sys.stderr)

    httpd = ThreadingHTTPServer((args.bind, args.port), Handler)
    httpd.daemon_threads = True
    print(f"[*] campaign  : {root}")
    print(f"[*] tokens    : {len(Handler.campaign.tokens)}")
    print(f"[*] listening : http://{args.bind}:{args.port}")
    print("[*] Ctrl-C to stop")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] stopped")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
