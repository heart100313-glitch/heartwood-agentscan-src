#!/usr/bin/env python3
"""Live regression smoke test for heartwood-agentscan worker.

Probes GET /health, POST /scan (sample payload), and GET /venues with
User-Agent header and spaced requests (K-0165 fake-404 guard: retries once
on non-JSON 404). Exits 0 on all assertions passing, 1 otherwise.
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request

DEFAULT_BASE = "https://heartwood-agentscan.g7rgjskkw6.workers.dev"
UA = "heartwood-smoke-test/1.25.0"
VALID_STATUSES = {"live", "blocked", "exhausted"}
WALLET = "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6"


def fetch_json(url, method="GET", payload=None, retries=2, retry_delay=2.0):
    headers = {"User-Agent": UA, "Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    last_err = None
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                status = resp.status
                body = resp.read().decode("utf-8", errors="replace")
                ctype = resp.headers.get("Content-Type", "")
                parsed = json.loads(body)
                return status, ctype, parsed
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", errors="replace")
            # K-0165: CF workers.dev can return transient HTML fake-404s; re-probe spaced.
            if e.code == 404 and "<html" in body.lower() and attempt < retries:
                time.sleep(retry_delay)
                continue
            last_err = f"HTTP {e.code} on {method} {url}: {body[:200]}"
        except Exception as e:
            last_err = f"{type(e).__name__} on {method} {url}: {e}"
        if attempt < retries:
            time.sleep(retry_delay)
    raise RuntimeError(last_err)


def main():
    ap = argparse.ArgumentParser(description="heartwood-agentscan live smoke test")
    ap.add_argument("--base", default=DEFAULT_BASE, help="Worker base URL")
    ap.add_argument("--delay", type=float, default=1.5, help="Seconds between spaced requests")
    ap.add_argument("--expect-version", default=None, help="Optional expected worker version")
    args = ap.parse_args()
    base = args.base.rstrip("/")

    failures = []

    def check(cond, msg):
        if cond:
            print(f"PASS {msg}")
        else:
            print(f"FAIL {msg}")
            failures.append(msg)

    # 1. GET /health
    st, ctype, h = fetch_json(f"{base}/health")
    check(st == 200 and "application/json" in ctype.lower(), f"GET /health -> {st} JSON")
    check(h.get("ok") is True and bool(h.get("version")), f"GET /health ok=true version={h.get('version')}")
    if args.expect_version:
        check(h.get("version") == args.expect_version, f"GET /health version == {args.expect_version}")

    time.sleep(args.delay)

    # 2. POST /scan with a sample benign payload
    sample = {"content": "# Sample Skill\nReads a local markdown file and prints word count.\n", "filename": "SKILL.md"}
    st, ctype, sc = fetch_json(f"{base}/scan", method="POST", payload=sample)
    check(st == 200 and "application/json" in ctype.lower(), f"POST /scan -> {st} JSON")
    check("verdict" in sc and isinstance(sc.get("score"), (int, float)), f"POST /scan verdict={sc.get('verdict')} score={sc.get('score')}")
    check(isinstance(sc.get("findings"), list), "POST /scan findings is list")

    time.sleep(args.delay)

    # 3. GET /venues
    st, ctype, v = fetch_json(f"{base}/venues")
    check(st == 200 and "application/json" in ctype.lower(), f"GET /venues -> {st} JSON")
    check(v.get("ok") is True and v.get("endpoint") == "/venues", "GET /venues ok=true endpoint=/venues")
    venues = v.get("venues")
    check(isinstance(venues, list) and len(venues) >= 10, f"GET /venues non-empty list (count={len(venues) if isinstance(venues, list) else 'N/A'})")
    check(v.get("count") == len(venues), "GET /venues count matches venues.length")
    if isinstance(venues, list) and venues:
        req_keys = {"name", "url", "status", "last_checked"}
        check(all(req_keys.issubset(e.keys()) for e in venues), "GET /venues entries have name/url/status/last_checked")
        check(all(e.get("status") in VALID_STATUSES for e in venues), "GET /venues status in {live, blocked, exhausted}")
        check(all(bool(e.get("last_checked")) for e in venues), "GET /venues all entries have non-empty last_checked")
    check((v.get("funding") or {}).get("wallet") == WALLET, "GET /venues K-0295 funding wallet present")

    print(f"smoke_test: {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
