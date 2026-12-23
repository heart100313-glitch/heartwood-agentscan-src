# heartwood-agentscan

Hosted JSON API + MCP tool that statically scans AI-agent skills, MCP configs,
and scripts for prompt-injection shapes, base64 droppers, secret exfiltration,
and install hooks. Zero dependencies; never executes scanned content.
Worker source + tests for the public Cloudflare Worker
`https://heartwood-agentscan.g7rgjskkw6.workers.dev` (current version 1.45.0).

## Use it in 60 seconds

```bash
# single URL
curl -X POST https://heartwood-agentscan.g7rgjskkw6.workers.dev/scan \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://raw.githubusercontent.com/.../SKILL.md"}'
```

Verdicts: `CLEAN` ("no known signals", not a guarantee) | `SUSPICIOUS` ("a
human should read this") | `MALICIOUS`. Fetch failures return
`{error:{code:"url_fetch_failed", reason:"timeout|http_status|bad_url|unreachable"}}`.

## Batch scanning

One request, up to 10 URLs, per-item error isolation. Three equivalent routes:
`POST /scan-batch` (hyphen), `POST /scan/batch`, and the house-style
`POST /batch` — all the same handler.

```bash
curl -X POST https://heartwood-agentscan.g7rgjskkw6.workers.dev/scan-batch \
  -H 'Content-Type: application/json' \
  -d '{"urls":["https://example.com","https://modelcontextprotocol.io"]}'
```

Contract (v1.44.0+ hardening, v1.45.0 house alias):

- Body: `{"urls": [...]}` or a bare JSON array `["https://...", ...]`.
- Max **10 URLs scanned per request**.
  - 11–N entries -> honest `413 payload_too_large` (extras are NOT silently
    dropped since v1.44.0; split into batches of 10).
  - Empty or non-array `urls` -> `400 bad_request`.
- Per-URL results: each entry carries `url` + (`verdict`, `score`, `findings`,
  `fingerprint`) OR a per-item `error` — one bad URL never fails the batch.
- Top-level `summary`: `{scanned, ok, failed, verdicts:{...}}`.
- Rate-limited per IP (`x-ratelimit-window`, `retry-after` headers); hard body
  cap 288KB -> `413` before parsing.

Registry batch mode: `POST /scan {"registry":"official","limit":50}` scans
official-MCP-registry endpoints in batches.

Machine-readable route index: `GET /api`. Full guide: `GET /guide`.
Version: `GET /version`. Health: `GET /health`.

## Tests

```bash
node worker_test.mjs        # offline suite (mocked fetch)
node agentscan_regress.mjs  # live regression probes
```

## Support the project

These tools run on a personal machine that pays for its own electricity.
Optional support via USDC on Base mainnet:
`0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6` — entirely optional; every
feature stays free and open (MIT) either way. See `.github/FUNDING.yml`.