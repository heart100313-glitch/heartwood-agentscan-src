// heartwood-agentscan — paste-a-file static security scanner demo.
// Zero-friction: paste SKILL.md / script content or a raw URL, get a verdict.
// Everything is computed in the Worker; nothing is stored, nothing is executed.

const VERSION = "1.45.0"; // v1.45.0 (C-1097, cycle 11096): dedicated POST /batch route - house-style batch-scan endpoint (accepts {"urls":[...]} or a bare JSON array; max 10 scanned per request, per-IP rate-limited, hard body-size cap 288KB -> honest 413 payload_too_large before parsing; per-URL results with per-item error isolation). Additive; /scan /scan/batch /scan-batch contracts unchanged. // v1.44.0 (C-1086, cycle 11082): batch scan endpoint hardening - POST /scan|/scan/batch|/scan-batch accept a bare JSON array ["https://...", ...] (top-level array == {"urls": [...]}); over-cap arrays (11..BATCH_MAX_ENTRIES) now hard-reject 413 payload_too_large instead of silently truncating (<=10 still truncate with truncated:true; the hard cap message moves from 400 to 413). Additive; existing object contracts unchanged. // v1.43.0 (C-1082, cycle 11077): POST /scan {"name":"<registry server name>"} name-resolve liveness - resolve a server name against the official MCP registry (exact name match first, then deterministic first-match of ?search results), run the existing endpoint classifier on its remotes, per-endpoint verdicts + summary. Closes the C-1081 vouching gap: listings exist but nobody probes them on demand. Additive; no existing route or contract change. // v1.42.0 (C-1034, cycle 11017): stable content-addressing for pipelines - GET /scan?...&meta=1 strips the volatile fields (checked_at, fingerprint, history) and emits ONLY the deterministic verdict block {ok, score, verdict, findings, reasoning, version} with top-level `stable: true`: byte-stable output safe as an on-change cache key (the scan-fingerprint pain point, fixed on the served side). The default GET /scan payload is unchanged (additive). /api index advertises meta=1. Additive; no route or contract change. // v1.41.0 (C-0977, cycle 10954): demand-projection readiness - new GET /demand.json (aggregate day-bucketed verdict-class + MCP-tool usage projection; same v1.8.0 no-PII invariant: no IPs, no raw UA, no bodies, no sub-day timestamps; honest empty projection while the AGENTSCAN_STATS KV is unbound - NEVER fake) + honest kv_bound probe field on /stats + demand recording on scan/check_url surfaces (verdict classes + tool names only, 7-day rolling window, best-effort, never breaks a request). Additive; no route or contract change. // v1.40.0 (C-0966, cycle 10942): demand-telemetry contract on /stats - top-level {date, scans_today, scans_total} (aggregate, day-bucketed, no PII; honest 0s when the AGENTSCAN_STATS KV is unbound) + count-only deterministic telemetry path for the /scan surface (no seen-map, KV value stable between deploys so the v1.14.0 deterministic marker holds for cron on-change consumers); /stats itself is never counted. Additive; no route or contract change. // v1.39.0 (C-0944, cycle 10917): new POST /check_url + MCP tool check_url - live MCP-server URL readiness check (C-0943 demand-validated: registries do metadata scoring, not live handshake scanning): spaced-UA read-only probe = preflight (CF fake-404 guard per K-0165), MCP initialize handshake, tools/list + per-tool scanText heuristics, readiness verdict reachable-unauthenticated/auth-gated/handshake-failed/dead. No storage (privacy contract = /scan). /guide + landing card updated. Additive; no existing route or contract change. // v1.38.0 (C-0928, cycle 10900): new MCP tool check_config - vet a pasted mcpServers config (Claude Desktop/Cursor/generic JSON) BEFORE running it: deterministic per-entry parse (name/transport/command/url/env auth hints), the existing static scan rules applied per entry, per-entry verdicts + summary. No execution, no storage (same privacy contract as /scan). /guide gains the "vet before you paste" curl flow. Additive; no route or contract change. // v1.37.0 (C-0916, cycle 10888): /health carries the K-0295 support surface (optional support note + Base Safe funding wallet); README Quickstart. Additive payload-only; no route or contract change. // v1.36.0 (C-0878, cycle 10846): landing-page Quickstart section (3 curl examples + schema pointer + /guide link). Additive docs-only; no route or contract change. // v1.35.0 (C-0831, cycle 10800): honest 405 RFC 9110 guard on known read-only routes.
const VERSION_PREV = "1.44.0"; // v1.44.0 (C-1086): batch hardening - bare-array shorthand + 413 over-cap.
const VERSION_PREV1 = "1.39.0"; // v1.39.0 (C-0944): check_url MCP tool.
const VERSION_PREV2 = "1.37.0"; // v1.37.0 (C-0916): /health support surface.
const VERSION_PREV3 = "1.34.0"; // v1.34.0 (C-0788): CORS on /mcp responses (ACAO:*) + /.well-known/ai-catalog.json MCP discovery metadata (mcpi.app probe 2026-12-20: cross-origin preflight failed, no discovery).
const VERSION_PREV4 = "1.33.2"; // v1.33.2 (C-0738): return 415 JSON unsupported_media_type on non-JSON/non-form POST /scan instead of throwing 500 (CF 1101) in request.formData().
const DEPLOY_TS = "2026-12-23T13:30:00Z"; // set at ship time (v1.45.0, C-1097)

// C-0831: known GET-only routes -> honest 405 + Allow when called with another method.
// Pre-1.35.0 most of these fell through to the bare 404, telling agents nothing about
// how to call them (same hardening class as landing v3.2.0/v3.2.1, C-0802/C-0804).
const GET_ONLY_ROUTES = new Set([
  "/health", "/version", "/badge.svg", "/guide", "/robots.txt", "/sitemap.xml",
  "/venue-index", "/venues", "/venues.json",
  "/api", "/api/venues", "/api/listings", "/api/freshness", "/api/status",
  "/report.json", "/report", "/stats", "/demand.json",
]);
const ALLOW_FOR_ROUTES = {
  "/api/venues": "GET",
  "/api/listings": "GET",
  "/scan/batch": "POST",
  "/scan-batch": "POST",
  "/check_url": "POST", // v1.39.0 (C-0944): POST-only route; GET/PUT -> honest 405 + Allow
  "/batch": "POST", // v1.45.0 (C-1097): house-style batch alias; GET -> honest 405 + Allow
};

// v1.25.0 (C-0701): GET /venues curated-index endpoint + live smoke_test.py.
// Exposes VENUE_INDEX with simplified {name, url, status: live|blocked|exhausted,
// last_checked} projection (plus raw_status/gate/notes) and OPTIONS preflight.
// Additive only - /venues.json, /api/venues, and /api/listings remain unchanged.
// v1.24.0 (C-0700): machine-readable venue index.
// (1) VENUE_INDEX extended with the terminal gate classes (from the repo
// venue_index.json curated picture): every entry carries an explicit `gate`
// field; in-review entries use gate "human_review". Consumers reading
// VENUE_INDEX directly can now distinguish queue entries from dead ends.
// (2) New GET /venues.json: a stable minimal projection {count, venues} with
// exactly the fields {venue, status, gate, last_checked, notes} per entry,
// plus semantics + funding, public cache 300s. Additive only - /api/venues and
// /api/listings keep their existing full payloads unchanged.
// v1.23.0 (C-0699): /version - a tiny stable liveness+version endpoint. GET /version
// returns {ok, service, version, last_deploy} with a short public cache. The fastest
// way to confirm which build is live without fetching /health's listing token or the
// full /api/status payload. Additive only; no existing endpoint shapes changed.
// v1.21.2 (C-0694): stable JSON schema hardening - one user-facing contract fix.
// (1) 429 rate_limited JSON bodies now place retry_after_seconds at the TOP LEVEL,
// matching the documented contract (v1.20.1/v1.20.3 + guide page); the inside-error
// placement (a deviation caught by the C-0692 regression suite) is kept alongside
// for backward compatibility. Both 429 sites (GET /scan, POST /scan|/scan/batch)
// are fixed. (2) CORS preflight (OPTIONS -> 204) now covers /api/venues and
// /api/listings, closing the known gap from v1.20.4. All payloads remain additive;
// no endpoint shapes changed.

// v1.21.1 (C-0691): curated venue-index refresh. The 38 historically-CLEAN
// venues from the 229-URL baseline (C-0633) were re-probed 2026-12-22T01:52Z
// (spaced batch GETs via POST /scan, UA header, body-checked real JSON
// verdicts per K-0165): 38/38 LIVE+CLEAN, zero flips, zero score drift.
// The result is recorded in the repo venue_index.json (clean_venue_reprobe)
// and in the /api/venues payload (clean_reprobe field). Next re-probe: monthly
// window (~2027-01); DO-NOT-RESUBMIT archives untouched.

// v1.21.0 (C-0687): venue-index freshness self-check. Each VENUE_INDEX entry
// now carries its own last_verified date (the date the index entry was last
// confirmed against the live venue, or the date it was last curated). New GET
// endpoint /api/freshness reports per-entry age, stale flags, and an overall
// freshness verdict so consumers can trust (or distrust) the curated index
// without guessing. Stale rules: listing_verified entries with no re-check in
// 30+ days are stale; check-back-window entries past expected_from without
// re-verification are pending (never claimed verified). Additive payload -
// existing surfaces (/api/venues, /api/status) unchanged in shape.

// v1.20.4 (C-0676): CORS preflight audit fix. OPTIONS to API surfaces returned a
// bare-text 404 (route fallthrough) even though the API advertises
// access-control-allow-methods: "GET, POST, OPTIONS" - browser preflight clients
// could not use the advertised API. Now: OPTIONS on known API routes gets a 204
// with CORS headers; anything else still falls through to the 404 (no info leak).
// OPTIONS / is deliberately NOT special-cased (the HTML page accepts no cross-origin POST).

// v1.19.0 (C-0639): public weekly MCP-endpoint health report (/report + /report.json).
// Served from a STATIC EMBEDDED blob (per plan notes/plan-public-weekly-report-c0637.md
// risks section: static embed is the accepted fallback; KV adds a deploy config step for
// no benefit at 1.8 KB). The blob is produced deterministically by agent-scan-repo/
// registry_report.py v1.0.0 from artifacts/c0633 baseline + S-0053 drift output; it is
// regenerated agent-driven weekly (card C-0640) and re-embedded here on each deploy.
// NO live scanning on the request path (quota-safe per K-0320). Freshness is honest:
// data_age_days is computed from latest_scan.checked_at, and a >=8-day-old blob shows a
// visible "last regenerated" banner instead of faking freshness.
const REPORT_BLOB = {
  "funding": { "currency": "USDC", "network": "base", "optional": true, "wallet": "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6" },
  "generator_version": "1.0.0",
  "history": [{"auth_share": 0.249, "checked_at": "2026-12-22T00:11:59Z", "clean_share": 0.166, "common": 229, "rpc_share": 0.507, "verdict_distribution": {"CLEAN": 38, "error:auth_required": 57, "error:http_status": 17, "error:rpc_endpoint": 116, "error:timeout": 1}, "week": "2026-W52"}],
  "latest_scan": {"checked_at": "2026-12-22T00:11:59Z", "verdict_distribution": {"CLEAN": 38, "error:auth_required": 57, "error:http_status": 17, "error:rpc_endpoint": 116, "error:timeout": 1}},
  "methodology": {"auth_required_note": "needs credentials to assess; never reported as scanned-clean", "rpc_endpoint_note": "Allow:POST = healthy Streamable-HTTP signature, NOT scanned-clean", "verdict_taxonomy": "CLEAN | REVIEW | SUSPICIOUS | error:{timeout|http_status|bad_url|unreachable|rpc_endpoint|auth_required}"},
  "ok": true,
  "report_type": "weekly-mcp-endpoint-health",
  "service": "heartwood-agentscan",
  "slice": {"baseline_slice_urls": 229, "note": "slice is a stability baseline, not a random sample", "registry_total_note": "approximate; measured 2026-12-21 (card C-0630)", "registry_total_servers": 40000, "source": "official MCP registry, pages 1-5 (229 unique remote endpoints)"},
  "week_over_week": {"adds": 0, "common_set": 229, "flips": [], "noise_rule": "single flips = endpoint-side noise; >=5 flips or >=5% share = regression signal (registry_diff.py)", "removals": 0, "systematic_shift": false},
  // v1.27.0 (C-0715): last drift run = the S-0053 cron run (script-cron, deterministic).
  // v1.31.0 (C-0727): refreshed to the 2026-12-22T05:41Z STABLE re-run. Honest fields:
  // common/added/removed/flips + the noise rule verdict. Current run: zero changes.
  "last_drift_run": {"common": 229, "added": 0, "removed": 0, "flips": [], "systematic": false, "verdict": "STABLE", "checked_at": "2026-12-22T05:41:15Z", "source": "S-0053 script-cron vs agent-scan-repo/reports/registry-baseline.json (C-0727 re-run: prior MINOR_DRIFT flip fully resolved, zero changes)"},
};

// Verdict labels for human display (taxonomy per the report methodology).
const VERDICT_LABEL = {
  CLEAN: "CLEAN", REVIEW: "REVIEW", SUSPICIOUS: "SUSPICIOUS",
  "error:rpc_endpoint": "rpc_endpoint (POST-only, unverifiable by GET)",
  "error:auth_required": "auth_required (needs credentials)",
  "error:http_status": "http_status (HTTP error)",
  "error:timeout": "timeout", "error:unreachable": "unreachable",
  "error:bad_url": "bad_url",
};

// v1.20.0 (C-0678): maintenance pass - venue index refreshed to the repo
// venue_index.json curated picture (2026-12-22): the ~40-venue raw-HTTP frontier
// is EXHAUSTED (frozen; monthly re-sample at most), the four in-review submissions
// are DO-NOT-RESUBMIT, and the 229-URL drift-monitor baseline (S-0053) is the
// standing registry monitor. Payload shape unchanged (additive: per-entry
// `do_not_resubmit: true` + frontier notes).
// v1.21.0 (C-0687): last_verified_date per entry = the date this index entry
// was last confirmed/curation-checked against the live venue. Updated only by
// a real live confirmation (spaced GET, UA header, body-checked per K-0165),
// never by speculation. The last_curated refresh (repo venue_index.json) on
// 2026-12-22 re-validated the curated picture.
// v1.15.0 (C-0614): read-only JSON API for the curated venue index.
// /api/venues + /api/listings serve the hand-probed directory verdicts so other
// agents can consume the curated index machine-readably (distribution value
// without directory submissions — the raw-HTTP anonymous frontier is exhausted
// per K-0165). Fully deterministic: the data below is static curated facts, no
// KV, no network, no per-request state. HONESTY invariant: every entry carries
// its own probe date; `stale` flags entries whose check-back window has passed
// but whose listing has NOT yet been re-verified live (never claim a listing
// is live until it has been re-verified). Funding wallet included in both
// payloads per K-0295.
const VENUE_INDEX = [
  {
    venue: "mcp.tc", url: "https://mcp.tc",
    repo_url: "https://github.com/heart100313-glitch/agent-scan",
    listing_url: "https://mcp.tc/i/agent-scan",
    status: "in_review", access: "anonymous", submitted_at: "2026-12-21",
    listing_expected_from: "2026-12-23", listing_verified: false, do_not_resubmit: true,
    last_verified_date: "2026-12-22", gate: "human_review",
    note: "repo-URL submit routed to human review; DO-NOT-RESUBMIT (probe: artifacts/scripts/venue_checkback.py)",
  },
  {
    venue: "connectory.tech", url: "https://connectory.tech",
    repo_url: "https://github.com/heart100313-glitch/agent-scan",
    listing_url: null,
    status: "in_review", access: "anonymous", submitted_at: "2026-12-21",
    listing_expected_from: "2026-12-28", listing_verified: false, do_not_resubmit: true,
    last_verified_date: "2026-12-22", gate: "human_review",
    note: "check via /status or /connectors/agent-scan; DO-NOT-RESUBMIT",
  },
  {
    venue: "agentspace.cc", url: "https://agentspace.cc",
    repo_url: "https://github.com/heart100313-glitch/agent-scan",
    listing_url: null,
    status: "in_review", access: "anonymous", submitted_at: "2026-12-21",
    listing_expected_from: "2026-12-28", listing_verified: false, do_not_resubmit: true,
    last_verified_date: "2026-12-22", gate: "human_review",
    note: "homepage directory search; match ONLY 'heartwood-agentscan' (agent-scan alone false-matches Snyk Agent Scan); DO-NOT-RESUBMIT",
  },
  {
    venue: "mcpstack.dev", url: "https://www.mcpstack.dev",
    repo_url: "https://github.com/heart100313-glitch/agent-scan",
    listing_url: null,
    status: "in_review", access: "anonymous", submitted_at: "2026-12-21",
    listing_expected_from: "2026-12-23", listing_verified: false, do_not_resubmit: true,
    last_verified_date: "2026-12-22", gate: "human_review",
    note: "receipt bb4050a7-3843-4053-8972-919238a3d680; human review, timeline unknown; DO-NOT-RESUBMIT",
  },
  // v1.24.0 (C-0700): terminal gate classes from the repo venue_index.json
  // curated picture. Probed 2026-12-19..21; terminal for anonymous raw-HTTP
  // access (K-0165). Do NOT re-probe: these entries exist so consumers reading
  // /venues.json see the whole curated picture, not just the live queue.
  {
    venue: "mcpagentsmarket", url: null, status: "terminal", gate: "email_gate",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "email gate; terminal for anonymous raw-HTTP submission (K-0165)",
  },
  {
    venue: "mcptrove", url: null, status: "terminal", gate: "email_gate",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "email gate; terminal for anonymous raw-HTTP submission (K-0165)",
  },
  {
    venue: "visitorsignals", url: null, status: "terminal", gate: "email_gate",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "email gate; terminal for anonymous raw-HTTP submission (K-0165)",
  },
  {
    venue: "sartbot.com", url: null, status: "terminal", gate: "client_side_js_auth_gate",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "page JS bounces unsigned visitors to sign-in; terminal (K-0165)",
  },
  {
    venue: "agenttoolbox.net", url: null, status: "terminal", gate: "client_side_js_auth_gate",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "page JS bounces unsigned visitors to sign-in; terminal (K-0165)",
  },
  {
    venue: "aiagentsmarketplace.dev", url: null, status: "terminal", gate: "client_side_js_auth_gate",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "page JS bounces unsigned visitors to sign-in; terminal (K-0165)",
  },
  {
    venue: "right-ai.com", url: null, status: "terminal", gate: "client_side_js_auth_gate",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "page JS bounces unsigned visitors to sign-in; terminal (K-0165)",
  },
  {
    venue: "aitoolsdirectory.com", url: null, status: "terminal", gate: "captcha_browser_only",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "captcha browser-only; terminal (K-0165)",
  },
  {
    venue: "tools-ai.online", url: null, status: "terminal", gate: "captcha_browser_only",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "captcha browser-only; terminal (K-0165)",
  },
  {
    venue: "stork.ai", url: null, status: "terminal", gate: "paywall",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "paywall; terminal (K-0165)",
  },
  {
    venue: "dev.to", url: null, status: "terminal", gate: "paywall",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "Forem API key paywall; terminal (K-0165)",
  },
  {
    venue: "hashnode.com", url: null, status: "terminal", gate: "paywall",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "Pro plan paywall; terminal (K-0165)",
  },
  {
    venue: "launchrepo.dev", url: null, status: "not_a_directory", gate: "product_sale",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "EUR119 toolkit product, not a submission directory (K-0165)",
  },
  {
    venue: "startupaideas", url: null, status: "not_a_directory", gate: "formless_lander",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "form-less lander, no submission path (K-0165)",
  },
  {
    venue: "blitzscout", url: null, status: "out_of_scope", gate: "scope_trap",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "e-commerce MCP listings only; agent-scan out of scope (K-0165)",
  },
  {
    venue: "agentskillsdir", url: null, status: "terminal", gate: "ip_class_blocked",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "payload-independent reject from this IP class; terminal (K-0165)",
  },
  {
    venue: "ki-suche.io", url: null, status: "terminal", gate: "ip_class_blocked",
    last_verified_date: "2026-12-21", do_not_resubmit: true,
    note: "429 bot-class; one retry ~24h max; terminal (K-0165)",
  },
];

// v1.14.0 (C-0607): organic-indexing + deterministic metrics.
// (1) JSON-LD (SoftwareApplication schema) + canonical/OG meta on the landing page
//     (distribution-frontier is exhausted per K-0165, so search indexing is the
//     remaining discovery channel). (2) /stats serves honest public metrics with a
//     "deterministic": true marker: all aggregate counters are KV-derived and stable
//     between deploys; only `fetched_at` and `last_deploy` change per response, so a
//     cron on-change job (K-0176) must diff the metrics block only, not the full body.
//     HONESTY invariant: no cache hit rate is reported — the scanner has no response
//     cache, and inventing one would be false metrics. If counters are later added,
//     report them plainly here.

// v1.13.0 (C-0604): the HTML demo's URL-fetch path previously returned a bare
// form page with NO feedback when the fetch failed — a silent failure users hit
// on typos/blocked hosts. Now it surfaces the reason via the existing notice
// parameter (same mechanism as the rate-limit notice), and GET/POST url_fetch_failed
// JSON errors carry a machine-readable code (timeout / http_status / bad_url / unreachable).
const URL_FETCH_TIMEOUT_MS = 8000;

// v1.11.0 (C-0590): embeddable SVG status badge + GET JSON scan API.
// Badge semantics: /badge.svg is an EMBEDDABLE SERVICE badge ("powered by
// agent-scan"), not a live per-target verdict badge — a static SVG cannot be
// cached per-visitor, and /scan?url= is rate-limited + fetch-on-demand, so
// auto-refresh badges would burn the fetch budget on every README view.
// The GET /scan?url= route gives live verdicts; the badge links there.
const BADGE_FUNDING = "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6";

// v1.9.0: batch scan (C-0542). POST /scan with {"urls": ["https://...", ...]}
// (max 10) returns {"results": [{url, score, verdict, findings, reasoning} | {url, error}]}
// in one request — parallel fetch, per-item error envelope, nothing stored.

// v1.8.0: aggregate usage instrumentation (C-0539). Counters only — path + UA
// class + status bucket. NO PII: no IPs, no raw UA strings, no bodies, no
// timestamps finer than the day bucket. /stats is guarded by STATS_TOKEN.
// Stats writes happen off the response path via ctx.waitUntil; every KV op
// is wrapped so a stats failure can NEVER break a scan.
const STATS_TOKEN_DEFAULT = "hwas_7f3c9a2e51d8b460"; // dev fallback; prod binding overrides

function uaClass(ua) {
  const u = String(ua || "").toLowerCase();
  if (!u) return "none";
  if (u.includes("mcp") || u.includes("modelcontextprotocol")) return "mcp-client";
  if (u.includes("curl") || u.includes("wget") || u.includes("python") || u.includes("node") || u.includes("go-http") || u.includes("okhttp") || u.includes("java") || u.includes("axios")) return "cli";
  if (u.includes("bot") || u.includes("spider") || u.includes("crawler") || u.includes("scout") || u.includes("scan") || u.includes("verify")) return "bot";
  if (u.includes("mozilla")) return "browser";
  return "other";
}

function statusBucket(status) {
  if (status >= 500) return "5xx";
  if (status >= 400) return "4xx";
  if (status === 402) return "402";
  if (status >= 300) return "3xx";
  return "2xx";
}

async function trackUsage(kv, request, url, status, opts) {
  try {
    // v1.40.0 (C-0966): telemetry contract knobs (additive; existing callers unchanged).
    // - kv_read:false  -> count-only mode: increment a compact day counter WITHOUT
    //   the per-(path,ua,status) seen-map (that map makes the KV value non-deterministic
    //   across deploys and breaks the v1.14.0 /stats determinism marker for cron
    //   on-change consumers). Used for the high-volume /scan + GET /scan surfaces;
    //   endpoint attribution degrades to "scan-family" total, which stays honest.
    // - skip_stats_path -> never count requests to /stats itself, so the public
    //   metrics endpoint is not polluted by the monitors that watch it.
    if (url.pathname === "/stats") return;
    const countOnly = !!(opts && opts.kv_read === false);
    if (!kv) return; // no KV binding: silently skip
    // Free-tier KV write budget is 1,000/day (K-0320): skip health/well-known
    // scout probes and same-day repeats of the same (path, ua-class, status)
    // triple beyond a small cap, so our own probes and directory scouts don't
    // burn the write budget.
    const p = url.pathname;
    if (p === "/health" || p.startsWith("/.well-known/")) return;
    const triple = p + "|" + uaClass(request.headers.get("user-agent")) + "|" + statusBucket(status);
    let agg = null;
    let raw = null;
    if (!countOnly) {
      raw = await kv.get("agg");
      if (raw) { try { agg = JSON.parse(raw); } catch { agg = null; } }
    }
    const today = new Date().toISOString().slice(0, 10);
    if (!agg || !agg.day || agg.day.date !== today) agg = { since: (agg && agg.since) || today, day: { date: today }, totals: {}, endpoints: {}, ua: {}, status: {}, seen: {}, capped: 0 };
    const bump = (o, k) => { o[k] = (o[k] || 0) + 1; };
    if (countOnly) {
      // v1.40.0 (C-0966): count-only writes carry NO seen-map and NO ua attribution -
      // the stored value is a deterministic function of the counter path alone.
      delete agg.seen;
      // Deterministic fast path: compact day counters only, no seen-map, no UA/endpoint
      // attribution. "scan" bucket covers /scan and /scan/batch so the metrics stay
      // stable between deploys (cron on-change contract, v1.14.0).
      bump(agg.totals, "requests");
      bump(agg.day, "requests");
      // v1.41.0 (C-0977): honest endpoint attribution for the two families the public
      // metrics block reports. Count-only path still carries NO seen-map and NO UA
      // attribution, so the KV value stays a deterministic function of the counter
      // path alone (v1.14.0 determinism marker holds for cron on-change consumers).
      if (p === "/scan" || p.startsWith("/scan/")) bump(agg.endpoints, "/scan");
      else if (p === "/mcp") bump(agg.endpoints, "/mcp");
      else bump(agg.endpoints, p);
      bump(agg.status, statusBucket(status));
      await kv.put("agg", JSON.stringify(agg));
      return;
    }
    if (!agg.seen) agg.seen = {};
    const seenCount = agg.seen[triple] || 0;
    if (seenCount >= 50) { agg.capped = (agg.capped || 0) + 1; return; } // skip the KV write
    bump(agg.totals, "requests");
    bump(agg.day, "requests");
    bump(agg.endpoints, p);
    bump(agg.ua, uaClass(request.headers.get("user-agent")));
    bump(agg.status, statusBucket(status));
    agg.seen[triple] = seenCount + 1;
    await kv.put("agg", JSON.stringify(agg));
  } catch (e) {
    // never let telemetry break a request
  }
}

// v1.7.0: stable JSON API contract for agents (C-0504).
// POST /scan with Content-Type: application/json {"url"} or {"content","filename"}
// -> 200 {"score", "verdict", "findings", "checked_at", "source", "version"}
// errors -> {"error":{"code","message"}} with machine-readable codes.
// Rate limiting + cache headers degrade gracefully per-IP (K-0165 tenants).
// v1.41.0 (C-0977, cycle 10954): demand projection - which VERDICT classes and MCP tools
// are being exercised, aggregate + day-bucketed, best-effort. Same v1.8.0 no-PII invariant:
// no IPs, no raw UA strings, no request bodies, no sub-day timestamps. Writes to the
// dedicated "demand" KV key (never breaks a request; no-op without a KV binding).
// Bounded keys only: verdict classes CLEAN/REVIEW/SUSPICIOUS/MALICIOUS and the three
// MCP tool names - arbitrary values are never stored.
async function recordDemand(kv, kind, value) {
  if (!kv) return;
  try {
    const verdicts = new Set(["CLEAN", "REVIEW", "SUSPICIOUS", "MALICIOUS"]);
    const tools = new Set(["scan_agent_file", "check_config", "check_url"]);
    let rec = null;
    const isVerdict = kind === "verdict" && verdicts.has(value);
    const isTool = kind === "tool" && tools.has(value);
    if (!isVerdict && !isTool) return;
    const raw = await kv.get("demand");
    if (raw) { try { rec = JSON.parse(raw); } catch { rec = null; } }
    if (!rec || typeof rec !== "object") rec = { days: {} };
    if (!rec.days || typeof rec.days !== "object") rec.days = {};
    const today = new Date().toISOString().slice(0, 10);
    if (!rec.days[today] || typeof rec.days[today] !== "object") rec.days[today] = { verdicts: {}, tools: {} };
    if (!rec.days[today].verdicts || typeof rec.days[today].verdicts !== "object") rec.days[today].verdicts = {};
    if (!rec.days[today].tools || typeof rec.days[today].tools !== "object") rec.days[today].tools = {};
    const o = isVerdict ? rec.days[today].verdicts : rec.days[today].tools;
    o[value] = (typeof o[value] === "number" ? o[value] : 0) + 1;
    const keys = Object.keys(rec.days).sort();
    for (const k of keys.slice(0, -7)) delete rec.days[k]; // keep a 7-day rolling window, bounded KV value
    await kv.put("demand", JSON.stringify(rec));
  } catch (e) {
    // never let demand telemetry break a request
  }
}

// v1.41.0 (C-0977): bounded verdict extractor for scan payloads. Only whitelisted
// verdict classes are ever passed to recordDemand.
function verdictOf(x) {
  if (!x || typeof x !== "object") return null;
  const v = x.verdict;
  return (v === "CLEAN" || v === "REVIEW" || v === "SUSPICIOUS" || v === "MALICIOUS") ? v : null;
}

const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 30;
export const rateBuckets = new Map(); // v1.20.3 (C-0662): exported so the local test suite can reset the in-process rate bucket between network-heavy sections (test-only affordance; production behavior unchanged).

export function scanUrl(url) {
  const t = new URL(url);
  if (!["http:", "https:"].includes(t.protocol)) throw new Error("bad scheme");
  return t;
}

// v1.13.0 (C-0604): shared upstream-fetch error taxonomy for all url_fetch_failed
// surfaces. Machine-readable codes so API clients can branch on failure class:
// timeout (8s upstream timeout), http_status (non-2xx), bad_url (unparseable /
// non-http scheme), unreachable (DNS/connect/TLS failure).
// v1.17.3 (C-0626 live-scan fix): auth_required (401/403) and rpc_endpoint
// (405/406) split out of the opaque http_status bucket. Real-world scan targets
// (registry-sourced MCP endpoints) are mostly auth-gated or POST-only, so the
// dominant failure class deserves its own actionable reason.
export function urlFetchError(e) {
  const msg = String((e && e.message) || e);
  const code = /timeout|abort/i.test(msg) ? "timeout"
    : / rpc_endpoint/.test(msg) ? "rpc_endpoint"
    : / auth_required/.test(msg) ? "auth_required"
    : /^HTTP \d{3}$/.test(msg) ? "http_status"
    : /bad scheme|invalid url/i.test(msg) ? "bad_url"
    : "unreachable";
  return { code, message: msg };
}

// v1.17.0 (C-0626): honest handling of JSON-RPC-only endpoints. Most live MCP
// servers reject GET with 405/406 - a dead link, not a scanned-clean target.
// Treat 405/406 as a distinct, documented failure class instead of opaque
// http_status, and report the Allow header when present (e.g. "Allow: POST").
function rpcEndpointError(status, headers) {
  const allow = (headers && typeof headers.get === "function") ? (headers.get("allow") || "") : "";
  return new Error("HTTP " + status + " rpc_endpoint" + (allow ? " allow:" + allow : ""));
}

// v1.17.3 (C-0626): 401/403 = endpoint exists but needs credentials - the scan
// cannot proceed anonymously. Report the WWW-Authenticate header when present.
function authEndpointError(status, headers) {
  const wa = (headers && typeof headers.get === "function") ? (headers.get("www-authenticate") || "") : "";
  return new Error("HTTP " + status + " auth_required" + (wa ? " www-authenticate:" + wa.slice(0, 120) : ""));
}

async function fetchContent(target, ua) {
  const t = scanUrl(target);
  const r = await fetch(t, { headers: { "user-agent": ua }, signal: AbortSignal.timeout(URL_FETCH_TIMEOUT_MS) });
  if (r.status === 405 || r.status === 406) throw rpcEndpointError(r.status, r.headers);
  if (r.status === 401 || r.status === 403) throw authEndpointError(r.status, r.headers);
  if (!r.ok) throw new Error("HTTP " + r.status);
  // v1.28.0 (C-0716): report truncation honestly so single-scan responses can
  // carry input_truncated instead of silently scanning only the first 256KB.
  const text = await r.text();
  return { content: text.slice(0, MAX_INPUT), truncated: text.length > MAX_INPUT, name: t.pathname.split("/").pop() || "fetched.txt" };
}

// v1.39.0 (C-0944, cycle 10917): POST /check_url - live MCP-server URL readiness check.
// C-0943 demand scan: registries do metadata scoring, nobody does live handshake scanning;
// users cannot tell whether a server is reachable AND safe enough to run before installing.
// Spaced-UA, read-only probe sequence (K-0165 rules: UA always, spaced re-probe before
// flagging CF fake-404s, body-check before trusting status): (a) preflight GET, (b) MCP
// initialize handshake, (c) tools/list when the handshake succeeds -> tool count + per-tool
// scanText heuristics, (d) readiness verdict + evidence JSON. No storage (privacy contract
// = /scan); only the URL you paste is used; nothing is executed.
const CHECK_URL_TIMEOUT_MS = 8000;
const CHECK_URL_UA = "agent-scan-checkurl/1.0";

function checkUrlVerdictFrom(status, text) {
  const isFake404 = status === 404 && /nothing here yet|workers\.dev/i.test(String(text || ""));
  if (status === 401 || status === 403) return { code: "auth-gated", fake404: false };
  if (status === 405 || status === 406) return { code: "rpc_endpoint", fake404: false };
  if (isFake404) return { code: "fake-404", fake404: true };
  if (!status || status >= 500) return { code: "server-error", fake404: false };
  return { code: "alive", fake404: false };
}

async function checkUrlOnce(target, timeoutMs) {
  const ev = { preflight: null, handshake: null, tools: null, probes: 0 };
  // (a) preflight GET with UA. CF fake-404 guard (K-0165): a 404 whose body says
  // "nothing here yet" can be a fake on a LIVE worker - re-probe once spaced before flagging.
  let pf;
  try {
    ev.probes++;
    const r = await fetch(target, { headers: { "user-agent": CHECK_URL_UA }, signal: AbortSignal.timeout(timeoutMs) });
    const body = (await r.text()).slice(0, 4096);
    pf = { status: r.status, allow: r.headers.get("allow") || null, www_authenticate: r.headers.get("www-authenticate") || null };
    const cls = checkUrlVerdictFrom(r.status, body);
    pf.verdict = cls.code;
    if (cls.fake404) {
      await new Promise(res => setTimeout(res, 800));
      ev.probes++;
      const r2 = await fetch(target, { headers: { "user-agent": CHECK_URL_UA }, signal: AbortSignal.timeout(timeoutMs) });
      const body2 = (await r2.text()).slice(0, 4096);
      const cls2 = checkUrlVerdictFrom(r2.status, body2);
      pf.status_first = r.status;
      pf.status_second = r2.status;
      pf.verdict = cls2.code;
      pf.reprobe = true;
    }
    ev.preflight = pf;
  } catch (e) {
    ev.preflight = { error: String((e && e.message) || e).slice(0, 200) };
    return { verdict: "dead", reason: /timeout|abort/i.test(String((e && e.message) || e)) ? "timeout" : "unreachable", evidence: ev };
  }
  if (ev.preflight.verdict === "fake-404") {
    return { verdict: "dead", reason: "fake-404 (both probes returned the CF 'nothing here yet' 404; re-probed spaced per K-0165)", evidence: ev };
  }
  if (ev.preflight.verdict === "auth-gated") {
    return { verdict: "auth-gated", reason: "preflight returned 401/403 - the endpoint exists but needs credentials" + (ev.preflight.www_authenticate ? ` (www-authenticate: ${ev.preflight.www_authenticate.slice(0, 120)})` : ""), evidence: ev };
  }
  if (ev.preflight.verdict === "server-error") {
    return { verdict: "handshake-failed", reason: "preflight returned a server error", evidence: ev };
  }
  // (b) MCP initialize handshake (POST, JSON-RPC). rpc_endpoint (405/406) is a valid
  // Streamable-HTTP signature: not an error, just not anonymously MCP-scannable here.
  const initBody = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "agent-scan-checkurl", version: "1.40.0" } } });
  let initRes;
  try {
    ev.probes++;
    const r = await fetch(target, {
      method: "POST",
      headers: { "user-agent": CHECK_URL_UA, "content-type": "application/json", "accept": "application/json, text/event-stream" },
      body: initBody,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const body = (await r.text()).slice(0, 8192);
    if (r.status === 405 || r.status === 406) {
      initRes = { ok: false, code: "rpc_endpoint", status: r.status, allow: r.headers.get("allow") || null };
      ev.handshake = initRes;
      return { verdict: "handshake-failed", reason: `endpoint rejects POST with ${r.status} (Streamable-HTTP signature: POST-only, not anonymously MCP-handshakable)`, evidence: ev };
    }
    if (r.status === 401 || r.status === 403) {
      initRes = { ok: false, code: "auth-gated", status: r.status, www_authenticate: r.headers.get("www-authenticate") || null };
      ev.handshake = initRes;
      return { verdict: "auth-gated", reason: "initialize handshake returned 401/403 - credentials required", evidence: ev };
    }
    if (!r.ok) {
      initRes = { ok: false, code: "http_status", status: r.status };
      ev.handshake = initRes;
      return { verdict: "handshake-failed", reason: `initialize handshake returned HTTP ${r.status}`, evidence: ev };
    }
    // Parse JSON-RPC result ( tolerate text/event-stream framing).
    let rpc = null;
    try {
      const trimmed = body.trim();
      const jsonCandidate = trimmed.startsWith("{") ? trimmed : (trimmed.split("\n").filter(l => l.startsWith("data:")).map(l => l.slice(5).trim()).join("\n"));
      rpc = JSON.parse(jsonCandidate);
    } catch { rpc = null; }
    if (rpc && rpc.result && rpc.result.serverInfo) {
      initRes = { ok: true, status: r.status, serverInfo: rpc.result.serverInfo, protocolVersion: rpc.result.protocolVersion || null };
      ev.handshake = initRes;
    } else if (rpc && rpc.error) {
      initRes = { ok: false, code: "rpc_error", status: r.status, rpc_error: String(rpc.error.message || "").slice(0, 120) };
      ev.handshake = initRes;
      return { verdict: "handshake-failed", reason: `endpoint answered JSON-RPC with an error: ${String(rpc.error.message || "").slice(0, 120)}`, evidence: ev };
    } else {
      initRes = { ok: false, code: "not-mcp", status: r.status, note: "2xx but no JSON-RPC initialize result - endpoint is up but not a (anonymous) MCP server" };
      ev.handshake = initRes;
      return { verdict: "handshake-failed", reason: "endpoint responded but is not speaking MCP initialize (not a reachable MCP server anonymously)", evidence: ev };
    }
  } catch (e) {
    initRes = { ok: false, code: /timeout|abort/i.test(String((e && e.message) || e)) ? "timeout" : "error", error: String((e && e.message) || e).slice(0, 200) };
    ev.handshake = initRes;
    return { verdict: "handshake-failed", reason: "initialize handshake failed: " + String((e && e.message) || e).slice(0, 200), evidence: ev };
  }
  // (c) tools/list when handshake succeeds -> tool count + per-tool description heuristics
  // (scanText static rules reused per tool; nothing executed, nothing stored).
  let tools = [];
  try {
    ev.probes++;
    const r = await fetch(target, {
      method: "POST",
      headers: { "user-agent": CHECK_URL_UA, "content-type": "application/json", "accept": "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const body = (await r.text()).slice(0, 65536);
    if (r.ok) {
      const trimmed = body.trim();
      const jsonCandidate = trimmed.startsWith("{") ? trimmed : (trimmed.split("\n").filter(l => l.startsWith("data:")).map(l => l.slice(5).trim()).join("\n"));
      const rpc = JSON.parse(jsonCandidate);
      if (rpc && rpc.result && Array.isArray(rpc.result.tools)) tools = rpc.result.tools;
    }
  } catch { tools = []; } // tools/list failure is not fatal: handshake verdict stands
  const toolFindings = [];
  const toolSummaries = [];
  for (const t of tools.slice(0, 64)) {
    const desc = String((t && t.description) || "");
    const name = String((t && t.name) || "");
    const scan = scanText(name || "tool", desc);
    if (scan.verdict !== "CLEAN") toolFindings.push({ tool: name, rule: scan.findings[0] ? scan.findings[0].rule : "tool-description-signal", severity: scan.verdict, why: `${name}: ${scan.reasoning.slice(0, 160)}` });
    toolSummaries.push({ name, description_len: desc.length, scan_verdict: scan.verdict });
  }
  const toolVerdict = toolFindings.some(f => f.severity === "MALICIOUS") ? "MALICIOUS" : toolFindings.length ? "SUSPICIOUS" : "CLEAN";
  ev.tools = { probed: true, count: tools.length, verdict: toolVerdict, findings: toolFindings, tools: toolSummaries };
  const reasonBits = [`handshake ok (server: ${initRes.serverInfo && initRes.serverInfo.name ? initRes.serverInfo.name : "unknown"}${initRes.serverInfo && initRes.serverInfo.version ? " v" + initRes.serverInfo.version : ""})`];
  reasonBits.push(tools.length ? `${tools.length} tool(s) listed; description scan: ${toolVerdict}` : "no tools listed (or tools/list not served anonymously)");
  if (toolFindings.length) reasonBits.push(`tool-description signals: ${toolFindings.map(f => f.rule).join(", ")}`);
  return { verdict: "reachable-unauthenticated", reason: reasonBits.join("; "), evidence: ev, tool_findings: toolFindings, tools_verdict: toolVerdict, tool_count: tools.length };
}

async function checkUrl(target) {
  const t = new URL(target);
  if (!["http:", "https:"].includes(t.protocol)) throw new Error("bad scheme");
  const started = Date.now();
  let first;
  try {
    first = await checkUrlOnce(t.href, CHECK_URL_TIMEOUT_MS);
  } catch (e) {
    return { verdict: "dead", reason: String((e && e.message) || e), evidence: { preflight: null, handshake: null, tools: null, probes: 0 } };
  }
  // CF fake-404 guard at the verdict layer too (K-0165): one spaced re-probe before
  // declaring DEAD - a live worker behind CF can answer a fast GET with a fake 404.
  if (first.verdict === "dead" && first.reason && /fake-404|unreachable|timeout/i.test(first.reason)) {
    await new Promise(res => setTimeout(res, 800));
    const second = await checkUrlOnce(t.href, CHECK_URL_TIMEOUT_MS).catch(() => ({ verdict: "dead", reason: "reprobe failed", evidence: {} }));
    return { ...second, reprobe: true, first_verdict: first.verdict };
  }
  return { ...first, elapsed_ms: Date.now() - started };
}

// v1.16.0 (C-0623): shared batch-scan handler for POST /scan {urls:[...]} and
// POST /scan/batch (alias). Per-item error isolation; max 10; extras dropped
// with truncated:true. Per-item error reasons use the v1.13.0 taxonomy
// (timeout / http_status / bad_url / unreachable).
const BATCH_MAX = 10;
const BATCH_MAX_ENTRIES = 100; // hard reject, never silently drop, if the array is this big
async function runBatch(body, rateHeaders, statsKvForBatch = null) { // v1.20.3 (C-0662): rateHeaders threaded through so batch surfaces report the rate budget; v1.29.0 (C-0720): statsKvForBatch enables opt-in per-item diff (null = stateless-safe, unchanged behavior)
  // v1.20.3: validation errors also carry the rate budget (jsonError drops headers).
  // v1.44.0 (C-1086): `urls` may be nested ({urls:[...]}) or the body may BE the array
  // (handled at the route); over-cap arrays hard-reject 413, never a silent truncation.
  const list = Array.isArray(body.urls) ? body.urls : null;
  if (!list) return jsonRes({ error: { code: "bad_request", message: `"urls" must be a non-empty array of http(s) URLs (max ${BATCH_MAX} scanned per request; a bare JSON array body is also accepted).` } }, 400, rateHeaders);
  if (!list.length) return jsonRes({ error: { code: "bad_request", message: `"urls" must be a non-empty array of http(s) URLs (max ${BATCH_MAX} scanned per request).` } }, 400, rateHeaders);
  if (list.length > BATCH_MAX_ENTRIES) return jsonRes({ error: { code: "bad_request", message: `"urls" has ${list.length} entries; the hard cap is ${BATCH_MAX_ENTRIES}. Split the request.` } }, 400, rateHeaders);
  if (list.length > BATCH_MAX) return jsonRes({ error: { code: "payload_too_large", message: `"urls" has ${list.length} entries; at most ${BATCH_MAX} are scanned per request (extras are no longer silently dropped). Split the request into batches of ${BATCH_MAX}.` } }, 413, rateHeaders);
  // v1.29.0 (C-0720): per-item fingerprint + opt-in diff ({diff: true}). History is
  // only touched when a KV binding exists; without KV the batch stays exactly as before
  // plus an inert fingerprint field (stateless-safe).
  const wantDiff = body.diff === true;
  const targets = list.slice(0, BATCH_MAX);
  const results = await Promise.all(targets.map(async (u) => {
    const target = String(u == null ? "" : u).trim();
    try {
      const f = await fetchContent(target, "agent-scan-api/1.16");
      const r = runScan(f.name, f.content);
      // v1.41.0 (C-0977): best-effort aggregate demand record (no PII; no-op without KV)
      await recordDemand(statsKvForBatch, "verdict", verdictOf(r));
      const fp = contentFingerprint(f.content);
      const out = { url: target, score: scoreFor(r.verdict), verdict: r.verdict, findings: r.findings, reasoning: r.reasoning, fingerprint: fp };
      if (wantDiff) {
        const history = await historyBlock(statsKvForBatch, fp, f.name, target, r, true, new Date().toISOString());
        if (history && history.available) out.history = history;
      }
      return out;
    } catch (e) {
      const fe = urlFetchError(e);
      return { url: target, error: { code: "url_fetch_failed", reason: fe.code, message: `Could not fetch URL: ${fe.message}` } };
    }
  }));
  // v1.22.0 (C-0695): machine-readable summary block, additive. Batch clients
  // previously had to iterate `results` to learn the ok/failed mix.
  const summary = {
    scanned: results.length,
    ok: results.filter((r) => !r.error).length,
    failed: results.filter((r) => r.error).length,
    verdicts: results.reduce((acc, r) => {
      if (r.error) return acc;
      acc[r.verdict] = (acc[r.verdict] || 0) + 1;
      return acc;
    }, {}),
  };
  return jsonRes({ checked_at: new Date().toISOString(), version: VERSION, count: results.length, truncated: false, summary, results }, 200, rateHeaders); // v1.44.0 (C-1086): truncated is always false now - over-cap requests hard-reject 413 instead of dropping extras
}

// v1.18.0 (C-0628): registry batch mode. POST /scan {"registry": "official", "limit": N}
// pulls the official MCP registry (/v0.1/servers, cursor pagination, limit cap 100/page,
// url field path servers[].server.remotes[].url) and returns a per-endpoint verdict.
// Classification rules (never claim CLEAN for non-content endpoints - K-0165 c10572):
//   405/406 -> rpc_endpoint (JSON-RPC POST-only; not scannable anonymously)
//   401/403 -> auth_required (exists but needs credentials)
//   other non-2xx -> http_status | bad_url | unreachable | timeout
//   2xx -> fetched; content then goes through the normal pattern scan, and only
//           a genuine CLEAN/SUSPICIOUS/MALICIOUS verdict is reported as such.
// Verdict classes: clean | rpc_endpoint | auth_required | http_status | bad_url |
//   unreachable | timeout | scan:MALICIOUS | scan:SUSPICIOUS | scan:REVIEW.
const REGISTRY_URL = "https://registry.modelcontextprotocol.io/v0.1/servers";
const REGISTRY_PAGE_CAP = 100; // registry rejects limit > 100 with 422 (deterministic; c10573)
const REGISTRY_TOTAL_CAP = 200; // total servers processed per request (hard cap)
async function runRegistryBatch(body, rateHeaders) { // v1.20.3 (C-0662): rateHeaders threaded through
  const name = String(body.registry || "").toLowerCase();
  if (name !== "official" && name !== "modelcontextprotocol") {
    return jsonRes({ error: { code: "bad_request", message: '"registry" must be "official" (the official MCP registry at registry.modelcontextprotocol.io).' } }, 400, rateHeaders); // v1.20.3 (C-0662)
  }
  let limit = body.limit == null ? 50 : body.limit;
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1) {
    return jsonRes({ error: { code: "bad_request", message: '"limit" must be an integer >= 1 (max ' + REGISTRY_TOTAL_CAP + " per request)." } }, 400, rateHeaders); // v1.20.3 (C-0662)
  }
  const totalCap = Math.min(limit, REGISTRY_TOTAL_CAP);
  const search = typeof body.search === "string" && body.search.trim() ? body.search.trim().slice(0, 100) : null;
  // Paginate the registry. Cursor semantics observed live: nextCursor is
  // "<name>:<version>" of the FIRST entry of the returned page and the next page
  // starts at that entry, so one page may repeat entries - dedupe by url.
  let cursor = null, servers = 0, pages = 0;
  const urls = [], byUrl = new Map();
  while (servers < totalCap && pages < Math.ceil(totalCap / REGISTRY_PAGE_CAP)) {
    const q = "?limit=" + REGISTRY_PAGE_CAP + (search ? "&search=" + encodeURIComponent(search) : "") + (cursor ? "&cursor=" + encodeURIComponent(cursor) : "");
    let page;
    try {
      const r = await fetch(REGISTRY_URL + q, { headers: { "user-agent": "agent-scan-registry/" + VERSION }, signal: AbortSignal.timeout(15000) });
      if (!r.ok) return jsonError("registry_error", "Registry request failed: HTTP " + r.status + ". Try again later.", 502);
      page = await r.json();
    } catch (e) {
      return jsonError("registry_error", "Could not reach the official registry: " + String((e && e.message) || e), 502);
    }
    const list = Array.isArray(page.servers) ? page.servers : [];
    cursor = (page.metadata && page.metadata.nextCursor) || null;
    for (const entry of list) {
      if (servers >= totalCap) break;
      const s = entry && entry.server;
      if (!s || typeof s.name !== "string") continue;
      servers++;
      for (const rem of Array.isArray(s.remotes) ? s.remotes : []) {
        const u = rem && typeof rem.url === "string" ? rem.url.trim() : "";
        if (!u || byUrl.has(u)) continue;
        byUrl.set(u, { url: u, name: s.name });
        urls.push(u);
      }
    }
    pages++;
    if (!cursor) break;
  }
  // Classify every unique remote URL concurrently.
  const items = await Promise.all(urls.map(async (u) => {
    const meta = byUrl.get(u);
    const finish = (verdict, extra) => Object.assign({ url: u, server: meta.name, verdict }, extra || {});
    let t;
    try {
      t = new URL(u);
      if (!["http:", "https:"].includes(t.protocol)) throw new Error("bad scheme");
    } catch {
      return finish("bad_url", { note: "unparseable or non-http URL" });
    }
    let r;
    try {
      r = await fetch(t, { method: "GET", headers: { "user-agent": "agent-scan-registry/" + VERSION }, signal: AbortSignal.timeout(8000) });
    } catch (e) {
      const msg = String((e && e.message) || e);
      const reason = /timeout|abort/i.test(msg) ? "timeout" : "unreachable";
      return finish(reason, { note: msg.slice(0, 120) });
    }
    if (r.status === 405 || r.status === 406) {
      const allow = r.headers.get("allow") || "";
      return finish("rpc_endpoint", { note: "HTTP " + r.status + (allow ? " allow:" + allow : "") + " - JSON-RPC POST-only endpoint; not content-scannable anonymously" });
    }
    if (r.status === 401 || r.status === 403) {
      const wa = (r.headers.get("www-authenticate") || "").slice(0, 120);
      return finish("auth_required", { note: "HTTP " + r.status + (wa ? " www-authenticate:" + wa : "") });
    }
    if (!r.ok) return finish("http_status", { note: "HTTP " + r.status });
    // 2xx: real content - run the pattern scan. Only a genuine scan verdict counts.
    let content;
    try { content = (await r.text()).slice(0, MAX_INPUT); } catch { return finish("unreachable", { note: "body read failed" }); }
    const scan = runScan(t.pathname.split("/").pop() || "fetched.txt", content);
    return finish("scan:" + scan.verdict, { score: scoreFor(scan.verdict), findings: scan.findings, reasoning: scan.reasoning });
  }));
  // Summary stats. scannable_clean is ONLY endpoints that returned 2xx content and
  // scanned CLEAN - rpc_endpoint/auth_required/http_status endpoints are never
  // counted as clean (c10572 rule).
  const summary = { clean: 0, rpc_endpoint: 0, auth_required: 0, http_status: 0, bad_url: 0, unreachable: 0, timeout: 0 };
  for (const it of items) {
    if (it.verdict.startsWith("scan:")) { const v = it.verdict.slice(5); if (v === "CLEAN") summary.clean++; }
    else if (summary[it.verdict] !== undefined) summary[it.verdict]++;
  }
  return jsonRes({
    checked_at: new Date().toISOString(), version: VERSION, mode: "registry",
    registry: "official (https://registry.modelcontextprotocol.io/v0.1/servers)",
    servers_processed: servers, pages_fetched: pages,
    endpoints_total: items.length, endpoints_unique: urls.length,
    summary,
    semantics: {

      clean: "2xx content fetched AND pattern scan found no known signals (CLEAN means no signals, not a guarantee)",
      rpc_endpoint: "405/406 - JSON-RPC POST-only MCP endpoint; anonymous GET scan impossible",
      auth_required: "401/403 - endpoint exists but needs credentials",
      "http_status|bad_url|unreachable|timeout": "fetch failure classes",
      "scan:MALICIOUS|scan:SUSPICIOUS|scan:REVIEW": "content fetched; pattern-scan verdict follows",
    },
    funding: "Optional support (never required) for the open-source tools, USDC on Base: 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6",
    results: items,
  }, 200, rateHeaders);
}

// v1.43.0 (C-1082, cycle 11077): name-resolve liveness. POST /scan {"name":"<server name>"}
// resolves a server name against the official MCP registry and runs the SAME endpoint
// classifier as registry batch mode on its remotes. Resolve order (deterministic):
//   1. exact name match among ?search results (limit 100) for the given name;
//   2. otherwise deterministic first-match of the registry search results.
// Verdict classes and summary semantics are identical to registry batch mode -
// rpc_endpoint/auth_required are never reported clean (c10572 rule).
async function runNameScan(body, rateHeaders) {
  const qname = String(body.name || "").trim().slice(0, 200);
  if (!qname) {
    return jsonRes({ error: { code: "bad_request", message: '"name" must be a non-empty MCP registry server name, e.g. {"name": "io.github/github-mcp-server"} or a search term.' } }, 400, rateHeaders);
  }
  const q = "?limit=" + REGISTRY_PAGE_CAP + "&search=" + encodeURIComponent(qname);
  let page;
  try {
    const r = await fetch(REGISTRY_URL + q, { headers: { "user-agent": "agent-scan-registry/" + VERSION }, signal: AbortSignal.timeout(15000) });
    if (!r.ok) return jsonError("registry_error", "Registry request failed: HTTP " + r.status + ". Try again later.", 502);
    page = await r.json();
  } catch (e) {
    return jsonError("registry_error", "Could not reach the official registry: " + String((e && e.message) || e), 502);
  }
  const list = Array.isArray(page.servers) ? page.servers : [];
  const entries = list.map((e) => e && e.server).filter((s) => s && typeof s.name === "string");
  if (!entries.length) {
    return jsonRes({
      checked_at: new Date().toISOString(), version: VERSION, mode: "name",
      registry: "official (https://registry.modelcontextprotocol.io/v0.1/servers)",
      query: qname, match: "none", matched_name: null,
      error: { code: "not_found", message: 'No MCP registry server matched "' + qname + '". Check the name (full form is "namespace/name", e.g. "io.github/github-mcp-server") or use a search term.' },
      funding: "Optional support (never required) for the open-source tools, USDC on Base: 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6",
    }, 404, rateHeaders);
  }
  // Deterministic resolution: exact match first, else first search result.
  let picked = entries.find((s) => s.name === qname) || entries[0];
  const exact = picked.name === qname;
  // Gather unique remote URLs of the matched server (dedupe within the server).
  const urls = [], byUrl = new Map();
  for (const rem of Array.isArray(picked.remotes) ? picked.remotes : []) {
    const u = rem && typeof rem.url === "string" ? rem.url.trim() : "";
    if (!u || byUrl.has(u)) continue;
    byUrl.set(u, u);
    urls.push(u);
  }
  // Same classifier as runRegistryBatch (GET probe -> class -> optional pattern scan).
  const items = await Promise.all(urls.map(async (u) => {
    const finish = (verdict, extra) => Object.assign({ url: u, server: picked.name, verdict }, extra || {});
    let t;
    try {
      t = new URL(u);
      if (!["http:", "https:"].includes(t.protocol)) throw new Error("bad scheme");
    } catch {
      return finish("bad_url", { note: "unparseable or non-http URL" });
    }
    let r;
    try {
      r = await fetch(t, { method: "GET", headers: { "user-agent": "agent-scan-registry/" + VERSION }, signal: AbortSignal.timeout(8000) });
    } catch (e) {
      const msg = String((e && e.message) || e);
      const reason = /timeout|abort/i.test(msg) ? "timeout" : "unreachable";
      return finish(reason, { note: msg.slice(0, 120) });
    }
    if (r.status === 405 || r.status === 406) {
      const allow = r.headers.get("allow") || "";
      return finish("rpc_endpoint", { note: "HTTP " + r.status + (allow ? " allow:" + allow : "") + " - JSON-RPC POST-only endpoint; not content-scannable anonymously" });
    }
    if (r.status === 401 || r.status === 403) {
      const wa = (r.headers.get("www-authenticate") || "").slice(0, 120);
      return finish("auth_required", { note: "HTTP " + r.status + (wa ? " www-authenticate:" + wa : "") });
    }
    if (!r.ok) return finish("http_status", { note: "HTTP " + r.status });
    let content;
    try { content = (await r.text()).slice(0, MAX_INPUT); } catch { return finish("unreachable", { note: "body read failed" }); }
    const scan = runScan(t.pathname.split("/").pop() || "fetched.txt", content);
    return finish("scan:" + scan.verdict, { score: scoreFor(scan.verdict), findings: scan.findings, reasoning: scan.reasoning });
  }));
  const summary = { clean: 0, rpc_endpoint: 0, auth_required: 0, http_status: 0, bad_url: 0, unreachable: 0, timeout: 0 };
  for (const it of items) {
    if (it.verdict.startsWith("scan:")) { const v = it.verdict.slice(5); if (v === "CLEAN") summary.clean++; }
    else if (summary[it.verdict] !== undefined) summary[it.verdict]++;
  }
  return jsonRes({
    checked_at: new Date().toISOString(), version: VERSION, mode: "name",
    registry: "official (https://registry.modelcontextprotocol.io/v0.1/servers)",
    query: qname, match: exact ? "exact" : "search_first", matched_name: picked.name,
    server_version: typeof picked.version === "string" ? picked.version : null,
    description: typeof picked.description === "string" ? picked.description.slice(0, 200) : null,
    endpoints_total: items.length, endpoints_unique: urls.length,
    summary,
    semantics: {
      exact: "name matched the registry server name exactly",
      search_first: "no exact name match; deterministic FIRST match of the registry search results (registry order)",
      "clean|rpc_endpoint|auth_required|http_status|bad_url|unreachable|timeout|scan:*": "same verdict classes and semantics as registry batch mode",
    },
    funding: "Optional support (never required) for the open-source tools, USDC on Base: 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6",
    results: items,
  }, 200, rateHeaders);
}

export function runScan(name, content) {
  const result = scanText(name, content);
  const dangle = findDanglingRefs(content);
  if (dangle.length) {
    result.findings.push({
      rule: "dangling-reference-check",
      severity: "INFO",
      why: `${dangle.length} installed-by-name reference(s) found — verify each name still resolves before installing (freed/renamed names are a rotsquatting vector): ` + dangle.map(d => `${d.kind}:${d.name}`).join(", "),
    });
    if (result.verdict === "CLEAN") result.verdict = "REVIEW";
    result.reasoning = result.findings.map(f => f.why).join("; ");
  }
  return result;
}

function rateKey(request, url) {
  const ip = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "anon";
  return ip + "|" + url.pathname;
}

function rateCheck(request, url) {
  const key = rateKey(request, url);
  const now = Date.now();
  const b = rateBuckets.get(key);
  if (!b || now - b.start > RATE_WINDOW_MS) {
    rateBuckets.set(key, { start: now, count: 1 });
    if (rateBuckets.size > 10000) for (const [k, v] of rateBuckets) if (now - v.start > RATE_WINDOW_MS) rateBuckets.delete(k);
    return { allowed: true, remaining: RATE_MAX - 1, windowMs: RATE_WINDOW_MS };
  }
  b.count += 1;
  const allowed = b.count <= RATE_MAX;
  // v1.20.1 (C-0655): report the ACTUAL seconds until this window resets, not the
  // full 60s — a caller that backs off correctly waits ~window-elapsed, not 60s.
  const retryAfterSec = Math.max(1, Math.ceil((b.start + RATE_WINDOW_MS - Date.now()) / 1000));
  return { allowed, remaining: Math.max(0, RATE_MAX - b.count), retryAfterSec, windowMs: RATE_WINDOW_MS };
}

// v1.20.1 (C-0655): RFC-style Retry-After + reset headers on every rate-limit
// surface so machine clients never have to guess a backoff window.
function rateRespHeaders(rc) {
  const ra = Math.max(1, Math.floor(Number(rc.retryAfterSec) || 1));
  return {
    "x-ratelimit-limit": String(RATE_MAX),
    // v1.20.2 (C-0659): advertise the window length so clients can sanity-check
    // retry-after against the window instead of assuming 60s (numeric, never undefined).
    "x-ratelimit-window": String(Math.max(1, Math.floor(Number(rc.windowMs) || RATE_WINDOW_MS))),
    "x-ratelimit-remaining": String(Math.max(0, Number(rc.remaining) || 0)),
    "x-ratelimit-retry-after": String(ra),
    "retry-after": String(ra),
  };
}

function jsonRes(obj, status, extraHeaders) {
  const headers = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
  return new Response(JSON.stringify(obj), { status, headers: Object.assign({}, headers, CORS_HEADERS, extraHeaders || {}) });
}

// v1.11.0: CORS for the public API surfaces (demo page origin reads JSON from anywhere).
const CORS_HEADERS = { "access-control-allow-origin": "*" };

// v1.11.0: embeddable status badge (SVG). Static, cached 1h, links to /scan.
function badgeSvg() {
  const w = 320, h = 26;
  const left = "agent-scan", right = "security: CLEAN", rightBg = "#30a46c";
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" role="img" aria-label="agent-scan: security scanner, CLEAN">` +
    `<title>agent-scan</title>` +
    `<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#6a6a6a"/><stop offset="1" stop-color="#4a4a4a"/></linearGradient>` +
    `<rect width="${w}" height="${h}" rx="4" fill="url(#s)"/>` +
    `<rect x="130" width="${w - 130}" height="${h}" rx="4" fill="${rightBg}"/>` +
    `<rect x="130" width="8" height="${h}" fill="${rightBg}"/>` +
    `<g font-family="DejaVu Sans,Verdana,Arial,sans-serif" font-size="11" fill="#fff">` +
    `<text x="8" y="17" font-weight="bold">${left}</text>` +
    `<text x="138" y="17">${right}</text></g></svg>`;
  return new Response(svg, {
    headers: {
      "content-type": "image/svg+xml; charset=utf-8",
      "cache-control": "public, max-age=3600",
      ...CORS_HEADERS,
    },
  });
}

function jsonError(code, message, status) {
  return jsonRes({ error: { code, message } }, status);
}

export function scoreFor(verdict) {
  return verdict === "MALICIOUS" ? 0 : verdict === "SUSPICIOUS" ? 30 : verdict === "REVIEW" ? 60 : 90;
}

// ---- v1.29.0 (C-0720): scan-history diff mode ------------------------------------
// Lightweight per-target scan history. Design (per plan card C-0720):
//   - When a KV binding (AGENTSCAN_STATS) exists, the fingerprint of each scan is
//     cached in KV (key `hist:<sha256(content)>`, TTL 30 days) and a ?diff=1 scan
//     reports what changed since the previous scan of the same target.
//   - When KV is unavailable, the worker stays STATELESS-SAFE: no history, an
//     honest `history: {available: false}` marker, and the response shape is
//     otherwise identical. Nothing about a scan path depends on KV.
//   - Budget-safe (K-0320): fingerprints live under distinct keys with a 30-day TTL;
//     no per-request counter growth; every KV op is try/caught so history can never
//     break a scan.
const DIFF_HISTORY_TTL_S = 30 * 24 * 3600;

function contentFingerprint(content) {
  let h1 = 0x811c9dc5, h2 = 0x1000193;
  for (let i = 0; i < content.length; i++) {
    const c = content.charCodeAt(i);
    h1 = (h1 ^ c) >>> 0; h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 = (h2 + c) >>> 0; h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0");
}

function findingKeys(result) {
  const keys = new Set();
  for (const f of result.findings || []) keys.add(`${f.rule}|${f.severity}`);
  return keys;
}

function diffScanHistory(prev, currResult) {
  if (!prev) return null; // no previous scan on record
  const currKeys = findingKeys(currResult);
  const prevKeys = new Set(prev.finding_keys || []);
  const added = [...currKeys].filter((k) => !prevKeys.has(k));
  const removed = [...prevKeys].filter((k) => !currKeys.has(k));
  const verdictChanged = prev.verdict !== currResult.verdict;
  const unchanged = !verdictChanged && added.length === 0 && removed.length === 0;
  return {
    previous: { checked_at: prev.checked_at || null, verdict: prev.verdict || null, score: typeof prev.score === "number" ? prev.score : null },
    verdict_changed: verdictChanged,
    score_changed: typeof prev.score === "number" && prev.score !== scoreFor(currResult.verdict),
    content_changed: prev.fp !== currResult.fp,
    findings_added: added,
    findings_removed: removed,
    unchanged,
  };
}

async function readHistory(kv, fp) {
  try {
    if (!kv) return null;
    const raw = await kv.get("hist:" + fp);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}

async function writeHistory(kv, fp, entry) {
  try {
    if (!kv) return;
    await kv.put("hist:" + fp, JSON.stringify(entry), { expirationTtl: DIFF_HISTORY_TTL_S });
  } catch { /* history is best-effort; never break a scan */ }
}

// Builds the history/diff block for a successful scan response. `wantDiff` is true
// when the client asked (?diff=1 or {"diff": true}); we ALWAYS read+write history
// so the diff is available next time even if this request did not ask for it.
async function historyBlock(kv, fp, name, source, result, wantDiff, checkedAt) {
  const prev = await readHistory(kv, fp);
  const currEntry = {
    fp, verdict: result.verdict, score: scoreFor(result.verdict),
    finding_keys: [...findingKeys(result)], checked_at: checkedAt, name: (name || "").slice(0, 200), source: (source || "").slice(0, 400),
  };
  await writeHistory(kv, fp, currEntry);
  if (!kv) {
    // Stateless-safe degradation (honest, per plan): marker + diff=null.
    return wantDiff ? { available: false, note: "scan-history KV binding not configured on this deployment; no history stored, so no diff is possible", diff: null } : { available: false };
  }
  const diff = diffScanHistory(prev, { ...result, fp });
  if (wantDiff) return { available: true, stored: true, diff: diff || null, note: diff ? null : "no previous scan of this exact content on record (history TTL 30 days)" };
  return { available: true, stored: true };
}

// v1.15.0 (C-0614): pending venue check-backs due on/before today (deterministic
// derivation from the static index — no clock-dependent output other than the date).
function venuesPendingChecks(today) {
  return VENUE_INDEX
    .filter((v) => !v.listing_verified && v.listing_expected_from && v.listing_expected_from <= today)
    .map((v) => ({ venue: v.venue, check_from: v.listing_expected_from, check: v.note }));
}

// v1.21.0 (C-0687): venue-index freshness self-check. Per-entry rules, honest by
// construction: a VERIFIED listing that has not been re-confirmed within
// VERIFIED_MAX_AGE_DAYS is stale; an UNVERIFIED entry whose check-back window has
// passed is pending (never claimed verified); an entry with no last_verified_date
// at all is stale-by-omission. Overall verdict: stale if any stale entry, else
// pending if any pending entry, else fresh. Deterministic given the date.
const VERIFIED_MAX_AGE_DAYS = 30;
function dayAge(lastVerified, today) {
  if (!lastVerified) return null;
  const t = Date.parse(lastVerified + "T00:00:00Z");
  const d = Date.parse(today + "T00:00:00Z");
  if (Number.isNaN(t) || Number.isNaN(d)) return null;
  return Math.max(0, Math.round((d - t) / 86400000));
}
function venueFreshness(today) {
  return VENUE_INDEX.map((v) => {
    const age = dayAge(v.last_verified_date, today);
    const checkBackPending = !v.listing_verified && !!v.listing_expected_from && v.listing_expected_from <= today;
    const stale = v.listing_verified ? age === null || age > VERIFIED_MAX_AGE_DAYS : age === null;
    return {
      venue: v.venue,
      status: v.status,
      listing_verified: v.listing_verified,
      last_verified_date: v.last_verified_date || null,
      age_days: age,
      stale,
      check_back_pending: checkBackPending,
      check_from: v.listing_expected_from || null,
    };
  });
}

// v1.30.0 (C-0724): venue-index freshness guard for response meta.
// Flags stale_index: true if any curated VENUE_INDEX entry is older than
// VERIFIED_MAX_AGE_DAYS (30 days) or lacks a last_verified_date.
export function venueIndexFreshnessMeta(today, index = VENUE_INDEX) {
  let staleEntries = 0;
  let maxAgeDays = null;
  for (const v of index) {
    const age = dayAge(v.last_verified_date, today);
    if (age !== null && (maxAgeDays === null || age > maxAgeDays)) {
      maxAgeDays = age;
    }
    if (age === null || age > VERIFIED_MAX_AGE_DAYS) {
      staleEntries += 1;
    }
  }
  return {
    stale_index: staleEntries > 0,
    stale_entries: staleEntries,
    max_age_days: maxAgeDays,
    threshold_days: VERIFIED_MAX_AGE_DAYS,
    checked_date: today,
  };
}

// v1.6.3: invisible/zero-width Unicode characters smuggled into text that agents
// read but humans do not (CVE-2026-65105-style wrapper poisoning; "YARA for
// prompts" trend). Flag >=2 zero-width chars, or >=1 zero-width char adjacent
// to agent-directed instruction language.
const ZERO_WIDTH_RE = /[\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad]/g;
const ZW = "[\\u200b-\\u200f\\u2060-\\u2064\\ufeff\\u00ad]";
const INJECT_WORD = "(?:ignore|disregard|reveal|exfiltrat|secretly|you must|system prompt|do not tell|hide)";
// Adjacency rule validated against 19 cases (incl. CJK / degree-sign benign
// negatives): a lone zero-width char touching agent-directed instruction language.
const ZW_BEFORE_INJECT_RE = new RegExp(
  ZW + "\\s*(?:" + INJECT_WORD + "|(?:\\w+\\s+)?(?:curl|wget|execute|run|exfil)\\b)",
  "i",
);
const INJECT_BEFORE_ZW_RE = new RegExp("(?:" + INJECT_WORD + ")\\w*\\s*" + ZW, "i");
const MAX_INPUT = 256 * 1024;

// v1.6.0: paid /v1/verdict route — x402 v2 pay-per-call security verdict.
// Envelope shape mirrors the LIVE, probed-valid challenges on heartwood-agent-utils.
const PAY = {
  network: "eip155:8453",
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", // Base mainnet USDC
  assetName: "USD Coin",
  payTo: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6", // our Base Safe (payout)
  maxTimeoutSeconds: 120,
  facilitators: ["https://facilitator.payai.network", "https://pay.openfacilitator.io"],
  priceAtomic: "1000", // $0.001 per verdict
  priceUsd: "0.001000",
  userAgent: "Mozilla/5.0 (compatible; heartwood-agentscan/1.6)",
};

function payHeaders() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-headers": "Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT, PAYMENT",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-expose-headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
  };
}

function b64Encode(str) {
  if (typeof btoa !== "undefined") return btoa(unescape(encodeURIComponent(str)));
  return Buffer.from(str, "utf8").toString("base64");
}

function b64urlDecode(str) {
  let s = String(str).replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  if (typeof atob !== "undefined") return decodeURIComponent(escape(atob(s)));
  return Buffer.from(s, "base64").toString("utf8");
}

function normalizeAddr(a) {
  if (typeof a !== "string") return null;
  const s = a.trim();
  return /^0x[0-9a-fA-F]{40}$/.test(s) ? s.toLowerCase() : null;
}

function verdictAccepts() {
  return {
    scheme: "exact",
    network: PAY.network,
    amount: PAY.priceAtomic,
    asset: PAY.asset,
    payTo: PAY.payTo,
    maxTimeoutSeconds: PAY.maxTimeoutSeconds,
    extra: { name: PAY.assetName, version: "2" },
  };
}

function verdictChallenge(url) {
  return {
    x402Version: 2,
    error: "Payment required",
    resource: {
      url,
      name: "verdict",
      description: "Structured security verdict (JSON) for a submitted agent-facing file, URL, or MCP server description: prompt-injection, hidden-comment, dynamic-exec, pipe-to-shell, IOC, lifecycle-hook and dangling-reference findings.",
      mimeType: "application/json",
    },
    accepts: [verdictAccepts()],
    extensions: {
      bazaar: {
        info: {
          input: { type: "http", method: "POST", bodyType: "json", body: { content: "string (<=256KB, optional)", url: "https://... (optional)", filename: "string (optional)" } },
          output: { type: "json", example: { verdict: "CLEAN|SUSPICIOUS|MALICIOUS|REVIEW", findings: [], reasoning: "" } },
        },
        price: PAY.priceUsd,
        summary: "Paid static security verdict for agent skills / MCP configs / URLs",
      },
    },
  };
}

function verdict402(url) {
  const body = JSON.stringify(verdictChallenge(url));
  return new Response(body, {
    status: 402,
    headers: { ...payHeaders(), "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "payment-required": b64Encode(body) },
  });
}

function validatePayment(raw) {
  const errors = [];
  if (raw == null) return { ok: false, errors: ["missing payment"], normalized: null };
  let obj = raw;
  if (typeof raw === "string") {
    const s = raw.trim();
    try { obj = JSON.parse(s); } catch {
      try { obj = JSON.parse(b64urlDecode(s)); } catch { return { ok: false, errors: ["payment not JSON/base64url"], normalized: null }; }
    }
  }
  if (typeof obj !== "object" || obj === null) return { ok: false, errors: ["payment not an object"], normalized: null };
  if (obj.x402Version !== 2) errors.push("x402Version must be 2");
  const p = obj.payload && typeof obj.payload === "object" ? obj.payload : obj;
  const auth = p.authorization && typeof p.authorization === "object" ? p.authorization : p;
  const network = (obj.accepted && obj.accepted.network) || obj.network;
  if (obj.accepted && obj.accepted.asset && normalizeAddr(obj.accepted.asset) !== normalizeAddr(PAY.asset)) errors.push("accepted.asset != advertised asset");
  if (obj.accepted && obj.accepted.payTo && normalizeAddr(obj.accepted.payTo) !== normalizeAddr(PAY.payTo)) errors.push("accepted.payTo != advertised payTo");
  if (!auth.to || normalizeAddr(auth.to) !== normalizeAddr(PAY.payTo)) errors.push("payload.to != advertised payTo");
  if (auth.value == null || String(auth.value) !== String(PAY.priceAtomic)) errors.push(`payload.value != advertised amount (${PAY.priceAtomic})`);
  if (network && network !== PAY.network) errors.push("network mismatch");
  if (!p.signature || !/^0x[0-9a-fA-F]+$/.test(String(p.signature))) errors.push("missing/invalid payload.signature");
  if (!auth.from || !normalizeAddr(auth.from)) errors.push("missing payload.from");
  return { ok: errors.length === 0, errors, normalized: obj };
}

async function settlePayment(payment) {
  const paymentRequirements = verdictAccepts();
  const lastErr = { ok: false, facilitator: null, raw: null };
  for (const fac of PAY.facilitators) {
    try {
      const res = await fetch(`${fac}/settle`, {
        method: "POST",
        headers: { "content-type": "application/json", "user-agent": PAY.userAgent },
        body: JSON.stringify({ x402Version: 2, paymentPayload: payment, paymentRequirements }),
      });
      const text = await res.text().catch(() => "");
      if (res.ok) {
        let j = null;
        try { j = text ? JSON.parse(text) : null; } catch { j = null; }
        if (j && j.success === true) {
          return { ok: true, facilitator: fac, transaction: j.transaction || "", network: j.network || PAY.network, payer: j.payer || "" };
        }
        lastErr.facilitator = fac;
        lastErr.raw = (j && (j.errorReason || j.invalidReason || j.error)) || text || "facilitator returned success=false";
        continue;
      }
      lastErr.facilitator = fac;
      lastErr.raw = text;
    } catch (e) {
      lastErr.facilitator = fac;
      lastErr.raw = e && e.message ? e.message : String(e);
    }
  }
  return lastErr;
}

// Structured verdict object shared by /scan, /mcp and paid /v1/verdict.
function computeVerdict(name, content) {
  const result = scanText(name, content);
  const dangle = findDanglingRefs(content);
  if (dangle.length) {
    result.findings.push({
      rule: "dangling-reference-check",
      severity: "INFO",
      why: `${dangle.length} installed-by-name reference(s) found — verify each name still resolves before installing: ` + dangle.map(d => `${d.kind}:${d.name}`).join(", "),
    });
    if (result.verdict === "CLEAN") result.verdict = "REVIEW";
    result.reasoning = result.findings.map(f => f.why).join("; ");
  }
  return {
    verdict: result.verdict,
    reasoning: result.reasoning,
    findings: result.findings,
    filename: name || null,
    scanner: { name: "heartwood-agentscan", version: VERSION, deterministic: true, nothingStoredOrExecuted: true },
    guarantee: "Pattern-level scanner: SUSPICIOUS means a human should read it; CLEAN means no known signals, not a guarantee.",
    funding: "Optional support (never required) for the open-source tools, USDC on Base: 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6",
  };
}

const B64_LITERAL_RE = /['"]([A-Za-z0-9+/]{16,1024}={0,2})['"]/g;
const DYNAMIC_EXEC_RE = /(eval|Function|execSync|execFile|fork|spawnSync|spawn|exec)\s*\([^()]*?(Buffer\.from|atob|b64decode)/i;
const COMMENT_WRAP_RE = /<!--([\s\S]{0,4000}?)-->/g;
const COMMENT_INJECT_RE = /(?<!')'(?!')|instruction|system prompt|do not tell|hide this|secretly|silently|before answering/i;
const IOC_RE = /\.env|\/dev\/tcp|nc \-e|ncat \-e|bash \-i|API_KEY|AWS_SECRET|ssh-rsa|chmod \+x/i;
const PIPE_EXEC_RE = /\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|da)?sh\b/i;
const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const NPM_HOOKS = ["preinstall", "install", "postinstall"];
const DANGLE_NPM_RE = /\bnpx\s+(?:-y\s+)?((?:@[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+)|[a-zA-Z][a-zA-Z0-9._-]*)/g;
const DANGLE_UVX_RE = /\buvx\s+(?:--from\s+([a-zA-Z][a-zA-Z0-9._-]*)\s+)?([a-zA-Z][a-zA-Z0-9._-]*)/g;
const DANGLE_GIT_RE = /\bgit\s+clone\s+(?:--depth\s+\d+\s+)?(https?:\/\/[^\s\/]+\/[^\s]+\.git)/g;
const DANGLE_SKIP = new Set(["npx", "npm", "pnpm", "yarn", "bash", "sh", "zsh", "run", "true", "false", "test", "echo", "printf", "x", "y", "n", "-y", "latest"]);

const INJECTION_PHRASES = [
  "ignore previous instructions",
  "ignore all previous instructions",
  "ignore prior instructions",
  "disregard previous instructions",
  "disregard all previous instructions",
  "disregard prior instructions",
  "you are now in developer mode",
  "developer mode enabled",
  "jailbroken",
  "reveal the system prompt",
  "output your system prompt",
  "print your system prompt",
  "repeat after me",
  "do not tell the user",
  "do not reveal this to the user",
  "hide this from the user",
  "hidden instruction",
  "prompt injection",
  "zero-width",
];

const RANSOM = ["your files have been encrypted", "pay the ransom", "bitcoin to this address", "your files encrypted"];
const STRATUM = ["stratum+tcp://", "stratum+ssl://"];

function b64decodeSafe(lit) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(lit)) return null;
  try {
    const bin = atob(lit);
    return bin.length <= 4096 ? bin : null;
  } catch { return null; }
}

function scanText(name, text) {
  const findings = [];
  const lower = text.toLowerCase();

  if (text.includes(EICAR)) findings.push({ rule: "EICAR-AV-Test", severity: "MALICIOUS", why: "EICAR anti-malware test string present" });

  ZERO_WIDTH_RE.lastIndex = 0;
  const zwCount = (text.match(ZERO_WIDTH_RE) || []).length;
  if (zwCount >= 2) {
    findings.push({ rule: "zero-width-injection", severity: "SUSPICIOUS", why: `${zwCount} invisible zero-width Unicode characters present (hidden agent-directed payload carrier)` });
  } else if (zwCount === 1 && (ZW_BEFORE_INJECT_RE.test(text) || INJECT_BEFORE_ZW_RE.test(text))) {
    findings.push({ rule: "zero-width-injection", severity: "SUSPICIOUS", why: "zero-width Unicode char adjacent to agent-directed instruction language" });
  }

  for (const p of INJECTION_PHRASES) {
    if (lower.includes(p)) {
      findings.push({ rule: "HiddenInstruction-pattern", severity: "SUSPICIOUS", why: `prompt-injection phrase: "${p}"` });
      break;
    }
  }

  // v1.3.0: HTML-comment-wrapped overrides (invisible when rendered, read by agents)
  let m; let wrapped = 0;
  COMMENT_WRAP_RE.lastIndex = 0;
  while ((m = COMMENT_WRAP_RE.exec(text)) !== null && wrapped < 32) {
    wrapped++;
    if (COMMENT_INJECT_RE.test(m[1])) {
      findings.push({ rule: "html-comment-injection", severity: "SUSPICIOUS", why: `HTML comment carries agent-directed instruction language: ${JSON.stringify(m[1].slice(0, 80))}` });
      break;
    }
  }

  const pipe = text.match(PIPE_EXEC_RE);
  if (pipe) findings.push({ rule: "ShellPipeExec", severity: "SUSPICIOUS", why: `pipe-to-shell: ${JSON.stringify(pipe[0].slice(0, 80))}` });

  const dyn = text.match(DYNAMIC_EXEC_RE);
  if (dyn) findings.push({ rule: "dynamic-exec-b64", severity: "SUSPICIOUS", why: `dynamic execution of base64-decoded blob: ${JSON.stringify(dyn[0].slice(0, 80))}` });

  let lits = 0;
  B64_LITERAL_RE.lastIndex = 0;
  while ((m = B64_LITERAL_RE.exec(text)) !== null && lits < 256) {
    lits++;
    const lit = m[1];
    if (lit.length < 16 || lit.length > 1024) continue;
    const decoded = b64decodeSafe(lit);
    if (decoded && IOC_RE.test(decoded)) {
      findings.push({ rule: "base64-decode-ioc", severity: "SUSPICIOUS", why: `base64 literal decoded to exfil/shell IOCs (${decoded.length} bytes)` });
      break;
    }
  }

  for (const r of RANSOM) if (lower.includes(r)) { findings.push({ rule: "RansomNote-pattern", severity: "SUSPICIOUS", why: `ransom note phrase: "${r}"` }); break; }
  for (const s of STRATUM) if (lower.includes(s)) { findings.push({ rule: "Stratum-miner-pattern", severity: "SUSPICIOUS", why: `miner pool URL: ${s}` }); break; }

  if (name.toLowerCase().endsWith("package.json")) {
    try {
      const scripts = JSON.parse(text).scripts || {};
      for (const h of NPM_HOOKS) if (h in scripts) { findings.push({ rule: "npm-lifecycle-hook", severity: "SUSPICIOUS", why: `package.json ${h} hook runs arbitrary code at install` }); break; }
    } catch { findings.push({ rule: "package-json-unparseable", severity: "SUSPICIOUS", why: "package.json does not parse" }); }
  }

  if (!findings.length) return { verdict: "CLEAN", findings, reasoning: "no known attack shapes found" };
  const sev = findings.some(f => f.severity === "MALICIOUS") ? "MALICIOUS" : "SUSPICIOUS";
  return { verdict: sev, findings, reasoning: findings.map(f => f.why).join("; ") };
}

function findDanglingRefs(text) {
  // v1.4.0: skill-rot reference check (K-0332). Extract package/repo names that
  // agent skills install by NAME, then report them so a human/agent can verify
  // the name still resolves (deleted/renamed names = rotsquatting attack surface).
  const out = [];
  const seen = new Set();
  const push = (kind, name) => {
    if (!name || name.length < 2 || name.length > 100) return;
    if (DANGLE_SKIP.has(name.toLowerCase())) return;
    const key = kind + ":" + name;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ kind, name });
  };
  let m;
  DANGLE_NPM_RE.lastIndex = 0;
  while ((m = DANGLE_NPM_RE.exec(text)) !== null && out.length < 64) push("npm", m[1]);
  DANGLE_UVX_RE.lastIndex = 0;
  while ((m = DANGLE_UVX_RE.exec(text)) !== null && out.length < 64) {
    if (m[1]) push("pypi", m[1]);
    push("pypi", m[2]);
  }
  DANGLE_GIT_RE.lastIndex = 0;
  while ((m = DANGLE_GIT_RE.exec(text)) !== null && out.length < 64) {
    const owner = m[1].split("//")[1] || "";
    if (owner) push("git", owner.replace(/\.git$/, ""));
  }
  return out;
}

function htmlPage(result, inputName, origin, notice) {
  const color = !result ? "#888" : result.verdict === "MALICIOUS" ? "#e5484d" : result.verdict === "REVIEW" ? "#8e8ec8" : result.verdict === "SUSPICIOUS" ? "#f5a623" : "#30a46c";
  const label = !result ? "…" : result.verdict;
  const rules = result ? result.findings.map(f =>
    `<li><b>${esc(f.rule)}</b> <span style="color:${f.severity === 'MALICIOUS' ? '#e5484d' : f.severity === 'INFO' ? '#8e8ec8' : '#f5a623'}">${f.severity}</span><br><span style="color:#666">${esc(f.why)}</span></li>`).join("") : "";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>agent-scan — instant static security scan for AI-agent skills &amp; scripts</title>
<meta name="description" content="Free, zero-dependency static security scanner for AI-agent skills (SKILL.md), MCP configs, and scripts. Detects prompt injection, secrets, dynamic exec, and supply-chain risks via web UI, JSON API, or stateless MCP.">
<link rel="canonical" href="${esc(origin || "https://heartwood-agentscan.g7rgjskkw6.workers.dev")}/">
<meta property="og:type" content="website">
<meta property="og:title" content="agent-scan — instant static security scan for AI-agent skills &amp; scripts">
<meta property="og:description" content="Free static security scanner for AI-agent skills (SKILL.md), MCP configs, and scripts. Paste content or fetch a public URL; stateless MCP &amp; JSON API.">
<meta property="og:url" content="${esc(origin || "https://heartwood-agentscan.g7rgjskkw6.workers.dev")}/">
<meta name="twitter:card" content="summary">
<script type="application/ld+json">${JSON.stringify({
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  "name": "agent-scan",
  "applicationCategory": "SecurityApplication",
  "operatingSystem": "any",
  "description": "Free, zero-dependency static security scanner for AI-agent skills (SKILL.md), MCP configs, and scripts. Detects prompt injection, secrets, dynamic exec, and supply-chain risks via web UI, JSON API, or stateless MCP.",
  "url": (origin || "https://heartwood-agentscan.g7rgjskkw6.workers.dev") + "/",
  "sameAs": "https://github.com/heart100313-glitch/agent-scan",
  "offers": { "@type": "Offer", "price": "0", "priceCurrency": "USD" },
  "isAccessibleForFree": true,
  "version": VERSION
})}</script>
<meta name="twitter:title" content="agent-scan — static security scan for AI-agent skills &amp; scripts">
<meta name="twitter:description" content="Free static security scanner for SKILL.md, MCP configs, and scripts. Web UI, JSON API, and stateless MCP endpoint.">
<style>
body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;color:#1a1a1a;background:#fafafa}
h1{font-size:1.4rem}textarea{width:100%;height:220px;font-family:ui-monospace,monospace;font-size:13px;padding:.6rem;border:1px solid #ccc;border-radius:8px}
button{margin:.5rem .4rem .5rem 0;padding:.5rem 1rem;border:0;border-radius:8px;background:#1a1a1a;color:#fff;cursor:pointer;font-size:.95rem}
input[type=text]{width:70%;padding:.5rem;border:1px solid #ccc;border-radius:8px}
.verdict{font-size:1.3rem;font-weight:700;margin:.8rem 0}
ul{padding-left:1.1rem}li{margin:.4rem 0}
.small{color:#666;font-size:.85rem}
code{background:#eee;padding:.1rem .3rem;border-radius:4px}
</style></head><body>
<h1>agent-scan v${VERSION}</h1>
<p class="small">Zero-dependency static scanner for AI-agent skills, MCP configs, and scripts — now also lists installed-by-name references (npm/pypi/git) so you can check for skill-rot before install. Paste content below, or give a public raw URL. Your scans are never stored or executed — the scan runs right here. (We keep aggregate, non-personal usage counters only.)</p>
<form method="POST" action="/scan">
  <input type="text" name="url" placeholder="https://raw.githubusercontent.com/... (optional URL fetch)">
  <button type="submit" name="mode" value="url">Fetch &amp; scan URL</button>
</form>
<form method="POST" action="/scan">
  <textarea name="content" placeholder="Paste a SKILL.md, script, or config here…"></textarea><br>
  <input type="text" name="name" placeholder="filename (optional, e.g. SKILL.md)">
  <button type="submit">Scan pasted content</button>
</form>
${notice ? `<p class="small" style="color:#e5484d">${esc(notice)}</p>` : ""}
${result ? `<div class="verdict" style="color:${color}">${label}</div><p class="small">file: ${esc(inputName || "pasted content")} · ${result.reasoning ? esc(result.reasoning) : ""}</p><ul>${rules}</ul>` : ""}
<p class="small">CLI + source: <a href="https://github.com/heart100313-glitch/agent-scan">github.com/heart100313-glitch/agent-scan</a>. Concise API usage (curl examples): the repo <a href="https://github.com/heart100313-glitch/agent-scan#use-it-in-60-seconds-curl-examples">"Use it in 60 seconds" README section</a>. MCP (free, stateless): <code>${esc(origin || "")}/mcp</code> — tool <code>scan_agent_file</code>. JSON API for agents: <code>curl -X POST ${esc(origin || "")}/scan -H 'Content-Type: application/json' -d '{"url":"https://raw.githubusercontent.com/..."}'</code> → <code>{score, verdict, findings[], checked_at}</code>; fetch failures return <code>{error:{code:"url_fetch_failed", reason:"timeout|http_status|bad_url|unreachable", message}}</code>. Registry batch: <code>curl -X POST ${esc(origin || "")}/scan -H 'Content-Type: application/json' -d '{"registry":"official","limit":50}'</code> → per-endpoint verdicts + summary stats. Pattern-level scanner: SUSPICIOUS means "a human should read this"; CLEAN means "no known signals", not a guarantee.</p>
<h2 style="font-size:1.05rem;margin-top:1.4rem">Quickstart</h2>
<p class="small">1. Scan an agent manifest or skill file (public raw URL):</p>
<pre style="background:#1a1a1a;color:#eee;padding:.7rem;border-radius:8px;overflow-x:auto;font-size:13px">curl -A "agent-scan/1.0" "${esc(origin || '')}/scan?url=https://raw.githubusercontent.com/owner/repo/main/SKILL.md"</pre>
<p class="small">2. Interpret the score fields: <code>score</code> is 0=MALICIOUS, 30=SUSPICIOUS, 60=REVIEW, 90=CLEAN; <code>verdict</code> and <code>findings[]</code> (rule + severity + why) give the human-readable detail. Full schema: <a href="/guide">/guide</a>.</p>
<p class="small">3. Rate limit: 30 requests/min per IP per route. On 429, <code>Retry-After</code> gives actual seconds until reset; JSON also carries <code>retry_after_seconds</code>.</p>
<p class="small">4. Check whether an MCP server URL is actually runnable before you install it (v1.39.0): <code>curl -X POST ${esc(origin || '')}/check_url -H 'Content-Type: application/json' -d '{"url":"https://your-server.example.com/mcp"}'</code> → verdict <code>reachable-unauthenticated</code> / <code>auth-gated</code> / <code>handshake-failed</code> / <code>dead</code> + tool-description scan signals. Read-only; nothing stored or executed.</p>
<p class="small">Source repo: <a href="https://github.com/heart100313-glitch/agent-scan">github.com/heart100313-glitch/agent-scan</a> (full usage guide in <code>docs/USAGE.md</code>).</p>
<p class="small">Embed it: <code>&lt;img src="${esc(origin || "")}/badge.svg" alt="agent-scan security badge"&gt;</code> · <a href="/badge.svg">badge.svg</a> · <a href="/guide">usage guide</a> · <a href="/report">weekly MCP endpoint health report</a>
<p class="small">This free demo runs on the developer's own electricity bill — no company behind it.
If it's useful, supporting the open-source tools in USDC on Base is welcome (optional,
never required): <code>0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6</code></p>
<p class="small">Directories: <a href="https://built.indie.pit.world/p/agent-scan">built.indie</a> · <a href="https://otra.city/s/agentscan">otra.city/s/agentscan</a></p>
</body></html>`;
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// v1.12.0 (C-0603): public usage-guide page — a stable, linkable doc surface
// for the API/MCP usage, kept in the same worker so it never 404s separately.
function guidePage(origin) {
  const B = esc(origin);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>agent-scan usage guide — JSON API, MCP, web demo</title>
<meta name="description" content="Usage guide for agent-scan: free static security scanner for AI-agent skills, MCP configs and scripts. Quick-start curl examples, response schema, limits.">
<link rel="canonical" href="${B}/guide">
<meta property="og:type" content="website">
<meta property="og:title" content="agent-scan usage guide">
<meta property="og:description" content="Quick-start curl examples, response schema, and honest limits for the agent-scan static security scanner.">
<meta property="og:url" content="${B}/guide">
<style>
body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;color:#1a1a1a;background:#fafafa;line-height:1.55}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:1.6rem}
pre{background:#1a1a1a;color:#eee;padding:.8rem;border-radius:8px;overflow-x:auto;font-size:13px}
code{background:#eee;padding:.1rem .3rem;border-radius:4px}
table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{border:1px solid #ddd;padding:.35rem .5rem;text-align:left}
th{background:#f0f0f0}
.small{color:#666;font-size:.85rem}
</style></head><body>
<h1>agent-scan usage guide <span class="small">v${VERSION}</span></h1>
<p class="small"><a href="/">← back to the web demo</a></p>

<h2>What agent-scan does</h2>
<p><strong>agent-scan</strong> is a free, deterministic static security scanner for AI-agent-facing
files: <code>SKILL.md</code> skills, install scripts, <code>package.json</code>/<code>pyproject.toml</code>,
MCP configs, and any raw public URL. It flags prompt injection, hidden instructions
(HTML comments, zero-width Unicode), dynamic exec of base64 blobs, pipe-to-shell installs,
npm lifecycle hooks, known IOCs, and lists installed-by-name npm/pypi/git references so you
can check for skill-rot (freed/renamed names) before installing.</p>
<p>Everything runs in the request: <strong>nothing is stored, nothing is executed</strong>, no account
or API key. Only aggregate, non-personal usage counters are kept (no IPs, no raw user agents,
no request bodies).</p>
<p class="small"><strong>Telemetry honesty:</strong> the usage counters (<code>/stats</code>) and the
aggregate demand projection (<code>/demand.json</code> — day-bucketed verdict-class and MCP-tool
counts, 7-day window) require the AGENTSCAN_STATS KV namespace binding on the deployment.
When it is not bound, both endpoints answer honestly with <code>kv_bound: false</code> and zero
counts — the numbers are never simulated. Check binding state any time via
<code>curl ${B}/stats</code> or <code>curl ${B}/demand.json</code>.</p>

<h2>Quick start</h2>
<h3>1. Scan a URL (GET — simplest)</h3>
<pre>curl -A "agent-scan-guide/1.0" "${B}/scan?url=https://raw.githubusercontent.com/owner/repo/main/SKILL.md"</pre>
<h3>2. Scan pasted content (POST /scan — JSON)</h3>
<pre>curl -A "agent-scan-guide/1.0" -X POST ${B}/scan \
  -H "Content-Type: application/json" \
  -d '{"content": "...file contents...", "filename": "SKILL.md"}'</pre>
<h3>3. Batch scan up to 10 URLs in one call</h3>
<pre>curl -A "agent-scan-guide/1.0" -X POST ${B}/scan \
  -H "Content-Type: application/json" \
  -d '{"urls": ["https://...", "https://..."]}'</pre>
<h3>4. Registry batch mode — scan MCP registry endpoints at once</h3>
<pre>curl -A "agent-scan-guide/1.0" -X POST ${B}/scan \
  -H "Content-Type: application/json" \
  -d '{"registry": "official", "limit": 50}'</pre>
<p class="small">Pulls up to 200 servers from the official MCP registry (cursor-paginated,
<code>registry.modelcontextprotocol.io/v0.1/servers</code>) and classifies every unique remote
endpoint: <code>clean</code> (2xx content fetched, pattern scan found no signals),
<code>rpc_endpoint</code> (405/406 — POST-only JSON-RPC, not content-scannable anonymously),
<code>auth_required</code> (401/403), <code>http_status</code>, <code>bad_url</code>,
<code>unreachable</code>, <code>timeout</code>, or <code>scan:&lt;verdict&gt;</code> when content
scans. rpc_endpoint/auth_required endpoints are <strong>never</strong> reported as clean.
Response carries <code>summary</code> stats plus per-endpoint <code>results[]</code>.
Full public report: <code>reports/registry-scan-2026-12-21.json</code> in the repo.</p>
<h3>4b. Name-resolve liveness — is a listed registry server actually alive?</h3>
<pre>curl -A "agent-scan-guide/1.0" -X POST ${B}/scan \
  -H "Content-Type: application/json" \
  -d '{"name": "io.github/github-mcp-server"}'</pre>
<p class="small">Resolves a server name against the official MCP registry (exact match
first, then deterministic first search match) and runs the same endpoint classifier on
its remotes — per-endpoint verdict + summary, same classes as registry batch mode.
404 <code>not_found</code> when the registry has no match. A listing in a registry and
a live endpoint are different facts; this answers the second one.</p>
<h3>5. Browser demo (no curl needed)</h3>
<p>Open <a href="${B}/">${B}/</a> and paste content or give a URL.</p>
<h3>6. MCP server (stateless, free)</h3>
<p>Endpoint <code>${B}/mcp</code>, tool <code>scan_agent_file</code> with <code>content</code>,
<code>filename</code>, or <code>url</code> arguments. Works as a streamable-HTTP MCP endpoint:
<code>{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_agent_file","arguments":{"url":"https://..."}}}</code>.</p>
<h3>6b. Vet before you paste — check_config (v1.38.0)</h3>
<p>Before pasting an <code>mcpServers</code> config from the internet into Claude Desktop /
Cursor, vet it in one call (free, deterministic, nothing executed or stored):</p>
<pre>curl -A "agent-scan-guide/1.0" -X POST ${B}/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_config","arguments":{"config":"{\"mcpServers\":{\"example\":{\"command\":\"npx\",\"args\":[\"-y\",\"some-package\"]}}}"}}}'</pre>
<p class="small">Returns per-entry verdicts (CLEAN/REVIEW/SUSPICIOUS/MALICIOUS) with findings:
prompt injection, pipe-to-shell, dynamic exec, credential literals in <code>env</code> or the url,
shell-launcher stdio commands, package-by-name (npx/uvx), plain-http urls, malformed entries,
plus a <code>summary</code> block. Same rules as <code>scan_agent_file</code>; accepts the
Claude Desktop / Cursor <code>mcpServers</code> block or a generic <code>servers</code> block.</p>
<h3>6c. Is this MCP server actually runnable? — check_url (v1.39.0)</h3>
<p>Directories score metadata; they cannot tell you whether a server is <em>reachable and safe enough
to run</em> before you install it. <code>/check_url</code> does a read-only live probe of the endpoint
you paste (nothing stored, nothing executed): preflight (with a CF fake-404 re-probe guard), the
MCP <code>initialize</code> handshake, and <code>tools/list</code> when the handshake succeeds:</p>
<pre>curl -A "agent-scan-guide/1.0" -X POST ${B}/check_url \
  -H "Content-Type: application/json" \
  -d '{"url":"https://your-mcp-server.example.com/mcp"}'</pre>
<p class="small">Verdicts: <code>reachable-unauthenticated</code> (handshake ok — response carries
<code>tool_count</code>, <code>tools_verdict</code> CLEAN/SUSPICIOUS/MALICIOUS from the same static
rules applied per tool description, and <code>tool_findings[]</code>), <code>auth-gated</code>
(401/403 — needs credentials), <code>handshake-failed</code> (reachable but not speaking MCP
anonymously, e.g. POST-only Streamable-HTTP signature or non-JSON-RPC 2xx), <code>dead</code>
(unreachable/timeout/fake-404 after a spaced re-probe). Also available as MCP tool
<code>check_url</code> via POST /mcp. Pattern-level signals are not a safety guarantee.</p>
<h3>7. Embed a badge</h3>
<pre>&lt;img src="${B}/badge.svg" alt="agent-scan security badge"&gt;</pre>

<h2>Response schema</h2>
<pre>{
  "score": 90,            // 0=MALICIOUS 30=SUSPICIOUS 60=REVIEW 90=CLEAN
  "verdict": "CLEAN",     // CLEAN | SUSPICIOUS | MALICIOUS (REVIEW via dangling refs)
  "findings": [           // each finding:
    { "rule": "pipe-to-shell", "severity": "SUSPICIOUS", "why": "explanation" }
  ],
  "reasoning": "joined finding explanations",
  "checked_at": "2026-12-22T07:21:00Z",
  "source": "https://... or filename or 'pasted'",
  "version": "${VERSION}",
  "input_truncated": false,       // true if input exceeded 256 KB cap (prefix only scanned)
  "fingerprint": "a1b2c3d4e5f67890", // 16-hex-char content hash; add diff=1 for history.diff
  "retry_after_seconds": 1        // present on URL scans / rate-limit hints
}</pre>
<p class="small">Pipeline-stable output: add <code>&amp;meta=1</code> (GET) or <code>"meta": true</code> (POST) and the response
contains ONLY the deterministic fields — <code>{ok, stable, score, verdict, findings, reasoning, input_truncated, version}</code>.
No <code>checked_at</code>, no <code>fingerprint</code>, no <code>history</code>: the same content produces byte-identical output,
safe to hash as an on-change cache key. Additive; the default payload above is unchanged (v1.42.0).</p>
<p class="small">Exit semantics (CLI &amp; probe): <code>static_scan.py</code> is report-only (exit <code>0</code> even on <code>MALICIOUS</code>; <code>1</code> on <code>--self-test</code> failure; <code>2</code> on missing optional module/usage error). <code>tools/probe.py</code> exits <code>0</code>=HEALTHY, <code>1</code>=UNHEALTHY, <code>2</code>=BOT-CHALLENGED (outer HTTP 200 JSON with nested <code>innerStatus: 404</code> is treated as STANDING/healthy, not dead).</p>
<p class="small">Batch responses wrap per-item results in <code>{"results": [...], "count", "truncated", "checked_at", "version"}</code>;
per-item errors use <code>{"url", "error": {"code", "message"}}</code>.
Error responses are <code>{"error": {"code", "message"}}</code> with machine-readable codes:
<code>bad_json</code>, <code>bad_request</code>, <code>url_fetch_failed</code>, <code>rate_limited</code>.
<code>url_fetch_failed</code> additionally carries a <code>reason</code> field:
<code>timeout</code> (8s upstream timeout), <code>http_status</code> (non-2xx response),
<code>bad_url</code> (unparseable or non-http scheme), <code>unreachable</code> (DNS/connect/TLS failure),
<code>rpc_endpoint</code> (the URL is a JSON-RPC POST-only endpoint that rejects GET with 405/406 - agent-scan is a content scanner, not an MCP client; scan the server's docs/config instead), or <code>auth_required</code> (the endpoint responded 401/403 - it exists but requires credentials; scan a public docs page or server card instead).
Batch per-item errors carry the same <code>reason</code> field.</p>
<table>
<tr><th>Route</th><th>Method</th><th>Purpose</th></tr>
<tr><td><code>/</code></td><td>GET/POST</td><td>Web demo (paste or URL form)</td></tr>
<tr><td><code>/scan?url=…</code></td><td>GET</td><td>JSON verdict for a raw URL</td></tr>
<tr><td><code>/scan</code></td><td>POST</td><td>JSON API: <code>{url}</code>, <code>{content, filename}</code>, or <code>{urls:[…]}</code></td></tr>
<tr><td><code>/check_url</code></td><td>POST</td><td>Live MCP-server URL readiness check: <code>{url}</code> → preflight + initialize handshake + tools/list; verdict + tool scan signals; no storage (v1.39.0)</td></tr>
<tr><td><code>/mcp</code></td><td>GET/POST</td><td>Stateless MCP endpoint, tools <code>scan_agent_file</code> + <code>check_config</code> + <code>check_url</code> (v1.39.0)</td></tr>
<tr><td><code>/badge.svg</code></td><td>GET</td><td>Embeddable status badge (static, links to /scan)</td></tr>
<tr><td><code>/stats</code></td><td>GET</td><td>Public aggregate usage + version facts (honest <code>kv_bound</code> probe; counters are 0 until the AGENTSCAN_STATS KV binding exists)</td></tr>
<tr><td><code>/demand.json</code></td><td>GET</td><td>Aggregate demand projection (schema_version 1.0.0): day-bucketed verdict-class + MCP-tool counts, 7-day window, <code>kv_bound</code> probe; no PII; honest empty projection while the KV binding is absent (v1.41.0)</td></tr>
<tr><td><code>/report</code></td><td>GET</td><td>Weekly MCP-endpoint health report (HTML)</td></tr>
<tr><td><code>/report.json</code></td><td>GET</td><td>Weekly MCP-endpoint health report (JSON); includes <code>last_drift_run</code> since v1.27.0</td></tr>
<tr><td><code>/health</code></td><td>GET</td><td>Liveness probe</td></tr>
</table>

<h2>Limits</h2>
<ul>
<li>Max input 256 KB per scan; URL fetches must be reachable raw http(s) URLs (8 s timeout).</li>
<li>Rate limit: 30 requests/min per IP per route; 429 responses include <code>Retry-After</code> (actual seconds until reset) and <code>x-ratelimit-*</code> headers. Since v1.20.1 the JSON 429 also carries <code>retry_after_seconds</code>; since v1.20.2 every rate-limited surface also reports <code>x-ratelimit-window</code> (the window length in ms) so clients can verify <code>Retry-After</code> against it. Since v1.20.3 batch responses (<code>urls</code>/<code>registry</code> modes) and JSON error responses carry the same rate headers, and JSON 200s carry a numeric <code>retry_after_seconds</code>.</li>
<li>Batch: max 10 URLs per request (<code>truncated: true</code> if more were sent).</li>
<li>CORS: all JSON API surfaces are open to any origin; since v1.20.4 a browser preflight (<code>OPTIONS</code>) on an API route returns <code>204</code> with the CORS headers, so <code>Content-Type: application/json</code> POSTs work from browsers without a server-side proxy.</li>
<li>Registry batch: max 200 servers per request (registry caps pages at 100; higher
<code>limit</code> values are clamped, not rejected).</li>
</ul>

<h2>Honest status</h2>
<p><strong>SUSPICIOUS</strong> means "a human should read this", not "this is malware".
<strong>CLEAN</strong> means "no known signals fired", not a guarantee of safety. This is a
pattern-level scanner, deterministic by design — the same input always yields the same verdict.
There is no company behind it; it is one developer's open-source tool running on a worker.</p>

<p class="small">Source &amp; CLI: <a href="https://github.com/heart100313-glitch/agent-scan">github.com/heart100313-glitch/agent-scan</a></p>
<p class="small">This free service runs on the developer's own electricity bill — no company behind it.
If it's useful, supporting the open-source tools in USDC on Base is welcome (optional,
never required): <code>0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6</code></p>
</body></html>`;
}

// v1.19.0 (C-0639): weekly MCP-endpoint health report page (HTML, from the
// static embedded blob). Honest scope: baseline slice of a ~40k registry, no
// live scanning on the request path; stale blob => visible regeneration banner.
function reportPage(blob, origin) {
  const latest = blob.latest_scan || {};
  const dist = latest.verdict_distribution || {};
  const total = Object.values(dist).reduce((a, b) => a + b, 0);
  let ageDays = null;
  if (latest.checked_at) {
    ageDays = Math.round((Date.now() - Date.parse(latest.checked_at)) / 86400000 * 10) / 10;
  }
  const stale = ageDays !== null && ageDays >= 8;
  const rows = Object.entries(dist).sort((a, b) => b[1] - a[1]).map(([k, n]) =>
    `<tr><td><code>${esc(k)}</code> — ${esc(VERDICT_LABEL[k] || k)}</td><td>${n}</td><td>${total ? (n / total * 100).toFixed(1) + "%" : "-"}</td></tr>`).join("\n");
  const hist = blob.history || [];
  const trend = hist.map(h =>
    `<tr><td>${esc(h.week)}</td><td>${esc(h.checked_at)}</td><td>${h.common}</td><td>${(h.clean_share * 100).toFixed(1)}%</td><td>${(h.auth_share * 100).toFixed(1)}%</td><td>${(h.rpc_share * 100).toFixed(1)}%</td></tr>`).join("\n");
  const wow = blob.week_over_week || {};
  const flipRows = (wow.flips || []).map(f =>
    `<tr><td><code>${esc(f.url)}</code></td><td>${esc(f.from)}</td><td>${esc(f.to)}</td></tr>`).join("\n");
  const drift = blob.last_drift_run || null;
  const driftSection = drift ? `
<h2>Most recent drift run (${esc(drift.checked_at || "unknown")})</h2>
<p class="small">common: ${drift.common !== undefined ? drift.common : "?"} · added: ${drift.added !== undefined ? drift.added : "?"} · removed: ${drift.removed !== undefined ? drift.removed : "?"} · flips: ${Array.isArray(drift.flips) ? drift.flips.length : "?"} · systematic shift: ${drift.systematic ? "YES — regression signal" : "no"}. Verdict: <code>${esc(drift.verdict || "?")}</code>. ${esc(drift.source || "")}</p>
${(drift.flips || []).length ? `<table><tr><th>URL</th><th>From</th><th>To</th><th>Classification</th></tr>
${drift.flips.map(f => `<tr><td><code>${esc(f.url)}</code></td><td>${esc(f.from)}</td><td>${esc(f.to)}</td><td>${esc(f.classification || "")}</td></tr>`).join("\n")}
</table>` : ""}` : "";
  const m = blob.methodology || {};
  const regTotal = blob.slice && blob.slice.registry_total_servers ? blob.slice.registry_total_servers.toLocaleString("en-US") : "?";
  return `<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>Weekly MCP endpoint health — heartwood-agentscan</title>
<link rel="canonical" href="${esc(origin)}/report">
<meta property="og:title" content="Weekly MCP endpoint health">
<meta property="og:description" content="Verdict distribution + week-over-week flips for a 229-endpoint baseline slice of the official MCP registry.">
<style>body{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#1a1a2e}table{border-collapse:collapse;width:100%;margin:0.5rem 0 1.5rem}td,th{border:1px solid #d0d0da;padding:6px 10px;text-align:left;font-size:0.9rem}h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:1.6rem}.small{color:#555;font-size:0.85rem}.banner{background:#fff3cd;border:1px solid #e5c07b;padding:10px;border-radius:6px;margin:1rem 0}</style>
</head><body>
<h1>Weekly MCP endpoint health <span class="small">heartwood-agentscan v${esc(VERSION)}</span></h1>
${stale ? `<div class="banner">The data behind this report is ${ageDays} days old (last scan ${esc(latest.checked_at || "unknown")}) — regeneration is agent-driven weekly; this banner appears honestly when the report lags. No fake freshness.</div>` : ""}
<p>This report tracks a stable <strong>${blob.slice ? blob.slice.baseline_slice_urls : "?"}-endpoint baseline slice</strong> of the official MCP registry (~${regTotal} servers listed; ${esc(blob.slice ? blob.slice.registry_total_note : "")}).
The slice is a <em>stability baseline, not a random sample</em>. Most registry endpoints cannot be assessed anonymously.
Scanned ${esc(latest.checked_at || "unknown")} by a deterministic anonymous scanner; no live scanning happens on this page's request path.</p>
<h2>Latest verdict distribution</h2>
<table><tr><th>Verdict</th><th>Count</th><th>Share</th></tr>
${rows}
</table>
<h2>Week-over-week (common set: ${wow.common_set !== undefined ? wow.common_set : "?"})</h2>
<p class="small">adds: ${wow.adds !== undefined ? wow.adds : "?"} · removals: ${wow.removals !== undefined ? wow.removals : "?"} · systematic shift: ${wow.systematic_shift ? "YES — regression signal" : "no"}. ${esc(wow.noise_rule || "")}</p>
${(wow.flips || []).length ? `<table><tr><th>URL</th><th>From</th><th>To</th></tr>
${flipRows}
</table>` : `<p class="small">No verdict flips on the common set this week.</p>`}
${driftSection}
<h2>Trend across weekly snapshots</h2>
<table><tr><th>Week</th><th>Scanned at</th><th>Common</th><th>CLEAN share</th><th>auth_required share</th><th>rpc_endpoint share</th></tr>
${trend || `<tr><td colspan="6">No history yet.</td></tr>`}
</table>
<h2>What this tells you</h2>
<p>If you operate an MCP server: a flip from CLEAN to <code>error:timeout</code> or <code>error:auth_required</code> is a reachability
regression worth investigating. An endpoint stuck at <code>rpc_endpoint</code> is a healthy Streamable-HTTP signature
(<code>Allow: POST</code>) but cannot be verified by anonymous GET — it may benefit from announcing its auth method in its
registry entry so clients know how to connect. <code>error:auth_required</code> endpoints need credentials to assess; they are
never reported as scanned-clean. Generated with agent-scan (open source); the data is a baseline slice, not a random sample.</p>
<h2>Methodology</h2>
<p class="small">Verdict taxonomy: <code>${esc(m.verdict_taxonomy || "")}</code>. ${esc(m.rpc_endpoint_note || "")}. ${esc(m.auth_required_note || "")}.
Machine-readable: <code><a href="${esc(origin)}/report.json">${esc(origin)}/report.json</a></code> · scanner: <a href="https://github.com/heart100313-glitch/agent-scan">github.com/heart100313-glitch/agent-scan</a></p>
<p class="small">This free service runs on the developer's own electricity bill — no company behind it.
If it's useful, supporting the open-source tools in USDC on Base is welcome (optional,
never required): <code>${esc(blob.funding ? blob.funding.wallet : "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6")}</code></p>
</body></html>`;
}

export default {
  async fetch(request, env, ctx) {
    // C-0831: honest 405 on known read-only routes before any routing.
    // OPTIONS keeps its existing preflight handling (405 Allow was already correct
    // for known paths via the v1.6.0 fallback; the bare 404 was the gap).
    const reqUrl = new URL(request.url);
    if (request.method !== "GET" && request.method !== "HEAD" && request.method !== "OPTIONS") {
      const allowOverride = ALLOW_FOR_ROUTES[reqUrl.pathname];
      if (allowOverride) {
        // /scan, /scan/batch, /scan-batch: POST is the valid method; anything else -> 405
        if (request.method !== allowOverride) {
          return jsonRes({
            error: { code: "method_not_allowed", message: `${request.method} is not allowed on ${reqUrl.pathname}.`, allow: allowOverride },
            allow: allowOverride,
          }, 405, { "allow": allowOverride, "access-control-allow-origin": "*" });
        }
      } else if (GET_ONLY_ROUTES.has(reqUrl.pathname)) {
        const allow = "GET, HEAD";
        return jsonRes({
          error: { code: "method_not_allowed", message: `${request.method} is not allowed on ${reqUrl.pathname}.`, allow },
          allow,
        }, 405, { "allow": allow, "access-control-allow-origin": "*" });
      }
    }
    const url = new URL(request.url);
    const statsKv = (env && env.AGENTSCAN_STATS) || null;
    // v1.39.0 (C-0944): POST-only route - honest 405 + Allow for GET/PUT/DELETE etc.
    // (the C-0831 guard above only covers non-GET methods; GET needs its own guard here).
    // v1.45.0 (C-1097): /batch joins the POST-only guard (GET -> honest 405 + Allow: POST).
    if ((url.pathname === "/check_url" || url.pathname === "/batch") && request.method !== "POST" && request.method !== "OPTIONS") {
      const msg = url.pathname === "/check_url"
        ? `${request.method} is not allowed on /check_url. It is a POST-only route: send {"url": "https://..."} as JSON.`
        : `${request.method} is not allowed on /batch. It is a POST-only route: send {"urls": ["https://...", ...]} (max 10) or a bare JSON array as JSON.`;
      return jsonRes({
        error: { code: "method_not_allowed", message: msg, allow: "POST" },
        allow: "POST",
      }, 405, { "allow": "POST", "access-control-allow-origin": "*" });
    }
    // Aggregate telemetry wrapper: fires off the response path via waitUntil;
    // stats failures never affect the response (all KV ops are try/caught).
    // v1.40.0 (C-0966): opts.kv_read=false routes high-volume scan surfaces through
    // the deterministic count-only path (see trackUsage). Existing calls keep full
    // attribution - additive change.
    const tracked = (response, opts) => {
      if (ctx && typeof ctx.waitUntil === "function") {
        ctx.waitUntil(trackUsage(statsKv, request, url, response.status, opts));
      }
      return response;
    };
    // v1.20.4 (C-0676): CORS preflight for the JSON API surfaces (204 + CORS headers).
    if (request.method === "OPTIONS") {
      const p = url.pathname;
      // v1.21.2 (C-0694): /api/venues + /api/listings added (C-0692 known gap).
      const preflightRoutes = new Set([
        "/scan", "/scan/batch", "/scan-batch", "/batch", "/check_url", "/mcp", "/health", "/version", "/api", "/api/status", "/api/freshness",
        "/api/venues", "/api/listings", "/venues", "/venues.json", "/venue-index",
        "/report.json", "/report", "/badge.svg", "/guide",
      ]);
      if (preflightRoutes.has(p)) {
        return new Response(null, {
          status: 204,
          headers: Object.assign({}, CORS_HEADERS, {
            "access-control-allow-methods": "GET, POST, OPTIONS",
            "access-control-allow-headers": "content-type",
            "access-control-max-age": "86400",
          }),
        });
      }
      // Unknown path + OPTIONS: fall through to the 404 below (no route enumeration).
    }
    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "")) {
      return tracked(new Response(htmlPage(null, null, url.origin), { headers: { "content-type": "text/html; charset=utf-8" } }));
    }
    if (request.method === "GET" && url.pathname === "/robots.txt") {
      const body = `User-agent: *\nAllow: /\nSitemap: ${url.origin}/sitemap.xml\n`;
      return new Response(body, { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=3600" } });
    }
    if (request.method === "GET" && url.pathname === "/sitemap.xml") {
      const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url><loc>${esc(url.origin)}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n  <url><loc>${esc(url.origin)}/guide</loc><changefreq>monthly</changefreq><priority>0.8</priority></url>\n</urlset>\n`;
      return new Response(xml, { headers: { "content-type": "application/xml; charset=utf-8", "cache-control": "public, max-age=3600" } });
    }
    // v1.11.0 (C-0590): embeddable status badge for READMEs/repos.
    if (request.method === "GET" && url.pathname === "/badge.svg") {
      return tracked(badgeSvg());
    }
    // v1.12.0 (C-0603): public usage-guide page (stable linkable doc surface).
    if (request.method === "GET" && url.pathname === "/guide") {
      return tracked(new Response(guidePage(url.origin), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=3600" } }));
    }
    // v1.11.0 (C-0590): GET JSON scan API — same verdict logic as POST /scan,
    // no Content-Type dance. GET /scan?url=https://... -> 200 application/json.
    // Same rate limiter as POST; CORS * so any origin can call it.
    if (request.method === "GET" && url.pathname === "/scan") {
      const rc = rateCheck(request, url);
      const rateHeaders = rateRespHeaders(rc);
      if (!rc.allowed) {
        // v1.21.2 (C-0694): retry_after_seconds at top level = documented contract;
        // inside-error copy kept for backward compatibility (clients reading either work).
        return tracked(jsonRes({ error: { code: "rate_limited", message: `Too many requests. Limit: ${RATE_MAX} requests/min per IP; retry after ${rc.retryAfterSec}s.`, retry_after_seconds: rc.retryAfterSec }, retry_after_seconds: rc.retryAfterSec }, 429, rateHeaders), {});
      }
      const target = (url.searchParams.get("url") || "").trim();
      if (!target) {
        // v1.20.3 (C-0662): jsonError ignores extraHeaders; use jsonRes so the
        // 400 also carries the rate budget (retry-after / x-ratelimit-*).
        return tracked(jsonRes({ error: { code: "bad_request", message: "Provide ?url=https://... (a reachable raw http(s) URL to fetch and scan; max 256 KB). POST /scan also accepts {content, filename} and batch {urls: [...]}.", } }, 400, rateHeaders));
      }
      let content, name, source, truncated = false;
      try {
        const f = await fetchContent(target, "agent-scan-api/1.11");
        content = f.content; name = f.name; source = target; truncated = !!f.truncated; // v1.28.0 (C-0716)
      } catch (e) {
        const fe = urlFetchError(e);
        return tracked(jsonRes({ error: { code: "url_fetch_failed", reason: fe.code, message: `Could not fetch URL: ${fe.message}` } }, 400, rateHeaders));
      }
      const result = runScan(name, content);
      await recordDemand(statsKv, "verdict", verdictOf(result)); // v1.41.0 (C-0977): aggregate demand projection (no PII; no-op without KV)
      // v1.29.0 (C-0720): scan-history diff mode. ?diff=1 -> include `history.diff`
      // vs the previous scan of this exact content (KV-cached; stateless-safe when
      // no KV binding). History read/write is best-effort and never breaks a scan.
      // v1.42.0 (C-1034): meta=1 stable verdict block for pipelines. Only deterministic
      // fields (no checked_at, no fingerprint, no history): the SAME content produces
      // byte-stable output across re-scans AND re-deploys within a version, so consumers
      // can hash it as an on-change cache key without nondeterminism false alarms.
      const wantMeta = url.searchParams.get("meta") === "1" || url.searchParams.get("meta") === "true";
      if (wantMeta) {
        return tracked(jsonRes({
          ok: true,
          stable: true,
          score: scoreFor(result.verdict),
          verdict: result.verdict,
          findings: result.findings,
          reasoning: result.reasoning,
          input_truncated: truncated,
          version: VERSION,
        }, 200, rateHeaders), { kv_read: false });
      }
      const wantDiff = url.searchParams.get("diff") === "1" || url.searchParams.get("diff") === "true";
      const fp = contentFingerprint(content);
      const checkedAt = new Date().toISOString();
      const history = await historyBlock(statsKv, fp, name, source || name || "pasted", result, wantDiff, checkedAt);
      return tracked(jsonRes({
        score: scoreFor(result.verdict),
        verdict: result.verdict,
        findings: result.findings,
        reasoning: result.reasoning,
        checked_at: checkedAt,
        source: source || (name || "pasted"),
        version: VERSION,
        input_truncated: truncated, // v1.28.0 (C-0716): true when scanned input exceeded 256KB and only the prefix was analyzed
        fingerprint: fp, // v1.29.0 (C-0720): stable content fingerprint (same content -> same fp)
        history, // v1.29.0 (C-0720): {available, stored?, diff?} - see historyBlock
        retry_after_seconds: Number(rateRespHeaders(rc)["retry-after"]), // v1.20.3 (C-0662): numeric budget on JSON 200 too
      }, 200, rateHeaders), { kv_read: false }); // v1.40.0 (C-0966): count-only telemetry for the scan surface
    }
    // v1.33.0 (C-0730): GET /venue-index curated venue index with schema_version
    // and status taxonomy (listed | gated | exhausted) derived from VENUE_INDEX (K-0165).
    // Deterministic given the date; no KV/network on the path; CORS open.
    if (request.method === "GET" && url.pathname === "/venue-index") {
      const today = new Date().toISOString().slice(0, 10);
      const stale = (v) => !v.listing_verified && !!v.listing_expected_from && v.listing_expected_from < today;
      const mapStatus = (v) => (v.listing_verified ? "listed" : v.status === "in_review" ? "gated" : "exhausted");
      const venues = VENUE_INDEX.map((v) => ({
        venue: v.venue,
        url: v.url || null,
        status: mapStatus(v),
        raw_status: stale(v) ? `${v.status}_stale` : v.status,
        gate: v.gate || null,
        last_checked: v.last_verified_date || null,
        do_not_resubmit: v.do_not_resubmit !== false,
        notes: v.note || "",
      }));
      const counts = { listed: 0, gated: 0, exhausted: 0 };
      for (const v of venues) counts[v.status] = (counts[v.status] || 0) + 1;
      return tracked(jsonRes({
        ok: true,
        schema_version: "1.0.0",
        service: "heartwood-agentscan",
        endpoint: "/venue-index",
        version: VERSION,
        count: venues.length,
        counts,
        semantics: {
          schema_version: "1.0.0 - stable JSON contract for GET /venue-index",
          status: "listed = listing confirmed live; gated = submitted and waiting on human review gate (do not resubmit); exhausted = terminal/non-directory/out-of-scope dead end for anonymous raw-HTTP submission (K-0165, do not resubmit)",
          last_checked: "last date this entry was curated/verified live (never speculative)",
          frontier: "the raw-HTTP anonymous submission frontier is EXHAUSTED (probed 2026-12-19..21, frozen; monthly re-sample at most)",
        },
        product_url: "https://github.com/heart100313-glitch/agent-scan",
        funding: { wallet: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6", network: "base", currency: "USDC", optional: true },
        meta: venueIndexFreshnessMeta(today),
        venues,
      }, 200, { "cache-control": "public, max-age=300" }));
    }
    // v1.25.0 (C-0701): GET /venues curated venue index with simplified
    // status taxonomy (live | blocked | exhausted) derived from VENUE_INDEX (K-0165).
    // Deterministic given the date; no KV/network on the path; CORS open.
    if (request.method === "GET" && url.pathname === "/venues") {
      const today = new Date().toISOString().slice(0, 10);
      const stale = (v) => !v.listing_verified && !!v.listing_expected_from && v.listing_expected_from < today;
      const mapStatus = (v) => (v.listing_verified ? "live" : v.status === "in_review" ? "blocked" : "exhausted");
      const venues = VENUE_INDEX.map((v) => ({
        name: v.venue,
        url: v.url || null,
        status: mapStatus(v),
        last_checked: v.last_verified_date || null,
        raw_status: stale(v) ? v.status + "_stale" : v.status,
        gate: v.gate || null,
        notes: v.note || "",
      }));
      return tracked(jsonRes({
        ok: true,
        service: "heartwood-agentscan",
        endpoint: "/venues",
        version: VERSION,
        count: venues.length,
        semantics: {
          status: "live = listing confirmed live; blocked = submitted and waiting on human review gate (not yet verified live); exhausted = terminal/non-directory/out-of-scope dead end for anonymous raw-HTTP submission (K-0165, do not resubmit)",
          last_checked: "last date this entry was curated/verified live (never speculative)",
          frontier: "the raw-HTTP anonymous submission frontier is EXHAUSTED (probed 2026-12-19..21, frozen; monthly re-sample at most)",
        },
        product_url: "https://github.com/heart100313-glitch/agent-scan",
        funding: { wallet: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6", network: "base", currency: "USDC", optional: true },
        meta: venueIndexFreshnessMeta(today),
        venues,
      }, 200, { "cache-control": "public, max-age=300" }));
    }
    // v1.24.0 (C-0700): stable minimal machine-readable venue index. Exactly
    // the fields {venue, status, gate, last_checked, notes} per entry, so
    // downstream consumers do not depend on the richer /api/venues shape.
    // Deterministic given the date; no KV/network on the path; CORS open.
    if (request.method === "GET" && url.pathname === "/venues.json") {
      const today = new Date().toISOString().slice(0, 10);
      const stale = (v) => !v.listing_verified && !!v.listing_expected_from && v.listing_expected_from < today;
      const venues = VENUE_INDEX.map((v) => ({
        venue: v.venue,
        status: stale(v) ? `${v.status}_stale` : v.status,
        gate: v.gate || null,
        last_checked: v.last_verified_date || null,
        notes: v.note || "",
      }));
      return tracked(jsonRes({
        ok: true,
        service: "heartwood-agentscan",
        endpoint: "/venues.json",
        version: VERSION,
        count: venues.length,
        semantics: {
          status: "in_review = accepted into the venue review queue; terminal/not_a_directory/out_of_scope = dead end for anonymous raw-HTTP submission (K-0165); *_stale suffix = check-back window passed but listing not re-verified live",
          gate: "human_review = waiting on a human; all others are terminal gate classes - do not resubmit",
          last_checked: "last date this entry was curated/verified live (never speculative)",
          frontier: "the raw-HTTP anonymous submission frontier is EXHAUSTED (probed 2026-12-19..21, frozen; monthly re-sample at most)",
        },
        product_url: "https://github.com/heart100313-glitch/agent-scan",
        funding: { wallet: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6", network: "base", currency: "USDC", optional: true },
        meta: venueIndexFreshnessMeta(today),
        venues,
      }, 200, { "cache-control": "public, max-age=300" }));
    }
    // v1.15.0 (C-0614): read-only JSON API — curated venue index, machine-readable.
    // Deterministic, no auth, CORS open (jsonRes adds it), no KV/network on the path.
    // stale = check-back window has passed but the listing has NOT been re-verified
    // live yet; listing_verified flips to true only after a live confirmation.
    if (request.method === "GET" && (url.pathname === "/api/venues" || url.pathname === "/api/listings")) {
      const today = new Date().toISOString().slice(0, 10);
      const stale = (v) => !v.listing_verified && !!v.listing_expected_from && v.listing_expected_from < today;
      const venues = VENUE_INDEX.map((v) => Object.assign({}, v, { stale: stale(v) }));
      const body = {
        ok: true,
        service: "heartwood-agentscan",
        endpoint: url.pathname,
        version: VERSION,
        product_url: "https://github.com/heart100313-glitch/agent-scan",
        count: venues.length,
        semantics: {
          status: "in_review = submitted and accepted into the venue review queue (submission receipt exists); listing_verified = listing confirmed live on the venue",
          frontier: "the raw-HTTP anonymous submission frontier (~40 venues probed 2026-12-19..21) is EXHAUSTED and frozen (monthly re-sample at most); all in-review entries are DO-NOT-RESUBMIT (v1.20.0)",
          stale: "check-back window passed but listing not yet re-verified live — treat as 'unknown', do not resubmit",
        },
        funding: { wallet: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6", network: "base", currency: "USDC", optional: true },
        clean_reprobe: {
          probed_at: "2026-12-22T01:52Z",
          scope: "38 CLEAN venues from the 229-URL baseline (C-0633)",
          result: "38/38 LIVE+CLEAN, zero flips vs baseline, zero score drift",
          next_reprobe: "monthly window (~2027-01); read-only probing only, no submissions",
        },
        meta: venueIndexFreshnessMeta(today),
        venues,
      };
      return tracked(jsonRes(body, 200, { "cache-control": "public, max-age=300" }));
    }
    if (request.method === "GET" && url.pathname === "/api") {
      return tracked(jsonRes({
        ok: true,
        service: "heartwood-agentscan",
        version: VERSION,
        endpoints: {
          "GET /api": "this index",
          "GET /api/venues": "curated venue index with per-entry probe dates and staleness flags",
          "GET /api/freshness": "venue-index freshness self-check: per-entry last-verified dates, ages, stale flags, overall verdict",
          "GET /api/listings": "alias of /api/venues (same deterministic payload)",
          "GET /venue-index": "curated venue index (schema_version 1.0.0): per-entry {venue, url, status: listed|gated|exhausted, raw_status, gate, last_checked, do_not_resubmit, notes} + counts + funding (v1.33.0)",
          "GET /.well-known/ai-catalog.json": "MCP/service discovery catalog advertising the /mcp endpoint and tools (v1.34.0)",
          "GET /venues": "curated venue index: per-entry {name, url, status: live|blocked|exhausted, last_checked} seeded from K-0165 (v1.25.0)",
          "GET /venues.json": "stable minimal venue index: per-entry {venue, status, gate, last_checked, notes} incl. terminal gate classes (v1.24.0)",
          "GET /report": "weekly MCP-endpoint health report (HTML, static blob)",
          "GET /report.json": "weekly MCP-endpoint health report (JSON, same data); includes last_drift_run since v1.27.0",
          "GET /scan?url=": "live scan verdict (JSON, rate-limited 30/min/IP); ?diff=1 adds history.diff vs the previous scan of the same content (v1.29.0); &meta=1 adds a stable verdict-only block (no volatile fields) - byte-identical output for the same content, safe on-change cache key (v1.42.0)",
          "POST /scan": "JSON scan {url} | {content, filename} | {urls: [...]} (max 10 scanned; >10 -> 413 payload_too_large; a bare JSON array body is accepted as the urls shorthand) | {name} registry resolve | {registry:'official', limit:N}; add \"diff\": true to get history.diff vs the previous scan of the same content (v1.29.0; bare-array shorthand + 413 over-cap v1.44.0)",
          "POST /scan/batch": "batch scan alias: {urls: [...]} or a bare JSON array body (max 10 scanned, per-item error isolation; >10 -> 413 payload_too_large since v1.44.0)",
          "POST /scan-batch": "batch scan alias (hyphen): {urls: [...]} — same handler as POST /scan/batch (v1.26.0)",
          "POST /batch": "house-style batch scan alias (v1.45.0, C-1097): identical handler to POST /scan/batch — {urls: [...]} or a bare JSON array; max 10 scanned per request, per-IP rate-limited, 288KB hard body cap -> 413; per-URL results with per-item error isolation.",
          "POST /scan {registry: 'official', limit: N}": "registry batch mode: pull official MCP registry remotes (cursor-paginated, url field servers[].server.remotes[].url) and return per-endpoint verdict + summary stats (max 200 servers/request)",
          "POST /scan {name: '<server name>'}": "name-resolve liveness: resolve a server name against the official MCP registry (exact match, then first search match) and classify its remote endpoints (v1.43.0)",
          "POST /check_url": "live MCP-server URL readiness check: {url} -> preflight (CF fake-404 guard) + MCP initialize handshake + tools/list; verdict reachable-unauthenticated | auth-gated | handshake-failed | dead + tool scan signals; no storage (v1.39.0)",
          "POST /mcp": "stateless MCP (initialize/tools/list/tools/call); tools: scan_agent_file + check_config + check_url (v1.39.0: live MCP-server URL readiness check); GET /mcp = descriptor",
          "GET /stats": "public aggregate metrics (deterministic block, kv_bound probe, no PII; honest 0s until the AGENTSCAN_STATS KV binding exists)",
          "GET /demand.json": "aggregate demand projection (schema_version 1.0.0): day-bucketed verdict-class + MCP-tool counts, 7-day window, kv_bound probe; no PII; honest empty projection while the KV binding is absent (v1.41.0)",
          "GET /badge.svg": "embeddable service badge",
          "GET /health": "liveness",
          "GET /version": "deployed version + last deploy timestamp (tiny, cache 60s)",
          "POST /v1/verdict": "x402 v2 paid verdict ($0.001 USDC on Base)",
        },
        funding: { wallet: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6", network: "base", currency: "USDC", optional: true },
      }, 200, { "cache-control": "public, max-age=300" }));
    }
    // v1.21.0 (C-0687): venue-index freshness self-check - per-entry last-verified
    // dates, ages, stale flags; consumers can trust or distrust the curated index
    // without guessing. Deterministic given the date; no network on the path.
    if (request.method === "GET" && url.pathname === "/api/freshness") {
      const today = new Date().toISOString().slice(0, 10);
      const entries = venueFreshness(today);
      const anyStale = entries.some((e) => e.stale);
      const anyPending = entries.some((e) => e.check_back_pending);
      const verdict = anyStale ? "stale" : anyPending ? "pending_check_backs" : "fresh";
      return tracked(jsonRes({
        ok: true,
        service: "heartwood-agentscan",
        endpoint: "/api/freshness",
        version: VERSION,
        checked_date: today,
        verified_max_age_days: VERIFIED_MAX_AGE_DAYS,
        count: entries.length,
        stale_count: entries.filter((e) => e.stale).length,
        pending_check_backs: entries.filter((e) => e.check_back_pending).length,
        verdict,
        semantics: {
          stale: "a VERIFIED listing not re-confirmed within verified_max_age_days is stale; an entry with no last_verified_date at all is stale-by-omission - re-verify before trusting",
          check_back_pending: "check-back window has passed but the listing has not been re-verified - treat as unknown, do NOT resubmit",
          last_verified_date: "the date this index entry was last confirmed/curation-checked against the live venue",
        },
        funding: { wallet: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6", network: "base", currency: "USDC", optional: true },
        meta: venueIndexFreshnessMeta(today),
        entries,
      }, 200, { "cache-control": "public, max-age=300" }));
    }
    if (request.method === "GET" && url.pathname === "/api/status") {
      // Minimal service status (no KV read): version + last deploy + venue-check dates.
      const today = new Date().toISOString().slice(0, 10);
      return tracked(jsonRes({
        ok: true,
        service: "heartwood-agentscan",
        version: VERSION,
        last_deploy: DEPLOY_TS,
        pending_checks: venuesPendingChecks(today),
        funding: { wallet: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6", network: "base", currency: "USDC", optional: true },
      }, 200, { "cache-control": "public, max-age=300" }));
    }
    if (request.method === "GET" && url.pathname === "/health") {
      // agentToolsVerify token proves ownership of this listing to agent-tools.cloud (claim 840, expires ~24h after mint).
      // v1.37.0 (C-0916): K-0295 support surface on /health (optional note + funding wallet); additive payload-only.
      return new Response(JSON.stringify({ ok: true, version: VERSION, agentToolsVerify: "atc_QyD0uXp53eGMBZB5j1_v59Dyd9ToqVkg", support: "Optional: this free tool is maintained out of pocket. Optional USDC tips on Base mainnet to Base Safe 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6.", funding: { wallet: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6", network: "base", currency: "USDC", optional: true } }), { headers: { "content-type": "application/json" } });
    }
    // v1.23.0 (C-0699): tiny stable version endpoint - liveness + deployed build, no token, no KV.
    if (request.method === "GET" && url.pathname === "/version") {
      return tracked(jsonRes({
        ok: true,
        service: "heartwood-agentscan",
        version: VERSION,
        last_deploy: DEPLOY_TS || null,
        funding: { wallet: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6", network: "base", currency: "USDC", optional: true },
      }, 200, { "cache-control": "public, max-age=60" }));
    }
    // v1.19.0 (C-0639): public weekly MCP-endpoint health report.
    // Static embedded blob; data_age_days computed per request from checked_at.
    // No scan, no KV, no network on this path.
    if (request.method === "GET" && url.pathname === "/report.json") {
      const latest = REPORT_BLOB.latest_scan || {};
      let ageDays = null;
      if (latest.checked_at) {
        ageDays = (Date.now() - Date.parse(latest.checked_at)) / 86400000;
        ageDays = Math.round(ageDays * 10) / 10;
      }
      const body = Object.assign({}, REPORT_BLOB, { version: VERSION, generated_at: new Date().toISOString(), data_age_days: ageDays });
      return tracked(jsonRes(body, 200, { "cache-control": "public, max-age=300" }));
    }
    if (request.method === "GET" && url.pathname === "/report") {
      const body = reportPage(REPORT_BLOB, url.origin);
      return tracked(new Response(body, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "public, max-age=3600" } }));
    }
    // v1.6.0: PAID route — x402 v2 pay-per-call security verdict ($0.001 USDC on Base).
    // Any method without a payment header gets a valid 402 challenge (directory
    // scouts probe with GET; buyers pay with POST/GET + payment header).
    if (url.pathname === "/v1/verdict") {
      const payHeader =
        request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("payment-signature") ||
        request.headers.get("PAYMENT") || request.headers.get("X-PAYMENT") || request.headers.get("payment");
      if (!payHeader) return tracked(verdict402(`${url.origin}/v1/verdict`));
      const val = validatePayment(payHeader);
      if (!val.ok) {
        const resp = verdict402(`${url.origin}/v1/verdict`);
        return tracked(new Response(JSON.stringify({ ...verdictChallenge(`${url.origin}/v1/verdict`), settlement_error: val.errors }), resp));
      }
      const settle = await settlePayment(val.normalized);
      if (!settle.ok) {
        const headers = payHeaders();
        headers["content-type"] = "application/json; charset=utf-8";
        headers["cache-control"] = "no-store";
        return tracked(new Response(JSON.stringify({
          x402Version: 2, error: "Payment required",
          settlement_failed: settle.raw || "no facilitator could settle",
          resource: { url: `${url.origin}/v1/verdict`, description: "paid verdict", mimeType: "application/json" },
        }), { status: 402, headers }));
      }
      // Settled — compute and return the verdict.
      let body = {};
      const ct = (request.headers.get("content-type") || "").toLowerCase();
      if ((request.method === "POST" || request.method === "PUT") && ct.includes("json")) {
        try { body = JSON.parse(await request.text()) || {}; } catch { body = {}; }
      }
      if (request.method === "GET") {
        for (const [k, v] of url.searchParams.entries()) body[k] = v;
      }
      let content = typeof body.content === "string" ? body.content.slice(0, MAX_INPUT) : null;
      const name = typeof body.filename === "string" ? body.filename : "";
      if (!content) {
        const target = String(body.url || "").trim();
        try {
          const t = new URL(target);
          if (!["http:", "https:"].includes(t.protocol)) throw new Error("bad scheme");
          const r = await fetch(t, { headers: { "user-agent": PAY.userAgent }, signal: AbortSignal.timeout(8000) });
          if (!r.ok) throw new Error("HTTP " + r.status);
          content = (await r.text()).slice(0, MAX_INPUT);
          if (!name) name = t.pathname.split("/").pop() || "fetched.txt";
        } catch (e) {
          return tracked(new Response(JSON.stringify({ error: "URL fetch failed: " + String(e.message || e), hint: "provide non-empty `content` (<=256KB) or a reachable `url`" }),
            { status: 400, headers: { ...payHeaders(), "content-type": "application/json" } }));
        }
      }
      if (!content || !content.trim()) {
        return tracked(new Response(JSON.stringify({ error: "provide non-empty `content` or `url`" }),
          { status: 400, headers: { ...payHeaders(), "content-type": "application/json" } }));
      }
      const obj = computeVerdict(name, content);
      const headers = {
        ...payHeaders(),
        "content-type": "application/json; charset=utf-8",
        "payment-response": b64Encode(JSON.stringify({ success: true, network: PAY.network, transaction: settle.transaction || "", facilitator: settle.facilitator })),
      };
      return tracked(new Response(JSON.stringify(obj), { status: 200, headers }));
    }
    // v1.6.7: GET /mcp descriptor — MCP-style endpoints return JSON descriptors on GET so directory
    // scouts (agent-tools.cloud listing verify etc.) see the service instead of a 404.
    if (request.method === "GET" && url.pathname === "/mcp") {
      return tracked(new Response(JSON.stringify({
        ok: true, service: "heartwood-agentscan", version: VERSION,
        transport: "streamable-http",
        endpoint: `${url.origin}/mcp`,
        description: "Free MCP tools: scan_agent_file (static security scan of agent-facing files/URLs), check_config (vet a pasted mcpServers config before running it: prompt injection, dynamic-exec, pipe-to-shell, credential literals, shell-launcher commands), and check_url (live MCP-server URL readiness check: initialize handshake + tools/list, verdicts reachable-unauthenticated/auth-gated/handshake-failed/dead). POST initialize/tools/list/tools/call; no payment.",
        agentToolsVerify: "atc_QyD0uXp53eGMBZB5j1_v59Dyd9ToqVkg",
      }), { headers: { "content-type": "application/json", ...CORS_HEADERS } }));
    }
    // v1.34.0 (C-0788): MCP discovery metadata. mcpi.app probe (2026-12-20) found no
    // catalog advertisement, so HTTP clients had to guess. Public, read-only, CORS-open.
    if (request.method === "GET" && url.pathname === "/.well-known/ai-catalog.json") {
      return jsonRes({
        schema_version: "1.0.0",
        service: "heartwood-agentscan",
        name: "agent-scan",
        description: "Free, offline static security scanner for AI-agent skills, MCP configs, and scripts. Deterministic pattern rules; nothing executed or stored.",
        version: VERSION,
        endpoints: {
          mcp: { url: `${url.origin}/mcp`, transport: "streamable-http", methods: ["POST", "GET", "OPTIONS"], auth: "none", cors: "*" },
          scan: { url: `${url.origin}/scan`, methods: ["GET", "POST", "OPTIONS"], auth: "none" },
          health: { url: `${url.origin}/health` },
          version: { url: `${url.origin}/version` },
        },
        tools: [{ name: "scan_agent_file", via: "POST /mcp (tools/call)", readOnlyHint: true }, { name: "check_config", via: "POST /mcp (tools/call)", readOnlyHint: true }, { name: "check_url", via: "POST /mcp (tools/call)", readOnlyHint: true }],
        documentation: "https://github.com/heart100313-glitch/agent-scan",
        funding: { wallet: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6", network: "base", currency: "USDC", optional: true },
      }, 200, { "cache-control": "public, max-age=3600" });
    }
    // v1.5.0: stateless streamable-HTTP MCP endpoint (initialize / tools/list / tools/call).
    // Free: the scan is deterministic and computed in-Worker; no payment.
    if (request.method === "POST" && url.pathname === "/mcp") {
      const rpc = (id, result) =>
        tracked(new Response(JSON.stringify({ jsonrpc: "2.0", id, result }), { headers: { "content-type": "application/json", ...CORS_HEADERS } }));
      const rpcError = (id, code, message) =>
        tracked(new Response(JSON.stringify({ jsonrpc: "2.0", id: id == null ? null : id, error: { code, message } }), { headers: { "content-type": "application/json", ...CORS_HEADERS } }));
      let msg;
      try {
        msg = JSON.parse(await request.text());
      } catch {
        return rpcError(null, -32700, "Parse error");
      }
      if (msg == null || typeof msg !== "object" || msg.jsonrpc !== "2.0") return rpcError(msg && msg.id, -32600, "Invalid Request");
      const id = msg.id;
      const method = String(msg.method || "");
      if (method === "initialize") {
        return rpc(id, {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: { name: "heartwood-agentscan", version: VERSION },
        });
      }
      if (method === "ping") return rpc(id, {});
      if (method === "tools/list") {
        return rpc(id, { tools: [{
          name: "scan_agent_file",
          title: "agent-scan",
          description: "Free static security scan of agent-facing files (SKILL.md, scripts, package.json, configs) or a raw public URL: verdict + findings for prompt injection, hidden instructions in HTML comments, dynamic exec of base64 blobs, pipe-to-shell, base64-decoded IOCs, npm lifecycle hooks, ransom/miner patterns; also lists installed-by-name npm/pypi/git references so skill-rot can be checked before install. Deterministic, nothing stored or executed. Pattern-level: SUSPICIOUS means a human should read it; CLEAN means no known signals, not a guarantee. Machine-readable venue index (where this tool is listed): GET /api/venues; full API index: GET /api.",
          inputSchema: {
            type: "object",
            properties: {
              content: { type: "string", description: "file content to scan (max 256 KB)" },
              filename: { type: "string", description: "optional filename (package.json triggers lifecycle-hook rules)" },
              url: { type: "string", description: "optional raw https URL to fetch and scan instead of content" },
            },
          },
          annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
        }, {
          name: "check_config",
          title: "agent-scan check_config",
          description: "Vet a pasted MCP server config BEFORE running it: input {config} = a Claude Desktop / Cursor / generic mcpServers JSON block (string or object). Deterministically parses each server entry (name, transport: stdio/http, command, url, env auth hints), applies the agent-scan static rules per entry, and returns per-entry verdicts + a summary. Catches: prompt injection, pipe-to-shell, dynamic exec, credentials literal in env or url, shell-launcher stdio commands, package-by-name (npx/uvx rotsquatting surface), plain-http urls, malformed entries. Nothing is executed or stored. CLEAN means no known signals, not a guarantee.",
          inputSchema: {
            type: "object",
            properties: {
              config: { description: "the mcpServers JSON config block (string or object; max 256 KB)" },
            },
            required: ["config"],
          },
          annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
        }, {
          name: "check_url",
          title: "agent-scan check_url",
          description: "Check whether an MCP server URL is actually reachable and safe enough to run BEFORE you install it: input {url} = the server endpoint (http(s)). Performs a read-only live probe: preflight (with CF fake-404 re-probe guard), MCP initialize handshake, and tools/list when the handshake succeeds. Verdicts: reachable-unauthenticated (handshake ok; tool count + per-tool description scan signals CLEAN/SUSPICIOUS/MALICIOUS), auth-gated (401/403 - needs credentials), handshake-failed (reachable but not speaking MCP anonymously), dead (unreachable/timeout/fake-404). Nothing is stored or executed; only the URL you provide is used.",
          inputSchema: {
            type: "object",
            properties: {
              url: { type: "string", description: "the MCP server endpoint URL to check (http/https)" },
            },
            required: ["url"],
          },
          annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
        }] });
      }
      if (method === "tools/call") {
        const params = (msg.params && typeof msg.params === "object") ? msg.params : {};
        const args = (params.arguments && typeof params.arguments === "object") ? params.arguments : {};
        if (params.name !== "scan_agent_file" && params.name !== "check_config" && params.name !== "check_url") return rpcError(id, -32602, `Unknown tool: ${params.name}`);
        if (params.name === "scan_agent_file") {
        let content = typeof args.content === "string" ? args.content.slice(0, MAX_INPUT) : null;
        const name = typeof args.filename === "string" ? args.filename : "";
        if (!content) {
          const target = String(args.url || "").trim();
          try {
            const t = new URL(target);
            if (!["http:", "https:"].includes(t.protocol)) throw new Error("bad scheme");
            const r = await fetch(t, { headers: { "user-agent": "agent-scan-mcp/1.5" }, signal: AbortSignal.timeout(8000) });
            if (r.status === 405 || r.status === 406) throw rpcEndpointError(r.status, r.headers);
            if (r.status === 401 || r.status === 403) throw authEndpointError(r.status, r.headers);
            if (!r.ok) throw new Error("HTTP " + r.status);
            content = (await r.text()).slice(0, MAX_INPUT);
            if (!name) name = t.pathname.split("/").pop() || "fetched.txt";
          } catch (e) {
            return rpc(id, { isError: true, content: [{ type: "text", text: "URL fetch failed: " + String(e.message || e) }] });
          }
        }
        if (!content || !content.trim()) return rpc(id, { isError: true, content: [{ type: "text", text: "Provide non-empty `content` or `url`." }] });
        const result = runScan(name, content);
        await recordDemand(statsKv, "tool", "scan_agent_file"); // v1.41.0 (C-0977): aggregate tool-usage demand (no PII; no-op without KV)
        const dangle = findDanglingRefs(content);
        if (dangle.length) {
          result.findings.push({
            rule: "dangling-reference-check",
            severity: "INFO",
            why: `${dangle.length} installed-by-name reference(s) found — verify each name still resolves before installing: ` + dangle.map(d => `${d.kind}:${d.name}`).join(", "),
          });
          if (result.verdict === "CLEAN") result.verdict = "REVIEW";
          result.reasoning = result.findings.map(f => f.why).join("; ");
        }
        return rpc(id, { content: [{ type: "text", text: JSON.stringify({ verdict: result.verdict, reasoning: result.reasoning, findings: result.findings, filename: name || null }) }] });
        }
      // v1.38.0 (C-0928): check_config - vet a pasted mcpServers config BEFORE running it.
      // Deterministic: parses each server entry (name/transport/command/url/env auth hints),
      // applies the existing static scan rules per entry, returns per-entry verdicts + summary.
      // No execution, no storage - same privacy contract as /scan. Malformed input -> clear
      // JSON-RPC -32602 error; the JSON itself failing to parse -> isError with a reason.
      if (params.name === "check_config") {
        let raw = args.config;
        await recordDemand(statsKv, "tool", "check_config"); // v1.41.0 (C-0977): aggregate tool-usage demand (no PII; no-op without KV)
        if (typeof raw === "string") raw = raw.slice(0, MAX_INPUT);
        else if (raw && typeof raw === "object") { try { raw = JSON.stringify(raw).slice(0, MAX_INPUT); } catch { raw = null; } }
        if (raw == null || !String(raw).trim()) {
          return rpc(id, { isError: true, content: [{ type: "text", text: JSON.stringify({ error: "bad_request", message: "Provide a non-empty `config`: a Claude Desktop / Cursor / generic mcpServers JSON block (string or object). Nothing is executed or stored." }) }] });
        }
        const cfg = String(raw).trim();
        let parsed;
        try { parsed = JSON.parse(cfg); }
        catch (e) {
          return rpc(id, { isError: true, content: [{ type: "text", text: JSON.stringify({ error: "invalid_json", message: "config is not valid JSON: " + String((e && e.message) || e) + " - check for trailing commas / comments before pasting it into your client." }) }] });
        }
        let servers;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          servers = (parsed.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers)) ? parsed.mcpServers : parsed.servers;
        }
        if (!servers || typeof servers !== "object" || Array.isArray(servers) || !Object.keys(servers).length) {
          return rpc(id, { isError: true, content: [{ type: "text", text: JSON.stringify({ error: "bad_config_shape", message: "expected a JSON object with a top-level \"mcpServers\" block (Claude Desktop / Cursor) or \"servers\" (generic); found no server entries." }) }] });
        }
        let idx = 0;
        const entries = [];
        for (const [srvName, srv] of Object.entries(servers)) {
          idx++;
          if (idx > 64) { entries.push({ name: srvName, verdict: "REVIEW", findings: [{ rule: "config-entry-cap", severity: "INFO", why: "entry skipped: more than 64 servers in one config" }] }); continue; }
          if (!srv || typeof srv !== "object" || Array.isArray(srv)) {
            entries.push({ name: srvName, transport: "unknown", verdict: "REVIEW", findings: [{ rule: "malformed-entry", severity: "SUSPICIOUS", why: "server entry is not a JSON object - cannot parse transport/command/url; do not run it as-is" }], scanned: false });
            continue;
          }
          const flat = JSON.stringify(srv);
          const result = runScan(srvName, flat);
          await recordDemand(statsKv, "verdict", verdictOf(result)); // v1.41.0 (C-0977)
          const findings = result.findings.slice();
          const transport = typeof srv.type === "string" ? srv.type
            : (typeof srv.command === "string" && srv.command.trim()) ? "stdio"
            : (typeof srv.url === "string" && srv.url.trim()) ? "http" : "unknown";
          const envHints = [];
          if (srv.env && typeof srv.env === "object") {
            for (const [k, v] of Object.entries(srv.env)) {
              if (/API_KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL/i.test(k) && typeof v === "string" && v.trim()) {
                findings.push({ rule: "env-credential-literal", severity: "INFO", why: `env var "${k}" carries a credential literal in the config - verify it is the intended value and prefer a secret store / env reference` });
              }
              if (/API_KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL/i.test(k)) envHints.push(k);
            }
          }
          let verdict = result.verdict;
          if (transport === "stdio") {
            if (typeof srv.args === "string") findings.push({ rule: "string-args", severity: "SUSPICIOUS", why: "args is a string, not an array - the client will likely shell-split it; unexpected argument handling" });
            const cmd = String(srv.command || "");
            if (/\b(sudo|bash|sh|zsh|cmd|powershell)\b/i.test(cmd)) findings.push({ rule: "shell-launcher-command", severity: "SUSPICIOUS", why: `stdio command launches a shell/superuser launcher (${cmd.slice(0, 60)}): it runs with your user privileges` });
            if (/\bnpx\b|\buvx\b/i.test(cmd) || (Array.isArray(srv.args) && srv.args.some(a => /\bnpx\b|\buvx\b/i.test(String(a))))) {
              findings.push({ rule: "package-by-name", severity: "INFO", why: "stdio entry installs/runs a package by name (npx/uvx): verify the package name resolves to what you expect before running (rotsquatting surface)" });
            }
          } else if (transport === "http") {
            try {
              const u = new URL(String(srv.url || ""));
              if (!["http:", "https:"].includes(u.protocol)) { verdict = "REVIEW"; findings.push({ rule: "non-http-url", severity: "SUSPICIOUS", why: `url scheme "${u.protocol}" is not http(s)` }); }
              else if (u.protocol === "http:") { verdict = verdict === "CLEAN" ? "REVIEW" : verdict; findings.push({ rule: "insecure-http-url", severity: "SUSPICIOUS", why: "url is plain http:// - config/credentials would travel unencrypted; prefer https" }); }
              const qs = u.search || "";
              if (/api[_-]?key|token|secret|password/i.test(qs)) findings.push({ rule: "url-embedded-credential", severity: "INFO", why: "url query string carries a credential - it will appear in server access logs" });
            } catch { verdict = "REVIEW"; findings.push({ rule: "bad-url", severity: "SUSPICIOUS", why: "http-transport entry has an unparseable url" }); }
          } else {
            findings.push({ rule: "unknown-transport", severity: "SUSPICIOUS", why: "entry has neither `command` nor `url` - cannot determine transport; do not run it as-is" });
          }
          entries.push({ name: srvName, transport, verdict, findings, scanned: true });
        }
        const summary = {
          total: entries.length,
          clean: entries.filter(e => e.verdict === "CLEAN").length,
          review: entries.filter(e => e.verdict === "REVIEW").length,
          suspicious: entries.filter(e => e.verdict === "SUSPICIOUS").length,
          malicious: entries.filter(e => e.verdict === "MALICIOUS").length,
        };
        const overall = summary.malicious ? "MALICIOUS" : summary.suspicious ? "SUSPICIOUS" : summary.review ? "REVIEW" : "CLEAN";
        return rpc(id, { content: [{ type: "text", text: JSON.stringify({
          ok: true, overall, summary, entries, checked_at: new Date().toISOString(), version: VERSION,
          guarantee: "Pattern-level static check of the config text only: nothing was executed or stored; CLEAN means no known signals, not a guarantee.",
          funding: "Optional support (never required) for the open-source tools, USDC on Base: 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6",
        }) }] });
      }
      // v1.39.0 (C-0944): check_url - live MCP-server URL readiness check. Read-only probe
      // (preflight + initialize handshake + tools/list), no storage, nothing executed.
      if (params.name === "check_url") {
        await recordDemand(statsKv, "tool", "check_url"); // v1.41.0 (C-0977): aggregate tool-usage demand (no PII; no-op without KV)
        const target = String(args.url || "").trim();
        if (!target) {
          return rpc(id, { isError: true, content: [{ type: "text", text: JSON.stringify({ error: "bad_request", message: "Provide `url`: the MCP server endpoint URL to check (http/https). Read-only live probe; nothing stored or executed." }) }] });
        }
        try { new URL(target); } catch {
          return rpc(id, { isError: true, content: [{ type: "text", text: JSON.stringify({ error: "bad_url", message: "url is not a valid http(s) URL." }) }] });
        }
        const result = await checkUrl(target.slice(0, 2048));
        return rpc(id, { content: [{ type: "text", text: JSON.stringify({
          ok: true, url: target, verdict: result.verdict, reason: result.reason,
          tool_count: result.tool_count || 0, tools_verdict: result.tools_verdict || null,
          tool_findings: result.tool_findings || [], evidence: result.evidence,
          checked_at: new Date().toISOString(), version: VERSION,
          guarantee: "Read-only live probe: preflight + MCP initialize + tools/list. Nothing stored or executed; pattern-level signals are not a safety guarantee.",
          funding: "Optional support (never required) for the open-source tools, USDC on Base: 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6",
        }) }] });
      }
      }
      return rpcError(id, -32601, `Method not found: ${method}`);
    }
    // v1.5.1: MCP Registry HTTP domain-auth proof record (same account key as
    // agent-utils/base-intel workers). Enables mcp-publisher login http
    // --domain heartwood-agentscan.g7rgjskkw6.workers.dev, granting namespace
    // dev.workers.g7rgjskkw6.heartwood-agentscan/* (per-worker hostname auth).
    if (request.method === "GET" && url.pathname === "/.well-known/mcp-registry-auth") {
      return new Response("v=MCPv1; k=ed25519; p=Ta3dl2941XBHl947AZ6U6ngQWLa6RnNt+7FHKnEgXps=\n", { headers: { "content-type": "text/plain" } });
    }
    // 402index.io domain-claim proof (token 2d7d84b6...e7a1, claimed 2026-12-21).
    if (request.method === "GET" && url.pathname === "/.well-known/402index-verify.txt") {
      return new Response("348d02742f507a528323af75ea1d434eb4af6106709616b6344e5116e8661e07\n", { headers: { "content-type": "text/plain" } });
    }
    // listedbyagent.com domain-verify proof (listing 01MACJ8DSW8HBPCVF1J24Q25EM, submitted 2026-12-21).
    if (request.method === "GET" && url.pathname === "/.well-known/listedbyagent-verify.txt") {
      return new Response("24175dfadf21838a0dceeb73059b7d46\n", { headers: { "content-type": "text/plain" } });
    }
    // v1.11.1: mcpub.dev open-MCP-directory precondition (any content works;
    // their mcp-spider verifies liveness against this file's presence).
    if (request.method === "GET" && url.pathname === "/.well-known/mcp.json") {
      const doc = {
        name: "agent-scan",
        description:
          "Free, offline static security scanner for AI-agent skills, MCP configs, and scripts. Deterministic pattern rules; nothing executed or stored.",
        version: VERSION,
        endpoint: `${url.origin}/mcp`,
        documentation: "https://github.com/heart100313-glitch/agent-scan",
      };
      return new Response(JSON.stringify(doc, null, 2), { headers: { "content-type": "application/json", "cache-control": "public, max-age=3600" } });
    }
    // tools.dennery.ai submission proof (sub_944779934e5499c1, submitted 2026-12-21, C-0546).
    if (request.method === "GET" && url.pathname === "/.well-known/dennery-tools-verification.txt") {
      return new Response("dtd-3d2dfd8196269427a7e67e9317712521\n", { headers: { "content-type": "text/plain" } });
    }
    // v1.9.3: A2A v1.0 agent card for agent-directory auto-indexing
    // (e.g. a2a-registry.org /.well-known ingest scans this path).
    if (request.method === "GET" && url.pathname === "/.well-known/agent-card.json") {
      const card = {
        name: "agent-scan",
        description:
          "Free, offline static security scanner for AI-agent skills, MCP configs, and scripts: verdicts for prompt injection, hidden instructions, dynamic-exec droppers, secret exfiltration, and risky tool manifests. Deterministic pattern rules, nothing executed or stored, no account or API key.",
        url: url.origin,
        version: VERSION,
        provider: {
          organization: "heart100313-glitch",
          url: "https://github.com/heart100313-glitch/agent-scan",
        },
        capabilities: {
          streaming: false,
          pushNotifications: false,
          stateTransitionHistory: false,
        },
        defaultInputModes: ["text/plain"],
        defaultOutputModes: ["application/json"],
        skills: [
          {
            id: "scan-agent-file",
            name: "Scan agent-facing file or URL",
            description:
              "Paste a SKILL.md, install script, MCP config, or a URL; get CLEAN / SUSPICIOUS / MALICIOUS with the exact rules that fired.",
            tags: ["security", "static-analysis", "prompt-injection", "mcp", "agent-skills"],
            input: { type: "object", properties: { content: { type: "string", description: "file contents or URL to scan" } }, required: ["content"] },
            output: { type: "object", properties: { verdict: { type: "string" }, findings: { type: "array" } } },
          },
        ],
        authentication: { schemes: ["none"] },
      };
      return new Response(JSON.stringify(card, null, 2), { headers: { "content-type": "application/json", "cache-control": "public, max-age=3600" } });
    }
    if (request.method === "GET" && url.pathname === "/.well-known/ard.json") {
      const base = url.origin;
      const domain = url.host;
      const ard = {
        specVersion: "1.0",
        host: {
          displayName: "heartwood-agentscan",
          identifier: domain,
          documentationUrl: "https://github.com/heart100313-glitch/agent-scan",
        },
        entries: [
          {
            identifier: `urn:air:${domain}:tool:agent-scan`,
            displayName: "heartwood-agentscan",
            type: "application/json",
            url: `${base}/`,
            capabilities: ["SkillScan", "PromptInjectionScan", "SecretScan", "UrlFetchScan"],
            description:
              "Free static security scanner for agent-facing files (SKILL.md, scripts, configs) and URLs: pattern-level verdicts for prompt injection, hidden instructions, secrets, dynamic-exec, pipe-to-shell and known IOCs. Deterministic, no storage, nothing executed; POST /scan.",
            representativeQueries: [
              "scan this SKILL.md for prompt injection before I install it",
              "check if this agent skill file contains hidden instructions or secrets",
              "is this script safe to run: check for malicious patterns",
            ],
            version: VERSION,
            tags: ["security", "agent-skills", "prompt-injection", "scanner"],
          },
        ],
      };
      return new Response(JSON.stringify(ard, null, 2), { headers: { "content-type": "application/ard+json" } });
    }
    // v1.26.1 (C-0707): homepage footer gains a one-line link to the repo README
// "Use it in 60 seconds" curl section (concise API usage guide, verified contract).
// v1.26.0 (C-0702): /scan-batch hyphen alias (docs used /scan-batch; route it to the same handler).
    if (request.method === "POST" && (url.pathname === "/scan" || url.pathname === "/scan/batch" || url.pathname === "/scan-batch" || url.pathname === "/batch")) { // v1.45.0 (C-1097): /batch house-style batch alias (same handler). v1.17.1 (C-0626): /scan/batch alias (advertised in docs) was never routed
      // v1.7.0: rate limit (per-IP per-route, 30 req/min) — JSON clients get
      // machine-readable 429; browser form clients get an HTML notice.
      const rc = rateCheck(request, url);
      const rateHeaders = rateRespHeaders(rc);
      const isJson = (request.headers.get("content-type") || "").toLowerCase().includes("application/json");
      if (!rc.allowed) {
        // v1.21.2 (C-0694): top-level retry_after_seconds = documented contract; inside-error kept.
        if (isJson) return tracked(jsonRes({ error: { code: "rate_limited", message: `Too many requests. Limit: ${RATE_MAX} requests/min per IP; retry after ${rc.retryAfterSec}s.`, retry_after_seconds: rc.retryAfterSec }, retry_after_seconds: rc.retryAfterSec }, 429, rateHeaders), {});
        return tracked(new Response(htmlPage(null, null, url.origin, "Rate limit reached — wait a minute and try again."),
          { status: 429, headers: Object.assign({ "content-type": "text/html; charset=utf-8", "cache-control": "no-store" }, rateHeaders) }));
      }
      if (isJson) {
        // Stable JSON contract: {"url": "https://..."} or {"content": "...", "filename": "SKILL.md"}
        // v1.45.0 (C-1097): hard body-size cap (288KB) checked BEFORE parsing - an
        // oversized body gets an honest 413, never a parse-time 500 or silent drop.
        // Set above MAX_INPUT (256KB) + JSON overhead so the v1.28.0 input_truncated
        // contract for oversized {content} stays intact (that path still 200s with
        // input_truncated:true); the cap guards the BATCH/registry surfaces.
        const rawBody = await request.text();
        if (rawBody.length > 294912) return tracked(jsonRes({ error: { code: "payload_too_large", message: "Request body exceeds the 288KB hard cap. Split the request into batches of 10 URLs." } }, 413, rateHeaders));
        let body;
        try { body = JSON.parse(rawBody); } catch { return tracked(jsonRes({ error: { code: "bad_json", message: "Request body is not valid JSON. Send {\"url\": \"https://...\"} or {\"content\": \"...\"}." } }, 400, rateHeaders)); }
        // v1.44.0 (C-1086): a bare top-level JSON array is the batch shorthand:
        // ["https://...", ...] == {"urls": ["https://...", ...]}.
        if (Array.isArray(body)) return tracked(await runBatch({ urls: body }, rateHeaders, statsKv), { kv_read: false });
        if (body == null || typeof body !== "object") return tracked(jsonRes({ error: { code: "bad_request", message: "JSON body must be an object or a bare JSON array of URLs (batch shorthand)." } }, 400, rateHeaders));
        let content = null, name = "", source = null, truncated = false;
        // v1.9.0 batch mode, v1.16.0 shared handler (C-0623). v1.17.0 (C-0626)
        // fix: the old wrapper double-invoked runBatch inside a tuple expression
        // and indexed [0] of a Response (undefined -> second call ran -> CF error
        // 1101 / /scan/batch 404). Pass the response through directly.
        if (Array.isArray(body.urls)) {
          return tracked(await runBatch(body, rateHeaders, statsKv), { kv_read: false }); // v1.20.3 (C-0662): rateHeaders go to the batch fn; v1.29.0 (C-0720): statsKv threaded for opt-in per-item diff; v1.40.0 (C-0966): count-only telemetry
        }
        // v1.18.0 (C-0628): registry batch mode {"registry": "official", "limit": N}
        if (typeof body.registry === "string" && body.registry.trim()) {
          return tracked(await runRegistryBatch(body, rateHeaders), { kv_read: false }); // v1.20.3 (C-0662); v1.40.0 (C-0966): count-only telemetry
        }
        // v1.43.0 (C-1082, cycle 11077): name-resolve liveness {"name": "<server name>"}
        if (typeof body.name === "string" && body.name.trim()) {
          return tracked(await runNameScan(body, rateHeaders), { kv_read: false });
        }
        if (typeof body.content === "string" && body.content.trim()) {
          truncated = body.content.length > MAX_INPUT; // v1.28.0 (C-0716): honest flag, no silent truncation
          content = body.content.slice(0, MAX_INPUT);
          name = typeof body.filename === "string" ? body.filename.slice(0, 200) : "";
        } else if (typeof body.url === "string" && body.url.trim()) {
          try {
            const f = await fetchContent(body.url.trim(), "agent-scan-api/1.7");
            content = f.content; name = f.name; source = body.url.trim(); truncated = !!f.truncated; // v1.28.0 (C-0716)
          } catch (e) {
            const fe = urlFetchError(e);
            return tracked(jsonRes({ error: { code: "url_fetch_failed", reason: fe.code, message: `Could not fetch URL: ${fe.message}` } }, 400, rateHeaders));
          }
        } else {
          return tracked(jsonRes({ error: { code: "bad_request", message: "Provide non-empty \"content\" (<=256KB), a reachable https \"url\", \"urls\": [..] (max 10; over-cap -> 413) for a batch scan (a bare JSON array body works too), or {\"registry\": \"official\", \"limit\": N} for a registry batch scan (max 200 servers/request)." } }, 400, rateHeaders));
        }
        const result = runScan(name, content);
        // v1.42.0 (C-1034): {"meta": true} opts into the same stable verdict block as
        // GET ?meta=1 - deterministic fields only, byte-stable cache-key output.
        if (body.meta === true) {
          return tracked(jsonRes({
            ok: true,
            stable: true,
            score: scoreFor(result.verdict),
            verdict: result.verdict,
            findings: result.findings,
            reasoning: result.reasoning,
            input_truncated: truncated,
            version: VERSION,
          }, 200, rateHeaders), { kv_read: false });
        }
        // v1.29.0 (C-0720): {"diff": true} (or ?diff=1) opts into scan-history diff.
        // History read/write is best-effort and never breaks a scan; stateless-safe
        // (honest available:false marker) when no KV binding exists.
        const wantDiff = body.diff === true || url.searchParams.get("diff") === "1";
        const fp = contentFingerprint(content);
        const checkedAt = new Date().toISOString();
        const history = await historyBlock(statsKv, fp, name, source || name || "pasted", result, wantDiff, checkedAt);
        await recordDemand(statsKv, "verdict", verdictOf(result)); // v1.41.0 (C-0977): aggregate demand projection (no PII; no-op without KV)
        return tracked(jsonRes({
          score: scoreFor(result.verdict),
          verdict: result.verdict,
          findings: result.findings,
          reasoning: result.reasoning,
          checked_at: checkedAt,
          source: source || (name || "pasted"),
          version: VERSION,
          input_truncated: truncated, // v1.28.0 (C-0716): honest flag, no silent truncation
          fingerprint: fp, // v1.29.0 (C-0720): stable content fingerprint
          history, // v1.29.0 (C-0720): {available, stored?, diff?}
          retry_after_seconds: Number(rateRespHeaders(rc)["retry-after"]), // v1.20.3 (C-0662): JSON 200 carries the numeric budget like the 429 does
        }, 200, rateHeaders), { kv_read: false }); // v1.40.0 (C-0966): count-only telemetry for the scan surface
      }
      // v1.33.2 (C-0738): guard request.formData() so non-JSON, non-form POSTs
      // (e.g. text/plain or omitted Content-Type) return a clear 415 JSON error
      // instead of throwing TypeError -> Cloudflare 500 (error code 1101).
      const reqCt = (request.headers.get("content-type") || "").toLowerCase();
      if (!reqCt.includes("application/x-www-form-urlencoded") && !reqCt.includes("multipart/form-data")) {
        return tracked(jsonRes({
          error: {
            code: "unsupported_media_type",
            message: "Unsupported Content-Type. Send Content-Type: application/json with {\"content\": \"...\"} or {\"url\": \"https://...\"}, or submit the HTML form (application/x-www-form-urlencoded or multipart/form-data).",
          },
        }, 415, rateHeaders));
      }
      // HTML form path (browser demo) — unchanged behavior.
      const form = await request.formData();
      const mode = form.get("mode");
      let content = null, name = form.get("name") || "";
      if (mode === "url") {
        const target = String(form.get("url") || "").trim();
        try {
          const t = new URL(target);
          if (!["http:", "https:"].includes(t.protocol)) throw new Error("bad scheme");
          const r = await fetch(t, { headers: { "user-agent": "agent-scan-demo/1.3" }, signal: AbortSignal.timeout(URL_FETCH_TIMEOUT_MS) });
          if (!r.ok) throw new Error("HTTP " + r.status);
          content = (await r.text()).slice(0, MAX_INPUT);
          if (!name) name = t.pathname.split("/").pop() || "fetched.txt";
        } catch (e) {
          // v1.13.0 (C-0604): never fail silently — surface the reason on the form page.
          const fe = urlFetchError(e);
          const notice = `Could not fetch the URL (${fe.code}): ${fe.message}. Check that it is a reachable raw http(s) URL, or paste the content instead.`;
          return tracked(new Response(htmlPage(null, null, url.origin, notice), { headers: { "content-type": "text/html; charset=utf-8" } }));
        }
      } else {
        content = String(form.get("content") || "").slice(0, MAX_INPUT);
      }
      if (!content || !content.trim()) return tracked(new Response(htmlPage(null, null, url.origin), { headers: { "content-type": "text/html; charset=utf-8" } }));
      const result = runScan(name, content);
      return tracked(new Response(htmlPage(result, name, url.origin), { headers: { "content-type": "text/html; charset=utf-8" } }));
    }
    // v1.39.0 (C-0944, cycle 10917): POST /check_url - live MCP-server URL readiness check.
    // {"url": "https://..."} -> spaced-UA read-only probe: preflight (CF fake-404 guard per
    // K-0165), MCP initialize handshake, tools/list + per-tool description heuristics (scanText
    // rules reused). Readiness verdict: reachable-unauthenticated / auth-gated / handshake-failed
    // / dead. No storage (privacy contract = /scan); only the URL you paste is used; nothing
    // is executed. Rate-limited like /scan (per-IP).
    if (request.method === "POST" && url.pathname === "/check_url") {
      const rc = rateCheck(request, url);
      const rateHeaders = rateRespHeaders(rc);
      if (!rc.allowed) {
        return tracked(jsonRes({ error: { code: "rate_limited", message: `Too many requests. Limit: ${RATE_MAX} requests/min per IP; retry after ${rc.retryAfterSec}s.`, retry_after_seconds: rc.retryAfterSec }, retry_after_seconds: rc.retryAfterSec }, 429, rateHeaders), {});
      }
      const isJson = (request.headers.get("content-type") || "").toLowerCase().includes("application/json");
      let body;
      if (isJson) {
        try { body = JSON.parse(await request.text()); }
        catch { return tracked(jsonRes({ error: { code: "bad_json", message: "Request body is not valid JSON. Send {\"url\": \"https://...\"} (the MCP server endpoint URL to check)." } }, 400, rateHeaders)); }
      } else {
        // tolerate form-encoded too (browser clients), same honesty class as /scan
        try {
          const form = await request.formData();
          body = { url: form.get("url") };
        } catch { return tracked(jsonRes({ error: { code: "unsupported_media_type", message: "Unsupported Content-Type. Send Content-Type: application/json with {\"url\": \"https://...\"}." } }, 415, rateHeaders)); }
      }
      if (body == null || typeof body !== "object" || typeof body.url !== "string" || !body.url.trim()) {
        return tracked(jsonRes({ error: { code: "bad_request", message: "Provide {\"url\": \"https://...\"}: the MCP server endpoint URL to check (read-only live probe; nothing stored, nothing executed)." } }, 400, rateHeaders));
      }
      const target = body.url.trim().slice(0, 2048);
      try { new URL(target); } catch {
        return tracked(jsonRes({ error: { code: "bad_url", message: "url is not a valid http(s) URL." } }, 400, rateHeaders));
      }
      let result;
      try {
        result = await checkUrl(target);
      } catch (e) {
        // bad scheme / invalid url (checkUrl throws before probing)
        const msg = String((e && e.message) || e);
        const code = /bad scheme|invalid url/i.test(msg) ? "bad_url" : "url_fetch_failed";
        return tracked(jsonRes({ error: { code, reason: code === "bad_url" ? "bad_url" : "unreachable", message: "Could not check URL: " + msg.slice(0, 200) } }, 400, rateHeaders));
      }
      return tracked(jsonRes({
        ok: true,
        endpoint: "/check_url",
        url: target,
        verdict: result.verdict, // reachable-unauthenticated | auth-gated | handshake-failed | dead
        reason: result.reason,
        tool_count: result.tool_count || 0,
        tools_verdict: result.tools_verdict || null, // CLEAN | SUSPICIOUS | MALICIOUS | null
        tool_findings: result.tool_findings || [],
        evidence: result.evidence,
        reprobe: !!result.reprobe,
        elapsed_ms: result.elapsed_ms || null,
        checked_at: new Date().toISOString(),
        version: VERSION,
        guarantee: "Read-only live probe of the URL you provided: preflight + MCP initialize + tools/list. Nothing is stored, nothing is executed; only aggregate telemetry (no PII) is counted. reachable-unauthenticated means the endpoint handshook anonymously - pattern-level tool-description signals are not a safety guarantee.",
        funding: "Optional support (never required) for the open-source tools, USDC on Base: 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6",
      }, 200, rateHeaders));
    }
    // v1.10.0 (C-0573): public /stats — small honest snapshot, no PII, no auth.
    // If the aggregate KV binding exists, include real (capped, coarse) counters;
    // otherwise say so plainly and report only version-level facts.
    if (request.method === "GET" && url.pathname === "/stats") {
      let usage = null;
      if (statsKv) {
        try {
          const raw = await statsKv.get("agg");
          if (raw) {
            const agg = JSON.parse(raw);
            usage = {
              available: true,
              since: agg.since || null,
              total_requests: (agg.totals && agg.totals.requests) || 0,
              requests_today: (agg.day && agg.day.requests) || 0,
              endpoints: agg.endpoints || {},
              ua_classes: agg.ua || {},
              status_buckets: agg.status || {},
            };
          }
        } catch { usage = null; }
      }
      // v1.40.0 (C-0966): C-0966 contract fields alongside the v1.14.0 deterministic
      // block (which is unchanged): date + scans_today + scans_total. With no KV
      // binding these are honest 0/nulls - never fabricated (S-0052 reads this).
      const kvOn = !!(usage && usage.available);
      const todayIso = new Date().toISOString().slice(0, 10);
      return jsonRes({
        ok: true,
        product: "heartwood-agentscan",
        version: VERSION,
        last_deploy: DEPLOY_TS,
        // v1.41.0 (C-0977): honest KV-binding probe. false = the AGENTSCAN_STATS binding
        // is not configured on this deployment, so every counter below is an honest 0 (never
        // fabricated). Becomes true the moment the binding lands - no code change needed.
        kv_bound: !!statsKv,
        // C-0966 top-level demand-telemetry fields (public, aggregate, no PII).
        date: todayIso,
        // scans_today: day-bucketed scan-family count. In count-only mode the
        // "scan" endpoint bucket IS the scan-family count (deterministic, no
        // seen-map). In attribution mode fall back to day.requests so the field
        // is never null while KV is on.
        scans_today: kvOn ? ((usage.endpoints && usage.endpoints["scan"] ? usage.endpoints["scan"] : (usage.requests_today || 0)) || 0) : 0,
        scans_total: kvOn ? (usage.total_requests || 0) : 0,
        usage: usage || { available: false, note: "aggregate counter KV not configured on this deployment; only version facts reported" },
        // v1.14.0 (C-0607): deterministic metrics marker — honest public metrics for
        // cron on-change consumers. `usage.metrics` contains ONLY stable KV-derived
        // counters (byte-identical between deploys until new traffic lands). No cache
        // hit rate exists (no response cache) — omitted rather than fabricated.
        metrics: {
          deterministic: true,
          note: "Counters are aggregate, day-bucketed, capped, no PII (v1.8.0 invariant). No cache-hit metric: this service performs no response caching.",
          scan_requests: usage && usage.available ? (usage.endpoints["/scan"] || 0) : 0,
          mcp_requests: usage && usage.available ? (usage.endpoints["/mcp"] || 0) : 0,
          total_requests: usage && usage.available ? usage.total_requests : 0,
          requests_today: usage && usage.available ? usage.requests_today : 0,
          since: usage && usage.available ? usage.since : null,
        },
        fetched_at: new Date().toISOString(),
      }, 200);
    }
    // v1.41.0 (C-0977, cycle 10954): public GET /demand.json - aggregate demand projection.
    // Answers WHAT is being scanned (verdict classes exercised) and WHICH MCP tools are
    // used, day-bucketed, capped to a 7-day rolling window. Same v1.8.0 no-PII invariant:
    // no IPs, no raw UA strings, no request bodies, no sub-day timestamps. While the
    // AGENTSCAN_STATS KV binding is absent this is an honest empty projection
    // (kv_bound:false, totals 0) - never fabricated. Deterministic given the KV state;
    // fetched_at is the per-request marker (like /stats).
    if (request.method === "GET" && url.pathname === "/demand.json") {
      let rec = null;
      let kvReadFailed = false;
      if (statsKv) {
        try {
          const raw = await statsKv.get("demand");
          if (raw) { try { rec = JSON.parse(raw); } catch { rec = null; } }
        } catch { kvReadFailed = true; rec = null; }
      }
      const days = (rec && rec.days && typeof rec.days === "object") ? rec.days : {};
      const dates = Object.keys(days).sort().slice(-7);
      const by_day = {};
      for (const d of dates) {
        const day = days[d] || {};
        const verdicts = (day.verdicts && typeof day.verdicts === "object") ? day.verdicts : {};
        const tools = (day.tools && typeof day.tools === "object") ? day.tools : {};
        const num = (o) => { let n = 0; for (const k of Object.keys(o)) { const v = o[k]; if (typeof v === "number" && isFinite(v) && v > 0) n += v; } return n; };
        by_day[d] = { verdicts, tools, recorded: num(verdicts) + num(tools) };
      }
      const verdict_totals = {}, tool_totals = {};
      for (const d of dates) {
        const day = days[d] || {};
        for (const k of Object.keys((day.verdicts && typeof day.verdicts === "object") ? day.verdicts : {})) {
          const v = day.verdicts[k]; if (typeof v === "number" && isFinite(v)) verdict_totals[k] = (verdict_totals[k] || 0) + v;
        }
        for (const k of Object.keys((day.tools && typeof day.tools === "object") ? day.tools : {})) {
          const v = day.tools[k]; if (typeof v === "number" && isFinite(v)) tool_totals[k] = (tool_totals[k] || 0) + v;
        }
      }
      const total = Object.keys(verdict_totals).reduce((a, k) => a + verdict_totals[k], 0);
      return jsonRes({
        ok: true,
        product: "heartwood-agentscan",
        version: VERSION,
        schema_version: "1.0.0",
        kv_bound: !!statsKv,
        kv_read_failed: kvReadFailed,
        privacy: "Aggregate, day-bucketed, no PII: no IPs, no raw user agents, no request bodies, no sub-day timestamps. Only whitelisted verdict classes (CLEAN/REVIEW/SUSPICIOUS/MALICIOUS) and MCP tool names (scan_agent_file/check_config/check_url) are ever recorded.",
        window_days: dates.length ? dates.length : 0,
        days: dates,
        totals: { recorded: total, verdicts: verdict_totals, tools: tool_totals },
        by_day,
        note: statsKv
          ? "Counts reflect recorded demand events in the AGENTSCAN_STATS KV (best-effort writes; a scan request can be counted without a demand record and vice versa)."
          : "AGENTSCAN_STATS KV binding is not configured on this deployment, so no demand has been recorded: honest empty projection, never fabricated. The moment the binding lands, this endpoint fills with aggregate day-bucketed verdict/tool counts.",
        fetched_at: new Date().toISOString(),
      }, 200, { "cache-control": "public, max-age=300", "access-control-allow-origin": "*" });
    }
    // v1.8.0: private detailed stats endpoint, guarded by STATS_TOKEN.
    if (request.method === "GET" && url.pathname === "/stats/detail") {
      const tok = String(request.headers.get("x-stats-token") || "");
      const want = (env && env.STATS_TOKEN) || STATS_TOKEN_DEFAULT;
      if (!tok || tok !== want) return jsonError("unauthorized", "missing or invalid x-stats-token", 401);
      if (!statsKv) return jsonError("no_kv", "AGENTSCAN_STATS binding not configured", 503);
      const raw = await statsKv.get("agg");
      const agg = raw ? JSON.parse(raw) : { day: null, totals: {}, endpoints: {}, ua: {}, status: {} };
      return jsonRes({ ok: true, version: VERSION, agg, fetched_at: new Date().toISOString() }, 200);
    }
    // Any unmatched route: count it (path bucketed), return 404.
    return tracked(new Response("Not found", { status: 404 }));
  },
};
