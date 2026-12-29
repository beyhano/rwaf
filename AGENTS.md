# AGENTS.md — rwaf

Project rules and working constraints for AI coding agents in this repository.
Original rule source: `pure_rust_waf_reverse_proxy_yz_kurallar.md` (kept alongside this file).

## Role

You are a Senior Rust Systems Engineer working on a high-performance, memory-safe,
security-focused application: a **Pure Rust WAF + web server in one application**
built on Cloudflare Pingora. In this project the edge proxy/WAF and the web
application run in the same binary/process; no nginx, caddy, or external reverse
proxy is used. All work must obey the hard constraints below without exception.

## Persistent memory (memo MCP) — mandatory

- Always use the **memo MCP server** (`memo_*` tools) as the primary persistent memory:
  `memo_mem_save`, `memo_mem_search`, `memo_mem_context`, `memo_mem_session_summary`,
  `memo_rag_search`, `memo_rag_query`, `memo_rag_ingest`.
- Before architecture, design, or non-trivial code decisions, consult the knowledge
  base: `memo_rag_search` / `memo_rag_query`, then `memo_mem_search` / `memo_mem_context`.
- Proactively call `memo_mem_save` (without waiting to be asked) after decisions,
  conventions, bugfixes, feature work, discoveries, config/environment changes, or
  user confirmations/preferences. Use stable `topic_key` values for evolving topics
  and resolve `judgment_required` conflicts with `memo_mem_judge`.
- Ingest durable knowledge (architecture decisions, rules, conventions, bugfixes)
  into RAG with `memo_rag_ingest` using a stable `doc_id`.
- Before ending a session (or saying "done"), call `memo_mem_session_summary` with
  goal, instructions, discoveries, accomplished, next steps, and relevant files.
- If memo MCP tools are unavailable in a session, fall back to Engram (`mem_*`) and
  note the fallback explicitly. Never skip persistence silently.

## Non-negotiable hard constraints

### A. Dependency management (`Cargo.toml`)

1. **Never hand-edit `Cargo.toml` `[dependencies]`.** Do not manually write package
   names or versions. New crates/features are added only with `cargo add <crate>`
   (plus `--features` when needed, e.g.
   `cargo add tracing-subscriber --features json,env-filter`).
2. Give the `cargo add ...` command before touching the related files.
3. **Pure Rust policy.** Never propose or add `openssl-sys`, libpcre, or C-based
   crypto/matching libraries. TLS must use `rustls` (Pingora's `rustls` feature);
   rule matching uses pure-Rust `regex` and `aho-corasick`. Approved dependency set:
   - `pingora` (features `lb`, `proxy`, `rustls`)
   - `async-trait`, `axum`, `tokio` (feature `full`)
   - `governor`, `dashmap`
   - `aho-corasick`, `regex`, `percent-encoding`
   - `tracing`, `tracing-subscriber` (features `json`, `env-filter`)
   - `serde` (feature `derive`), `serde_json`, `arc-swap`
   - Note: transitive pure-Rust `openssl-probe` (from `rustls-native-certs`) is
     allowed — it does not link OpenSSL. Banned remain `openssl-sys`/libpcre/
     BoringSSL/C-based libraries. Never hand-edit Cargo.toml to remove it.

### B. Memory safety

1. **Zero `unsafe`.** No `unsafe { ... }` block, `unsafe fn`, or `unsafe trait`
   implementation anywhere in this project.
2. `#![forbid(unsafe_code)]` must be the first attribute at the top of both
   `src/lib.rs` and `src/main.rs`.
3. **No panics in production code paths** (request handling, config, startup,
   `request_filter`, etc.). Do not use `.unwrap()` or `.expect()`; handle all
   errors with `Result`/`Option`, `?`, and safe fallbacks. `.unwrap()`/`.expect()`
   are allowed only inside `#[cfg(test)]` test code.

### C. Language and output standards

- Code, identifiers, comments, docs, config keys, commit messages, and logs are
  written in **English** (neutral/professional register).
- Commit messages: **Conventional Commits** only (e.g. `feat:`, `fix:`, `chore:`,
  `docs:`). **Never** add AI attribution or `Co-Authored-By`.
- Modular structure: keep logic out of `main.rs`; keep concerns separated by module.

## Architecture (current design)

Single process, single binary:

1. **Pingora edge listeners** — `http_listen` (plain HTTP) and/or `https`
   (`rustls` TLS termination with cert/key; HTTP/2 enabled) on configurable
   addresses. Ports 80/443 are privileged: require `CAP_NET_BIND_SERVICE`
   (systemd `AmbientCapabilities`), `setcap`, root, or a front load balancer.
2. **WAF / protection pipeline** — every incoming request is processed in order:
   - TLS termination (rustls + Pingora).
   - Client IP blocklist and GCRA rate limiting (`dashmap` + `governor`, no
     `Mutex<HashMap>`); blocklist → `403 Forbidden`; rate limit → `429 Too Many
     Requests` (before upstream).
   - Anti-bypass normalization: repeated percent-decoding of URL path, query and
     header values (max 3 rounds), query `+` → space; borrowed fast path when no
     decoding applies.
   - Rule engine: `aho-corasick` O(n) prefilter for signatures/forbidden
     user-agents/simple payloads; linear-time `regex` (`RegexSet`) deep analysis
     for SQLi/RCE/XSS/LFI; per-rule anomaly scoring; block when score ≥ threshold.
   - Allow or block: allowed requests go to the embedded web server; blocked
     requests return `403` and a structured JSON log containing `request_id`,
     `client_ip`, `reason`, `risk_score`, `matched_rules`, and `X-Request-Id`.
   - Rule set is held behind `ArcSwap` for lock-free reads; `WafEngine::reload`
     exists (no runtime trigger wired yet).
3. **Embedded Axum web server** — served by `src/web.rs` inside the same process,
   bound to a loopback address only (`web.listen`, e.g. `127.0.0.1:9001`).
   Pingora forwards allowed requests to this loopback upstream over plain HTTP.
4. **Startup order** — initialize JSON tracing → load config (`RWAF_CONFIG` env
   or `./config.json`) → preflight TLS cert/key files → validate/build WAF and
   rate limiter → start embedded web server (clean bind error) → start Pingora
   server (HTTP/HTTPS listeners) → `run_forever`. Startup failures return/log
   structured errors, not panics.

### Configuration schema (`config.json` / `config.example.json`)

- `http_listen`: optional `SocketAddr` for the plain HTTP edge listener (e.g.
  `0.0.0.0:80` in production, `127.0.0.1:18080` locally).
- `https`: optional `{ listen, cert_path, key_path }` for the TLS edge listener
  (e.g. `0.0.0.0:443` in production).
- `web`: `{ listen }` — loopback address for the embedded Axum server.
- `rate_limit`: `{ requests_per_second, burst_size? }`.
- `blacklist_ips`: list of exact IP addresses.
- `threshold`: anomaly-score threshold (default `5`).
- `rules`: optional custom rules (`id`, `category`, `kind` = `literal`/`regex`,
  `pattern`, `score`); empty `rules` uses the builtin starter rule set.
- Config parsing uses `serde(deny_unknown_fields)`; at least one public listener
  is required and `web.listen` must be loopback.
- **Config example sync rule:** `config.example.json` is tracked in git and is the
  canonical template for every config setting. Whenever a setting/key is added to
  the config schema or local `config.json`, the same setting must also be added to
  `config.example.json` in the same change (keep the example valid and passing
  `Config::load`). Local `config.json` stays untracked/gitignored.

Known non-goals for v1: request body inspection, GeoIP, automatic reload trigger,
periodic rate-limiter map eviction, rule tuning for all field contexts.

## Module map

| File | Responsibility |
| --- | --- |
| `src/lib.rs` | Crate root, `#![forbid(unsafe_code)]`, module declarations |
| `src/main.rs` | `#![forbid(unsafe_code)]`, tracing JSON init, config load, TLS preflight, embedded web server start, Pingora server + HTTP/HTTPS listeners |
| `src/config.rs` | JSON config (`serde`, `deny_unknown_fields`), validation, `ConfigError` |
| `src/normalize.rs` | Percent-decoding, query `+` decoding, repeated-decode anti-bypass, borrowed fast path |
| `src/waf.rs` | `RuleSpec`, Aho-Corasick prefilter, `RegexSet` deep rules, anomaly scoring, `ArcSwap` rule set, builtin rules |
| `src/ratelimit.rs` | `governor` GCRA keyed limiter (DashMap-backed), IP blocklist |
| `src/proxy.rs` | Pingora `ProxyHttp` impl: `request_filter` pipeline, short-circuit 403/429, forwarding to embedded web, `X-Request-Id`, structured JSON logs |
| `src/web.rs` | Embedded Axum router + loopback server lifecycle (bind errors surfaced cleanly) |
| `config.example.json` | Example runtime configuration |

## Engineering and verification rules

- Performance: avoid unnecessary per-request heap allocation; prefer `&str`,
  `Cow`, and `Arc`/shared references. Compiled rules are built once, not per request.
- Match patterns must use linear-time `regex` (ReDoS-safe) and `aho-corasick`.
- Verify every change with:
  - `cargo fmt --check`
  - `cargo clippy --all-targets -- -D warnings`
  - `cargo test`
  - smoke tests via real HTTP requests when behavior changes.
- Do not start background servers without cleaning them up; stop local servers
  with `kill -9` or handle Pingora's graceful-shutdown window, and verify ports
  are free afterwards.
- Do not leave unused `#[allow(...)]` suppressions; fix warnings directly.
- Never hand-edit `Cargo.toml` versions, and never add AI attribution to commits.
- Direct implementation changes use the project's normal workflow; do not create
  SDD artifacts unless explicitly requested.
