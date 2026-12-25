# Simply IP Sync - AI Agent Context & Directives

See [`docs/specs/GOALS.md`](docs/specs/GOALS.md) for the service scope and the `ext` and `isolate` boundary, [`docs/INDEX.md`](docs/INDEX.md) for the role-indexed documentation map, and [`.agents/skills/use-ip-sync/SKILL.md`](.agents/skills/use-ip-sync/SKILL.md) for the operational API skill.

Hello AI Agent! You are assisting with the development of `simply_ip_sync`. Read and strictly adhere to these guidelines before inspecting or writing any code.

---

## 📄 Document & Context Hierarchy

Only `README.md` and `AGENT.MD` belong at the repository root. All durable documentation lives under `docs/` indexed by [`docs/INDEX.md`](docs/INDEX.md); working session logs and scratch audit reports MUST stay off-repo outside Git:
1. **`AGENT.MD`** *(This file)*: Core architectural rules, security constraints, documentation standards, and testing directives.
2. **`docs/INDEX.md`**: Role-based navigation index across `docs/` and skills.
3. **`docs/specs/GOALS.md` & `docs/specs/FEATURES.md`**: Service boundaries and normative STDD v1.3.0 `REQ-001`..`REQ-015` Gherkin specs.
4. **`docs/contracts/SCHEMA.MD`**: Official Database Schema, SeaORM Entity relations, M:N RBAC definitions, and Enum specifications.
5. **`docs/architecture/FILE_MAP.MD`**: Detailed file listings, module responsibilities, and code indexing.
6. **`docs/contracts/API_REFERENCE.md`**: Exhaustive per-endpoint HTTP API catalog (`src/api/*.rs` and `src/lib.rs`). Update it whenever a route, guard, or payload struct changes.
7. **`docs/contracts/RBAC_MODEL.md`**: Normative authorization specification — tiers, R1–R7 governance rules, §3–§7 guarantees.
8. **`docs/contracts/UI_CONTRACT.md`**: KDE Plasma Breeze Dark dashboard UI contract, tab visibility, `.identity-pill`, modals, and subpath rules.
9. **`example/`**: Peer reference checkouts (gitignored). **Read [Peer Repository Synchronization](#-peer-repository-synchronization) before reading anything in here.**

---

## 🔄 Peer Repository Synchronization

`example/` holds **live git clones** of the peer services, not flat snapshots.
They are what `scripts/verify_convergence.sh` compares against and what every convergence or security report describes.

### Why `example/` Exists

This ecosystem's security and architectural convergence did not start with `simply_ip_sync`. It
originated with two foundational sibling projects — **`simply_ip_vault`** and
**`simply_hook_executor`** — which independently arrived at, and then deliberately converged on, the
same RBAC tier model, the same CANONICAL_V1 HMAC signing scheme, the same XChaCha20-Poly1305
secrets-at-rest envelope, and the same DB-generated Master-uniqueness pattern. Their shared
`RBAC_MODEL` (`docs/contracts/RBAC_MODEL.md`, which `simply_ip_vault` and `simply_hook_executor`
share byte-identically) is the tightest point of alignment in the ecosystem and the closest
thing it has to a gold standard.

The ecosystem is designed to **scale beyond that original pair**. `simply_ip_exporter` joined as a
third peer with its own, deliberately simpler two-tier RBAC model (no Parent tier — a documented,
intentional divergence, not a gap), and `simply_ip_sync` (this project) joined as a fourth,
positioned as the active ingestion/replication orchestrator that talks to `simply_ip_vault` over the
network rather than sharing its database. Every peer checked out under `example/` — whatever their
number grows to — exists for three concrete purposes:

1. **Security posture parity** — checking that authentication, replay protection, secrets handling,
   and RBAC enforcement in this project are at least as strict as the ecosystem's gold standard, and
   flagging any gap (in either direction) precisely rather than assuming convergence.
2. **Architectural alignment** — confirming that module layout, naming conventions, and error-handling
   contracts read as the same "house style" across independently-developed codebases, so an engineer
   who knows one service is not starting from zero on another.
3. **Testing strategy comparison** — borrowing test patterns (adversarial RBAC tests, high-contention
   concurrency tests, source-hygiene static scans) that a sibling project discovered were necessary,
   before this project has to rediscover the same bug class the hard way.

`example/` is **not** a template to copy wholesale, and a peer's choice is not automatically the
right one for this project — see `docs/contracts/RBAC_MODEL.md`'s own scope note for the documented
design rationales across this service and its peers.

### Mandatory: pull before you analyse

**Before reading any file under `example/`, and before generating a convergence, parity, or security report, you MUST run:**

```sh
git -C example/<peer_repo> pull
```

for every peer repo you are about to consult. Skipping this and analyzing a stale checkout risks
comparing against code the peer project has already changed, producing a "convergence" report that
is convergent with the past rather than the present. This does not apply to routine work that
merely *uses* `example/` as a pattern reference during normal feature implementation (as opposed to
producing a comparison/audit artifact) — use judgment, but default to pulling first when in doubt.

`scripts/verify_convergence.sh` automates this at the start of every run for any `example/*`
directory that contains a `.git` — see that script for the graceful offline-mode fallback.

### Rules

- **Pull first, read second.** Not "pull if it looks stale" — staleness is invisible from inside the tree.
- **State the revision.** Any off-repo audit or comparison report referencing `example/` should state the analyzed peer commit SHA.
- **A failed pull is reportable, not ignorable.** If the remote is unreachable, note the offline local `HEAD` being compared instead. Silent analysis of an unknown revision is the thing this section exists to prevent.
- **Never commit the peer.** `example/` is `.gitignore`d. Working comparison/audit reports also remain off-repo outside Git (never committed here).
- **Read-only.** Never modify, stage, or commit inside a peer checkout. `git pull --ff-only` is the only write this repository's tooling performs there.

---

## 🎯 Project Overview

`simply_ip_sync` is an enterprise-grade threat intelligence ingestion orchestrator and multi-site inter-vault replication daemon written in Rust. It serves as the active synchronization engine in the ecosystem:
- **External Feeds Ingestion:** Periodically downloads, parses, and cleans threat lists from external HTTP/HTTPS sources (e.g., Spamhaus, FireHOL, AbuseIPDB JSON) and pushes them in batch to one or multiple target `simply_ip_vault` instances.
- **Inter-Vault Replication:** Orchestrates delta-based replication between pairs of `simply_ip_vault` instances using temporal filtering (`since`) and tombstone handling (`is_deleted`, `deleted_at`).
- **Control & Audit:** Exposes a Vanilla JS dashboard and a REST API protected by full HMAC-SHA256 authentication and granular RBAC, allowing manual triggers of sync jobs on demand by authorized keys.

---

## 🛠️ Tech Stack & Constraints

- **Backend:** Rust + Axum (0.8+) + Tokio (1.x).
- **Default Port:** `3003` (`BIND_HOST` / `PORT`).
- **Encryption Key:** `SYNC_ENCRYPTION_KEY` (XChaCha20-Poly1305, 64 hex characters).
- **ORM (SQL-Agnostic):** SeaORM (2.0+). Defaults to **SQLite** for zero-config local development/testing, but MUST remain strictly **SQL-agnostic** (PostgreSQL/MySQL-ready). **Never write vendor-specific raw SQL queries.**
  - **Zero raw SQL in `src/` and `src/migration/` (only `"SELECT 1"` is permitted by `tests/source_hygiene.rs`).** Use typed entity methods (`Entity::find()`, `ActiveModel`), `SchemaManager`, or SeaQuery builders (`Query::select`, `Query::update`, `Query::insert().select_from(...)`, `ColumnDef::extra(...)`).
- **Database Setup (`src/db.rs`):** SQLite connection pool pinned to `max_connections = 1` with session pragmas configured directly on `SqliteConnectOptions` (`foreign_keys=ON`, `journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`, `temp_store=MEMORY`, `mmap_size`, `cache_size`, `analysis_limit`). Index inspection uses `SchemaManager::has_index`.
- **Frontend:** STRICTLY Vanilla JS, HTML5, and CSS3. **NO external dependencies** (No React, Vue, Tailwind, Bootstrap, CDN links, or Axios). Native `fetch()` only. See [`docs/contracts/UI_CONTRACT.md`](docs/contracts/UI_CONTRACT.md).
  - **UX & Modal Standard (Suite-Wide):**
    - **Modals-Above-Lists:** Every primary Add/Create button (`+ New Destination Group`, `+ New Feed`, `+ New Task`, `+ New Vault`, `+ New Key`) sits in the `.list-header` **above** its table/list and opens a widened modal popup (`>= 720px` on desktop, `.modal-card-form`) for create/edit — never an inline form injected into the page body.
    - **Contrast & Surfaces:** Login card (`.login-card`) and modal cards (`.modal-card`, `.modal-card-form`) use a `#383e45` Breeze Dark elevated grey surface (`border: 1px solid #565b63`) with `#17191b` (`--bg-input`) dark inputs; `@keyframes fadeIn` is opacity-only (`0 -> 1`).
    - **Header Identity Pill:** `#current-key-tier` renders via safe DOM nodes as `.identity-pill.identity-pill-{master|parent|daughter}` with `.identity-pill-dot`, uppercase tier label, and `.identity-pill-name` (`me.name`).
    - **Secret Reveal:** One-time API keys and signing secrets render in `#secret-reveal-modal` using `.key-reveal-value` with a **1-line ellipsis** (`white-space: nowrap; overflow: hidden; text-overflow: ellipsis`) and dedicated Copy buttons.
    - **RBAC & Audit Parity:** Master privilege scope badge uses the red `.badge-scope-master` style, `.scope-badges` wraps with explicit `row-gap`/`line-height` spacing, and Audit Logs display the uniform 6-column layout (`Timestamp | API Key | Client IP | Action | Target | Details`).
    - **No inline `onclick=`:** Use `addEventListener` / `data-*` delegation.
  - **Reverse-proxy subpath aware:** `static/app.js`'s `SyncClient` derives its request path from `window.location.pathname` (`deriveRequestBase`), so mounting the dashboard under a prefix (e.g. `https://sync.example.test/ip_sync/`) needs no build-time configuration. A separate, operator-overridable `signingBase` (the "API base path override" login field, persisted in `localStorage`) covers the one thing the browser cannot discover: whether the proxy strips that prefix before forwarding to this service, which changes what path `middleware.rs::signed_target` actually verifies against.
- **Quality & Safety:**
  - Zero compiler warnings, zero `clippy` warnings.
  - **Zero `.unwrap()` or `.expect()`** in production or HTTP handlers. Use structured `AppError` and Axum's `IntoResponse`.
  - **Mandatory `rustdoc`**: Document all public items with `///`. Enforce `#![warn(missing_docs)]` in `lib.rs`.
  - **Dependency updates and audits:** Run `cargo update` when refreshing the lockfile. The mandatory audit gate is `cargo audit --deny warnings` with zero ignores. Do not pass `--ignore RUSTSEC-*` or add advisory exclusions. Keep `chrono`, `chrono-tz`, and `sea-orm-migration` out of the dependency graph and lockfile.

---

## 🏛️ Core Architectural Rules

### 1. Security & Network (Zero-Trust)

#### Inbound Requests (To `simply_ip_sync`)
- **Middleware Protection:** All `/api/*` routes pass through custom authentication middleware (`src/middleware.rs`).
- **Authentication (HMAC-SHA256):** Every inbound request MUST carry **three** headers:
  - `X-API-Key`: Plaintext API Key (matched via Argon2/SHA-256 hash).
  - `X-Timestamp`: UTC Unix time in seconds.
  - `X-Signature-256`: `sha256=<hex>` HMAC over `CANONICAL_V1` string (`METHOD\nTARGET\nTIMESTAMP\nRAW_BODY`).
- **Anti-Replay Guard:** Monotonic 300-second symmetric freshness window + raw digest single-use cache (`replay::ReplayGuard`).
- **Secrets at Rest (`SYNC_ENCRYPTION_KEY`):** Encrypt stored API key signing secrets AND remote Vault credentials (`api_key` and `signing_secret` of `vault_endpoints`) using **XChaCha20-Poly1305** (`v1.xchacha20poly1305.<nonce>.<ct>`). Requires 64 hex character key.
- **CIDR Restriction & IP Extraction:** Standard `bound_ips` verification and right-to-left `TRUSTED_PROXIES` header parsing.

#### Outbound Requests (From `simply_ip_sync` to remote `ip_vault` endpoints)
- When communicating with remote `ip_vault` instances, `simply_ip_sync` acts as a client and MUST generate valid `CANONICAL_V1` HMAC signatures (`X-API-Key`, `X-Timestamp`, `X-Signature-256`) using the decrypted `api_key` (legacy plaintext accepted via `open_legacy_or_sealed`) and decrypted `signing_secret` of the target `vault_endpoint`.

#### IP Extraction & Trusted Proxies
- Respect `X-Forwarded-For` / `X-Real-IP` **only** when TCP peer is in `TRUSTED_PROXIES`.
- Walk `X-Forwarded-For` right-to-left, skipping trusted proxy hops.
- `TRUSTED_PROXIES` accepts three spellings, comma-separated: a CIDR (`192.0.2.0/24`), a bare IP
  (`127.0.0.1`, promoted to a single-host network), or a **hostname** (`traefik`,
  `reverse-proxy.example.test`) — the shape a Docker Compose service name or a Kubernetes service takes.
  A hostname is resolved via DNS **at request time**, not once at startup, and re-resolved on a
  short TTL (`config::TrustedProxies`), so a proxy container's restart-and-new-IP is picked up
  without restarting this service. See `src/config.rs`'s module doc for the full mechanism
  (positive/negative caching, the boot-time grace period for a DNS race, `ProxyMatcher`).
- Invalid syntax in `TRUSTED_PROXIES` is fatal at startup — this is purely syntactic (a hostname
  that merely doesn't resolve *yet* is not an error); an unset variable is not an error either and
  means "trust nothing".

---

### 2. Extensible Parsing Engine (Destination Groups & Feeds)

`simply_ip_sync` supports fetching external threat intelligence over HTTP/HTTPS with modular
parsers. A **destination group** (`destination_groups`) is the scheduled, RBAC-managed, triggerable
unit; it owns 1-to-N **feeds** (`external_sources` rows), each independently configured with its
own URL/parser, fetched **concurrently**, and merged into one deduplicated set per execution (see
§3.A). A feed carries no RBAC of its own — see `docs/contracts/RBAC_MODEL.md`.

1. **`REGEX_LINE` (Text / Line-by-Line):**
   - Strips comments — both a line starting with `#`/`;`/`//` and an inline comment appearing after
     real content on the same line (the first occurrence of any of the three markers truncates the
     line from that point on).
   - Extracts valid IPv4/IPv6 addresses and CIDR subnets using strict IP regex patterns line by
     line. Also recognizes tab/space-separated `<ip>\t<prefix-length>` and SANS ISC `block.txt`'s
     real 7-column netblock-table shape (`<start>\t<end>\t<prefix>\t<targets>\t<org>\t<country>\t<contact>`),
     folding either to `<ip>/<prefix>` before the generic token scan runs.
   - Decoded with `String::from_utf8_lossy`, not a hard UTF-8 validation: a body containing
     ISO-8859-1/Windows-1252 bytes or transit corruption degrades those bytes to `U+FFFD`
     (extracting nothing from that stretch) rather than failing the entire feed.
2. **`JSON_PATH` (Structured JSON):**
   - Parses JSON payloads (e.g., AbuseIPDB API responses, SANS ISC's `?json`-suffixed threat lists,
     pfSense JSON exports).
   - Configured via `parser_config_json` with `$.`-prefixed per-item field selectors:
     `target_address` (alias `ip`) is **mandatory** and must start with `$.` (e.g.
     `{"array_path": "data", "target_address": "$.ipAddress"}`); `last_seen_at` (alias `timestamp`)
     is optional, same `$.`-prefixed shape, parsed as RFC 3339 or a bare `YYYY-MM-DD` date (the
     latter needed for SANS ISC's `erratasec` threat list). A feed's own `max_age_days` column
     combines with a mapped `last_seen_at` to discard stale entries — see §3.A point 2. This `$.`
     convention is deliberately unrelated to `simply_ip_vault`'s own `$name` webhook-template
     substitution language (an *output*-side convention with no input-side field-selection
     equivalent to borrow) — see `src/parsers/json_path.rs`'s doc comment for the full reconciliation.
   - `jsonl` mode (newline-delimited JSON, one object per line) decodes each line with the same
     lossy UTF-8 conversion as `REGEX_LINE`, so one non-UTF-8 line among well-formed ones only
     fails that line (skipped, same as any other malformed JSONL line) rather than the whole feed.
     The non-`jsonl` path needs no separate handling: `serde_json::from_slice` already validates
     UTF-8 as ordinary JSON syntax and returns a clean `Err`, never a panic, on invalid bytes.
3. **Extensible Trait (`FeedParser`):**
   - Modular architecture allowing simple addition of future parsers (e.g., CSV, XML, STIX/TAXII).
   - `parse` returns `Vec<ParsedRecord>` (`{ address, last_seen_at: Option<DateTime<Utc>> }`), not a
     bare address list — the optional timestamp threads through to the temporal filter above.

---

### 3. Synchronization & Ingestion Pipeline

#### A. External Ingestion Pipeline
1. **Fetch (concurrent, per group):** One HTTP GET per feed (`external_sources.source_url`, with
   that feed's own optional custom headers/user-agent), all feeds belonging to a destination group
   fetched **concurrently** (`tokio::spawn` per feed, joined via a plain `Vec<JoinHandle>`).
   Transient upstream failures (`429`/`502`/`503`/`504`) are retried with exponential backoff and
   jitter (`OUTBOUND_MAX_RETRIES`, `OUTBOUND_RETRY_BACKOFF_MS`) before that feed is marked failed.
   The response body is read via `jobs::decompress::read_capped_body` — a streaming read with a
   running byte count, not a single-shot `Response::bytes()` — so a `Content-Encoding`
   (gzip/deflate/brotli/zstd) decompression bomb aborts mid-stream at `MAX_DECOMPRESSED_BYTES`
   (default 50 MiB) instead of buffering an arbitrarily large decompressed payload in memory first.
   If every configured feed in the group hard-fails, the group's overall status is `FAILED`, not
   `PARTIAL`.
2. **Parse, filter, and merge:** Execute each feed's configured `FeedParser` to extract normalized
   `ParsedRecord`s. A `.zip`-archived body (`jobs::decompress::decompress_if_zip`) is decompressed
   first, member by member, under the same `MAX_DECOMPRESSED_BYTES` ceiling applied independently
   to the combined member output. Per feed, in order: a **temporal filter** discards any record
   older than that feed's own `max_age_days` (when set, and only for records carrying a
   `last_seen_at`); then a **bogon filter** (`bogon::sanitize`, `src/bogon.rs`) strips
   loopback/unspecified/private-IPv4 (RFC 1918)/link-local/other reserved ranges, governed by that
   feed's own `skip_bogon_filtering` override if set, else the owning group's
   `skip_bogon_filtering` (default `false` — filter on). Both filters run **before** a feed's
   results are merged into the group's shared deduplicated set, so a feed's own override is honored
   correctly regardless of merge order. Deduplication across feeds is **exact string match only** —
   no CIDR supernetting/merging of overlapping or adjacent subnets.
3. **Chunking & Batching:** Split the merged, deduplicated records into chunks of **5,000 items
   maximum** to comply with `ip_vault`'s `MAX_REQUEST_BODY_BYTES` (3 MiB limit).
4. **Push:** Send each chunk via `POST /api/records/batch` to all associated target
   `vault_endpoints` (defined in `destination_group_vault_targets`). `destination_groups.mode` is
   `"upsert"` (default — never implicitly deletes) or `"full_replace"` (this run's aggregated
   content becomes the group's full authoritative set). **`full_replace` semantics apply to chunk 0
   of each target's own chunk sequence only** — every later chunk of the same run automatically
   downgrades to `"upsert"` (`jobs::mode_for_chunk_index`), since a second `full_replace` write
   would read as "delete everything not in this chunk" and erase the previous chunk's
   just-delivered records. A `413 Payload Too Large` response from a target additionally triggers
   adaptive splitting: the offending chunk is halved and each half resent (recursively, if still
   too large), with the same first-piece-only-keeps-the-original-mode rule applied to the halves.
5. **Log:** Write detailed outcome to `sync_logs`, including the count of records sanitized by the
   bogon filter.

#### B. Inter-Vault Sync Pipeline (Vault-to-Vault Delta)
1. **Fetch Delta:** Query source Vault via `GET /api/ips?group_name=X&since=<last_sync_at>&include_deleted=true`, transparently paginating (`limit`/`offset`) through the full delta result set and retrying transient per-page failures independently. `since` and `include_deleted=true` are what make this an *incremental* fetch — see point 3 below for why that rules out `full_replace` for this pipeline.
2. **Sanitize (optional) & Batch:** Unless `vault_sync_tasks.skip_bogon_filtering` is `true` (default `false`), the fetched delta's addresses are run through the same pre-push bogon filter as external ingestion (`bogon::sanitize`) before chunking — a source vault's own records could otherwise contain loopback/private/reserved addresses a target vault has no business receiving. Group the (possibly sanitized) incoming delta records (including soft-deleted tombstones) into lots of 5,000 records.
3. **Replicate:** Post chunked payload to `POST /api/records/batch` in mode `"upsert"` on all target Vaults (defined in `vault_sync_task_targets`). Unlike external ingestion, `vault_sync_tasks.mode` is **strictly `"upsert"`, deliberately not extended to `full_replace`**: a delta batch is a small incremental slice, not a group's full content, so a `full_replace` write here would read as "delete everything in the target group this run's delta didn't happen to touch" — which is nearly everything, on every run. The `413`-adaptive-splitting behavior still applies (it's a property of `client::post_batch`, independent of mode).
4. **Timestamp Update:** On success across all targets, update `vault_sync_tasks.last_sync_at` to the job start timestamp.

---

### 4. Scheduler & Manual Execution

- **Background Cron Scheduler:** Uses an in-process async scheduler (Croner 5 and Tokio) reading active `destination_groups` (one job per group, covering every child feed) and `vault_sync_tasks` schedules.
- **Manual Trigger Endpoints:**
  - `POST /api/destination-groups/{id}/trigger`
  - `POST /api/sync-tasks/{id}/trigger`
- **Execution Rights:** Non-master keys holding `can_sync = true` permission on a specific destination group or sync task can manually trigger immediate execution outside the cron schedule. A feed has no permission row of its own — triggering always operates at the group level, running every one of its feeds.

---

### 5. Granular Multi-Tenant RBAC (M:N)

Implements `docs/contracts/RBAC_MODEL.md` (Master / Parent / Daughter):
- **Master (`is_master`):** Full administrative rights. Identity pinned at boot. Single master enforced via database-generated `master_marker`.
- **Parent (`can_manage_keys`):** Can manage Daughter keys and assign resource permissions up to its own scope.
- **Daughter:** Cannot create keys. Can hold operational rights (`can_sync`, `can_manage`, `can_view_logs`) on specific sources, sync tasks, or vault endpoints via `api_key_sync_permissions`.
- **Conjunction (R2):** Managing a resource's permissions requires global `can_manage_keys` **AND** `can_manage = true` on that resource's permission row.

---

### 6. Audit Trail

Every mutating action (Key CRUD, Vault Endpoint CRUD, Destination Group CRUD, Feed CRUD, Sync Task CRUD, Permission updates) writes an entry to `audit_logs` storing denormalized actor details (`api_key_id`, `api_key_name`, `api_key_prefix`, `client_ip`), `action`, `target_resource`, and timestamp. `api_key_name`, `api_key_prefix`, and `client_ip` are **`NOT NULL`** (since `m20260818_010217_audit_attribution_not_null`): `api_key_id` is nullable and `ON DELETE SET NULL` specifically so deleting a key cannot erase the record of what it did, which means the denormalized snapshot columns are the *only* attribution that survives the key — an audit row with no name/prefix/IP recorded would be an action with no representable actor at all. See the migration's own module doc for the full rationale and the pre-`NOT NULL` backfill it performs.

---

### 7. SeaORM Migration Standards

Every migration in `src/migration/` follows two mandatory rules, checked as part of every schema
change and audited whenever a new migration is added:

1. **Naming convention.** Every migration file is named `m<YYYYMMDD>_<HHMMSS>_<migration_name>.rs`
   — an 8-digit authoring date, an underscore, the literal 6-digit time of authoring (24-hour,
   zero-padded — not a sequence counter; two migrations authored on the same date are disambiguated
   by their actual times, and if two are genuinely simultaneous, the second is bumped by one second
   so the pair stays strictly ordered), an underscore, and a short `snake_case` description.
   `SeaORM`'s `Migrator` applies migrations in the order they are listed in `src/migration/mod.rs`,
   and that list's order **must** match filename order — the filename is not decorative, it is the
   mechanism a human (or an agent) uses to verify the applied order matches the intended one at a
   glance. Current migrations: `m20260101_013240_initial_schema.rs`,
   `m20260101_013241_derive_master_marker.rs`, `m20260818_010217_audit_attribution_not_null.rs`,
   `m20260928_033617_destination_groups.rs`, `m20260928_034145_vault_sync_task_bogon_filtering.rs`.
   **Renaming an already-applied migration is a breaking change against any deployed database**
   (its filename is the identifier recorded in `seaql_migrations`) and must not be done against a
   database with real history; the early files were normalized to the `m<YYYYMMDD>_<HHMMSS>` format
   before any production deployment existed.
2. **Audit attribution integrity.** Any column that denormalizes actor/attribution data for the
   audit trail (see §6) must be `NOT NULL` once every write path that populates it is verified to
   always supply a value — nullability on such a column is either a temporary state during a
   backfill migration, or a bug. A migration that tightens such a column to `NOT NULL` must:
   - **Backfill first, constrain second.** Pre-existing rows may legitimately hold `NULL` (they
     predate the column's existence, or predate the migration itself); update them to an
     unambiguous, unmistakable-for-real-data sentinel (e.g. `"(unknown)"`, never a plausible-looking
     value like `"system"` or `"127.0.0.1"`) before applying the constraint, or the migration fails
     against any database with existing history.
   - **Never let this conflict with `ON DELETE SET NULL` on the owning FK.** A denormalized
     attribution column existing specifically *because* the FK it accompanies is nullable
     (`api_key_id: ON DELETE SET NULL`, so a key's own deletion doesn't erase its audit trail) must
     itself become `NOT NULL` once every write path is verified never to omit it — the FK's
     nullability and the denormalized column's non-nullability are not in tension; they are the
     same design decision seen from two different columns.
   - **SQLite needs a table rebuild, not `ALTER COLUMN`.** SQLite has no
     `ALTER TABLE … ALTER COLUMN`; tightening nullability there means: create a replacement table
     with the tightened definition (built via SeaORM's schema builder, not hand-written DDL, so
     column types match the original byte-for-byte), copy every row across with an explicit column
     list on both sides of `INSERT … SELECT` (never `SELECT *` — positional copying silently
     corrupts data on a future column reorder), drop the original, rename the replacement into
     place, and recreate every index the original table had. PostgreSQL and MySQL take
     `ALTER COLUMN … SET NOT NULL`/`MODIFY` directly; branch on `manager.get_database_backend()`.
   - See `m20260818_010217_audit_attribution_not_null.rs` for the reference implementation of all
     of the above, including its own `#[cfg(test)]` assertions that the strict/loose table
     definitions differ in exactly the intended columns and that the backfill sentinel cannot be
     mistaken for real data.

---

## 🌐 Public Probes

- `GET /health` or `/healthz`: Liveness probe (HTTP 200 `{"status":"ok","service":"simply_ip_sync"}`). No DB query.
- `GET /ready` or `/readyz`: Readiness probe (HTTP 200 if DB is up and master key pinned, HTTP 503 otherwise).

---

## 🧪 Testing & Validation Standards

- **Integration Tests:** Located in `tests/`. SQLite in-memory (`sqlite::memory:`).
- **Required Coverage:**
  1. Inbound HMAC validation & anti-replay tests.
  2. Outbound HMAC signature generation correctness against mock `ip_vault` endpoints.
  3. External feed parsing correctness (`REGEX_LINE` and `JSON_PATH`, including ZIP-archived and
     newline-delimited-JSON feed shapes via local fixtures — never against the live rate-limited
     source), including non-UTF-8/raw-binary bodies (lossy degradation, never a panic, valid IPs
     extracted where possible) and decompression-bomb rejection (a small ZIP member or
     `Content-Encoding`-compressed body that expands past `MAX_DECOMPRESSED_BYTES` must abort
     `FAILED`, not OOM).
  4. Batch chunking (verifying payloads never exceed 5,000 records).
  5. Inter-vault delta replication and tombstone propagation, including multi-vault fan-out and
     partial-failure resilience — including a failure partway through a single target's own
     multi-chunk push sequence (a later chunk failing after an earlier one already succeeded), not
     just a target that is down from the first request — must report `PARTIAL`/`FAILED`, must not
     advance `last_sync_at`, and must never attempt the chunk(s) after the one that failed.
  6. Manual trigger permissions (`can_sync` vs unauthorized 403).
  7. Adversarial infrastructure tests (`ADVERSARIAL(§N)` for master uniqueness).
  8. Cron expression validation: `POST /api/destination-groups` and `POST /api/sync-tasks` must
     reject a malformed `cron_schedule` with `400` before any database write.
  9. `static/app.js` source hygiene: zero JavaScript syntax errors, and every
     `document.getElementById()` reference resolvable against `static/index.html` (statically or
     dynamically injected).
- Feed ingestion runs against local fixtures in the default test suite.
- Before every push, run `./scripts/pre_push.sh`. Enable the repository hook with
  `git config core.hooksPath .githooks` so `.githooks/pre-push` runs the same checks automatically.
- **`./scripts/test_e2e.sh`** is a mandatory quality gate alongside `cargo check`/`clippy`/`test`.
  It boots the real compiled binary (not the in-process router) against an isolated temp database
  and port, drives it with hand-signed `curl` requests, and is the only gate that proves actual
  multi-vault delivery over a real socket and a clean process shutdown on `SIGTERM`. It enforces
  `cargo audit --deny warnings` against a freshly generated lockfile (since `Cargo.lock` is
  gitignored) before building.
- **CI/CD Enforcement**: Automated testing is a mandatory prerequisite for deployments. In GitHub
  Actions, all `push` and `pull_request` events to `master` execute the 4-stage STDD pipeline in
  `.github/workflows/ci.yml` (static/lint/unit + integration + `cargo audit --deny warnings`,
  `scripts/verify_req_traceability.sh`, `tests_blackbox/run_blackbox.py --build`, and
  `./scripts/test_e2e.sh`), and `.github/workflows/docker-publish.yml` requires the `test`
  job to succeed (`needs: test`) before container images can be built or published.

*End of directives. Write safe, panic-free (`no .unwrap()`), and elegant Rust code.*