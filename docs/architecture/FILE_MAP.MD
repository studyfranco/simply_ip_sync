# FILE_MAP.MD — what lives where in `src/`, and why

An index of every `.rs` file in `src/`, written for someone (or something) arriving cold and
needing to know where a change belongs before making it.

> Companion documents: [`AGENT.MD`](../../AGENT.MD) (architectural and security ruleset),
> [`docs/INDEX.md`](../INDEX.md) (navigation hub), [`docs/specs/GOALS.md`](../specs/GOALS.md) &
> [`docs/specs/FEATURES.md`](../specs/FEATURES.md) (`REQ-001`..`REQ-015`),
> [`docs/contracts/SCHEMA.MD`](../contracts/SCHEMA.MD) (database schema),
> [`docs/contracts/RBAC_MODEL.md`](../contracts/RBAC_MODEL.md) (normative authorization specification),
> [`docs/contracts/API_REFERENCE.md`](../contracts/API_REFERENCE.md) (HTTP API catalog), and
> [`docs/contracts/UI_CONTRACT.md`](../contracts/UI_CONTRACT.md) (Breeze Dark dashboard contract).

---

## Top level

### `src/main.rs` — process entry point *only*

Startup sequence, in order, and nothing else: env → connect → pragmas → migrate → bootstrap
Master (`bootstrap_master_key`, the only writer of `is_master = true` in the service) → build
state (`setup_state`) → `master_pin.pin_at_boot()` → log `TRUSTED_PROXIES` posture + prime its
hostnames (`state.trusted_proxies.prime_with_grace()`) → `scheduler.boot()` → bind → serve →
graceful shutdown. Moving the pin later than it is now would reopen the tampering window it exists
to close (see `master.rs`).

`bootstrap_master_key`'s `INITIAL_MASTER_KEY`/`INITIAL_MASTER_SIGNING_SECRET` handling matches
`simply_ip_vault`'s convention exactly: **generation is the normal path and is silent**; a warning
fires only when one of the two env vars is explicitly *set* (deterministic test/CI bootstrap,
never a real deployment). Either way, the resulting credentials are shown exactly once in a boxed
`tracing::info!` banner after the row is inserted — rotation is refused for the Master key through
the API (RBAC §5), so this is the only moment they are ever knowable again.

The `TRUSTED_PROXIES` boot log reads `state.trusted_proxies` (not a second, independently-built
`TrustedProxies`) deliberately — a second instance would carry its own resolution cache, so
priming it would warm a cache nothing on the request path ever reads from. This is a considered
divergence from `simply_ip_vault`'s own `main.rs`, which constructs two instances.

### `src/lib.rs` — router assembly and the crate's public surface

`create_app` (full route table, middleware layering, static fallback) and `setup_state`.
`#![warn(missing_docs)]` at the top of the file. No handler bodies — a route line here should read
as a mapping from path to handler and nothing more. The body-size limit
(`config::max_body_bytes`) is applied both by the router's `DefaultBodyLimit` and by
`middleware::auth_middleware`'s signed-body buffer, from the same function, so the two can never
drift into a band of sizes one accepts and the other refuses.

### `src/db.rs` — connection setup, session pragmas, migrations

`connect` (pool construction, `max_connections=1` for SQLite, the four mandatory pragmas set on
`SqliteConnectOptions`), `apply_sqlite_pragmas`, `run_migrations`, `has_index` (a custom
per-backend catalog query, not `SchemaManager::has_index` — see the module doc comment for why).
The only place outside `migration/` permitted to issue raw SQL, and then only `PRAGMA`/catalog
inspection, never DML.

### `src/state.rs` — shared application state

`AppState`: `db`, `cipher`, `replay`, `master_pin`, `trusted_proxies` (a `config::TrustedProxies`,
already `Arc`-backed internally — see `config.rs`), `http` (outbound client), `scheduler`. Every
field is behind an `Arc` (or its own internal `Arc`/`OnceLock`), so `#[derive(Clone)]`
can never silently hand a request its own private copy of a security primitive. `for_tests`
constructs state with a pre-pinned Master and a `Plaintext` cipher for the integration suites.

### `src/master.rs` — the Master identity pin

`MasterPin`: `pin_at_boot`, `resolve`, `authenticate`. Answers exactly one question — "is this key
the Master this process pinned?" — and demotes (never 401s) an impostor `is_master=true` row at
the single point a key enters request extensions. The generated `master_marker` unique index
defends *cardinality* (at most one Master row); this module defends *identity* (which one).
Neither substitutes for the other — see the module doc comment.

### `src/middleware.rs` — inbound authentication

`auth_middleware`: awaits `state.trusted_proxies.resolved()` (re-resolves any configured hostname
whose cache entry has expired; a no-hostname configuration never touches the lock) → resolves
client IP → validates `X-Timestamp` (no DB round-trip) → looks up the
key by `SHA-256(X-API-Key)` → checks a declared `Content-Length` against `max_body_bytes()` and
rejects with `413` before reading a byte if it's over → buffers the body (remapping `to_bytes`'s
own overflow fallback to `413` too, for a body without a declared length) and verifies the
`CANONICAL_V1` signature → checks the anti-replay guard (only after verification succeeds) →
checks `bound_ips` (last, so a 401-vs-403 pair can't be used as a key-existence oracle) → calls
`MasterPin::authenticate`. Also
`ClientIp`. No per-resource authorization — that is `api/guards.rs`.

### `src/crypto.rs` — at-rest encryption and request signing

`SecretCipher` (XChaCha20-Poly1305, `v1.plain.`/`v1.xchacha20poly1305.` envelopes, strictly
fail-closed on an unrecognised prefix), `canonical_v1_payload`, `compute_signature`,
`verify_signature` (constant-time via `Mac::verify_slice`, returns the raw digest for the replay
guard), `generate_signing_secret`. `ENCRYPTION_KEY_ENV = "SYNC_ENCRYPTION_KEY"`.
`check_key_canary`/`KeyCanary` (`NoSealedSecrets`/`Verified`): pure, DB-free boot canary — opens one
already-stored sealed secret with the *configured* cipher to prove `SYNC_ENCRYPTION_KEY` is the key
the data at rest was actually sealed under, called from `main.rs::verify_encryption_key` right
after Master bootstrap and before the process binds a listener. Without this, a syntactically valid
but *wrong* key boots cleanly, reports ready, and only fails later — inside outbound syncs, as an
authentication error against the *vault* rather than a local misconfiguration.

### `src/config.rs` — environment parsing and client-address resolution

`get_secret_or_env` (reads `<VAR>_FILE`, `/run/secrets/<var_lowercase>`, or `<VAR>`, failing
closed with `SecretFileError` whenever `<VAR>_FILE` is explicitly set and non-empty but missing,
unreadable, or empty after trimming, whenever `/run/secrets/<var_lowercase>` exists with a
non-`NotFound` error or is empty, or whenever `<VAR>` contains non-UTF-8 bytes), `resolve_client_ip` (right-to-left `X-Forwarded-For` walk, trusted-peer gated), `normalize_ip`,
`resolve_bind_addr`, `validate_initial_master_key`, `max_body_bytes`, `outbound_http_timeout`,
`max_decompressed_bytes` (decompression-bomb ceiling, shared by `jobs::decompress`'s two
independent expansion points). `TRUSTED_PROXIES` and `INITIAL_MASTER_KEY` are security boundaries
and fail hard on a malformed value; tuning variables (`MAX_BODY_SIZE_MIB`, `MAX_DECOMPRESSED_BYTES`,
`OUTBOUND_HTTP_TIMEOUT_SECS`) fail soft to a default with a logged warning. `outbound_max_retries`/
`outbound_retry_backoff` (`retry.rs`'s two tunables) are deliberately **not** `OnceLock`-cached the
way the others are — they read `env::var` fresh on every call, specifically so a test can set one
and see it take effect immediately rather than being stuck with whatever the first caller in the
process observed.

**`TrustedProxies`** — ported from `simply_ip_vault`/`simply_ip_exporter` to close a real
production bug: `TRUSTED_PROXIES` previously accepted only IPs/CIDRs, so a Docker Compose service
name (`reverse-proxy.example.test`) refused to parse and crashed startup. `parse_trusted_proxies` now
tries, in order, a CIDR, a bare IP, then a hostname (`ProxyMatcher::Hostname`) — rejected only if
it's shaped like neither (`hostname_rejection`: contains `/`/`:`, is digits-and-dots only, or has a
non-alphanumeric edge). A hostname is resolved via `tokio::net::lookup_host` **at request time**,
not once at startup, with a 30s positive / 5s negative TTL cache (`ResolutionCache`) so a container
restart's new IP is picked up without restarting this service, and a hostname that fails to
resolve fails *closed* for that entry alone rather than widening trust or taking healthy literal
entries down with it. `prime_with_grace()` resolves every hostname once at boot and retries after a
60s grace period (a daemon and its reverse proxy often start racing each other) — called from
`main.rs` on `state.trusted_proxies` directly, never on a second instance (see `main.rs`'s entry
above).

### `src/replay.rs` — anti-replay guard

`ReplayGuard`: single-use signature cache keyed on `(key_id, raw digest bytes)`, monotonic
`tokio::time::Instant` expiry (never wall-clock), amortized sweep plus a capacity-triggered sweep.
Never flushed wholesale on saturation — that would let every currently valid signature replay at
once. Backed by a plain `std::sync::Mutex<HashMap<...>>` — never held across an `.await` — whose
check-then-insert happens under a single lock acquisition, which is exactly what makes it safe
under real concurrent contention (see `tests/concurrency_and_contracts.rs`'s `Barrier`-based test).

### `src/retention.rs` — historic-log purge worker

`run_retention_worker` (spawned detached from `main.rs`, not drained on shutdown — a purge sweep is
a bounded, idempotent `DELETE ... WHERE timestamp < threshold`, unlike the in-flight HTTP requests
graceful shutdown actually needs to wait for): purges `sync_logs` and `audit_logs` rows older than
independently-configured retention windows (`SYNC_LOG_RETENTION_DAYS_ENV` default 92,
`AUDIT_LOG_RETENTION_DAYS_ENV` default 365 — a security/compliance trail reasonably wants a longer
horizon than operational job-run noise). `0` disables purging for that table. This project has no
soft-deleted *resource* rows to purge the way `simply_ip_vault`'s equivalent module does — RBAC
§6 uses hard-delete-with-cascade-inventory instead — so retention here is scoped to the two
unbounded history tables rather than a resource's own lifecycle.

### `src/retry.rs` — transient-failure retry policy

`is_transient_status` (`429`/`502`/`503`/`504`, deliberately excluding `500` and `413`) and
`backoff_with_jitter` (exponential off `config::outbound_retry_backoff()`, capped at 30s, up to 50%
jitter). Shared by `client.rs`'s outbound calls to remote vaults and
`jobs::external_ingestion`'s feed fetches — one retry policy, not two independently-tuned ones.

### `src/extract.rs` — strict request extractors

Three extractor wrappers, one per axum extractor any handler uses — handlers use nothing else:
- `StrictJson<T>`: `Json<T>` whose rejection renders as `AppError` (`400`/`413` as appropriate)
  rather than axum's default plain-text body. Combined with `#[serde(deny_unknown_fields)]` on
  payload types, this is how §5's "`is_master` must never be settable" rule is enforced at the type
  level rather than in a handler.
- `StrictPath<T>`: a malformed path segment (e.g. a non-UUID id) renders as `AppError::NotFound`,
  not axum's plain-text `PathRejection` — deliberately `NotFound`, not `InvalidInput`, so a
  syntactically invalid id stays indistinguishable from a well-formed id for a resource that
  doesn't exist (RBAC §4 oracle discipline; see `tests/concurrency_and_contracts.rs`'s
  `a_malformed_id_and_a_nonexistent_id_are_indistinguishable`).
- `StrictQuery<T>`: an unparseable query string renders as `AppError::InvalidInput` rather than
  axum's plain-text `QueryRejection`.

All three exist for the same reason: axum's built-in `Path`/`Query`/`Json` rejections are plain
text, and every other refusal this service emits is `{"error": "..."}` — a caller that parses the
envelope to decide whether to retry would otherwise hit a parse failure instead of a status it can
act on for exactly these three cases.

### `src/client.rs` — outbound signed HTTP client

`post_batch` (`POST {vault}/api/records/batch`), `get_ips_delta` (`GET {vault}/api/ips`, paginated
internally). Both sign with `CANONICAL_V1` using the target `vault_endpoints` row's decrypted
`signing_secret`. `build_http_client` refuses redirects. No SSRF private-IP blocklist —
`vault_endpoints` are admin-configured, `can_manage_vaults`-gated internal services, not
arbitrary user-supplied URLs; see the module doc comment for the full reasoning. Both call sites
build their request URL through `join_endpoint(base, path)` — plain string concatenation after
trimming `base`'s trailing slash(es), **not** `base.join(path)`: a leading-slash argument to
`Url::join` is an RFC 3986 §5.3 absolute-path reference and silently discards `base`'s entire path,
which previously dropped a reverse-proxy subpath (`target_url: https://proxy.example.test/direct/ip_vault/`)
from every outbound request, landing at the domain root instead — see
`tests/security_tests.rs`'s `*_preserves_a_reverse_proxy_subpath_in_target_url` tests. The
**signed** target is a separate, bare literal (`RECORDS_BATCH_PATH`/`IPS_PATH`), never `url.path()`
from the joined URL: `target_url`'s own subpath belongs in the request (so it reaches the proxy)
but must never be signed, since a correctly-nested remote `simply_ip_vault` can only be reached
at all if its proxy strips that subpath before forwarding — the vault's own `signed_target` then
verifies against the bare path.

### `src/scheduler.rs` — in-process cron scheduler

`SchedulerHandle` wraps `tokio_cron_scheduler::JobScheduler` plus a `Uuid → Uuid` map from this
service's resource ids to the scheduler's own job ids, so `upsert_source`/`upsert_task`/
`remove_source`/`remove_task` can keep the live job set in sync with CRUD mutations without a
restart. `normalize_cron` upgrades a conventional 5-field cron expression (as used in `SCHEMA.MD`'s
own examples) to the 6-field `sec min hour dom month dow` form the underlying crate requires.

### `src/error.rs` — the error type and its HTTP rendering

`AppError` and `IntoResponse`. Variants: `DbError`, `InvalidInput`, `Unauthorized`, `Forbidden`,
`NotFound`, `Conflict`, `ConflictWithDetails` (carries §6's pre-flight inventory), `BodyRejected`
(carries an extractor's own status so normalizing the response *shape* doesn't also normalize its
*meaning*), `Internal`.

### `src/bogon.rs` — pre-push IP sanitization

`is_bogon(&IpNetwork) -> bool` and `sanitize(records: Vec<String>) -> (Vec<String>, usize)`.
Hand-rolled CIDR literal tables (`RFC1918_LITERALS`, `LOOPBACK_LITERALS`, `BOGON_LITERALS`),
modeled on `example/simply_ip_exporter`'s `src/ipfilter.rs` but applied at a different pipeline
stage — pre-push (`jobs::external_ingestion`, `jobs::vault_sync`), gated by one combined
`skip_bogon_filtering` toggle rather than the peer's three independently-toggleable serve-time
flags. Deliberately conservative: any overlap at all between a candidate CIDR and a reserved range
drops the candidate entirely, even a supernet only partially overlapping one bogon range. See the
module's own doc comment for the full design rationale.

---

## `src/parsers/` — the extensible parsing engine

`mod.rs`: the `FeedParser` trait (`parse(&self, raw, config) -> Result<Vec<ParsedRecord>,
ParseError>`), `ParsedRecord { address, last_seen_at: Option<DateTime<Utc>> }` (threads an optional
per-record timestamp from a parser through to `jobs::external_ingestion`'s temporal filtering —
`REGEX_LINE` never has a natural timestamp source and always returns `None`), `normalize_ip_or_cidr`.
`regex_line.rs`: `REGEX_LINE` — comment-stripping (a marker anywhere on the line, not just at its
start, so a trailing `# comment` after real content is also stripped), IPv4/IPv6/CIDR token
extraction, plus tab/space-separated `<ip>\t<prefix>` and SANS ISC `block.txt`'s real 7-column
netblock-table shape (`<start>\t<end>\t<prefix>\t...`), both folded to `<ip>/<prefix>` before the
generic scan runs. `json_path.rs`: `JSON_PATH` — dotted `array_path` traversal (or `"jsonl": true`
for newline-delimited feeds, Spamhaus DROP's actual wire format) into per-element `$.`-prefixed
field selectors: `target_address` (alias `ip`, mandatory, `400` at save time if missing or not
`$.`-prefixed — see `validate_config`) and optional `last_seen_at` (alias `timestamp`, RFC 3339 or
bare `YYYY-MM-DD` — the latter needed for SANS ISC's `erratasec` threat list). The module's own doc
comment reconciles this `$.` convention against `simply_ip_vault`'s unrelated `$name` *output*-side
webhook-template substitution language — audited and deliberately not borrowed from, since it has
no input-side field-selection equivalent to reuse. Both parsers re-validate every extracted token
through `normalize_ip_or_cidr` rather than trusting the extraction pattern alone.

## `src/jobs/` — execution pipelines

`mod.rs`: `chunk_records` (`MAX_BATCH_SIZE = 5_000`), `JobSummary`, `write_sync_log`, and the
concurrency guard — `RunningJobs`, `JobGuard`, `try_start_job`. The guard is a
`HashSet<Uuid>` behind a `std::sync::Mutex` (never held across `.await`), claimed via
`try_start_job` and released by `JobGuard::drop` on every exit path including an early `?` —
refuses a second concurrent execution of the same source/task rather than letting two overlapping
runs push interleaved batches to the same target group. Wired into both manual-trigger HTTP
handlers (`api/sources.rs`, `api/sync_tasks.rs` — a second concurrent trigger gets `409`) and the
scheduler's cron closures (a slow prior tick causes the next one to skip with a logged warning).
`decompress.rs`: `decompress_if_zip`/`is_zip` — transparent ZIP-archive decompression inserted
into `external_ingestion.rs` before any parser runs, so ZIP-distributed feeds (e.g. StopForumSpam)
work with every parser type without the parser layer knowing archives exist; a pure passthrough
for the (overwhelmingly common) non-ZIP case. Both `decompress_if_zip` and the sibling
`read_capped_body` (which streams the HTTP response body itself, before decompression is even
decided) take an explicit `max_decompressed_bytes` ceiling and abort mid-stream the instant the
running total crosses it — the decompression-bomb defense for the two independent points a fetched
body can expand: `Content-Encoding` (handled transparently by `reqwest`, so a naive `bytes()` read
would already have fully buffered an oversized payload before anything could check its size) and a
ZIP archive's own internal members.
`external_ingestion.rs`: `run(state, group_id)` loads a `destination_groups` row plus its child
`external_sources` feeds and target vaults, then `execute` fetches every feed **concurrently**
(`fetch_all_feeds_concurrently` — one `tokio::spawn`ed task per feed, collected via a plain
`Vec<JoinHandle>`, deliberately not `futures::future::join_all` to avoid the extra dependency),
each running fetch → decompress-if-zip → parse → per-feed temporal filter
(`apply_temporal_filter`, using that feed's own `max_age_days` against `ParsedRecord.last_seen_at`)
→ per-feed bogon filter (`crate::bogon::sanitize`, using that feed's own `skip_bogon_filtering`
override if set, else the owning group's) — applied **before** merging into the shared dedup
`HashSet`, so a feed's override is honored correctly regardless of merge order — then dedupe →
chunk → push to every configured target vault. One `sync_logs` row per execution, `last_run_at`
always updated (it means "last execution", not "last successful execution"). `execute` derives
`all_feeds_failed = !feeds.is_empty() && feed_error_count == feeds.len()` and checks it first when
deriving the run's overall status — without it, a single configured feed whose fetch/parse hard-
fails (a decompression bomb, an HTML block page) was wrongly reported `PARTIAL` instead of
`FAILED`, since `any_success` alone defaults to `true` when zero target vaults are configured. The
fetch+decompress+parse portion of a single feed is its own `pub(crate)` function,
`fetch_and_parse(http, source_url, parser_type, parser_config_json) -> Result<Vec<ParsedRecord>,
String>` — factored out so both `execute` (per feed) and the WebUI's "Test Fetch" preview
(`api::test_fetch_external_source`, `POST /api/sources/test-fetch`) run the exact same pipeline
(same retry policy, same decompression-bomb ceiling, same header/user-agent handling), rather than
the test tool risking testing something subtly different from what a real scheduled run does. A
feed's fetch+parse that completes but yields **zero** items is deliberately reported as `PARTIAL`
for that feed, not `SUCCESS` — this pipeline re-fetches a feed's full content every run (not an
incremental diff), so genuinely zero entries is anomalous and is exactly what an HTML
error/captive-portal page served with `200 OK` looks like to `REGEX_LINE`. `vault_sync.rs`: delta fetch (including tombstones) → bogon filter (unless
`vault_sync_tasks.skip_bogon_filtering`, applied to the delta's `target_address` set the same way
as the ingestion side) → chunk → push, `last_sync_at` only advances when **every** target
succeeds — zero *new* delta records is routine here on any run *after* the first (it is an
incremental diff), so the ingestion side's zero-items-is-`PARTIAL` flag does not generally apply.
The one exception: a task's very *first* run (`last_sync_at` still `None`, so the delta fetch
carries no `since` and asks the source for its whole group) fetching zero **raw** records (checked
before the bogon filter, so a first sync whose records were all filtered out is reported through
the existing `bogons_removed` message instead) has nothing to be incremental about, so it is
reported `PARTIAL` with an explanatory message instead of a bare `SUCCESS` — the far more common
real cause than a genuinely empty source group is `source_group_name` not matching anything on the
source vault at all (a typo or a case mismatch, matched case-sensitively there), which otherwise
produces an indistinguishable `SUCCESS`/`0 items_processed`/no-error result forever. Both `run` functions are plain `(&AppState, Uuid) ->
Result<JobSummary, AppError>`, callable identically from `scheduler.rs` and from the
manual-trigger HTTP handlers (both of which claim the concurrency guard above before calling in).

`scheduler.rs` additionally exposes `validate_cron_expression` — called from the `POST`/`PATCH`
handlers in `api/sources.rs` and `api/sync_tasks.rs` *before* any database write, via the same
normalize-then-parse path the scheduler itself uses, so anything it accepts is guaranteed
schedulable and a malformed `cron_schedule` never reaches persistence.

---

## `src/api/` — HTTP handlers, split by domain

Flat re-exports from `mod.rs`: `api::create_api_key` resolves the same regardless of which file it
lives in. `guards.rs` is `pub(crate)`; four credential primitives (`generate_random_key`,
`hash_key`, `key_prefix`) are `pub` because `main.rs`'s Master bootstrap and the integration test
suites mint keys directly against the database.

- **`mod.rs`** — module wiring and the flat re-export surface only.
- **`support.rs`** — shared plumbing three-or-more domains need: `generate_random_key`,
  `hash_key`, `key_prefix`, `find_permission`, `grant_full_permission`, `create_audit_log`, the
  `RESOURCE_*` constants. Decides nothing — no function here inspects *who* is calling.
- **`guards.rs`** — every authorization decision, one function per `RBAC_MODEL.md` rule:
  `guard_resource_creation`, `guard_scope_elevation` (R4), `guard_resource_manage` (R2),
  `guard_resource_lifecycle` (§3), `guard_can_sync`, `guard_can_view_logs`,
  `guard_delegated_grant` (R1/R7), `guard_revocation` (R6), `guard_master_immutable`/
  `guard_rotation_allowed` (§5), `guard_manage_keys`.
- **`health.rs`** — `health_check`/`readiness_check`. Mounted outside `/api` and outside
  `auth_middleware` in `lib.rs`. `readiness_check` deliberately proves the database is live with an
  ordinary bounded single-column query (`ApiKey::find().select_only().column(api_key::Column::Id).limit(1)`),
  not a raw `SELECT 1` or unbounded `COUNT(*)` — this is the one
  unauthenticated route in the service, so it is the one place a raw-SQL exemption would be least
  defensible, and `tests/source_hygiene.rs`'s raw-SQL scanner would flag it if it ever regressed.
- **`keys.rs`** — identity (`get_me`), key CRUD, rotation, cascade deletion with §6 pre-flight
  inventory, permission grant/revoke. The largest module, deliberately not split further — R1–R7
  are all about how keys delegate to other keys.
- **`vaults.rs`** — `vault_endpoints` CRUD. Credentials are never returned in any response.
- **`sources.rs`** — `destination_groups` CRUD, target-vault mapping, `trigger_destination_group`,
  plus child-feed (`external_sources`) `create_feed`/`update_feed`/`delete_feed` nested under a
  group (every guard here resolves to the *owning group's* `RESOURCE_DESTINATION_GROUP` permission
  row via `load_feed_in_group` — a feed carries no RBAC of its own, see `docs/contracts/RBAC_MODEL.md`), and
  `test_fetch_external_source` (`POST /api/sources/test-fetch`, `can_manage_sources`/Master via
  `guard_resource_creation`) — a read-only dry-run of `jobs::external_ingestion::fetch_and_parse`
  against values that have never been saved (no `id`, no persistence, no `sync_logs`/`audit_logs`
  row), so the WebUI's "Test Fetch" button can validate a feed URL/parser config before `Create`
  is even clicked. Response mirrors `trigger_destination_group`'s `200`-with-status-field shape
  (`SUCCESS`/`PARTIAL`/`FAILED`) rather than mapping a feed/network failure to an HTTP error. `validate_feed_parser` calls `parsers::json_path::validate_config` for
  `JSON_PATH` feeds, rejecting a missing/malformed `target_address` selector with `400` at save
  time rather than discovering it later as a `FAILED` sync log entry.
- **`sync_tasks.rs`** — `vault_sync_tasks` CRUD, target-vault mapping, `trigger_vault_sync_task`.
  Re-uses `sources::TargetSpec`, the one type genuinely shared between the two junction-table
  shapes.
- **`sync_logs.rs`** — `list_sync_logs`, scoped per-resource by `can_view_logs` for non-Master
  callers.
- **`audit.rs`** — `list_audit_logs`. Master-only.

---

## `src/entities/` — SeaORM models

One file per table, plus `mod.rs` (declarations) and `prelude.rs` (the flat `Entity` re-export
set). No business logic, no defaults that encode policy.

**The one rule that is not obvious.** `api_key::Model` deliberately omits `master_marker`. The
column exists in the database (see the migration below) and SeaORM builds explicit column lists
from the entity, so leaving the field out of the struct is what guarantees no query ever names it
— every engine rejects a write to a generated column. Do not add it back.

`destination_group.rs`/`destination_group_vault_target.rs` are the RBAC-managed group and its
target-vault junction (§`RBAC_MODEL.md` §3); `external_source.rs` is the reshaped child-feed
table (`destination_group_id`, `name`, `source_url`, `parser_type`, `parser_config_json`,
`max_age_days`, `skip_bogon_filtering: Option<bool>`, `created_at`/`updated_at`) — it carries no
`owner_key_id` and no target-vault mapping of its own; both belong to the owning group. The former
`external_source_vault_target.rs` (the old 1-to-N external-source-to-vault junction) no longer
exists — target vaults are now a group-level concept.

## `src/migration/` — schema migrations

Named `m<YYYYMMDD>_<HHMMSS>_<migration_name>.rs` (or a 6-digit zero-padded sequence for same-day
migrations) — an 8-digit authoring date, a 6-digit timestamp/sequence, and a short description.
`src/migration/mod.rs`'s registration order must match filename order — see `AGENT.MD`'s "SeaORM
Migration Standards" section for the full rule and the audit-attribution-`NOT NULL` pattern below.

`m20260101_013240_initial_schema` — all 9 `SCHEMA.MD` tables, including the `target_group_name`
override columns on both junction tables, FKs with the specified `CASCADE`/`SET NULL` behavior,
and the six mandatory indexes. `m20260101_013241_derive_master_marker` — adds the generated
`master_marker` column and its unique index; aborts before any DDL if the database already holds
two or more Master rows. `m20260818_010217_audit_attribution_not_null` — tightens
`audit_logs.api_key_name`/`.api_key_prefix`/`.client_ip` to `NOT NULL` (every `create_audit_log`
call site already supplies all three; the columns were nullable only because the initial schema
declared them so). Backfills any pre-existing `NULL` to the unmistakable sentinel `"(unknown)"`
before constraining, and rebuilds the table on SQLite (no `ALTER COLUMN` there) via a single
`table_definition(attribution_not_null: bool)` shared by both the rebuild and `down`, so the two
paths cannot describe different tables.

`m20260928_033617_destination_groups` — creates `destination_groups` and
`destination_group_vault_targets`, migrates every existing `external_sources` row 1:1 into a new
group row **reusing the same id** (so nothing downstream needs a lookup table to find "the group
this source became"), rebuilds `external_sources` into its new child-feed shape (SQLite: full
create-copy-drop-rename; Postgres/MySQL: direct `ADD`/`DROP COLUMN`), and drops the now-orphaned
`external_source_vault_targets`. `m20260928_034145_vault_sync_task_bogon_filtering` — a plain
`ADD COLUMN skip_bogon_filtering BOOLEAN NOT NULL DEFAULT false` on `vault_sync_tasks`.

`m20261109_000001_add_performance_indexes` — adds composite and foreign-key indexes for audit logs,
sync logs, and FK lookups (`destination_group_id`, `source_vault_id`, `target_vault_id`, `vault_endpoint_id`).

`m20261110_000001_add_scheduling_and_lookup_indexes` — adds indexes on `is_active` for fast scheduler
boot/polling on `destination_groups` and `vault_sync_tasks`, temporal indexes (`last_run_at`, `last_sync_at`,
`created_at`), execution status/type indexes on `sync_logs`, polymorphic resource permission lookups on
`api_key_sync_permissions(resource_type, resource_id)`, and `api_keys(is_master)`.

## `tests/` — what each suite owns

| File | Owns |
| :--- | :--- |
| `common/mod.rs` | Shared harness: in-memory DB + pinned Master, `insert_key` (mints credentials directly against the database), `sign`/`signed_request` (real `CANONICAL_V1` signing), and `MockVault` — a **stateful** stand-in for a remote `simply_ip_vault` that actually stores records behind `GET /api/ips` + `POST /api/records/batch`, so a test can assert what the target *converged on* (distinct counts, canonical dedup, tombstone flags) rather than only what the engine asked for. Mirrors two real contract details the tests turn on: `since` is an OR across `last_seen_at` and (when `include_deleted`) a tombstone's `deleted_at`, and a soft delete never touches `last_seen_at` |
| `security_tests.rs` | Inbound HMAC verification, replay, `bound_ips`, outbound signature generation against a `wiremock`-mocked vault (including a `target_url` with a reverse-proxy subpath, on both the push and delta-fetch sides, mutation-tested against the `Url::join` leading-slash bug it regresses), and trusted-proxy `X-Forwarded-For` handling (permitted when forwarded through a trusted peer, never a `bound_ips` bypass from an untrusted one) |
| `parser_tests.rs` | `REGEX_LINE`/`JSON_PATH` black-box behavior through the public `parsers` API, local fixtures reproducing StopForumSpam's ZIP and Spamhaus's JSONL feed shapes (both inspected against the real downloads) via `tempfile::tempdir()` for automatic cleanup, and HTML-masquerading-as-a-feed fixtures (block page, captive portal, a large synthetic body) |
| `chunking_tests.rs` | Batch chunking never exceeds `MAX_BATCH_SIZE` at any boundary |
| `api_validation_tests.rs` | Malformed `cron_schedule` on `POST`/`PATCH` for both `/api/destination-groups` and `/api/sync-tasks` is rejected with `400` before any database write; `CreateDestinationGroupPayload`/`CreateFeedPayload` shape validation (no `source_url` at the group level, `JSON_PATH` feed config validated via `parsers::json_path::validate_config`) |
| `external_ingestion_tests.rs` | Per-target `target_group_name` override; HTML-masquerade-as-200 via both parser types; gzip-compressed response decompression; a slow/hung target aborted by the client's own timeout rather than hanging; the `try_start_job` concurrency guard exercised directly; concurrent multi-feed fetch and aggregation (dedup across feeds); the `all_feeds_failed` regression (every configured feed hard-failing reports `FAILED`, not `PARTIAL`) |
| `source_test_fetch_tests.rs` | `POST /api/sources/test-fetch`: RBAC (`can_manage_sources`/Master required, a bare key rejected), each response outcome (`SUCCESS`/`PARTIAL`/`FAILED`, an unknown `parser_type` as `400` instead), `sample`/`truncated`/`total_extracted` with a 75-record feed against the 50-entry cap, a configured custom header actually reaching the mocked feed, and that nothing is ever persisted (`external_sources` row count and `audit_logs` row count both unchanged). Two of its `JSON_PATH` fixtures (`ipVersion=4` and `ipVersion=6`) are trimmed, real responses from AbuseIPDB's own blacklist endpoint, fetched once during development — never hit that endpoint from an automated test, per `AGENT.MD`'s "local fixtures... never against the live rate-limited source" rule |
| `vault_sync_tests.rs` | Tombstone propagation through a full fetch→push cycle; `last_sync_at` only advances on total success; multi-vault fan-out and partial-failure resilience; per-target `target_group_name` override; a slow/hung target vault aborted on the push path specifically; multi-page delta paging (15,001 records / 4 pages); pre-push bogon filtering strips reserved addresses from a delta unless `skip_bogon_filtering` opts out; a task's first-ever sync fetching zero raw records is `PARTIAL` with an explanatory message (most likely cause: a `source_group_name` mismatch), while the identical zero-new-records result on any later sync stays a silent `SUCCESS`. Plus the high-volume two-vault convergence scenario (`test_inter_vault_sync_high_volume_partial_overlap`): 1,000-record groups with a 500-record partial overlap converging to 1,500 distinct rows against a stateful `MockVault`, then a differential second pass delivering exactly 200 tombstones + 100 additions |
| `live_feed_ingestion_tests.rs` | Feed parser and full ingestion pipeline tests against local fixtures. |
| `rbac_model_compliance.rs` | One test per `RBAC_MODEL.md` rule/section, named `r1_`…`r7_`/`s3_`…`s7_` so `scripts/verify_convergence.sh` can mechanically confirm every rule has coverage; `s5_`/`s7_` additionally carry an `ADVERSARIAL(§N)` raw-SQL test proving the guarantee holds against a writer that bypasses the application, not only a cooperative one. Plus `can_sync` manual-trigger allow/403, a 2-way concurrent-delete regression test, and the unauthenticated-request-never-reaches-a-handler check. `insert_source()` builds a destination-group + feed pair and returns the *group* id, since RBAC resolves at the group level |
| `schema_integrity_tests.rs` | Migrations apply cleanly; `ADVERSARIAL(§5)` — a raw-SQL insert with the marker column absent is rejected by the database itself; FK cascade on a junction table |
| `referential_integrity.rs` | FK enforcement via `db::connect` (not `common::setup`'s bare `Database::connect`, which never enables `PRAGMA foreign_keys`): bidirectional cascade correctness (a doomed and a survivor destination group sharing one target vault), write-time rejection of a dangling FK against `destination_groups`/`destination_group_vault_targets`, and a test proving `owner_key_id` deliberately carries **no** FK constraint at all |
| `health_probes.rs` | `/health` never touches the database even when it's closed; `/ready` independently depends on both a live database and the boot-time Master pin (including a startup-ordering test — an unpinned `MasterPin` swapped into `AppState` post-setup — that a steady-state-only suite can't produce); the liveness body has exactly the two documented fields; neither probe leaks internal error text |
| `concurrency_and_contracts.rs` | Real multi-task/thread contention the router's single-connection SQLite pool can't otherwise expose: 16 OS threads hammering `ReplayGuard::check_and_record` directly via a `Barrier` (exactly one admitted; distinct signatures never block each other), 16 concurrent `tokio::spawn`ed deletes of the same destination group (exactly one `204`), and the `StrictPath`/`StrictQuery` JSON-envelope-totality contract (malformed path/query, and the oracle-discipline pairing between a malformed id and a nonexistent one) |
| `client_resilience_tests.rs` | Outbound retry/backoff on transient vault failures, adaptive batch splitting on `413`, `full_replace`'s chunk-0-only rule surviving a `413` split, and per-page retry on the delta-fetch side |
| `source_hygiene.rs` | Enforces the Cargo lint policy and SQLx feature parity, the SeaORM model lint exception, panic-free and unsafe-free production patterns, final in-file test modules, the raw SQL allowlist, and STDD root/`docs/` Markdown hygiene. Checks dashboard JavaScript syntax with `oxc_parser`, DOM IDs and tab pairs, reverse-proxy request and signing bases, key payloads, and local assets. Negative fixtures exercise the guards. |

`tests_blackbox/` (`cdp_helper.py`, `run_blackbox.py`, `test_api_blackbox.py`, `test_ui_blackbox.py`)
is the STDD v1.3.0 black-box acceptance harness covering `REQ-001`..`REQ-015` across API routes,
SSRF/encryption-canary boots, and headless Chromium CDP UI checks.

`scripts/pre_push.sh` runs `cargo fmt`, `cargo clippy --all-targets -- -D warnings`,
`cargo test`, `cargo audit --deny warnings`, bash/Python syntax validation, and
`scripts/verify_req_traceability.sh`.

`scripts/test_e2e.sh` (repository root, not under `tests/`) is the complementary E2E gate:
it boots the real compiled binary and drives it with `curl` over a real socket, which none of the
Rust in-process tests above can do. See its own header comment for what it covers.

`scripts/verify_req_traceability.sh` enforces 100% `REQ-001`..`REQ-015` traceability across
`docs/specs/FEATURES.md`, `tests_blackbox/`, and `.github/workflows/ci.yml`.

`scripts/verify_convergence.sh` (repository root) is a mechanical drift check between this
project and `example/simply_ip_vault`. Unlike `simply_ip_vault`/`simply_hook_executor`'s copy of
this script, it checks structural coverage of `docs/contracts/RBAC_MODEL.md` plus
`tests/rbac_model_compliance.rs` rule tests. See the script's own header comment and `--verbose`.

---

## `static/` — the dashboard

Vanilla HTML5/CSS3/JS with no build step and no external dependency, served by `lib.rs`'s
`ServeDir` fallback. Structure and styling implement [`docs/contracts/UI_CONTRACT.md`](../contracts/UI_CONTRACT.md)
with full KDE Plasma Breeze Dark parity across the `simply_*` suite.

| File | Responsibility |
| :--- | :--- |
| `index.html` | The page shell only — `.login-screen` > `.login-card` sign-in view (including optional `#login-api-base` override), `#dashboard-container` holding `#top-bar.top-bar` (`.header` with `.logo`, `#current-key-tier.identity-pill`, Refresh/Logout), `nav.tab-nav[role=tablist]` with 7 `.tab-btn[data-tab]` buttons paired 1:1 with `<main id="tab-X" class="tab-panel">`, widened form modals (`#group-modal`, `#feed-modal`, `#task-modal`, `#vault-modal`, `#create-key-modal`), and `#secret-reveal-modal`. Both `<link>`/`<script>` tags use relative URLs (no leading slash) for subpath deployments. |
| `style.css` | The design system. `:root` tokens are shared across `simply_ip_vault`/`simply_hook_executor`/`simply_ip_exporter`/`simply_ip_sync`. Elevated surfaces (`.login-card`, `.modal-card`, `.modal-card-form`) use `#383e45` and `border: 1px solid #565b63`; `@keyframes fadeIn` is opacity-only; `.identity-pill*` styles `#current-key-tier`; `.container` spans `max-width: min(2400px, 96vw)` with fluid padding and responsive 768px stacking; `.kv-editor`, `.code-example`, and `.test-fetch-*` style feed headers and dry-run previews. |
| `app.js` | Dynamic SPA behavior: pure-JS SHA-256/HMAC fallback for non-secure HTTP contexts, `SyncClient` (`requestBase` + independent `signingBase`), `renderIdentity()` populating `#current-key-tier` (`.identity-pill`, `.identity-pill-dot`, uppercase tier, `.identity-pill-name` via `textContent`) and toggling Master/Parent/Daughter tabs, `sessionStorage` credential persistence with explicit logout cleanup, Destination Groups -> Child Feeds drill-down, `splitParserConfig()`/`.kv-editor`/`test-fetch` integration, `/api/vaults` session caching (`getVaultsCached`/`invalidateVaultsCache`), and modal secret reveal. |
