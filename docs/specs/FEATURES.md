# Features & Requirements Specification (`simply_ip_sync`)

Normative STDD v1.3.0 specification for `simply_ip_sync`. Every `REQ-XXX` requirement maps to concrete black-box API and browser tests in `tests_blackbox/`, verified continuously by `scripts/verify_req_traceability.sh`.

---

## Requirements Matrix

### REQ-001 — Unauthenticated Liveness & Readiness Probes
- **Contract:** `GET /health`, `GET /healthz`, `GET /ready`, and `GET /readyz` are mounted outside `/api` and require no HMAC authentication.
- **Scenario:**
  - `Given` the daemon is running with a healthy SQLite database and pinned Master key
  - `When` an unauthenticated client requests `GET /health`, `GET /healthz`, `GET /ready`, and `GET /readyz`
  - `Then` every probe responds `200 OK` with `{"status": "ok", "service": "simply_ip_sync"}` and discloses no build version or internal counts.

### REQ-002 — `CANONICAL_V1` HMAC-SHA256 Authentication, Anti-Replay, `bound_ips` & Strict Input
- **Contract:** Every `/api/*` route verifies `X-Timestamp` (±300s), `X-API-Key`, mandatory `sha256=` prefix on `X-Signature-256` (`METHOD\nTARGET\nTIMESTAMP\nRAW_BODY` covering full `OriginalUri` path + query), single-use anti-replay (`401`), and `bound_ips` CIDR restriction (`403` evaluated *after* HMAC succeeds). Requests with unknown JSON fields or malformed query parameters return `400`.
- **Scenario:**
  - `Given` an authenticated request carrying missing/malformed headers, a stale timestamp, or a replayed signature
  - `When` sent to `/api/auth/me`
  - `Then` the daemon rejects each with `401 Unauthorized`
  - `And` a validly signed request from a disallowed `bound_ips` client address returns `403 Forbidden`
  - `And` an unknown JSON field in `POST /api/keys` returns `400 Bad Request`.

### REQ-003 — Three-Tier RBAC Hierarchy & Master Immutability
- **Contract:** Enforces `Master` / `Parent` (`can_manage_keys`) / `Daughter` tiers per `docs/contracts/RBAC_MODEL.md`. Master cannot be created or targeted by `is_master` (`400`), deleted or rotated (`403`), or patched on any field other than `bound_ips` (`403`). Only Master may grant `can_manage_*` global scopes (R4 `403`). Out-of-scope resources return `404` (anti-enumeration).
- **Scenario:**
  - `Given` Master and Parent callers
  - `When` a caller sends `is_master` on `POST /api/keys`, attempts to delete/rotate Master, patches `name` on Master, or a Parent grants `can_manage_sources=true`
  - `Then` `is_master` is rejected with `400`, Master immutability and R4 scope elevation return `403`, and an unowned hidden key returns `404` to a Daughter.

### REQ-004 — API Key Lifecycle, Rotation & §6 Pre-Flight Owned-Resource Conflict
- **Contract:** `POST /api/keys` returns `{"key": ..., "plaintext_key": ..., "plaintext_signing_secret": ...}` once (`200`). `GET /api/keys` scopes Parent to itself + direct daughters, and Daughter to self. `POST /api/keys/{id}/rotate` and `/rotate-secret` invalidate previous credentials immediately. `DELETE /api/keys/{id}` returns `409 Conflict` with `owned_resources` while the key or its subtree owns a vault/group/task, and succeeds (`204`) after cleanup.
- **Scenario:**
  - `Given` a Daughter key owning a vault endpoint or destination group
  - `When` Master deletes the Daughter key before removing the owned resource
  - `Then` `DELETE /api/keys/{id}` responds `409 Conflict` listing `owned_resources`, and succeeds `204` once the resource is deleted.

### REQ-005 — Per-Resource Permission Grants & Delegation Rules (R1/R2/R6/R7)
- **Contract:** `GET /api/keys/{id}/permissions`, `PUT /api/keys/{id}/permissions`, and `DELETE /api/keys/{id}/permissions/{permission_id}` enforce `can_manage_keys` + held `can_manage` on the target resource (R2), prohibit self-widening or delegating unheld verbs (R1/R7), allow pure revocation without holding the revoked verb (R6), and validate `resource_type` (`destination_group`, `sync_task`, `vault_endpoint`).
- **Scenario:**
  - `Given` a Parent with `can_manage_keys` and delegated `can_manage` + `can_sync` (without `can_view_logs`) on a destination group
  - `When` the Parent grants `can_sync` to a Daughter it succeeds, attempting to grant `can_view_logs` returns `403`, and revoking the grant via `DELETE` returns `204`.

### REQ-006 — Vault Endpoints CRUD & At-Rest Secret Sealing
- **Contract:** `/api/vaults` stores `target_url`, XChaCha20-Poly1305-sealed `api_key` (legacy plaintext opened via `open_legacy_or_sealed`), and XChaCha20-Poly1305-sealed `signing_secret`, never returning credentials on reads. Enforces unique `name` (`409`), `can_manage_vaults`/Master creation, R2 `PATCH`, and owner/Master `DELETE`.
- **Scenario:**
  - `Given` an authorized caller creating a vault endpoint
  - `When` `POST /api/vaults` and `GET /api/vaults/{id}` are called
  - `Then` the created resource omits `api_key` and `signing_secret`, duplicate `name` returns `409`, and owner/Master delete removes it (`204`).

### REQ-007 — Destination Groups & Nested Child Feeds CRUD Validation
- **Contract:** `/api/destination-groups` and `/api/destination-groups/{group_id}/feeds` enforce valid 5/6-field `cron_schedule` (`400`), valid `mode` (`upsert` / `full_replace`, `400`), valid `parser_type` (`REGEX_LINE` / `JSON_PATH`, `400`), mandatory `$.`-prefixed `target_address` for `JSON_PATH` (`400`), positive `max_age_days` (`400`), cross-group feed scoping (`404`), and cascade cleanup on group deletion.
- **Scenario:**
  - `Given` invalid cron or missing `$.` selector for `JSON_PATH`
  - `When` submitted to `/api/destination-groups` or `/api/destination-groups/{group_id}/feeds`
  - `Then` the API rejects both with `400 Bad Request`, while valid group + `REGEX_LINE` + `JSON_PATH` feeds persist and cascade on delete.

### REQ-008 — Dry-Run Feed Inspection (`POST /api/sources/test-fetch`) & SSRF Controls
- **Contract:** `POST /api/sources/test-fetch` executes the shared `fetch_and_parse` pipeline without persisting feeds, `sync_logs`, or `audit_logs`, capping `sample` at 50 items while reporting true `total_extracted` and `truncated: true`. When `ALLOW_PRIVATE_INGEST_URLS_FOR_TEST` is unset/false, loopback/private/non-HTTP URLs are blocked by SSRF checks (`status: "FAILED"`).
- **Scenario:**
  - `Given` a 75-IP mock feed when `ALLOW_PRIVATE_INGEST_URLS_FOR_TEST=true`, and a loopback feed on a default-config daemon
  - `When` `POST /api/sources/test-fetch` is invoked on each
  - `Then` the enabled daemon returns `total_extracted=75`, `len(sample)==50`, `truncated=True`, leaving `audit_logs` unchanged, whereas the default-config daemon returns `status="FAILED"` with a restricted/private SSRF error.

### REQ-009 — External Feed Ingestion, Bogon Sanitization & Multi-Vault Batch Delivery
- **Contract:** `POST /api/destination-groups/{id}/trigger` fetches all child feeds concurrently, deduplicates addresses across feeds, removes bogon/private/reserved addresses unless `skip_bogon_filtering=true`, pushes chunked signed `CANONICAL_V1` `POST /api/records/batch` requests to all target vaults, honors `full_replace` vs `upsert`, and records outcomes (`SUCCESS` / `PARTIAL` / `FAILED`) in `sync_logs`.
- **Scenario:**
  - `Given` a destination group with `REGEX_LINE` and `JSON_PATH` child feeds containing public IPs and `100.64.0.5`/`127.0.0.2` bogons targeting a mock `simply_ip_vault`
  - `When` `POST /api/destination-groups/{id}/trigger` executes with `skip_bogon_filtering=false`
  - `Then` only sanitized public IPs arrive in signed `POST /api/records/batch` payloads at the mock vault, and a `SUCCESS` entry is logged.

### REQ-010 — Inter-Vault Delta Replication & Tombstone Propagation
- **Contract:** `/api/sync-tasks` enforces server-side `mode="upsert"` (`400` if `mode` supplied in payload), queries the source vault `GET /api/ips?group_name=...&include_deleted=true` (with `since=` after the first successful run), filters bogons by default, propagates active records and soft-deleted tombstones (`is_deleted: true`) via `POST /api/records/batch`, and advances `last_sync_at` only on complete target success.
- **Scenario:**
  - `Given` a source mock vault holding public IPs, a soft-deleted tombstone, and a bogon IP
  - `When` `POST /api/sync-tasks/{id}/trigger` runs twice (second run yielding delta update/zero-change)
  - `Then` the first run delivers sanitized public IPs and tombstones to the target vault and advances `last_sync_at`, and the subsequent run queries with `since=`.

### REQ-011 — Scoped Sync Logs & Master-Only Audit Trail
- **Contract:** `GET /api/sync-logs` filters rows for non-Master callers to resources where they hold `can_view_logs`. `GET /api/audit-logs` is strictly Master-only (`403` for non-Master), supports action/IP/key/timestamp filters, and preserves `NOT NULL` denormalized actor fields (`api_key_name`, `api_key_prefix`, `client_ip`) even after the acting key is deleted.
- **Scenario:**
  - `Given` Daughter keys (with and without `can_view_logs`) and a deleted key that created resources
  - `When` `GET /api/sync-logs` and `GET /api/audit-logs` are queried
  - `Then` non-Master `GET /api/audit-logs` returns `403`, `sync-logs` respects `can_view_logs`, and Master's audit query retains actor name/prefix for the deleted key.

### REQ-012 — Master-Only Runtime Settings Introspection
- **Contract:** `GET /api/settings` returns effective configuration (`trusted_proxies`, `encryption_enabled`, `max_decompressed_bytes`, `outbound_http_timeout_secs`) and entity counts for Master (`200`), and returns `403 Forbidden` for any non-Master key.
- **Scenario:**
  - `Given` Master and non-Master keys
  - `When` both request `GET /api/settings`
  - `Then` Master receives `200` with runtime configuration + counts and the non-Master receives `403`.

### REQ-013 — WebUI Login, Subpath Base Override, RBAC Tabs & Header `.identity-pill`
- **Contract:** Dashboard login authenticates client-side with `CANONICAL_V1`, exposes optional `#login-api-base`, toggles RBAC tab buttons (`#keys-tab-btn`, `#settings-tab-btn`, `#audit-tab-btn` hidden for Daughter; `#settings-tab-btn`, `#audit-tab-btn` hidden for Parent), and renders `#current-key-tier` using `.identity-pill`, `.identity-pill-dot`, uppercase tier label, and `.identity-pill-name` (`textContent`).
- **Scenario:**
  - `Given` Daughter and Parent credentials opened in headless Chromium via CDP
  - `When` each signs in on `/`
  - `Then` `#current-key-tier` displays `.identity-pill` with matching tier class, `.identity-pill-dot`, uppercase role, and `.identity-pill-name`, and disallowed tabs remain hidden.

### REQ-014 — WebUI Breeze Dark Elevated Surfaces, Opacity `fadeIn` & Responsive Layout
- **Contract:** `.login-card` and `.modal-card` render Breeze Dark `#383e45` / `#565b63` surfaces, `@keyframes fadeIn` is opacity-only, `.container` spans `max-width: min(2400px, 96vw)`, `#new-group-btn` opens `#group-modal`, and desktop (`1440x900`) + mobile (`390x844`) viewports maintain zero horizontal overflow and zero console/page errors.
- **Scenario:**
  - `Given` Master credentials in headless Chromium at `1440x900` then `390x844`
  - `When` inspecting `.login-card`, CSS keyframes, all 7 visible Master tabs, and clicking `#new-group-btn` to open `#group-modal`
  - `Then` elevated surfaces compute `rgb(56, 62, 69)` / `rgb(86, 91, 99)`, `@keyframes fadeIn` contains no `transform`, `scrollWidth <= innerWidth` at both viewports, and zero console/page errors occur.

### REQ-015 — Boot Encryption Key Canary & STDD Hygiene / 4-Stage CI Parity
- **Contract:** Booting against a DB containing sealed secrets under a mismatched `SYNC_ENCRYPTION_KEY` aborts startup (`exit != 0`). Repository maintains strictly `README.md` + `AGENT.MD` at root, `docs/` indexed in `docs/INDEX.md`, zero working `.md` reports in Git, 100% `REQ-001`..`REQ-015` traceability, and zero `cargo audit --deny warnings` exceptions.
- **Scenario:**
  - `Given` an initialized DB sealed with key A
  - `When` the daemon is restarted with a mismatched 64-hex key B
  - `Then` startup fails non-zero before binding the listener, while `./scripts/verify_req_traceability.sh` reports 15/15 REQs (`100%`) and 0 CI bypasses.

---

## Traceability Matrix

| Requirement | Domain | Acceptance Test Function(s) |
| :--- | :--- | :--- |
| `REQ-001` | Public Probes | `test_health_and_readiness_probes` |
| `REQ-002` | Auth / Replay / `bound_ips` | `test_canonical_auth_replay_bound_ips_and_strict_json` |
| `REQ-003` | RBAC Hierarchy & Master Immutability | `test_rbac_hierarchy_master_immutability_and_delegation` |
| `REQ-004` | API Key Lifecycle & §6 Pre-Flight | `test_key_lifecycle_rotation_and_owned_resource_conflict` |
| `REQ-005` | Resource Permissions (R1/R2/R6/R7) | `test_rbac_hierarchy_master_immutability_and_delegation` |
| `REQ-006` | Vault Endpoints CRUD | `test_vaults_destination_groups_feeds_and_validation` |
| `REQ-007` | Destination Groups & Feeds CRUD | `test_vaults_destination_groups_feeds_and_validation` |
| `REQ-008` | Dry-Run `test-fetch` & SSRF | `test_dry_run_test_fetch_and_ssrf_block` |
| `REQ-009` | External Ingestion & Multi-Vault Delivery | `test_external_ingestion_bogon_filtering_and_vault_delivery` |
| `REQ-010` | Inter-Vault Delta & Tombstone Sync | `test_inter_vault_delta_sync_and_tombstone_propagation` |
| `REQ-011` | Scoped Sync Logs & Audit Trail | `test_sync_logs_audit_logs_and_settings_rbac` |
| `REQ-012` | Master-Only Settings | `test_sync_logs_audit_logs_and_settings_rbac` |
| `REQ-013` | WebUI Login, RBAC Tabs & `.identity-pill` | `test_webui_login_rbac_tabs_and_identity_pill` |
| `REQ-014` | WebUI Breeze Surfaces, `fadeIn` & Viewports | `test_webui_breeze_surfaces_fadein_and_responsive_viewports` |
| `REQ-015` | Boot Key Canary & STDD Hygiene / CI | `test_encryption_key_canary_rejects_mismatched_key` |
