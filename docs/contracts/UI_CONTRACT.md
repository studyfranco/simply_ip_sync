# UI Contract — `simply_ip_sync`

Single source of truth for the vanilla HTML5/CSS3/JS dashboard under `static/` (`static/index.html`, `static/style.css`, `static/app.js`).

## 1. Visual System & Surfaces (KDE Plasma Breeze Dark)

- **Shared `:root` tokens:** `--bg-main: #232629`, `--bg-surface: #31363b`, `--bg-card: #31363b`, `--bg-input: #17191b`, `--text-main: #eff0f1`, `--text-muted: #bdc3c7`, `--accent: #1cdc9a`, `--highlight: #3daee9`, `--border: #4d5057`, `--danger: #e74c3c`, `--warning: #f39c12`.
- **Elevated card surfaces (`#login-screen .login-card`, `.modal-card`, `.modal-card-form`):**
  - `background-color: #383e45;` (`rgb(56, 62, 69)`)
  - `border: 1px solid #565b63;` (`rgb(86, 91, 99)`)
  - Form inputs inside cards use `background-color: #17191b` (`--bg-input`).
- **Offline asset invariant:** Zero external CDN fonts, stylesheets, scripts, or `data:image/svg+xml` URIs (`tests/source_hygiene.rs`).
- **Modal reveal animation:** `@keyframes fadeIn` MUST remain **opacity-only** (`0 -> 1`, never animating `transform`, which breaks fixed-descendant stacking/hit-testing).

## 2. Layout & Responsive Viewports

- `.container`: `max-width: min(2400px, 96vw); width: 100%;` with `clamp(1rem, 2.5vw, 3rem)` horizontal padding.
- Sticky header + tab navigation wrapped inside `#top-bar.top-bar`.
- Mobile breakpoint (`max-width: 768px`) stacks `.header` and `.form-actions`.
- **Zero horizontal overflow:** `document.documentElement.scrollWidth <= window.innerWidth` at both `1440x900` desktop and `390x844` mobile viewports.

## 3. Header Identity Pill (`#current-key-tier`)

Rendered by `renderIdentity()` using safe DOM node construction (`textContent`, never `innerHTML`):

```html
<span id="current-key-tier" class="identity-pill identity-pill-{master|parent|daughter}">
  <span class="identity-pill-dot"></span>
  <span>{MASTER|PARENT|DAUGHTER}</span>
  <span class="identity-pill-name">{me.name}</span>
</span>
```

Table-row role badges in the keys table continue to use `.badge.badge-tier` (`badge-master`, `badge-parent`, `badge-daughter`).

## 4. Navigation Tabs & RBAC Visibility Matrix

`nav.tab-nav[role="tablist"]` pairs every `.tab-btn[data-tab="X"]` 1:1 with `<main id="tab-X" class="tab-panel">`:

| Tab | `data-tab` | Button ID | Master | Parent (`can_manage_keys`) | Daughter |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Destination Groups | `sources` | — (initial active) | Visible | Visible | Visible |
| Sync Tasks | `sync-tasks` | — | Visible | Visible | Visible |
| Vault Endpoints | `vaults` | — | Visible | Visible | Visible |
| API Keys & Permissions | `keys` | `#keys-tab-btn` | Visible | Visible | Hidden (`.hidden`) |
| Sync Logs | `sync-logs` | — | Visible | Visible | Visible |
| System Settings | `settings` | `#settings-tab-btn` | Visible | Hidden (`.hidden`) | Hidden (`.hidden`) |
| Audit Logs | `audit-logs` | `#audit-tab-btn` | Visible | Hidden (`.hidden`) | Hidden (`.hidden`) |

## 5. Modals-Above-Lists & Secret Reveal

- Primary creation buttons (`#new-group-btn`, `#new-task-btn`, `#new-vault-btn`, `#new-key-btn`) sit above tables inside `.list-header` and open widened modals (`#group-modal`, `#feed-modal`, `#task-modal`, `#vault-modal`, `#create-key-modal`).
- `#secret-reveal-modal` renders one-time `plaintext_key` / `plaintext_signing_secret` inside `.key-reveal-value` with single-line ellipsis truncation (`white-space: nowrap; overflow: hidden; text-overflow: ellipsis`) and copy controls.

## 6. Reverse-Proxy Subpath & Authentication Hygiene

- `SyncClient` separates `requestBase` (derived from `window.location.pathname` via `deriveRequestBase()`) from `signingBase` (blank default `""` or `#login-api-base` override persisted in `localStorage`).
- Login screen exposes `#login-api-key`, `#login-signing-secret`, and optional `#login-api-base`.
- Dashboard payloads never send `is_master` in any `/api/keys*` write body.
