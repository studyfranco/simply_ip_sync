"use strict";

/* ---------------------------------------------------------------------- *
 * Pure-JS SHA-256 / HMAC-SHA256 fallback.
 *
 * crypto.subtle is only available in a secure context (HTTPS or localhost),
 * and this dashboard is routinely used over plain HTTP on a LAN. The
 * fallback below is not constant-time, but on plain HTTP the request and
 * its headers are already fully visible on the wire, so a JS timing
 * side-channel adds no new exposure beyond what the transport already
 * concedes.
 * ---------------------------------------------------------------------- */

function sha256Bytes(bytes) {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

  const bitLen = bytes.length * 8;
  const withOne = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
  withOne.set(bytes);
  withOne[bytes.length] = 0x80;
  const dv = new DataView(withOne.buffer);
  dv.setUint32(withOne.length - 4, bitLen >>> 0, false);
  dv.setUint32(withOne.length - 8, Math.floor(bitLen / 0x100000000), false);

  const w = new Uint32Array(64);
  for (let offset = 0; offset < withOne.length; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + K[i] + w[i]) | 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) | 0;
      h = g; g = f; f = e; e = (d + temp1) | 0;
      d = c; c = b; b = a; a = (temp1 + temp2) | 0;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => odv.setUint32(i * 4, v >>> 0, false));
  return out;
}

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function hmacSha256Fallback(keyBytes, msgBytes) {
  const blockSize = 64;
  let key = keyBytes;
  if (key.length > blockSize) key = sha256Bytes(key);
  if (key.length < blockSize) {
    const padded = new Uint8Array(blockSize);
    padded.set(key);
    key = padded;
  }
  const oKeyPad = new Uint8Array(blockSize);
  const iKeyPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    oKeyPad[i] = key[i] ^ 0x5c;
    iKeyPad[i] = key[i] ^ 0x36;
  }
  const inner = sha256Bytes(concatBytes(iKeyPad, msgBytes));
  return sha256Bytes(concatBytes(oKeyPad, inner));
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const keyBytes = enc.encode(secret);
  const msgBytes = message instanceof Uint8Array ? message : enc.encode(message);
  const hasSubtle = typeof crypto !== "undefined" && crypto.subtle && typeof crypto.subtle.importKey === "function";
  if (hasSubtle) {
    try {
      const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      const sig = await crypto.subtle.sign("HMAC", key, msgBytes);
      return bytesToHex(new Uint8Array(sig));
    } catch (e) {
      // fall through to the pure-JS implementation
    }
  }
  return bytesToHex(hmacSha256Fallback(keyBytes, msgBytes));
}

/* ---------------------------------------------------------------------- *
 * Signed API client.
 * ---------------------------------------------------------------------- */

class SyncClient {
  constructor(apiKey, signingSecret) {
    this.apiKey = apiKey;
    this.signingSecret = signingSecret;

    // Two distinct bases, because behind a reverse proxy they are genuinely different paths:
    //
    //   requestBase — where to SEND. Derived from the directory this page is served from, so a
    //                 dashboard mounted at /ip_sync/ fetches /ip_sync/api/sources with no
    //                 configuration at all.
    //   signingBase — what to SIGN in front of `path` (call sites already spell their endpoint as
    //                 `/api/...`). The prefix the server itself sees after the proxy is done
    //                 rewriting, which no amount of introspection in the browser can discover —
    //                 hence the override. Defaults to `""` (sign `path` exactly as called), which
    //                 is correct for both a direct deployment and the common reverse-proxy case
    //                 where the proxy strips its own mount prefix before forwarding here — the
    //                 same convention `simply_ip_exporter` uses for the same call-site shape.
    //
    // Signing the browser's own URL unconditionally would break the moment a proxy strips a
    // prefix: the server would verify `/api/sources` against a signature computed over
    // `/ip_sync/api/sources` and reject it as a bad signature (`middleware::auth_middleware`
    // signs whatever `OriginalUri` the server actually receives).
    this.requestBase = SyncClient.deriveRequestBase();
    const override = localStorage.getItem("simply_ip_sync_api_base") || "";
    this.signingBase = SyncClient.normalizeBasePath(override);
    this._lastSigSec = 0;
    this._lastSigKey = "";
  }

  /**
   * The prefix every request is sent to, derived from the directory this page is served from.
   *
   * Served at `/` this yields `""` — every call site already spells its endpoint as `/api/...`,
   * so an empty prefix reproduces the previous hardcoded-root behaviour exactly. Served at
   * `/ip_sync/` it yields `/ip_sync`, which is what makes a sub-path mount work with no
   * configuration at all.
   */
  static deriveRequestBase() {
    const path = window.location.pathname;
    // Everything up to and including the last '/': '/ip_sync/index.html' -> '/ip_sync/', '/' -> '/'.
    const dir = path.slice(0, path.lastIndexOf("/") + 1) || "/";
    return dir === "/" ? "" : dir.replace(/\/+$/, "");
  }

  /**
   * Cleans up a user-typed base-path override: trims it, guarantees exactly one leading slash, and
   * drops any trailing one. A blank value normalizes to `""` — sign `path` exactly as called, with
   * no mount prefix at all — which is the default (see the constructor) and matches the common
   * strip-prefix reverse-proxy configuration with zero configuration required.
   */
  static normalizeBasePath(raw) {
    const trimmed = (raw || "").trim();
    if (!trimmed) return "";
    return "/" + trimmed.replace(/^\/+/, "").replace(/\/+$/, "");
  }

  /**
   * Persists (or clears) the signing-base override and applies it to this session.
   *
   * Only signing is affected — where requests are *sent* stays derived from the page location.
   * The two are independent precisely because a prefix-stripping proxy makes them differ.
   */
  setApiBaseOverride(raw) {
    const normalized = SyncClient.normalizeBasePath(raw);
    this.signingBase = normalized;
    if (normalized) {
      localStorage.setItem("simply_ip_sync_api_base", normalized);
    } else {
      localStorage.removeItem("simply_ip_sync_api_base");
    }
  }

  async request(method, path, body, isRetry = false) {
    let nowSec = Math.floor(Date.now() / 1000);
    const sigKey = `${method}\n${this.signingBase}${path}\n${body !== undefined ? JSON.stringify(body) : ""}`;
    if (sigKey === this._lastSigKey && nowSec <= this._lastSigSec) {
      nowSec = this._lastSigSec + 1;
    }
    this._lastSigKey = sigKey;
    this._lastSigSec = nowSec;
    const timestamp = nowSec.toString();

    const bodyBytes = body !== undefined ? new TextEncoder().encode(JSON.stringify(body)) : new Uint8Array(0);
    // The signed target is path *and* query string, matching `middleware.rs::signed_target` —
    // `path` here already carries any `?query` a call site appended (e.g. `/api/sync-logs?limit=100`).
    const message = new TextEncoder().encode(`${method}\n${this.signingBase}${path}\n${timestamp}\n`);
    const full = concatBytes(message, bodyBytes);
    const signature = "sha256=" + (await hmacSha256Hex(this.signingSecret, full));

    const headers = {
      "X-API-Key": this.apiKey,
      "X-Timestamp": timestamp,
      "X-Signature-256": signature,
    };
    if (body !== undefined) headers["Content-Type"] = "application/json";

    const resp = await fetch(`${this.requestBase}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch (e) {
      data = text;
    }
    if (!resp.ok) {
      const message = (data && data.error) || `HTTP ${resp.status}`;
      if (resp.status === 401 && !isRetry && (message.includes("already been used") || message.includes("already used") || message.includes("timestamp"))) {
        await new Promise(r => setTimeout(r, 1100));
        return this.request(method, path, body, true);
      }
      const err = new Error(message);
      err.status = resp.status;
      err.body = data;
      throw err;
    }
    return data;
  }

  get(path) { return this.request("GET", path); }
  post(path, body) { return this.request("POST", path, body ?? {}); }
  patch(path, body) { return this.request("PATCH", path, body ?? {}); }
  put(path, body) { return this.request("PUT", path, body ?? {}); }
  del(path) { return this.request("DELETE", path); }
}

/* ---------------------------------------------------------------------- *
 * App state & bootstrap.
 * ---------------------------------------------------------------------- */

let client = null;
let me = null;

/* ---------------------------------------------------------------------- *
 * Shared vault-list cache.
 *
 * `GET /api/vaults` is fetched from three independent places: this tab's own render, and the
 * Sources / Sync Tasks forms, which both need the list to populate a "target vault(s)" dropdown.
 * `CANONICAL_V1` signs at whole-second granularity (`Math.floor(Date.now() / 1000)`), so two of
 * those three firing within the same second produce a byte-identical signature over an identical
 * method/target/body — the server's anti-replay guard then correctly rejects the second as a
 * replay (`401`). That is trivial to hit in practice: the Sources tab auto-loads on sign-in and
 * fetches this same endpoint immediately, so a user who clicks over to "Vault Endpoints" within a
 * second of landing on the dashboard collided with it. An uncaught 401 inside `renderVaults()`
 * left the tab permanently blank with no visible error — the toast from `loadTab()`'s catch is the
 * only trace, and it fades in a few seconds.
 *
 * Routing every caller through one cache removes the redundant, colliding fetches instead of
 * papering over the failure they cause: at most one real request happens per cache generation, no
 * matter how many tabs ask for the list "at once". Staleness is handled explicitly rather than by
 * re-fetching eagerly — invalidated on login (a fresh session starts clean), on Refresh, and after
 * any local create/update/delete of a vault endpoint, which is every place the true list can
 * actually change from this tab.
 * ---------------------------------------------------------------------- */

let vaultsCache = null;

async function getVaultsCached() {
  if (vaultsCache === null) {
    vaultsCache = await client.get("/api/vaults").catch(() => []);
  }
  return vaultsCache;
}

function invalidateVaultsCache() {
  vaultsCache = null;
}

/// Renders a transient notification into `#toast-container`, matching the ecosystem convention:
/// the toast is appended hidden (translated off-screen by `.toast`), then given `.visible` on the
/// next frame so the CSS transition actually runs — appending an already-visible element would
/// paint it in its final position with no animation. `kind` is `"success"` or `"error"`.
function toast(msg, kind) {
  const container = document.getElementById("toast-container");
  if (!container) {
    window.alert(msg);
    return;
  }
  const el = document.createElement("div");
  el.className = "toast toast-" + (kind === "success" ? "success" : "error");
  el.textContent = msg;
  container.appendChild(el);
  requestAnimationFrame(() => el.classList.add("visible"));
  setTimeout(() => {
    el.classList.remove("visible");
    setTimeout(() => el.remove(), 300);
  }, 4000);
}

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/// Shows a failure inline on the login card (`#login-error`, the ecosystem's `.message.error`
/// element) rather than only as a toast: a sign-in error belongs next to the form that produced
/// it, where it stays put while the user corrects the field.
function showLoginError(message) {
  const box = document.getElementById("login-error");
  box.textContent = message;
  box.classList.remove("hidden");
}

// Pre-fills the override field with whatever is already persisted, so a returning operator sees
// their own prior setting rather than a blank field that silently means the same thing.
document.getElementById("login-api-base").value = localStorage.getItem("simply_ip_sync_api_base") || "";

/// Task 6: credential persistence across a page reload. Deliberately `sessionStorage`, not
/// `localStorage` — the ask was "a reload shouldn't force re-entry", not "persist indefinitely
/// across browser restarts"; `sessionStorage` clears the moment the tab/browser closes, matching
/// `simply_ip_exporter`'s own precedent in this ecosystem for the identical tradeoff, while
/// `localStorage` would widen the XSS blast radius for no benefit the actual request asked for.
const SESSION_STORAGE_KEY_PREFIX = "simply_ip_sync_session_";

function saveSessionCredentials(apiKey, signingSecret) {
  try {
    sessionStorage.setItem(SESSION_STORAGE_KEY_PREFIX + "api_key", apiKey);
    sessionStorage.setItem(SESSION_STORAGE_KEY_PREFIX + "signing_secret", signingSecret);
  } catch {
    // Private-browsing/blocked storage: login already succeeded via the in-memory client, so this
    // only means the *next* reload will ask again — not a reason to fail the login itself.
  }
}

function loadSessionCredentials() {
  try {
    const apiKey = sessionStorage.getItem(SESSION_STORAGE_KEY_PREFIX + "api_key");
    const signingSecret = sessionStorage.getItem(SESSION_STORAGE_KEY_PREFIX + "signing_secret");
    return apiKey && signingSecret ? { apiKey, signingSecret } : null;
  } catch {
    return null;
  }
}

function clearSessionCredentials() {
  try {
    sessionStorage.removeItem(SESSION_STORAGE_KEY_PREFIX + "api_key");
    sessionStorage.removeItem(SESSION_STORAGE_KEY_PREFIX + "signing_secret");
  } catch {
    // Nothing to clean up if storage was never writable in the first place.
  }
}

async function attemptSignIn(apiKey, signingSecret) {
  document.getElementById("login-error").classList.add("hidden");
  const candidate = new SyncClient(apiKey, signingSecret);
  candidate.setApiBaseOverride(document.getElementById("login-api-base").value);
  me = await candidate.get("/api/auth/me");
  client = candidate;
  saveSessionCredentials(apiKey, signingSecret);
  invalidateVaultsCache();
  document.getElementById("login-screen").classList.add("hidden");
  document.getElementById("dashboard-container").classList.remove("hidden");
  renderIdentity();
  setupTabs();
  await loadTab("sources");
}

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const apiKey = document.getElementById("login-api-key").value.trim();
  const signingSecret = document.getElementById("login-signing-secret").value.trim();
  try {
    await attemptSignIn(apiKey, signingSecret);
  } catch (err) {
    showLoginError("Sign-in failed: " + err.message);
  }
});

// Task 6: restore a saved session on page load. A stale/revoked credential surfaces as an
// ordinary sign-in failure (shown inline, same as a manual attempt) rather than silently clearing
// the saved session out from under the operator — they may just be offline for a moment, and a
// second reload should retry rather than force re-typing the key.
(async function restoreSessionOnLoad() {
  if (window.location.protocol === 'file:') {
    showLoginError(
      "This dashboard must be opened through the daemon's own web server (http:// or https://), " +
      "not as a local file — opening index.html directly blocks every request this page makes."
    );
    document.getElementById("login-form")?.querySelectorAll("input, button")
      ?.forEach((el) => { el.disabled = true; });
    return;
  }

  const saved = loadSessionCredentials();
  if (!saved) return;
  document.getElementById("login-api-key").value = saved.apiKey;
  document.getElementById("login-signing-secret").value = saved.signingSecret;
  try {
    await attemptSignIn(saved.apiKey, saved.signingSecret);
  } catch (err) {
    showLoginError("Saved session could not be restored: " + err.message);
  }
})();

/// The caller's RBAC tier, per `docs/contracts/RBAC_MODEL.md` §1: Master (unique), Parent
/// (`can_manage_keys`), or Daughter (neither). Shown as a header pill so a missing tab is self-explanatory.
function rbacTier(key) {
  if (key.is_master) return "Master";
  return key.can_manage_keys ? "Parent" : "Daughter";
}

function renderIdentity() {
  const tier = rbacTier(me);
  const tierLower = tier.toLowerCase();
  const badge = document.getElementById("current-key-tier");
  if (badge) {
    badge.className = "identity-pill identity-pill-" + tierLower;
    const dot = document.createElement("span");
    dot.className = "identity-pill-dot";
    const label = document.createElement("span");
    label.textContent = tier.toUpperCase();
    const children = [dot, label];
    if (me.name) {
      const nameEl = document.createElement("span");
      nameEl.className = "identity-pill-name";
      nameEl.textContent = me.name;
      children.push(nameEl);
    }
    badge.replaceChildren(...children);
    const scopes = [
      me.can_manage_keys && "can_manage_keys",
      me.can_manage_sources && "can_manage_sources",
      me.can_manage_vaults && "can_manage_vaults",
    ].filter(Boolean);
    badge.title = scopes.length ? `${tier} — ${scopes.join(", ")}` : `${tier} — no global rights`;
  }

  // Hide tabs the caller's tier can never load, rather than letting them render a 403. The server
  // is still the authority (`api/guards.rs`); this only keeps the menu honest.
  document.getElementById("audit-tab-btn").classList.toggle("hidden", !me.is_master);
  document.getElementById("settings-tab-btn").classList.toggle("hidden", !me.is_master);
  document.getElementById("keys-tab-btn").classList.toggle("hidden", !(me.is_master || me.can_manage_keys));
}

/// Switches the active tab: one `.tab-btn`/`.tab-panel` pair gains `.active` and every other pair
/// loses it. Inactive panels are `display: none` entirely (see `.tab-panel` in style.css), so their
/// controls stay out of the tab order. `aria-selected` is kept in step for screen readers.
function activateTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach((b) => {
    const isActive = b.dataset.tab === tabName;
    b.classList.toggle("active", isActive);
    b.setAttribute("aria-selected", isActive ? "true" : "false");
  });
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
  const panel = document.getElementById("tab-" + tabName);
  if (panel) panel.classList.add("active");
}

function setupTabs() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      activateTab(btn.dataset.tab);
      await loadTab(btn.dataset.tab);
    });
  });

  document.getElementById("refresh-btn").addEventListener("click", async () => {
    // Refresh means "show me the true current state", so the cache must not survive it — a stale
    // vault list silently surviving an explicit refresh would defeat the button's own purpose.
    invalidateVaultsCache();
    const active = document.querySelector(".tab-btn.active");
    if (active) await loadTab(active.dataset.tab);
  });

  document.getElementById("logout-btn").addEventListener("click", () => {
    // Logout doubles as "Clear Saved Session" (Task 6) -- there is no meaningful difference
    // between "sign out" and "forget this credential" for this app, so one button does both
    // rather than adding a second, redundant control. The vaults cache goes with it too — a
    // different key logging in next has no business inheriting what the previous one could see.
    client = null;
    me = null;
    invalidateVaultsCache();
    clearSessionCredentials();
    document.getElementById("login-form").reset();
    document.getElementById("dashboard-container").classList.add("hidden");
    document.getElementById("login-screen").classList.remove("hidden");
  });

  function wireModalClose(modalId, closeXId, bodyId) {
    const close = () => {
      document.getElementById(modalId)?.classList.add("hidden");
      if (bodyId) {
        const body = document.getElementById(bodyId);
        if (body) body.innerHTML = "";
      }
    };
    document.getElementById(closeXId)?.addEventListener("click", close);
    document.getElementById(modalId)?.addEventListener("click", (e) => {
      if (e.target.id === modalId) close();
    });
  }

  wireModalClose("group-modal", "group-modal-close-x", "group-modal-body");
  wireModalClose("feed-modal", "feed-modal-close-x", "feed-modal-body");
  wireModalClose("task-modal", "task-modal-close-x", "task-modal-body");
  wireModalClose("vault-modal", "vault-modal-close-x", "vault-modal-body");

  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    for (const [modalId, bodyId] of [
      ["group-modal", "group-modal-body"],
      ["feed-modal", "feed-modal-body"],
      ["task-modal", "task-modal-body"],
      ["vault-modal", "vault-modal-body"],
      ["create-key-modal", null],
      ["secret-reveal-modal", null],
    ]) {
      const m = document.getElementById(modalId);
      if (m && !m.classList.contains("hidden")) {
        m.classList.add("hidden");
        if (bodyId) {
          const body = document.getElementById(bodyId);
          if (body) body.innerHTML = "";
        }
      }
    }
  });

  document.getElementById("kf-cancel")?.addEventListener("click", () => {
    document.getElementById("create-key-modal")?.classList.add("hidden");
  });
  document.getElementById("create-key-close-x")?.addEventListener("click", () => {
    document.getElementById("create-key-modal")?.classList.add("hidden");
  });
  document.getElementById("create-key-modal")?.addEventListener("click", (e) => {
    if (e.target.id === "create-key-modal") {
      document.getElementById("create-key-modal")?.classList.add("hidden");
    }
  });
  document.getElementById("key-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const existing = currentEditingSyncKey;
    const isEditingMaster = Boolean(existing?.is_master);
    try {
      if (existing) {
        const payload = isEditingMaster
          ? { bound_ips: document.getElementById("kf-bound-ips").value.trim() }
          : {
              name: document.getElementById("kf-name").value.trim(),
              bound_ips: document.getElementById("kf-bound-ips").value.trim(),
              ...(me.is_master
                ? {
                    can_manage_keys: document.getElementById("kf-can-manage-keys")?.checked || false,
                    can_manage_sources: document.getElementById("kf-can-manage-sources")?.checked || false,
                    can_manage_vaults: document.getElementById("kf-can-manage-vaults")?.checked || false,
                  }
                : {}),
            };
        await client.put("/api/keys/" + existing.id, payload);
        toast("API key updated", "success");
        document.getElementById("create-key-modal")?.classList.add("hidden");
        await renderKeys();
      } else {
        const payload = {
          name: document.getElementById("kf-name").value.trim(),
          bound_ips: document.getElementById("kf-bound-ips").value.trim() || null,
          can_manage_keys: document.getElementById("kf-can-manage-keys")?.checked || false,
          can_manage_sources: document.getElementById("kf-can-manage-sources")?.checked || false,
          can_manage_vaults: document.getElementById("kf-can-manage-vaults")?.checked || false,
        };
        const result = await client.post("/api/keys", payload);
        document.getElementById("create-key-modal")?.classList.add("hidden");
        await renderKeys();
        revealCredentials("API Key Created", [
          ["API key", result.plaintext_key],
          ["Signing secret", result.plaintext_signing_secret],
        ]);
      }
    } catch (err) {
      toast((existing ? "Update" : "Create") + " failed: " + err.message, "error");
    }
  });

  document.getElementById("secret-reveal-done")?.addEventListener("click", () => {
    document.getElementById("secret-reveal-modal")?.classList.add("hidden");
  });
  document.getElementById("secret-reveal-modal")?.addEventListener("click", (e) => {
    if (e.target.id === "secret-reveal-modal") {
      document.getElementById("secret-reveal-modal")?.classList.add("hidden");
    }
  });
  document.getElementById("btn-copy-secret-key")?.addEventListener("click", () => {
    const text = document.getElementById("secret-reveal-key-val")?.textContent;
    if (text) {
      navigator.clipboard?.writeText(text);
      const btn = document.getElementById("btn-copy-secret-key");
      if (btn) {
        btn.textContent = "Copied!";
        setTimeout(() => (btn.textContent = "Copy"), 1500);
      }
    }
  });
  document.getElementById("btn-copy-secret-val")?.addEventListener("click", () => {
    const text = document.getElementById("secret-reveal-secret-val")?.textContent;
    if (text) {
      navigator.clipboard?.writeText(text);
      const btn = document.getElementById("btn-copy-secret-val");
      if (btn) {
        btn.textContent = "Copied!";
        setTimeout(() => (btn.textContent = "Copy"), 1500);
      }
    }
  });
  window.addEventListener("scroll", () => {
    document.getElementById("top-bar")?.classList.toggle("stuck", window.scrollY > 4);
  }, { passive: true });
}

async function loadTab(tab) {
  try {
    if (tab === "sources") await renderSources();
    else if (tab === "sync-tasks") await renderSyncTasks();
    else if (tab === "vaults") await renderVaults();
    else if (tab === "keys") await renderKeys();
    else if (tab === "sync-logs") await renderSyncLogs();
    else if (tab === "settings") await renderSettings();
    else if (tab === "audit-logs") await renderAuditLogs();
  } catch (err) {
    toast("Failed to load: " + err.message, "error");
  }
}

/* ---------------------------------------------------------------------- *
 * Sources
 * ---------------------------------------------------------------------- */

async function renderSources() {
  const panel = document.getElementById("tab-sources");
  const [groups, vaults] = await Promise.all([
    client.get("/api/destination-groups"),
    getVaultsCached()
  ]);
  panel.innerHTML = `
    <section class="card">
      <div class="list-header"><h2>Destination Groups</h2>
        ${me.is_master || me.can_manage_sources ? '<button class="btn btn-primary" id="new-group-btn">+ New Destination Group</button>' : ""}
      </div>
      <div class="table-container">
        <table class="data-table">
        <thead><tr><th>Name</th><th>Target Group</th><th>Schedule</th><th>Mode</th><th>Active</th><th>Bogon Filter</th><th>Last Run</th><th>Actions</th></tr></thead>
        <tbody>
          ${groups.length ? groups.map(groupRow).join("") : '<tr><td colspan="8" class="empty-state">No destination groups yet.</td></tr>'}
        </tbody>
      </table>
      </div>
    </section>`;

  if (document.getElementById("new-group-btn")) {
    document.getElementById("new-group-btn").addEventListener("click", () => showGroupForm(null, vaults));
  }
  panel.querySelectorAll("[data-edit-group]").forEach((btn) =>
    btn.addEventListener("click", () => showGroupForm(groups.find((g) => g.id === btn.dataset.editGroup), vaults))
  );
  panel.querySelectorAll("[data-delete-group]").forEach((btn) =>
    btn.addEventListener("click", () => deleteResource("/api/destination-groups/" + btn.dataset.deleteGroup, "sources"))
  );
  panel.querySelectorAll("[data-trigger-group]").forEach((btn) =>
    btn.addEventListener("click", () => triggerResource("/api/destination-groups/" + btn.dataset.triggerGroup + "/trigger"))
  );
  panel.querySelectorAll("[data-manage-feeds]").forEach((btn) =>
    btn.addEventListener("click", () => renderFeedsView(groups.find((g) => g.id === btn.dataset.manageFeeds), vaults))
  );
}

function groupRow(g) {
  return `<tr>
    <td>${escapeHtml(g.name)}</td>
    <td>${escapeHtml(g.target_group_name)}</td>
    <td class="font-mono">${escapeHtml(g.cron_schedule)}</td>
    <td>${escapeHtml(g.mode)}</td>
    <td>${g.is_active ? "yes" : "no"}</td>
    <td>${g.skip_bogon_filtering ? "bypassed" : "filtered"}</td>
    <td>${escapeHtml(g.last_run_at || "never")}</td>
    <td class="row-actions"><div class="row-actions-group">
      <button class="btn btn-sm" data-manage-feeds="${g.id}">Feeds (${g.feeds.length})</button>
      <button class="btn btn-sm" data-trigger-group="${g.id}">Trigger</button>
      <button class="btn btn-sm" data-edit-group="${g.id}">Edit</button>
      <button class="btn btn-sm btn-danger" data-delete-group="${g.id}">Delete</button>
    </div></td>
  </tr>`;
}

function showGroupForm(existing, vaults) {
  const modal = document.getElementById("group-modal");
  const titleEl = document.getElementById("group-modal-title");
  const slot = document.getElementById("group-modal-body");
  if (titleEl) titleEl.textContent = existing ? `Edit Destination Group: ${existing.name}` : "New Destination Group";
  const closeModal = () => {
    modal?.classList.add("hidden");
    if (slot) slot.innerHTML = "";
  };
  const vaultOptions = vaults.map((v) => `<option value="${v.id}">${escapeHtml(v.name)}</option>`).join("");
  slot.innerHTML = `
    <form class="form-grid" id="group-form">
      <label class="form-group"><span>Name</span><input class="input-field" name="name" required value="${escapeHtml(existing?.name || "")}"></label>
      <label class="form-group"><span>Target Group Name</span><input class="input-field" name="target_group_name" required value="${escapeHtml(existing?.target_group_name || "")}"></label>
      <label class="form-group"><span>Cron Schedule</span><input class="input-field" name="cron_schedule" required placeholder="0 0 * * *" value="${escapeHtml(existing?.cron_schedule || "")}"></label>
      <label class="form-group"><span>Mode
        </span><select class="select-field" name="mode">
          <option value="upsert" ${existing?.mode !== "full_replace" ? "selected" : ""}>upsert</option>
          <option value="full_replace" ${existing?.mode === "full_replace" ? "selected" : ""}>full_replace</option>
        </select>
      </label>
      <label class="form-group"><span>Active
        </span><select class="select-field" name="is_active">
          <option value="true" ${existing?.is_active !== false ? "selected" : ""}>true</option>
          <option value="false" ${existing?.is_active === false ? "selected" : ""}>false</option>
        </select>
      </label>
      <div class="form-group form-group-grow" style="flex:1 1 100%;">
        <label class="checkbox-container" style="display:inline-flex;align-items:center;gap:0.5rem;padding-left:0;cursor:pointer;color:var(--text-main);font-size:0.88rem;font-weight:500;">
          <input type="checkbox" name="skip_bogon_filtering" ${existing?.skip_bogon_filtering ? "checked" : ""} style="width:16px;height:16px;accent-color:var(--accent);cursor:pointer;">
          <span>Bypass Bogon &amp; Private IP Filtering</span>
        </label>
        <small class="field-hint">Off by default: loopback/private/link-local/other reserved addresses are stripped from this group's aggregated feed content before push. Turn on only for a group deliberately ingesting internal/lab address space. A child feed can override this individually.</small>
      </div>
      <label class="form-group form-group-grow"><span>Target Vaults (select one or more)
        </span><select class="select-field" name="targets" multiple size="4">${vaultOptions}</select>
      </label>
      <div class="form-actions">
        <button type="submit" class="btn btn-primary">${existing ? "Save" : "Create"}</button>
        <button type="button" class="btn btn-cancel" id="group-form-cancel">Cancel</button>
      </div>
    </form>`;

  if (existing) {
    const selected = new Set((existing.targets || []).map((t) => t.vault_endpoint_id));
    slot.querySelectorAll('select[name="targets"] option').forEach((opt) => {
      if (selected.has(opt.value)) opt.selected = true;
    });
  }

  modal?.classList.remove("hidden");
  document.getElementById("group-form-cancel").addEventListener("click", closeModal);
  document.getElementById("group-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const targets = Array.from(e.target.querySelector('select[name="targets"]').selectedOptions).map((o) => ({
      vault_endpoint_id: o.value,
    }));
    const payload = {
      name: fd.get("name"),
      target_group_name: fd.get("target_group_name"),
      cron_schedule: fd.get("cron_schedule"),
      mode: fd.get("mode"),
      is_active: fd.get("is_active") === "true",
      skip_bogon_filtering: fd.get("skip_bogon_filtering") === "on",
      targets,
    };
    try {
      if (existing) await client.patch("/api/destination-groups/" + existing.id, payload);
      else await client.post("/api/destination-groups", payload);
      toast("Destination group saved", "success");
      closeModal();
      await renderSources();
    } catch (err) {
      toast("Save failed: " + err.message, "error");
    }
  });
}

/* ---------------------------------------------------------------------- *
 * Feeds — 1-to-N children of a destination group
 * ---------------------------------------------------------------------- */

async function renderFeedsView(group, vaults) {
  const panel = document.getElementById("tab-sources");
  panel.innerHTML = `
    <section class="card">
      <button type="button" class="btn btn-secondary btn-sm mb-4" id="feeds-back-btn">&larr; Back to Destination Groups</button>
      <div class="list-header"><h2>Feeds — ${escapeHtml(group.name)}</h2>
        ${me.is_master || me.can_manage_sources ? '<button class="btn btn-primary" id="new-feed-btn">+ New Feed</button>' : ""}
      </div>
      <small class="field-hint mb-4">All feeds in this group are fetched concurrently and aggregated into one deduplicated set on every run.</small>
      <div class="table-container">
        <table class="data-table">
        <thead><tr><th>Name</th><th>URL</th><th>Parser</th><th>Max Age (days)</th><th>Bogon Filter</th><th>Actions</th></tr></thead>
        <tbody>
          ${group.feeds.length ? group.feeds.map(feedRow).join("") : '<tr><td colspan="6" class="empty-state">No feeds yet — this group will fetch nothing until at least one is added.</td></tr>'}
        </tbody>
      </table>
      </div>
    </section>`;

  document.getElementById("feeds-back-btn").addEventListener("click", () => renderSources());
  if (document.getElementById("new-feed-btn")) {
    document.getElementById("new-feed-btn").addEventListener("click", () => showFeedForm(group, null, vaults));
  }
  panel.querySelectorAll("[data-edit-feed]").forEach((btn) =>
    btn.addEventListener("click", () => showFeedForm(group, group.feeds.find((f) => f.id === btn.dataset.editFeed), vaults))
  );
  panel.querySelectorAll("[data-delete-feed]").forEach((btn) =>
    btn.addEventListener("click", async () => {
      if (!confirm("Delete this feed?")) return;
      try {
        await client.del(`/api/destination-groups/${group.id}/feeds/${btn.dataset.deleteFeed}`);
        toast("Feed deleted", "success");
        const refreshed = await client.get(`/api/destination-groups/${group.id}`);
        await renderFeedsView(refreshed, vaults);
      } catch (err) {
        toast("Delete failed: " + err.message, "error");
      }
    })
  );
}

function feedRow(f) {
  const bogonLabel = f.skip_bogon_filtering === true ? "bypass" : f.skip_bogon_filtering === false ? "filter" : "(inherit)";
  return `<tr>
    <td>${escapeHtml(f.name)}</td>
    <td class="font-mono">${escapeHtml(f.source_url)}</td>
    <td>${escapeHtml(f.parser_type)}</td>
    <td>${f.max_age_days ?? ""}</td>
    <td>${escapeHtml(bogonLabel)}</td>
    <td class="row-actions"><div class="row-actions-group">
      <button class="btn btn-sm" data-edit-feed="${f.id}">Edit</button>
      <button class="btn btn-sm btn-danger" data-delete-feed="${f.id}">Delete</button>
    </div></td>
  </tr>`;
}

/// Splits a source's `parser_config_json` into the two well-known generic keys the ingestion job
/// itself reads (`headers`, `user_agent` — see `src/jobs/external_ingestion.rs`'s `FetchOptions`)
/// and whatever's left, which is parser-specific (`array_path`/`target_address`/`jsonl` for JSON_PATH,
/// etc.). The generic keys get their own editor UI (see below); the rest still goes in the raw
/// "Parser Config JSON" textarea, since there's no reasonable structured UI for "whatever fields
/// this parser happens to need" in general. Tolerates missing/malformed JSON by treating the whole
/// thing as "no headers, no user agent, raw text unchanged" — the raw textarea remains the source
/// of truth for an existing value that fails to parse, rather than silently discarding it.
function splitParserConfig(raw) {
  if (!raw) return { headerRows: [], userAgent: "", rest: "" };
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { headerRows: [], userAgent: "", rest: raw };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { headerRows: [], userAgent: "", rest: raw };
  }
  const { headers, user_agent, ...rest } = parsed;
  const headerRows =
    headers && typeof headers === "object" && !Array.isArray(headers)
      ? Object.entries(headers).map(([name, value]) => ({ name, value: String(value) }))
      : [];
  const restKeys = Object.keys(rest);
  return { headerRows, userAgent: user_agent || "", rest: restKeys.length ? JSON.stringify(rest, null, 2) : "" };
}

/// Rebuilds the merged `parser_config_json` value the form would submit, from the header editor's
/// rows, the User-Agent field, and the raw "Parser Config JSON" textarea (parser-specific keys
/// only). Shared by the submit handler and the "Test Fetch" button, so a preview always reflects
/// exactly what `Create`/`Save` would actually send — a second, independently-maintained
/// implementation of this merge is exactly how a test tool ends up testing something subtly
/// different from what gets saved. Returns `null` (after toasting the parse error) when the raw
/// textarea's hand-edited JSON doesn't parse.
function buildMergedParserConfig(rows, userAgentValue, restConfigRaw) {
  const headers = {};
  for (const { name, value } of rows) {
    const key = name.trim();
    if (key) headers[key] = value;
  }
  const trimmedUserAgent = (userAgentValue || "").trim();

  let restConfig;
  try {
    restConfig = restConfigRaw ? JSON.parse(restConfigRaw) : {};
  } catch {
    toast("Parser Config JSON is not valid JSON", "error");
    return null;
  }
  const merged = { ...restConfig };
  if (Object.keys(headers).length) merged.headers = headers;
  if (trimmedUserAgent) merged.user_agent = trimmedUserAgent;
  return merged;
}

const JSON_PATH_EXAMPLE_HINT = `Maps a JSON feed to IP addresses using <code>$.</code>-prefixed field
selectors into each item. Example, for a feed shaped like
<code>{"data": [{"ipAddress": "1.2.3.4", "lastReportedAt": "2026-09-26T15:17:01Z"}, ...]}</code>
(e.g. AbuseIPDB's blacklist endpoint):
<pre class="code-example">{"array_path": "data", "target_address": "$.ipAddress", "last_seen_at": "$.lastReportedAt"}</pre>
<code>target_address</code> (or its alias <code>ip</code>) is required. <code>last_seen_at</code>
(or <code>timestamp</code>) is optional — set it together with "Max Age (Days)" below to discard
stale entries. Omit <code>array_path</code> if the feed body is itself a bare top-level array. Add
<code>"jsonl": true</code> for newline-delimited JSON (one object per line, no enclosing array).`;

/// Task 4: the "Max Age (Days)" field only means anything when the parser config actually has a
/// `last_seen_at` (or `timestamp`) selector to filter on — checked by literally parsing the
/// textarea's current JSON on every keystroke, the same tolerant-of-garbage approach
/// `splitParserConfig` already uses (a mid-edit, momentarily-invalid JSON string just means "no
/// selector visible yet", not an error to surface here).
function hasLastSeenAtSelector(rawConfigText) {
  try {
    const parsed = JSON.parse(rawConfigText || "{}");
    const value = parsed.last_seen_at ?? parsed.timestamp;
    return typeof value === "string" && value.startsWith("$.") && value.length > 2;
  } catch {
    return false;
  }
}

function showFeedForm(group, existing, vaults) {
  const modal = document.getElementById("feed-modal");
  const titleEl = document.getElementById("feed-modal-title");
  const slot = document.getElementById("feed-modal-body");
  if (titleEl) titleEl.textContent = existing ? `Edit Feed: ${existing.name}` : `New Feed — ${group.name}`;
  const closeModal = () => {
    modal?.classList.add("hidden");
    if (slot) slot.innerHTML = "";
  };
  const { headerRows, userAgent, rest } = splitParserConfig(existing?.parser_config_json);
  const bogonOverride = existing?.skip_bogon_filtering; // undefined/null -> inherit, true/false -> override

  slot.innerHTML = `
    <form class="form-grid" id="feed-form">
      <label class="form-group"><span>Name</span><input class="input-field" name="name" required value="${escapeHtml(existing?.name || "")}"></label>
      <label class="form-group"><span>Source URL</span><input class="input-field" name="source_url" required value="${escapeHtml(existing?.source_url || "")}"></label>
      <label class="form-group"><span>Parser Type
        </span><select class="select-field" name="parser_type" id="feed-parser-type">
          <option value="REGEX_LINE" ${existing?.parser_type === "REGEX_LINE" ? "selected" : ""}>REGEX_LINE</option>
          <option value="JSON_PATH" ${existing?.parser_type === "JSON_PATH" ? "selected" : ""}>JSON_PATH</option>
        </select>
      </label>
      <label class="form-group"><span>Bogon Filtering Override
        </span><select class="select-field" name="skip_bogon_filtering">
          <option value="" ${bogonOverride == null ? "selected" : ""}>(inherit group setting)</option>
          <option value="false" ${bogonOverride === false ? "selected" : ""}>Filter (strip bogons)</option>
          <option value="true" ${bogonOverride === true ? "selected" : ""}>Bypass (allow all)</option>
        </select>
      </label>
      <label class="form-group"><span>User-Agent (optional)</span><input class="input-field" name="user_agent" value="${escapeHtml(userAgent)}"></label>
      <div class="form-group form-group-grow">
        <label>Custom Headers (e.g. an API key some feeds require)</label>
        <!-- Rows are built by JS (renderFeedHeaderRows). -->
        <div id="feed-headers-list" class="kv-editor" role="group" aria-label="Custom headers"></div>
        <div class="row-actions mt-2">
          <button type="button" id="feed-headers-add" class="btn btn-secondary btn-sm">+ Add Header</button>
          <button type="button" id="feed-preset-abuseipdb" class="btn btn-secondary btn-sm">Preset: AbuseIPDB v2 JSON</button>
        </div>
        <small class="field-hint">Sent verbatim on every fetch of this feed. Rows with an empty name are ignored.</small>
      </div>
      <div class="form-group form-group-grow" id="feed-parser-config-group">
        <label>Parser Config JSON (parser-specific settings only — headers and User-Agent are configured above)</label>
        <textarea class="input-field" name="parser_config_json">${escapeHtml(rest)}</textarea>
        <small class="field-hint">${JSON_PATH_EXAMPLE_HINT}</small>
      </div>
      <div class="form-group" id="feed-max-age-group" style="display:none">
        <label>Max Age (Days)</label>
        <input class="input-field" type="number" min="1" step="1" name="max_age_days" value="${existing?.max_age_days ?? ""}">
        <small class="field-hint">Discards entries whose last_seen_at is older than this many days. Only takes effect with a last_seen_at/timestamp selector configured above.</small>
      </div>
      <div class="form-group form-group-grow">
        <button type="button" id="feed-test-fetch" class="btn btn-secondary btn-sm">Test Fetch</button>
        <small class="field-hint">Fetches and parses the URL above with the current settings — nothing is saved, and no target vault is contacted.</small>
        <div id="feed-test-result"></div>
      </div>
      <div class="form-actions">
        <button type="submit" class="btn btn-primary">${existing ? "Save" : "Create"}</button>
        <button type="button" class="btn btn-cancel" id="feed-form-cancel">Cancel</button>
      </div>
    </form>`;

  // The parser-config box (and its JSON_PATH example) only means anything for JSON_PATH --
  // REGEX_LINE's parser (`src/parsers/regex_line.rs`) ignores its `config` argument entirely, so
  // showing an editable JSON box for it would be pure confusion, not a smaller feature. The Max
  // Age field is additionally gated on the config actually having a last_seen_at/timestamp
  // selector (Task 4) -- re-checked on every keystroke in the config textarea, not just on parser
  // type change, since typing the selector in is what makes the field relevant.
  function syncReactiveFieldVisibility() {
    const isJsonPath = document.getElementById("feed-parser-type").value === "JSON_PATH";
    document.getElementById("feed-parser-config-group").style.display = isJsonPath ? "" : "none";
    const configText = document.querySelector('#feed-form [name="parser_config_json"]').value;
    document.getElementById("feed-max-age-group").style.display = isJsonPath && hasLastSeenAtSelector(configText) ? "" : "none";
  }
  document.getElementById("feed-parser-type").addEventListener("change", syncReactiveFieldVisibility);
  document.querySelector('#feed-form [name="parser_config_json"]').addEventListener("input", syncReactiveFieldVisibility);
  syncReactiveFieldVisibility();

  // Key/value editor for custom headers. State lives in `rows`, not the DOM, so re-rendering after
  // an add/remove never loses whatever the user had half-typed in another row — matching the
  // pattern `simply_ip_vault`'s webhook custom-headers editor uses for the same reason.
  const rows = headerRows.length ? headerRows : [];
  function renderFeedHeaderRows() {
    const list = document.getElementById("feed-headers-list");
    if (rows.length === 0) {
      list.innerHTML = '<p class="kv-empty">No custom headers.</p>';
      return;
    }
    list.innerHTML = rows
      .map(
        (row, i) => `
      <div class="kv-row" data-index="${i}">
        <input type="text" class="input-field font-mono kv-name" placeholder="Header-Name" value="${escapeHtml(row.name)}" autocomplete="off" aria-label="Header name">
        <input type="text" class="input-field font-mono kv-value" placeholder="value" value="${escapeHtml(row.value)}" autocomplete="off" aria-label="Header value">
        <button type="button" class="kv-remove" data-index="${i}" title="Remove this header" aria-label="Remove header">&times;</button>
      </div>`
      )
      .join("");
    list.querySelectorAll(".kv-row").forEach((rowEl) => {
      const i = Number(rowEl.dataset.index);
      rowEl.querySelector(".kv-name").addEventListener("input", (ev) => (rows[i].name = ev.target.value));
      rowEl.querySelector(".kv-value").addEventListener("input", (ev) => (rows[i].value = ev.target.value));
    });
    list.querySelectorAll(".kv-remove").forEach((btn) => {
      btn.addEventListener("click", () => {
        rows.splice(Number(btn.dataset.index), 1);
        renderFeedHeaderRows();
      });
    });
  }
  document.getElementById("feed-headers-add").addEventListener("click", () => {
    rows.push({ name: "", value: "" });
    renderFeedHeaderRows();
    const inputs = document.querySelectorAll("#feed-headers-list .kv-name");
    inputs[inputs.length - 1]?.focus();
  });
  document.getElementById("feed-preset-abuseipdb").addEventListener("click", () => {
    const urlInput = document.querySelector('#feed-form [name="source_url"]');
    if (!urlInput.value.trim()) {
      urlInput.value = "https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90";
    }
    document.getElementById("feed-parser-type").value = "JSON_PATH";
    const configTextarea = document.querySelector('#feed-form [name="parser_config_json"]');
    configTextarea.value = JSON.stringify(
      {
        array_path: "data",
        target_address: "$.ipAddress",
        last_seen_at: "$.lastReportedAt",
      },
      null,
      2
    );
    if (!rows.some((r) => r.name.toLowerCase() === "key")) {
      rows.push({ name: "Key", value: "" });
    }
    if (!rows.some((r) => r.name.toLowerCase() === "accept")) {
      rows.push({ name: "Accept", value: "application/json" });
    }
    renderFeedHeaderRows();
    syncReactiveFieldVisibility();
  });
  renderFeedHeaderRows();

  document.getElementById("feed-test-fetch").addEventListener("click", async () => {
    const resultBox = document.getElementById("feed-test-result");
    const sourceUrl = document.querySelector('#feed-form [name="source_url"]').value.trim();
    const parserType = document.getElementById("feed-parser-type").value;
    if (!sourceUrl) {
      toast("Enter a Source URL first", "error");
      return;
    }
    const restConfigRaw = document.querySelector('#feed-form [name="parser_config_json"]').value;
    const userAgentValue = document.querySelector('#feed-form [name="user_agent"]').value;
    const mergedConfig = buildMergedParserConfig(rows, userAgentValue, restConfigRaw);
    if (mergedConfig === null) return; // buildMergedParserConfig already toasted the parse error.

    const btn = document.getElementById("feed-test-fetch");
    btn.disabled = true;
    btn.textContent = "Testing…";
    resultBox.innerHTML = "";
    try {
      const result = await client.post("/api/sources/test-fetch", {
        source_url: sourceUrl,
        parser_type: parserType,
        parser_config_json: Object.keys(mergedConfig).length ? JSON.stringify(mergedConfig) : null,
      });
      const sampleHtml = result.sample.length
        ? `<ul class="test-fetch-sample">${result.sample.map((ip) => `<li class="font-mono">${escapeHtml(ip)}</li>`).join("")}</ul>`
        : "";
      resultBox.innerHTML = `
        <div class="test-fetch-result">
          ${statusBadge(result.status)}
          <span class="text-muted text-sm">${result.total_extracted} address(es) extracted in ${result.duration_ms}ms${result.truncated ? ` (showing first ${result.sample.length})` : ""}</span>
          ${result.error ? `<div class="message error">${escapeHtml(result.error)}</div>` : ""}
          ${sampleHtml}
        </div>`;
    } catch (err) {
      resultBox.innerHTML = `<div class="message error">${escapeHtml(err.message)}</div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = "Test Fetch";
    }
  });

  modal?.classList.remove("hidden");
  document.getElementById("feed-form-cancel").addEventListener("click", closeModal);
  document.getElementById("feed-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);

    const mergedConfig = buildMergedParserConfig(rows, fd.get("user_agent"), fd.get("parser_config_json"));
    if (mergedConfig === null) return; // buildMergedParserConfig already toasted the parse error.

    const bogonRaw = fd.get("skip_bogon_filtering");
    const payload = {
      name: fd.get("name"),
      source_url: fd.get("source_url"),
      parser_type: fd.get("parser_type"),
      parser_config_json: Object.keys(mergedConfig).length ? JSON.stringify(mergedConfig) : null,
      max_age_days: fd.get("max_age_days") ? parseInt(fd.get("max_age_days"), 10) : null,
      skip_bogon_filtering: bogonRaw === "" ? null : bogonRaw === "true",
    };
    try {
      if (existing) await client.patch(`/api/destination-groups/${group.id}/feeds/${existing.id}`, payload);
      else await client.post(`/api/destination-groups/${group.id}/feeds`, payload);
      toast("Feed saved", "success");
      closeModal();
      const refreshed = await client.get(`/api/destination-groups/${group.id}`);
      await renderFeedsView(refreshed, vaults);
    } catch (err) {
      toast("Save failed: " + err.message, "error");
    }
  });
}

/* ---------------------------------------------------------------------- *
 * Sync tasks
 * ---------------------------------------------------------------------- */

async function renderSyncTasks() {
  const panel = document.getElementById("tab-sync-tasks");
  const tasks = await client.get("/api/sync-tasks");
  const vaults = await getVaultsCached();
  panel.innerHTML = `
    <section class="card">
      <div class="list-header"><h2>Inter-Vault Sync Tasks</h2>
        ${me.is_master || me.can_manage_vaults ? '<button class="btn btn-primary" id="new-task-btn">+ New Task</button>' : ""}
      </div>
      <div class="table-container">
        <table class="data-table">
        <thead><tr><th>Name</th><th>Source Vault</th><th>Source Group</th><th>Target Group</th><th>Schedule</th><th>Active</th><th>Last Sync</th><th>Actions</th></tr></thead>
        <tbody>
          ${tasks.length ? tasks.map((t) => taskRow(t, vaults)).join("") : '<tr><td colspan="8" class="empty-state">No sync tasks yet.</td></tr>'}
        </tbody>
      </table>
      </div>
    </section>`;

  if (document.getElementById("new-task-btn")) {
    document.getElementById("new-task-btn").addEventListener("click", () => showTaskForm(null, vaults));
  }
  panel.querySelectorAll("[data-edit-task]").forEach((btn) =>
    btn.addEventListener("click", () => showTaskForm(tasks.find((t) => t.id === btn.dataset.editTask), vaults))
  );
  panel.querySelectorAll("[data-delete-task]").forEach((btn) =>
    btn.addEventListener("click", () => deleteResource("/api/sync-tasks/" + btn.dataset.deleteTask, "sync-tasks"))
  );
  panel.querySelectorAll("[data-trigger-task]").forEach((btn) =>
    btn.addEventListener("click", () => triggerResource("/api/sync-tasks/" + btn.dataset.triggerTask + "/trigger"))
  );
}

function taskRow(t, vaults) {
  const sourceVault = vaults.find((v) => v.id === t.source_vault_id);
  return `<tr>
    <td>${escapeHtml(t.name)}</td>
    <td>${escapeHtml(sourceVault?.name || t.source_vault_id)}</td>
    <td>${escapeHtml(t.source_group_name)}</td>
    <td>${escapeHtml(t.target_group_name)}</td>
    <td class="font-mono">${escapeHtml(t.cron_schedule)}</td>
    <td>${t.is_active ? "yes" : "no"}</td>
    <td>${escapeHtml(t.last_sync_at || "never")}</td>
    <td class="row-actions"><div class="row-actions-group">
      <button class="btn btn-sm" data-trigger-task="${t.id}">Trigger</button>
      <button class="btn btn-sm" data-edit-task="${t.id}">Edit</button>
      <button class="btn btn-sm btn-danger" data-delete-task="${t.id}">Delete</button>
    </div></td>
  </tr>`;
}

function showTaskForm(existing, vaults) {
  const modal = document.getElementById("task-modal");
  const titleEl = document.getElementById("task-modal-title");
  const slot = document.getElementById("task-modal-body");
  if (titleEl) titleEl.textContent = existing ? `Edit Sync Task: ${existing.name}` : "New Sync Task";
  const closeModal = () => {
    modal?.classList.add("hidden");
    if (slot) slot.innerHTML = "";
  };
  const vaultOptions = vaults.map((v) => `<option value="${v.id}">${escapeHtml(v.name)}</option>`).join("");
  slot.innerHTML = `
    <form class="form-grid" id="task-form">
      <label class="form-group"><span>Name</span><input class="input-field" name="name" required value="${escapeHtml(existing?.name || "")}"></label>
      <label class="form-group"><span>Source Vault
        </span><select class="select-field" name="source_vault_id" required>${vaultOptions}</select>
      </label>
      <label class="form-group"><span>Source Group Name</span><input class="input-field" name="source_group_name" required value="${escapeHtml(existing?.source_group_name || "")}"></label>
      <label class="form-group"><span>Target Group Name</span><input class="input-field" name="target_group_name" required value="${escapeHtml(existing?.target_group_name || "")}"></label>
      <label class="form-group"><span>Cron Schedule</span><input class="input-field" name="cron_schedule" required placeholder="0 * * * *" value="${escapeHtml(existing?.cron_schedule || "")}"></label>
      <label class="form-group"><span>Active
        </span><select class="select-field" name="is_active">
          <option value="true" ${existing?.is_active !== false ? "selected" : ""}>true</option>
          <option value="false" ${existing?.is_active === false ? "selected" : ""}>false</option>
        </select>
      </label>
      <label class="form-group form-group-grow"><span>Target Vaults (select one or more)
        </span><select class="select-field" name="targets" multiple size="4">${vaultOptions}</select>
      </label>
      <div class="form-actions">
        <button type="submit" class="btn btn-primary">${existing ? "Save" : "Create"}</button>
        <button type="button" class="btn btn-cancel" id="task-form-cancel">Cancel</button>
      </div>
    </form>`;

  if (existing) {
    slot.querySelector('select[name="source_vault_id"]').value = existing.source_vault_id;
    const selected = new Set((existing.targets || []).map((t) => t.vault_endpoint_id));
    slot.querySelectorAll('select[name="targets"] option').forEach((opt) => {
      if (selected.has(opt.value)) opt.selected = true;
    });
  }

  modal?.classList.remove("hidden");
  document.getElementById("task-form-cancel").addEventListener("click", closeModal);
  document.getElementById("task-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const targets = Array.from(e.target.querySelector('select[name="targets"]').selectedOptions).map((o) => ({
      vault_endpoint_id: o.value,
    }));
    const payload = {
      name: fd.get("name"),
      source_vault_id: fd.get("source_vault_id"),
      source_group_name: fd.get("source_group_name"),
      target_group_name: fd.get("target_group_name"),
      cron_schedule: fd.get("cron_schedule"),
      is_active: fd.get("is_active") === "true",
      targets,
    };
    try {
      if (existing) await client.patch("/api/sync-tasks/" + existing.id, payload);
      else await client.post("/api/sync-tasks", payload);
      toast("Sync task saved", "success");
      closeModal();
      await renderSyncTasks();
    } catch (err) {
      toast("Save failed: " + err.message, "error");
    }
  });
}

/* ---------------------------------------------------------------------- *
 * Vaults
 * ---------------------------------------------------------------------- */

async function renderVaults() {
  const panel = document.getElementById("tab-vaults");
  // Deliberately not `getVaultsCached()`: that helper swallows a fetch failure to `[]`, which is
  // the right tradeoff for a secondary dropdown (Sources/Sync Tasks forms) but wrong for this
  // tab's own authoritative view — a genuine failure here should still surface as the visible
  // toast `loadTab()`'s catch produces, not silently render as "no vaults". Reusing an
  // already-populated cache is what actually prevents the collision (see the cache's own doc
  // comment); a cache miss here still fetches for real and lets a real error propagate.
  if (vaultsCache === null) {
    vaultsCache = await client.get("/api/vaults");
  }
  const vaults = vaultsCache;
  panel.innerHTML = `
    <section class="card">
      <div class="list-header"><h2>Vault Endpoints</h2>
        ${me.is_master || me.can_manage_vaults ? '<button class="btn btn-primary" id="new-vault-btn">+ New Vault</button>' : ""}
      </div>
      <div class="table-container">
        <table class="data-table">
        <thead><tr><th>Name</th><th>Target URL</th><th>Description</th><th>Actions</th></tr></thead>
        <tbody>
          ${vaults.length ? vaults.map(vaultRow).join("") : '<tr><td colspan="4" class="empty-state">No vault endpoints yet.</td></tr>'}
        </tbody>
      </table>
      </div>
    </section>`;

  if (document.getElementById("new-vault-btn")) {
    document.getElementById("new-vault-btn").addEventListener("click", () => showVaultForm(null));
  }
  panel.querySelectorAll("[data-edit-vault]").forEach((btn) =>
    btn.addEventListener("click", () => showVaultForm(vaults.find((v) => v.id === btn.dataset.editVault)))
  );
  panel.querySelectorAll("[data-delete-vault]").forEach((btn) =>
    btn.addEventListener("click", () => deleteResource("/api/vaults/" + btn.dataset.deleteVault, "vaults"))
  );
}

function vaultRow(v) {
  return `<tr>
    <td>${escapeHtml(v.name)}</td>
    <td class="font-mono">${escapeHtml(v.target_url)}</td>
    <td>${escapeHtml(v.description || "")}</td>
    <td class="row-actions"><div class="row-actions-group">
      <button class="btn btn-sm" data-edit-vault="${v.id}">Edit</button>
      <button class="btn btn-sm btn-danger" data-delete-vault="${v.id}">Delete</button>
    </div></td>
  </tr>`;
}

function showVaultForm(existing) {
  const modal = document.getElementById("vault-modal");
  const titleEl = document.getElementById("vault-modal-title");
  const slot = document.getElementById("vault-modal-body");
  if (titleEl) titleEl.textContent = existing ? `Edit Vault Endpoint: ${existing.name}` : "New Vault Endpoint";
  const closeModal = () => {
    modal?.classList.add("hidden");
    if (slot) slot.innerHTML = "";
  };
  slot.innerHTML = `
    <form class="form-grid" id="vault-form">
      <label class="form-group"><span>Name</span><input class="input-field" name="name" required value="${escapeHtml(existing?.name || "")}"></label>
      <label class="form-group"><span>Target URL</span><input class="input-field" name="target_url" required value="${escapeHtml(existing?.target_url || "")}"></label>
      <label class="form-group"><span>Remote X-API-Key${existing ? " (leave blank to keep)" : ""}</span><input class="input-field" name="api_key" ${existing ? "" : "required"}></label>
      <label class="form-group"><span>Remote Signing Secret${existing ? " (leave blank to keep)" : ""}</span><input class="input-field" name="signing_secret" ${existing ? "" : "required"}></label>
      <label class="form-group form-group-grow"><span>Description</span><input class="input-field" name="description" value="${escapeHtml(existing?.description || "")}"></label>
      <div class="form-actions">
        <button type="submit" class="btn btn-primary">${existing ? "Save" : "Create"}</button>
        <button type="button" class="btn btn-cancel" id="vault-form-cancel">Cancel</button>
      </div>
    </form>`;

  modal?.classList.remove("hidden");
  document.getElementById("vault-form-cancel").addEventListener("click", closeModal);
  document.getElementById("vault-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const payload = {
      name: fd.get("name"),
      target_url: fd.get("target_url"),
      description: fd.get("description") || null,
    };
    if (fd.get("api_key")) payload.api_key = fd.get("api_key");
    if (fd.get("signing_secret")) payload.signing_secret = fd.get("signing_secret");
    try {
      if (existing) await client.patch("/api/vaults/" + existing.id, payload);
      else await client.post("/api/vaults", payload);
      toast("Vault endpoint saved", "success");
      closeModal();
      invalidateVaultsCache();
      await renderVaults();
    } catch (err) {
      toast("Save failed: " + err.message, "error");
    }
  });
}

/* ---------------------------------------------------------------------- *
 * Keys
 * ---------------------------------------------------------------------- */

async function renderKeys() {
  const panel = document.getElementById("tab-keys");
  const keys = await client.get("/api/keys");
  panel.innerHTML = `
    <section class="card">
      <div class="list-header"><h2>API Keys</h2>
        ${me.is_master || me.can_manage_keys ? '<button class="btn btn-primary" id="new-key-btn">+ New Key</button>' : ""}
      </div>
      <div class="table-container">
        <table class="data-table">
        <thead><tr><th>Name</th><th>Prefix</th><th>Tier</th><th>Global rights</th><th>Bound IPs</th><th>Actions</th></tr></thead>
        <tbody>
          ${keys.length ? keys.map(keyRow).join("") : '<tr><td colspan="6" class="empty-state">No keys visible.</td></tr>'}
        </tbody>
      </table>
      </div>
    </section>`;

  if (document.getElementById("new-key-btn")) {
    document.getElementById("new-key-btn").addEventListener("click", () => showKeyForm(null));
  }
  panel.querySelectorAll("[data-edit-key]").forEach((btn) =>
    btn.addEventListener("click", () => showKeyForm(keys.find((k) => k.id === btn.dataset.editKey)))
  );
  panel.querySelectorAll("[data-rotate-key]").forEach((btn) =>
    btn.addEventListener("click", () => rotateKey(btn.dataset.rotateKey))
  );
  panel.querySelectorAll("[data-rotate-secret]").forEach((btn) =>
    btn.addEventListener("click", () => rotateSecret(btn.dataset.rotateSecret))
  );
  panel.querySelectorAll("[data-delete-key]").forEach((btn) =>
    btn.addEventListener("click", () => deleteResource("/api/keys/" + btn.dataset.deleteKey, "keys"))
  );
}

function keyRow(k) {
  const tier = rbacTier(k);
  const tierModifier = k.is_master ? " badge-master" : k.can_manage_keys ? " badge-parent" : "";
  const scopes = [
    k.is_master && "Master",
    k.can_manage_keys && "can_manage_keys",
    k.can_manage_sources && "can_manage_sources",
    k.can_manage_vaults && "can_manage_vaults",
  ]
    .filter(Boolean)
    .map((s) => `<span class="badge badge-scope${s === "Master" ? " badge-scope-master" : ""}">${escapeHtml(s)}</span>`)
    .join("");
  // The Master key is neither deletable nor rotatable through the API (RBAC §5), but its bound_ips
  // may be updated by Master.
  const actions = k.is_master
    ? me.is_master
      ? `<button class="btn btn-sm" data-edit-key="${k.id}">Edit Bound IPs</button>`
      : ""
    : `<button class="btn btn-sm" data-edit-key="${k.id}">Edit</button>
       <button class="btn btn-sm" data-rotate-key="${k.id}">Rotate Key</button>
       <button class="btn btn-sm" data-rotate-secret="${k.id}">Rotate Secret</button>
       <button class="btn btn-sm btn-danger" data-delete-key="${k.id}">Delete</button>`;
  return `<tr>
    <td>${escapeHtml(k.name)}</td>
    <td class="font-mono">${escapeHtml(k.prefix)}</td>
    <td><span class="badge badge-tier${tierModifier}">${escapeHtml(tier)}</span></td>
    <td>${scopes ? `<div class="scope-badges">${scopes}</div>` : '<span class="text-muted text-sm">none</span>'}</td>
    <td class="font-mono text-sm">${escapeHtml(k.bound_ips || "any")}</td>
    <td class="row-actions">${actions ? `<div class="row-actions-group">${actions}</div>` : ""}</td>
  </tr>`;
}

let currentEditingSyncKey = null;

function showKeyForm(existing) {
  currentEditingSyncKey = existing || null;
  const isEditingMaster = Boolean(existing?.is_master);
  const modal = document.getElementById("create-key-modal");
  const modalTitle = document.getElementById("create-key-modal-title");
  const nameInput = document.getElementById("kf-name");
  const boundIpsInput = document.getElementById("kf-bound-ips");
  const submitBtn = document.getElementById("kf-submit-btn");
  const scopesGrid = document.getElementById("kf-scopes-grid");
  const scopesNote = document.getElementById("kf-scopes-note");

  if (modalTitle) modalTitle.textContent = existing ? `Edit Key: ${existing.name}` : "Create API Key";
  if (submitBtn) submitBtn.textContent = existing ? "Save Changes" : "Create Key";
  if (nameInput) {
    nameInput.value = existing?.name || "";
    nameInput.disabled = isEditingMaster;
  }
  if (boundIpsInput) {
    boundIpsInput.value = existing?.bound_ips || "";
  }

  if (me.is_master && !isEditingMaster) {
    if (scopesGrid) {
      scopesGrid.classList.remove("hidden");
      const kfManageKeys = document.getElementById("kf-can-manage-keys");
      const kfManageSources = document.getElementById("kf-can-manage-sources");
      const kfManageVaults = document.getElementById("kf-can-manage-vaults");
      if (kfManageKeys) kfManageKeys.checked = Boolean(existing?.can_manage_keys);
      if (kfManageSources) kfManageSources.checked = Boolean(existing?.can_manage_sources);
      if (kfManageVaults) kfManageVaults.checked = Boolean(existing?.can_manage_vaults);
    }
    if (scopesNote) scopesNote.classList.add("hidden");
  } else {
    if (scopesGrid) scopesGrid.classList.add("hidden");
    if (scopesNote) {
      scopesNote.classList.remove("hidden");
      scopesNote.textContent = isEditingMaster
        ? "Master key permissions are immutable; only bound_ips may be updated."
        : "Only the Master key may grant global scopes (R4). Keys you create are Daughter keys.";
    }
  }

  if (modal) modal.classList.remove("hidden");
}

/// Renders one-time credentials into the secret reveal modal.
function revealCredentials(title, pairs) {
  const modal = document.getElementById("secret-reveal-modal");
  const titleEl = document.getElementById("secret-reveal-title");
  const keyRow = document.getElementById("secret-reveal-key-row");
  const keyVal = document.getElementById("secret-reveal-key-val");
  const secretRow = document.getElementById("secret-reveal-secret-row");
  const secretVal = document.getElementById("secret-reveal-secret-val");

  if (titleEl) titleEl.textContent = title;

  let apiKey = "";
  let signingSecret = "";
  for (const [label, val] of pairs) {
    const l = String(label).toLowerCase();
    if (l.includes("key")) apiKey = val;
    else if (l.includes("secret")) signingSecret = val;
    else if (!apiKey) apiKey = val;
    else if (!signingSecret) signingSecret = val;
  }

  if (keyRow && keyVal) {
    if (apiKey) {
      keyRow.classList.remove("hidden");
      keyVal.textContent = apiKey;
    } else {
      keyRow.classList.add("hidden");
    }
  }
  if (secretRow && secretVal) {
    if (signingSecret) {
      secretRow.classList.remove("hidden");
      secretVal.textContent = signingSecret;
    } else {
      secretRow.classList.add("hidden");
    }
  }
  if (modal) modal.classList.remove("hidden");
}

async function rotateKey(id) {
  if (!confirm("Rotate this key's plaintext credential? The old one stops working immediately.")) return;
  try {
    const result = await client.post("/api/keys/" + id + "/rotate");
    await renderKeys();
    revealCredentials("Key rotated — save this now, it is not recoverable", [
      ["New API key", result.plaintext_key],
    ]);
  } catch (err) {
    toast("Rotation failed: " + err.message, "error");
  }
}

async function rotateSecret(id) {
  if (!confirm("Rotate this key's signing secret? The old one stops working immediately.")) return;
  try {
    const result = await client.post("/api/keys/" + id + "/rotate-secret");
    await renderKeys();
    revealCredentials("Signing secret rotated — save this now, it is not recoverable", [
      ["New signing secret", result.plaintext_signing_secret],
    ]);
  } catch (err) {
    toast("Rotation failed: " + err.message, "error");
  }
}

/* ---------------------------------------------------------------------- *
 * Sync logs / audit logs
 * ---------------------------------------------------------------------- */

async function renderSyncLogs() {
  const panel = document.getElementById("tab-sync-logs");
  const logs = await client.get("/api/sync-logs?limit=100");
  panel.innerHTML = `
    <section class="card">
      <div class="list-header"><h2>Sync Logs</h2></div>
      <div class="table-container">
        <table class="data-table">
        <thead><tr><th>Timestamp</th><th>Job</th><th>Name</th><th>Status</th><th>Items</th><th>Chunks</th><th>ms</th><th>Error</th></tr></thead>
        <tbody>
          ${logs.length ? logs.map(logRow).join("") : '<tr><td colspan="8" class="empty-state">No log entries yet.</td></tr>'}
        </tbody>
      </table>
      </div>
    </section>`;
}

/// Maps a `JobSummary::status` string onto its badge modifier. Anything unrecognised is treated as
/// a failure rather than rendered bare: an unstyled status cell would read as "no problem".
function statusBadge(status) {
  const modifier =
    status === "SUCCESS" ? "success" : status === "PARTIAL" ? "partial" : "failed";
  return `<span class="badge badge-status-${modifier}">${escapeHtml(status)}</span>`;
}

function logRow(l) {
  return `<tr>
    <td class="font-mono text-sm">${escapeHtml(l.timestamp)}</td>
    <td>${escapeHtml(l.job_type)}</td>
    <td>${escapeHtml(l.job_name)}</td>
    <td>${statusBadge(l.status)}</td>
    <td>${l.items_processed}</td>
    <td>${l.chunks_sent}</td>
    <td>${l.duration_ms}</td>
    <td class="text-muted text-sm">${escapeHtml(l.error_message || "")}</td>
  </tr>`;
}

/* ---------------------------------------------------------------------- *
 * Settings
 * ---------------------------------------------------------------------- */

async function renderSettings() {
  const panel = document.getElementById("tab-settings");
  if (!me.is_master) {
    panel.innerHTML = '<section class="card"><p class="empty-state">System settings are visible to the Master key only.</p></section>';
    return;
  }
  const s = await client.get("/api/settings");
  const item = (k, v) => `<div class="kv-item"><span class="kv-key">${escapeHtml(k)}</span><span class="kv-value">${v}</span></div>`;
  panel.innerHTML = `
    <section class="card">
      <div class="list-header">
        <h2>System Configuration</h2>
      </div>
      <p class="subtitle mb-4">Effective runtime settings and system-wide counters. Master keys only.</p>
      <div class="kv-grid">
        ${[
          item("Trusted proxies", s.trusted_proxies.length
            ? `<span class="font-mono text-sm">${escapeHtml(s.trusted_proxies.join(", "))}</span>`
            : '<span class="text-muted">(none — forwarding headers ignored)</span>'),
          item("Secrets at rest", s.encryption_enabled
            ? '<span class="badge badge-success">encrypted</span>'
            : '<span class="badge badge-timeout">unencrypted</span>'),
          item("Max decompressed bytes", `${Math.round(s.max_decompressed_bytes / 1024 / 1024)} MiB`),
          item("Outbound HTTP timeout", `${s.outbound_http_timeout_secs}s`),
          item("Destination groups", s.destination_group_count),
          item("Vault sync tasks", s.sync_task_count),
          item("Vault endpoints", s.vault_endpoint_count),
          item("API keys", s.api_key_count),
          item("Sync logs stored", s.sync_log_count),
          item("Audit logs stored", s.audit_log_count),
        ].join("")}
      </div>
    </section>`;
}

/* ---------------------------------------------------------------------- *
 * Audit logs
 * ---------------------------------------------------------------------- */

let auditFilterState = { action: "", client_ip: "", api_key: "", since: "", until: "", page: 1, limit: 50 };
let auditControlsConfigured = false;
let lastAuditLogCount = 0;

function setupAuditControls() {
  if (auditControlsConfigured) return;
  const searchBtn = document.getElementById("audit-search-btn");
  const clearBtn = document.getElementById("audit-clear-btn");
  const prevBtn = document.getElementById("audit-btn-prev");
  const nextBtn = document.getElementById("audit-btn-next");
  const actionFilter = document.getElementById("audit-action-filter");
  const ipFilter = document.getElementById("audit-ip-filter");
  const keyFilter = document.getElementById("audit-key-filter");
  const sinceFilter = document.getElementById("audit-since-filter");
  const untilFilter = document.getElementById("audit-until-filter");

  if (!searchBtn) return;
  auditControlsConfigured = true;

  const triggerSearch = async () => {
    auditFilterState.action = actionFilter ? actionFilter.value.trim() : "";
    auditFilterState.client_ip = ipFilter ? ipFilter.value.trim() : "";
    auditFilterState.api_key = keyFilter ? keyFilter.value.trim() : "";
    auditFilterState.since = sinceFilter ? sinceFilter.value : "";
    auditFilterState.until = untilFilter ? untilFilter.value : "";
    auditFilterState.page = 1;
    await renderAuditLogs();
  };

  searchBtn.addEventListener("click", triggerSearch);
  if (clearBtn) {
    clearBtn.addEventListener("click", async () => {
      if (actionFilter) actionFilter.value = "";
      if (ipFilter) ipFilter.value = "";
      if (keyFilter) keyFilter.value = "";
      if (sinceFilter) sinceFilter.value = "";
      if (untilFilter) untilFilter.value = "";
      auditFilterState = { action: "", client_ip: "", api_key: "", since: "", until: "", page: 1, limit: 50 };
      await renderAuditLogs();
    });
  }
  if (sinceFilter) sinceFilter.addEventListener("change", triggerSearch);
  if (untilFilter) untilFilter.addEventListener("change", triggerSearch);
  [actionFilter, ipFilter, keyFilter].forEach((el) => {
    if (el) {
      el.addEventListener("keydown", async (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          await triggerSearch();
        }
      });
    }
  });

  if (prevBtn) {
    prevBtn.addEventListener("click", async () => {
      if (auditFilterState.page > 1) {
        auditFilterState.page--;
        await renderAuditLogs();
      }
    });
  }
  if (nextBtn) {
    nextBtn.addEventListener("click", async () => {
      if (lastAuditLogCount >= auditFilterState.limit) {
        auditFilterState.page++;
        await renderAuditLogs();
      }
    });
  }
}

async function renderAuditLogs() {
  const panel = document.getElementById("tab-audit-logs");
  if (!panel) return;
  if (!me.is_master) {
    panel.innerHTML = '<section class="card"><p class="empty-state">Audit logs are visible to the Master key only.</p></section>';
    return;
  }
  setupAuditControls();

  const tbody = document.getElementById("audit-logs-table-body");
  if (tbody) {
    tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">Loading data...</td></tr>';
  }

  const offset = (auditFilterState.page - 1) * auditFilterState.limit;
  const params = new URLSearchParams({
    limit: String(auditFilterState.limit),
    offset: String(offset),
  });
  if (auditFilterState.action) params.set("action", auditFilterState.action);
  if (auditFilterState.client_ip) params.set("client_ip", auditFilterState.client_ip);
  if (auditFilterState.api_key) params.set("api_key", auditFilterState.api_key);
  if (auditFilterState.since) {
    try {
      const d = new Date(auditFilterState.since);
      if (!Number.isNaN(d.getTime())) params.set("since", d.toISOString());
    } catch {}
  }
  if (auditFilterState.until) {
    try {
      const d = new Date(auditFilterState.until);
      if (!Number.isNaN(d.getTime())) params.set("until", d.toISOString());
    } catch {}
  }

  try {
    const logs = await client.get("/api/audit-logs?" + params.toString());
    lastAuditLogCount = logs.length;
    if (tbody) {
      tbody.innerHTML = logs.length
        ? logs.map(auditRow).join("")
        : '<tr><td colspan="6" class="empty-state">No audit entries matching filter.</td></tr>';
    }
    const prevBtn = document.getElementById("audit-btn-prev");
    const nextBtn = document.getElementById("audit-btn-next");
    const pageIndicator = document.getElementById("audit-page-indicator");
    if (prevBtn) prevBtn.disabled = auditFilterState.page <= 1;
    if (nextBtn) nextBtn.disabled = logs.length < auditFilterState.limit;
    if (pageIndicator) pageIndicator.textContent = `Page ${auditFilterState.page}`;
  } catch (err) {
    if (tbody) {
      tbody.innerHTML = `<tr><td colspan="6" class="text-center text-danger">Failed to load audit logs: ${escapeHtml(err.message)}</td></tr>`;
    }
  }
}

function getActionBadgeClass(action) {
  if (!action) return 'badge-scope';
  const act = String(action).toUpperCase();
  if (/CREATE|ADD|INSERT|REGISTER/.test(act)) return 'badge-action-create badge-success';
  if (/DELETE|DESTROY|REVOKE|REMOVE|PURGE/.test(act)) return 'badge-action-delete badge-danger';
  if (/UPDATE|EDIT|MODIFY|SET|ROTATE|RESTORE|LOCK|UNLOCK|GRANT/.test(act)) return 'badge-action-update badge-warning';
  if (/EXECUTE|TRIGGER|DEPLOY|GENERATE|RELOAD|REFETCH|RUN|TEST|DISPATCH/.test(act)) return 'badge-action-execute badge-info badge-highlight';
  if (/AUTH|LOGIN|SIGNIN|SIGNOUT|TOKEN/.test(act)) return 'badge-action-auth';
  return 'badge-scope';
}

function auditRow(a) {
  const dateStr = a.timestamp ? new Date(a.timestamp).toLocaleString() : "—";
  return `<tr>
    <td class="font-mono text-sm">${escapeHtml(dateStr)}</td>
    <td><strong>${escapeHtml(a.api_key_name || "")}</strong> <span class="font-mono text-muted text-sm">(${escapeHtml(a.api_key_prefix || "")}...)</span></td>
    <td class="font-mono text-sm">${escapeHtml(a.client_ip || "")}</td>
    <td><span class="badge ${getActionBadgeClass(a.action)}">${escapeHtml(a.action)}</span></td>
    <td class="text-sm font-mono">${escapeHtml(a.target_resource || "—")}</td>
    <td class="text-sm">${escapeHtml(a.details || "—")}</td>
  </tr>`;
}

/* ---------------------------------------------------------------------- *
 * Shared row actions
 * ---------------------------------------------------------------------- */

async function deleteResource(path, tab) {
  if (!confirm("Delete this resource? This cannot be undone.")) return;
  try {
    await client.del(path);
    toast("Deleted", "success");
    // A deleted vault endpoint must not linger in the cached dropdown list Sources/Sync Tasks
    // build their forms from.
    if (tab === "vaults") invalidateVaultsCache();
    await loadTab(tab);
  } catch (err) {
    toast("Delete failed: " + err.message, "error");
  }
}

async function triggerResource(path) {
  try {
    const result = await client.post(path);
    toast(`Triggered: ${result.status} — ${result.items_processed} items, ${result.chunks_sent} chunks`, result.status === "FAILED" ? "error" : "success");
  } catch (err) {
    toast("Trigger failed: " + err.message, "error");
  }
}
