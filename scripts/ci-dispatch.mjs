#!/usr/bin/env node
// Dispatch Forgejo workflow(s) once all expected peer Layer checks/runs are success.
const {
  GITHUB_SERVER_URL,
  GITHUB_REPOSITORY,
  HEAD_SHA,
  BEFORE_SHA = '',
  GITHUB_SHA,
  API_TOKEN,
  REG_TOKEN,
  WAIT_CONTEXTS = '',
  SELF_CONTEXT = '',
  AUTO_SCOPE = '',
  WAIT_RUN_TITLES = '',
  DISPATCH_WORKFLOWS = '',
  DISPATCH_TARGET_CONTEXTS = '',
  DISPATCH_TARGET_RUN_TITLES = '',
  DISPATCH_REF = 'master',
} = process.env;

const sha = (HEAD_SHA || GITHUB_SHA || '').trim();
const beforeSha = (BEFORE_SHA || '').trim();
const waitCtxs = WAIT_CONTEXTS.split(',').map((s) => s.trim()).filter(Boolean);
const selfCtx = SELF_CONTEXT.trim();
const waitTitles = WAIT_RUN_TITLES.split(',').map((s) => s.trim()).filter(Boolean);
const targets = DISPATCH_WORKFLOWS.split(',').map((s) => s.trim()).filter(Boolean);
const targetCtxs = DISPATCH_TARGET_CONTEXTS.split(',').map((s) => s.trim());
const targetTitles = DISPATCH_TARGET_RUN_TITLES.split(',').map((s) => s.trim());
const tokens = [API_TOKEN, REG_TOKEN].filter(Boolean);

if (!GITHUB_SERVER_URL || !GITHUB_REPOSITORY || !sha || targets.length === 0) {
  console.error('Missing required env vars for ci-dispatch.mjs');
  process.exit(1);
}

let serverUrl;
try {
  const parsed = new URL(GITHUB_SERVER_URL.trim().replace(/\/+$/, ''));
  if (
    parsed.protocol !== 'https:'
    || parsed.username
    || parsed.password
    || parsed.search
    || parsed.hash
    || (parsed.pathname && parsed.pathname !== '/')
    || !/^([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$/.test(parsed.host)
  ) {
    throw new Error('Must be a strict https:// origin without path, userinfo, query, or fragment');
  }
  serverUrl = parsed.origin;
} catch (err) {
  console.error(`Invalid GITHUB_SERVER_URL for ci-dispatch.mjs: ${err.message}`);
  process.exit(1);
}

if (
  !/^[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._-]*$/.test(GITHUB_REPOSITORY)
  || GITHUB_REPOSITORY.includes('..')
) {
  console.error('Invalid GITHUB_REPOSITORY for ci-dispatch.mjs');
  process.exit(1);
}
if (!/^[0-9a-f]{40}$/i.test(sha)) {
  console.error(`Invalid commit SHA for ci-dispatch.mjs: ${sha}`);
  process.exit(1);
}
if (tokens.length === 0) {
  console.error('Missing API_TOKEN / REG_TOKEN for ci-dispatch.mjs');
  process.exit(1);
}
for (const file of targets) {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*\.yml$/.test(file) || file.includes('..')) {
    console.error(`Invalid workflow filename: ${file}`);
    process.exit(1);
  }
}

const ACTIVE_OR_DONE = new Set([
  'waiting', 'pending', 'queued', 'running', 'in_progress', 'success', 'blocked',
]);

function matchesRust(file) {
  return (
    file.startsWith('src/')
    || file.startsWith('tests/')
    || file.startsWith('vendor/')
    || file === 'Cargo.toml'
    || file === 'Cargo.lock'
    || file.startsWith('.cargo/')
    || file.startsWith('.forgejo/workflows/')
    || file.startsWith('.github/workflows/')
    || file.startsWith('scripts/')
    || /^Dockerfile/.test(file)
  );
}

function matchesAudit(file) {
  return (
    matchesRust(file)
    || file.startsWith('tests_blackbox/')
    || file === 'docs/specs/FEATURES.md'
  );
}

function matchesWeb(file) {
  return (
    file.startsWith('static/')
    || file.startsWith('public/')
    || file.startsWith('frontend/')
    || /\.(html|css|js)$/.test(file)
    || file.startsWith('tests_blackbox/')
    || file.startsWith('.forgejo/workflows/')
    || file.startsWith('.github/workflows/')
    || file === 'scripts/check_web.py'
  );
}

function extractFilenames(payload) {
  if (!Array.isArray(payload?.files)) return [];
  const names = new Set();
  for (const f of payload.files) {
    if (typeof f?.filename === 'string' && f.filename.length > 0) {
      names.add(f.filename);
    }
    if (typeof f?.previous_filename === 'string' && f.previous_filename.length > 0) {
      names.add(f.previous_filename);
    }
  }
  return [...names];
}

async function fetchJsonWithFallback(url) {
  let lastErr;
  for (const tok of tokens) {
    const res = await fetch(url, {
      redirect: 'error',
      headers: { Authorization: `token ${tok}`, Accept: 'application/json' },
    });
    if (res.ok) {
      return res.status === 204 ? null : res.json();
    }
    const text = await res.text().catch(() => '');
    lastErr = new Error(`HTTP ${res.status} for ${url}: ${text.slice(0, 200)}`);
    if (res.status !== 401 && res.status !== 403) {
      throw lastErr;
    }
  }
  throw lastErr || new Error(`Failed GET ${url}`);
}

async function computeScopedContexts() {
  let files = [];
  const hasBeforeRange = (
    /^[0-9a-f]{40}$/i.test(beforeSha)
    && !/^0{40}$/.test(beforeSha)
    && beforeSha.toLowerCase() !== sha.toLowerCase()
  );
  if (hasBeforeRange) {
    try {
      const compareUrl = `${serverUrl}/api/v1/repos/${GITHUB_REPOSITORY}/compare/${beforeSha}...${sha}`;
      const diff = await fetchJsonWithFallback(compareUrl);
      files = extractFilenames(diff);
    } catch (err) {
      console.log(`Compare API failed (${err.message}); fail-safe requiring all Layer 1 contexts.`);
      return { rustNeeded: true, auditNeeded: true, webNeeded: true, required: waitCtxs };
    }
  } else {
    const url = `${serverUrl}/api/v1/repos/${GITHUB_REPOSITORY}/git/commits/${sha}`;
    const commit = await fetchJsonWithFallback(url);
    files = extractFilenames(commit);
  }
  if (files.length === 0) {
    console.log('No file list returned for push/commit; fail-safe requiring all Layer 1 contexts.');
    return { rustNeeded: true, auditNeeded: true, webNeeded: true, required: waitCtxs };
  }
  const rustNeeded = files.some(matchesRust);
  const auditNeeded = files.some(matchesAudit);
  const webNeeded = files.some(matchesWeb);
  console.log(`Changed files=${files.length}, rustNeeded=${rustNeeded}, auditNeeded=${auditNeeded}, webNeeded=${webNeeded}`);
  const required = [];
  if (rustNeeded) {
    required.push('CI Rust / rust (push)', 'CI Fmt / fmt (push)');
  }
  if (auditNeeded) {
    required.push('CI Audit / audit (push)');
  }
  if (webNeeded) {
    required.push('CI Web / web (push)');
  }
  return {
    rustNeeded,
    auditNeeded,
    webNeeded,
    required: required.filter((ctx) => ctx !== selfCtx),
  };
}

async function fetchRunsByTitle(targetSha, neededTitles) {
  const shaLower = targetSha.toLowerCase();
  const needed = new Set(neededTitles.filter(Boolean));
  const latest = new Map();
  const maxPages = 5;
  for (let page = 1; page <= maxPages; page++) {
    const url = `${serverUrl}/api/v1/repos/${GITHUB_REPOSITORY}/actions/runs?limit=50&page=${page}`;
    const body = await fetchJsonWithFallback(url);
    const runs = body.workflow_runs || [];
    for (const r of runs) {
      const rsha = (r.commit_sha || r.head_sha || '').toLowerCase();
      if (rsha !== shaLower) continue;
      const title = (r.title || '').trim();
      if (!title) continue;
      const prev = latest.get(title);
      if (!prev || (r.id || 0) > (prev.id || 0)) {
        latest.set(title, r);
      }
    }
    if (runs.length < 50) break;
    if (needed.size > 0 && [...needed].every((t) => latest.has(t))) break;
  }
  return new Map([...latest.entries()].map(([k, v]) => [k, (v.status || 'missing').toLowerCase()]));
}

async function dispatchOne(file) {
  const url = `${serverUrl}/api/v1/repos/${GITHUB_REPOSITORY}/actions/workflows/${file}/dispatches`;
  const payload = JSON.stringify({ ref: DISPATCH_REF, inputs: { head_sha: sha } });
  let lastErr;
  for (const tok of tokens) {
    const res = await fetch(url, {
      method: 'POST',
      redirect: 'error',
      headers: {
        Authorization: `token ${tok}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: payload,
    });
    if (res.ok || res.status === 204) {
      console.log(`Dispatched ${file} for ${sha} (HTTP ${res.status})`);
      return;
    }
    const text = await res.text().catch(() => '');
    lastErr = new Error(`HTTP ${res.status} dispatching ${file}: ${text.slice(0, 200)}`);
    if (res.status !== 401 && res.status !== 403) {
      throw lastErr;
    }
  }
  throw lastErr || new Error(`Failed to dispatch ${file}`);
}

async function main() {
  let expectedCtxs = waitCtxs;
  if (AUTO_SCOPE === '1') {
    const scoped = await computeScopedContexts();
    if (!scoped.rustNeeded) {
      console.log('No Rust/binary paths changed; skipping Layer 2 E2E dispatch (no new CI binary built).');
      return;
    }
    expectedCtxs = scoped.required;
  }

  let byCtx = new Map();
  let byTitle = new Map();

  if (expectedCtxs.length > 0 || targetCtxs.some(Boolean)) {
    const statusUrl = `${serverUrl}/api/v1/repos/${GITHUB_REPOSITORY}/commits/${sha}/status`;
    const body = await fetchJsonWithFallback(statusUrl);
    byCtx = new Map((body.statuses || []).map((s) => [s.context, (s.status || 'missing').toLowerCase()]));
  }
  if (waitTitles.length > 0 || targetTitles.some(Boolean)) {
    byTitle = await fetchRunsByTitle(sha, [...waitTitles, ...targetTitles]);
  }

  for (const ctx of expectedCtxs) {
    const st = byCtx.get(ctx) || 'missing';
    console.log(`Peer status ${ctx}: ${st}`);
    if (st !== 'success') {
      console.log('Not all expected peer checks are success yet; skipping dispatch.');
      return;
    }
  }
  for (const title of waitTitles) {
    const st = byTitle.get(title) || 'missing';
    console.log(`Peer run ${title}: ${st}`);
    if (st !== 'success') {
      console.log('Not all peer workflow_dispatch runs are success yet; skipping dispatch.');
      return;
    }
  }

  for (let i = 0; i < targets.length; i++) {
    const file = targets[i];
    const tctx = targetCtxs[i] || '';
    const ttitle = targetTitles[i] || '';
    if (tctx) {
      const st = byCtx.get(tctx) || 'missing';
      if (ACTIVE_OR_DONE.has(st)) {
        console.log(`Target ${file} (status ${tctx}) is already ${st}; skipping duplicate dispatch.`);
        continue;
      }
    }
    if (ttitle) {
      const st = byTitle.get(ttitle) || 'missing';
      if (ACTIVE_OR_DONE.has(st)) {
        console.log(`Target ${file} (run ${ttitle}) is already ${st}; skipping duplicate dispatch.`);
        continue;
      }
    }
    await dispatchOne(file);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
