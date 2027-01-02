/* Community research project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const portalsRoot = resolve(fileURLToPath(new URL('..', import.meta.url)));
const readWb = (rel) => readFileSync(join(portalsRoot, 'workbench', rel), 'utf8');

function makeNode(tag, id = '') {
  const node = {
    tagName: String(tag || 'div').toUpperCase(),
    id,
    className: '',
    textContent: '',
    value: '',
    type: '',
    placeholder: '',
    autocomplete: '',
    disabled: false,
    hidden: false,
    open: false,
    children: [],
    attrs: {},
    listeners: {},
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); },
      remove(c) { this._s.delete(c); },
      contains(c) { return this._s.has(c); },
      toggle(c, f) { const on = f === undefined ? !this._s.has(c) : Boolean(f); if (on) this._s.add(c); else this._s.delete(c); }
    },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : ''; },
    removeAttribute(k) { delete this.attrs[k]; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    appendChild(child) { this.children.push(child); return child; },
    replaceChildren(...items) { this.children = items; },
    focus() {},
    scrollIntoView() {},
    showModal() { this.open = true; },
    close() { this.open = false; }
  };
  return node;
}

function collectText(node) {
  if (!node) return '';
  let s = node.textContent || '';
  for (const c of node.children || []) s += ' ' + collectText(c);
  return s;
}

function findAll(node, pred, out = []) {
  if (!node) return out;
  if (pred(node)) out.push(node);
  for (const c of node.children || []) findAll(c, pred, out);
  return out;
}

function createHarness({ hostname = '127.0.0.1', search = '', hash = '', fetchFn }) {
  const byId = {};
  for (const id of [
    'wb-env-badge', 'wb-profile-select', 'wb-inbox-list', 'wb-posture-body',
    'wb-entity-body', 'wb-plan-body', 'wb-evidence-body', 'wb-mission-body',
    'wb-deploy-body', 'wb-benchmark-body', 'wb-placement-body', 'wb-attention-strip',
    'composer-input', 'artifact-pane', 'wb-artifacts-toggle', 'wb-art-close',
    'command-palette', 'wb-cmdk-btn', 'cmd-palette-input', 'cmd-entity-status',
    'cmd-entity-results', 'tab-posture', 'tab-entity', 'tab-plan', 'panel-posture',
    'panel-entity', 'panel-plan'
  ]) {
    byId[id] = makeNode('div', id);
  }
  const planePills = ['all', 'azure', 'entra', 'intune', 'm365', 'power-platform', 'avd'].map((p) => {
    const b = makeNode('button');
    b.className = 'wb-plane-pill';
    b.setAttribute('data-plane', p);
    b.setAttribute('aria-pressed', p === 'all' ? 'true' : 'false');
    return b;
  });
  const tabs = ['posture', 'entity', 'mission', 'plan', 'evidence', 'deploy', 'benchmark', 'placement'].map((t) => {
    const b = makeNode('button');
    b.className = 'wb-tab';
    b.setAttribute('data-tab', t);
    b.setAttribute('aria-selected', t === 'posture' ? 'true' : 'false');
    return b;
  });
  const domReady = [];
  const winListeners = {};
  const storageWrites = [];
  const sessionWrites = [];
  const replaceCalls = [];
  const clipboardWrites = [];

  const fxCtx = { window: {} };
  fxCtx.globalThis = fxCtx;
  vm.runInNewContext(readWb('fixtures.js'), fxCtx);

  const ctx = {
    URL, URLSearchParams, Set, Map, Object, Array, Number, String, Boolean, Math, JSON,
    Promise, AbortController, console, setTimeout, clearTimeout,
    HTMLButtonElement: { prototype: {} },
    HTMLDialogElement: { prototype: { closedBy: 'any' } },
    AVD_BUDDY_FIXTURES: fxCtx.window.AVD_BUDDY_FIXTURES,
    navigator: {
      clipboard: {
        writeText: async (txt) => { clipboardWrites.push(String(txt)); }
      }
    },
    location: {
      protocol: hostname === '127.0.0.1' ? 'http:' : 'https:',
      hostname,
      pathname: '/',
      search,
      hash
    },
    history: {
      replaceState(_st, _title, url) {
        replaceCalls.push(String(url));
        const hIdx = String(url).indexOf('#');
        ctx.location.hash = hIdx >= 0 ? String(url).slice(hIdx) : '';
      }
    },
    localStorage: {
      getItem: () => null,
      setItem: (k, v) => storageWrites.push([k, v])
    },
    sessionStorage: {
      getItem: () => null,
      setItem: (k, v) => sessionWrites.push([k, v])
    },
    document: {
      documentElement: { setAttribute: () => {}, removeAttribute: () => {} },
      getElementById: (id) => byId[id] || null,
      querySelectorAll: (sel) => {
        if (sel === '.wb-tab') return tabs;
        if (sel === '.wb-plane-pill') return planePills;
        return [];
      },
      createElement: (tag) => makeNode(tag),
      createElementNS: (_ns, tag) => makeNode(tag),
      createTextNode: (t) => ({ textContent: String(t), children: [] }),
      addEventListener: (ev, fn) => { if (ev === 'DOMContentLoaded') domReady.push(fn); }
    },
    addEventListener: (ev, fn) => { (winListeners[ev] = winListeners[ev] || []).push(fn); },
    fetch: fetchFn
  };
  ctx.window = ctx;
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(readWb('workbench.js'), ctx);

  return { ctx, byId, planePills, tabs, domReady, storageWrites, sessionWrites, replaceCalls, clipboardWrites };
}

test('index.html has exact subtitle, meta description, 4 clouds support, and 7 plane filter pills', () => {
  const html = readWb('index.html');
  assert.match(html, /Agentic Microsoft Admin Workbench: Azure · Entra · Intune · M365 · PAC · AVD/);
  assert.match(html, /<meta name="description" content="Agentic Microsoft Admin Workbench: Azure · Entra · Intune · M365 · PAC · AVD/);
  for (const plane of ['all', 'azure', 'entra', 'intune', 'm365', 'power-platform', 'avd']) {
    assert.match(html, new RegExp(`data-plane="${plane}"`), `Missing plane pill ${plane}`);
  }
  assert.match(html, /id="wb-profile-select"/);
  assert.match(html, /id="cmd-entity-results"/);
  assert.match(html, /id="tab-entity"/);
});

test('Left rail plane filter pills filter 6-plane posture, inbox, and Entity 360', async () => {
  const h = createHarness({
    hostname: 'avd-ops.app',
    search: '?sim=1',
    fetchFn: async () => { throw new Error('no network in sim'); }
  });
  await h.domReady[0]();

  const postureAll = collectText(h.byId['wb-posture-body']);
  for (const label of ['Azure', 'AVD', 'Entra', 'Intune', 'M365', 'PAC']) {
    assert.ok(postureAll.includes(label), `Missing plane card ${label}`);
  }

  // Filter to Intune
  h.ctx.AvdWorkbench.setPlaneFilter('intune');
  const intunePill = h.planePills.find((b) => b.getAttribute('data-plane') === 'intune');
  assert.equal(intunePill.getAttribute('aria-pressed'), 'true');
  const postureIntune = collectText(h.byId['wb-posture-body']);
  assert.ok(postureIntune.includes('Intune'));
  assert.ok(!postureIntune.includes('PAC ·') && !postureIntune.includes('Host pools'));
  assert.equal(h.byId['wb-inbox-list'].children.length, 1);

  // Filter Entity 360 user card to Entra
  await h.ctx.AvdWorkbench.openEntity360('user', 'user-alex-01');
  h.ctx.AvdWorkbench.setPlaneFilter('entra');
  const entityText = collectText(h.byId['wb-entity-body']);
  assert.ok(entityText.includes('entra.user.revoke-sessions'));
  assert.ok(!entityText.includes('m365.user.license-change'));
});

test('Ctrl+K search debounces >= 300ms, passes top<=25 and max_pages<=2, handles 429 Retry-After, and copies F1 backup', async () => {
  const requests = [];
  let searchCalls = 0;
  const h = createHarness({
    hostname: '127.0.0.1',
    hash: '#token=boot-tok-123',
    fetchFn: async (url) => {
      const u = String(url);
      requests.push(u);
      if (u === '/api/local/exchange') {
        return { ok: true, status: 200, json: async () => ({ ok: true, csrfToken: 'csrf-mem-only-1' }) };
      }
      if (u === '/api/status') {
        return { ok: true, status: 200, json: async () => ({ runtimeTier: 'local', switchPosition: 'run' }) };
      }
      if (u === '/api/local/session') {
        return { ok: true, status: 200, json: async () => ({ activeProfile: { profileId: 'lab-gcc', label: 'Lab GCC', cloud: 'usgov-gcc' } }) };
      }
      if (u === '/api/local/profiles') {
        return { ok: true, status: 200, json: async () => ({ profiles: [{ profileId: 'lab-gcc', label: 'Lab GCC', cloud: 'usgov-gcc', active: true }] }) };
      }
      if (u === '/api/local/posture') {
        return { ok: true, status: 200, json: async () => h.ctx.AVD_BUDDY_FIXTURES.DEMO_FIVE_PLANE_POSTURE };
      }
      if (u.startsWith('/api/local/search')) {
        searchCalls += 1;
        if (searchCalls === 1) {
          return {
            ok: false,
            status: 429,
            headers: { get: (k) => (k.toLowerCase() === 'retry-after' ? '1' : null) },
            json: async () => ({ error: 'rate-limited' })
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            items: [{ entityType: 'device', opaqueRef: 'device-win11-01', displayLabel: 'cpc-alex-win11' }]
          })
        };
      }
      if (u.startsWith('/api/local/entity360')) {
        return { ok: true, status: 200, json: async () => h.ctx.AVD_BUDDY_FIXTURES.DEMO_ENTITY_360['device-win11-01'] };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    }
  });
  await h.domReady[0]();

  assert.equal(h.ctx.AvdWorkbench.ENTITY_SEARCH_DEBOUNCE_MS >= 300, true);
  assert.equal(h.ctx.AvdWorkbench.ENTITY_SEARCH_TIMEOUT_MS, 4000);
  assert.equal(h.ctx.AvdWorkbench.ENTITY_SEARCH_TOP <= 25, true);
  assert.equal(h.ctx.AvdWorkbench.ENTITY_SEARCH_MAX_PAGES <= 2, true);

  // Trigger input event in palette
  const searchInput = h.byId['cmd-palette-input'];
  searchInput.value = 'cpc-alex';
  for (const fn of searchInput.listeners.input || []) fn();

  // Immediately after input (< 300ms), zero search requests have fired (debounce works)
  assert.equal(searchCalls, 0);

  // Wait for 300ms debounce + 429 Retry-After (1000ms) retry
  await new Promise((r) => setTimeout(r, 1550));
  assert.equal(searchCalls, 2);
  const searchUrl = requests.find((u) => u.startsWith('/api/local/search'));
  assert.match(searchUrl, /top=25/);
  assert.match(searchUrl, /max_pages=2/);

  // Click result -> loads Entity 360 and Copy F1 CLI backup copies to clipboard
  assert.equal(h.byId['cmd-entity-results'].children.length, 1);
  const resultBtn = h.byId['cmd-entity-results'].children[0].children[0];
  resultBtn.listeners.click[0]();
  await new Promise((r) => setTimeout(r, 50));

  const entityText = collectText(h.byId['wb-entity-body']);
  assert.ok(entityText.includes('missing-license'));
  const copyBtn = findAll(h.byId['wb-entity-body'], (n) => n.tagName === 'BUTTON' && n.textContent === 'Copy F1 CLI backup')[0];
  assert.ok(copyBtn, 'Expected Copy F1 CLI backup button');
  copyBtn.listeners.click[0]();
  assert.equal(h.clipboardWrites.length, 1);
  assert.match(h.clipboardWrites[0], /Invoke-MgSyncDeviceManagementManagedDevice/);
});

test('Tier 1 strips #token= while preserving /#plan/<64hex>, keeps csrfToken out of storage, and gates L2-Light vs L2-Standard execute', async () => {
  const planHash = 'a'.repeat(64);
  const execCalls = [];
  const h = createHarness({
    hostname: '127.0.0.1',
    hash: `#token=secret-boot-xyz&plan=${planHash}`,
    fetchFn: async (url, opts) => {
      const u = String(url);
      if (u === '/api/local/exchange') {
        return { ok: true, status: 200, json: async () => ({ ok: true, csrfToken: 'csrf-closure-only' }) };
      }
      if (u === '/api/status') {
        return { ok: true, status: 200, json: async () => ({ runtimeTier: 'local', switchPosition: 'run' }) };
      }
      if (u === '/api/local/session') {
        return { ok: true, status: 200, json: async () => ({ activeProfile: { profileId: 'lab-dod', label: 'Lab DoD', cloud: 'usgov-dod' } }) };
      }
      if (u === '/api/local/profiles') {
        return { ok: true, status: 200, json: async () => ({ profiles: [{ profileId: 'lab-dod', label: 'Lab DoD', cloud: 'usgov-dod', active: true }] }) };
      }
      if (u.startsWith('/api/local/plan')) {
        const plan = h.ctx.AVD_BUDDY_FIXTURES.buildDemoL2Plan('entra.group.member-change', h.ctx.AVD_BUDDY_FIXTURES.DEMO_ENTITY_360['group-avd-users-01']);
        plan.planHash64 = planHash;
        plan.params = { groupId: 'group-avd-users-01', userId: 'user-alex-01', verb: 'remove' };
        return { ok: true, status: 200, json: async () => plan };
      }
      if (u === '/api/local/execute') {
        execCalls.push({ headers: opts.headers, body: JSON.parse(opts.body) });
        return {
          ok: true,
          status: 200,
          json: async () => ({
            executionId: 'l2e-test-0001',
            verifyStatus: 'verified',
            rollbackRef: { manualHint: 'Remove member with Remove-MgGroupMember' }
          })
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    }
  });
  await h.domReady[0]();
  await new Promise((r) => setTimeout(r, 30));

  // #token= stripped while #/plan/<64hex> preserved
  assert.ok(h.replaceCalls.some((u) => u === `/#/plan/${planHash}`));
  assert.equal(h.ctx.location.hash, `#/plan/${planHash}`);

  // Zero csrfToken in localStorage or sessionStorage, and not exposed on window
  assert.equal(h.storageWrites.length, 0);
  assert.equal(h.sessionWrites.length, 0);
  assert.equal(JSON.stringify(h.ctx.AvdWorkbench).includes('csrf-closure-only'), false);

  // Badge updated to usgov-dod
  assert.equal(h.byId['wb-env-badge'].getAttribute('data-cloud'), 'usgov-dod');

  // L2-Standard requires typed target confirmation + verb before Execute enables (with WCAG htmlFor labels)
  const execBtn = findAll(h.byId['wb-plan-body'], (n) => n.tagName === 'BUTTON' && n.textContent === 'Confirm & Execute (Local)')[0];
  const confirmInput = findAll(h.byId['wb-plan-body'], (n) => n.tagName === 'INPUT')[0];
  const verbSelect = findAll(h.byId['wb-plan-body'], (n) => n.tagName === 'SELECT')[0];
  const labels = findAll(h.byId['wb-plan-body'], (n) => n.tagName === 'LABEL');
  assert.ok(execBtn && confirmInput && verbSelect);
  assert.equal(confirmInput.id, 'wb-l2-confirm-input');
  assert.equal(verbSelect.id, 'wb-l2-verb-select');
  assert.ok(labels.some((l) => l.htmlFor === 'wb-l2-confirm-input'));
  assert.ok(labels.some((l) => l.htmlFor === 'wb-l2-verb-select'));
  assert.equal(execBtn.disabled, true);

  confirmInput.value = 'sg-avd-pooled-users';
  for (const fn of confirmInput.listeners.input || []) fn();
  assert.equal(execBtn.disabled, false);

  verbSelect.value = 'remove';
  await execBtn.listeners.click[0]();
  assert.equal(execCalls.length, 1);
  assert.equal(execCalls[0].headers['X-AVD-CSRF'], 'csrf-closure-only');
  assert.deepEqual(execCalls[0].body.confirmInput, { groupId: 'group-avd-users-01', userId: 'user-alex-01', verb: 'remove' });
  assert.equal(execCalls[0].body.planHash64, planHash);

  // L2-Light 1-click sends operatorConfirmed: true
  const lightPlan = h.ctx.AVD_BUDDY_FIXTURES.buildDemoL2Plan('intune.device.sync');
  h.ctx.AvdWorkbench.renderPlan(lightPlan);
  const lightExecBtn = findAll(h.byId['wb-plan-body'], (n) => n.tagName === 'BUTTON' && n.textContent === 'Confirm & Execute (Local)')[0];
  assert.equal(lightExecBtn.disabled, false);
  await lightExecBtn.listeners.click[0]();
  assert.equal(execCalls.length, 2);
  assert.equal(execCalls[1].body.operatorConfirmed, true);
});

test('Tier 0 and Tier 2 Hosted NEVER render Confirm & Execute (Local)', async () => {
  for (const cfg of [
    { hostname: 'avd-ops.app', search: '?sim=1', hash: `#/plan/${'b'.repeat(64)}`, tier: 'demo' },
    { hostname: 'workbench.avd-ops.app', search: '', hash: `#/plan/${'b'.repeat(64)}`, tier: 'hosted' }
  ]) {
    const h = createHarness({
      hostname: cfg.hostname,
      search: cfg.search,
      hash: cfg.hash,
      fetchFn: async (url) => {
        if (String(url) === '/api/status') {
          return { ok: true, status: 200, json: async () => ({ runtimeTier: cfg.tier, switchPosition: 'run' }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      }
    });
    await h.domReady[0]();
    const l2Plan = h.ctx.AVD_BUDDY_FIXTURES.buildDemoL2Plan('avd.host.toggle-drain');
    h.ctx.AvdWorkbench.renderPlan(l2Plan);
    const planText = collectText(h.byId['wb-plan-body']);
    assert.ok(!planText.includes('Confirm & Execute (Local)'), `${cfg.tier} must never render Confirm & Execute (Local)`);
    assert.ok(planText.includes('Read-only preview'), `${cfg.tier} should show read-only preview notice`);
    assert.ok(h.byId['wb-profile-select'].hidden, `${cfg.tier} must hide local profile switcher`);
  }
});

test('Tier 0 (?sim=1) on 127.0.0.1 never calls /api/local/exchange; live search filters by plane, preserves resourcePath, rotates CSRF, and prefers live cliBackups', async () => {
  const calls = [];
  const planBodies = [];
  const h = createHarness({
    hostname: '127.0.0.1',
    search: '?sim=1',
    hash: '#token=should-never-exchange',
    fetchFn: async (url) => {
      calls.push(String(url));
      throw new Error('no network in sim');
    }
  });
  await h.domReady[0]();
  assert.ok(!calls.includes('/api/local/exchange'), '?sim=1 on 127.0.0.1 must never call /api/local/exchange');

  // Now live Tier 1 harness for resourcePath, params, cliBackups, plane search filtering, and CSRF rotation
  const live = createHarness({
    hostname: '127.0.0.1',
    hash: '#token=boot-1',
    fetchFn: async (url, opts) => {
      const u = String(url);
      if (u === '/api/local/exchange') return { ok: true, status: 200, json: async () => ({ ok: true, csrfToken: 'csrf-1' }) };
      if (u === '/api/status') return { ok: true, status: 200, json: async () => ({ runtimeTier: 'local', switchPosition: 'run' }) };
      if (u === '/api/local/session') return { ok: true, status: 200, json: async () => ({ activeProfile: { profileId: 'p1', cloud: 'commercial' } }) };
      if (u === '/api/local/profiles') return { ok: true, status: 200, json: async () => ({ profiles: [{ profileId: 'p1', cloud: 'commercial', active: true }, { profileId: 'p2', cloud: 'usgov-gcc', active: false }] }) };
      if (u === '/api/local/profiles/activate') return { ok: true, status: 200, json: async () => ({ activeProfile: { profileId: 'p2', cloud: 'usgov-gcc' }, csrfToken: 'csrf-rotated-2' }) };
      if (u === '/api/local/posture') return { ok: true, status: 200, json: async () => live.ctx.AVD_BUDDY_FIXTURES.DEMO_FIVE_PLANE_POSTURE };
      if (u.startsWith('/api/local/search')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            items: [
              { entityType: 'azure-resource', plane: 'avd', opaqueRef: 'vm-avd-host-01', displayLabel: 'sh-pooled-03', resourcePath: '/subscriptions/sub-01/resourceGroups/rg-avd/providers/Microsoft.DesktopVirtualization/hostPools/hp-1/sessionHosts/sh-pooled-03' },
              { entityType: 'user', plane: 'entra', opaqueRef: 'user-alex-01', displayLabel: 'Alex' }
            ]
          })
        };
      }
      if (u.startsWith('/api/local/entity360')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            profileId: 'p1',
            cloud: 'commercial',
            tenantHash: 'sha256:0123456789abcdef0123456789abcdef',
            collectedAtUtc: '2026-12-28T12:00:00Z',
            entityType: 'azure-resource',
            opaqueRef: 'vm-avd-host-01',
            planeSections: { avd: { status: 'ok', collectedAtUtc: '2026-12-28T12:00:00Z', summary: { allowNewSession: true } } },
            availableActions: ['avd.host.toggle-drain'],
            cliBackups: { 'avd.host.toggle-drain': 'Update-AzWvdSessionHost -AllowNewSession:$false' }
          })
        };
      }
      if (u === '/api/local/plan') {
        planBodies.push({ headers: opts.headers, body: JSON.parse(opts.body) });
        return { ok: true, status: 200, json: async () => live.ctx.AVD_BUDDY_FIXTURES.buildDemoL2Plan('avd.host.toggle-drain') };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    }
  });
  await live.domReady[0]();
  await new Promise((r) => setTimeout(r, 20));

  // Filter to AVD and run Ctrl+K search: Entra result is filtered out
  live.ctx.AvdWorkbench.setPlaneFilter('avd');
  const sInp = live.byId['cmd-palette-input'];
  sInp.value = 'pooled';
  for (const fn of sInp.listeners.input || []) fn();
  await new Promise((r) => setTimeout(r, 380));
  assert.equal(live.byId['cmd-entity-results'].children.length, 1);

  // Open result -> live cliBackups preferred over fallback
  live.byId['cmd-entity-results'].children[0].children[0].listeners.click[0]();
  await new Promise((r) => setTimeout(r, 30));
  const copyBtn = findAll(live.byId['wb-entity-body'], (n) => n.tagName === 'BUTTON' && n.textContent === 'Copy F1 CLI backup')[0];
  copyBtn.listeners.click[0]();
  assert.equal(live.clipboardWrites[0], 'Update-AzWvdSessionHost -AllowNewSession:$false');

  // Switch profile -> updates localCsrfToken to csrf-rotated-2 and clears stale entity view
  const profSel = live.byId['wb-profile-select'];
  profSel.value = 'p2';
  await profSel.listeners.change[0]();
  assert.equal(findAll(live.byId['wb-entity-body'], (n) => n.tagName === 'BUTTON' && n.textContent === 'Preview Plan').length, 0);

  // Re-open Entity 360 under p2 -> Preview Plan preserves resourcePath, sends allowNewSession: false, and uses rotated CSRF token
  await live.ctx.AvdWorkbench.openEntity360(
    'azure-resource',
    'vm-avd-host-01',
    '/subscriptions/sub-01/resourceGroups/rg-avd/providers/Microsoft.DesktopVirtualization/hostPools/hp-1/sessionHosts/sh-pooled-03',
    'sh-pooled-03'
  );
  const prevBtn = findAll(live.byId['wb-entity-body'], (n) => n.tagName === 'BUTTON' && n.textContent === 'Preview Plan')[0];
  await prevBtn.listeners.click[0]();
  assert.equal(planBodies.length, 1);
  assert.equal(planBodies[0].headers['X-AVD-CSRF'], 'csrf-rotated-2');
  assert.match(planBodies[0].body.targetRef.resourcePath, /sessionHosts\/sh-pooled-03/);
  assert.equal(planBodies[0].body.params.allowNewSession, false);
});

test('Tier 0 (?sim=1) on 127.0.0.1 with #token= never calls /api/local/exchange', async () => {
  const localCalls = [];
  const h = createHarness({
    hostname: '127.0.0.1',
    search: '?sim=1',
    hash: '#token=sim-boot-should-not-exchange',
    fetchFn: async (url) => {
      if (String(url).startsWith('/api/local/')) localCalls.push(String(url));
      return { ok: false, status: 404, json: async () => ({}) };
    }
  });
  await h.domReady[0]();
  assert.deepEqual(localCalls, []);
});

test('L2-Standard confirmation input and verb select have WCAG 2.2 AA accessible labels', async () => {
  const h = createHarness({
    hostname: '127.0.0.1',
    hash: '#token=boot-tok-a11y',
    fetchFn: async (url) => {
      if (String(url) === '/api/local/exchange') return { ok: true, status: 200, json: async () => ({ ok: true, csrfToken: 'c1' }) };
      if (String(url) === '/api/status') return { ok: true, status: 200, json: async () => ({ runtimeTier: 'local', switchPosition: 'run' }) };
      return { ok: true, status: 200, json: async () => ({ profiles: [], activeProfile: { profileId: 'p1', cloud: 'commercial' } }) };
    }
  });
  await h.domReady[0]();
  const plan = h.ctx.AVD_BUDDY_FIXTURES.buildDemoL2Plan('entra.group.member-change', h.ctx.AVD_BUDDY_FIXTURES.DEMO_ENTITY_360['group-avd-users-01']);
  h.ctx.AvdWorkbench.renderPlan(plan);

  const labels = findAll(h.byId['wb-plan-body'], (n) => n.tagName === 'LABEL');
  const labelForIds = new Set(labels.map((l) => l.getAttribute('for')).filter(Boolean));
  const controls = findAll(h.byId['wb-plan-body'], (n) => n.tagName === 'INPUT' || n.tagName === 'SELECT');
  assert.ok(controls.length >= 2, 'Expected confirmation input and verb select');
  for (const ctrl of controls) {
    const hasAccessibleName = Boolean(
      ctrl.getAttribute('aria-label') ||
      ctrl.getAttribute('aria-labelledby') ||
      (ctrl.id && labelForIds.has(ctrl.id))
    );
    assert.equal(hasAccessibleName, true, `${ctrl.tagName} missing accessible label (WCAG 2.2 AA)`);
  }
});

test('XSS payloads in entity labels, posture, and beforeState render as inert text (zero innerHTML)', async () => {
  const xss = '<img src=x onerror=alert(1)>';
  const h = createHarness({
    hostname: 'avd-ops.app',
    search: '?sim=1',
    fetchFn: async () => { throw new Error('no network in sim'); }
  });
  await h.domReady[0]();

  h.ctx.AvdWorkbench.renderPosture({
    profileId: 'p1',
    cloud: 'commercial',
    planes: {
      azure: { status: 'degraded', gapCount: 1, degradedReason: xss, summaryCounters: { note: xss } },
      avd: { status: 'ok', gapCount: 0, summaryCounters: {} },
      entra: { status: 'ok', gapCount: 0, summaryCounters: {} },
      intune: { status: 'ok', gapCount: 0, summaryCounters: {} },
      m365: { status: 'ok', gapCount: 0, summaryCounters: {} },
      'power-platform': { status: 'ok', gapCount: 0, summaryCounters: {} }
    }
  });
  h.ctx.AvdWorkbench.renderEntity360({
    profileId: 'p1',
    cloud: 'commercial',
    entityType: 'user',
    opaqueRef: 'user-xss-01',
    displayLabel: xss,
    planeSections: { entra: { status: 'ok', summary: { upn: xss }, reason: xss } },
    availableActions: ['entra.user.revoke-sessions']
  });
  const plan = h.ctx.AVD_BUDDY_FIXTURES.buildDemoL2Plan('entra.user.revoke-sessions');
  plan.targetRef.displayLabel = xss;
  plan.beforeState = { displayName: xss };
  h.ctx.AvdWorkbench.renderPlan(plan);

  for (const id of ['wb-posture-body', 'wb-entity-body', 'wb-plan-body']) {
    const imgs = findAll(h.byId[id], (n) => n.tagName === 'IMG' || n.tagName === 'SCRIPT');
    assert.equal(imgs.length, 0, `Unexpected parsed HTML element in ${id}`);
    assert.ok(collectText(h.byId[id]).includes(xss), `Expected inert textContent in ${id}`);
  }
});

test('Phase 2: Witness Verdict fail-closed dissent gating, non-overridable deterministic failure, UTCM sovereign badge, and subtitle width', async () => {
  const h = createHarness({
    hostname: '127.0.0.1',
    hash: `#token=boot-wit-token&plan=${'c'.repeat(64)}`,
    fetchFn: async (url) => {
      const u = String(url);
      if (u === '/api/local/exchange') {
        return { ok: true, status: 200, json: async () => ({ ok: true, csrfToken: 'csrf-wit-only' }) };
      }
      if (u === '/api/status') {
        return { ok: true, status: 200, json: async () => ({ runtimeTier: 'local', switchPosition: 'run' }) };
      }
      if (u === '/api/local/session') {
        return { ok: true, status: 200, json: async () => ({ activeProfile: { profileId: 'comm', label: 'Commercial', cloud: 'commercial' } }) };
      }
      if (u === '/api/local/profiles') {
        return { ok: true, status: 200, json: async () => ({ profiles: [{ profileId: 'comm', label: 'Commercial', cloud: 'commercial', active: true }] }) };
      }
      if (u.startsWith('/api/local/plan')) {
        return { ok: true, status: 200, json: async () => h.ctx.AVD_BUDDY_FIXTURES.buildDemoL2Plan('intune.device.sync') };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    }
  });
  await h.domReady[0]();
  await new Promise((r) => setTimeout(r, 30));

  // Dissent verdict disables 1-click Execute until >=8 char override reason entered
  const dissentPlan = h.ctx.AVD_BUDDY_FIXTURES.buildDemoL2Plan('intune.device.sync');
  dissentPlan.witnessVerdict = { ...h.ctx.AVD_BUDDY_FIXTURES.DEMO_WITNESS_VERDICT.dissent, deterministicGatePassed: true };
  h.ctx.AvdWorkbench.renderPlan(dissentPlan);
  const execBtn = findAll(h.byId['wb-plan-body'], (n) => n.tagName === 'BUTTON' && n.textContent === 'Confirm & Execute (Local)')[0];
  const ovInput = findAll(h.byId['wb-plan-body'], (n) => n.id === 'wb-witness-override-reason')[0];
  assert.ok(execBtn && ovInput);
  assert.equal(execBtn.disabled, true);
  ovInput.value = 'Approved by ops during maintenance window';
  for (const fn of ovInput.listeners.input || []) fn();
  assert.equal(execBtn.disabled, false);

  // Deterministic failure verdict stays hard-blocked even with override reason
  const detFailPlan = h.ctx.AVD_BUDDY_FIXTURES.buildDemoL2Plan('intune.device.sync');
  detFailPlan.witnessVerdict = { ...h.ctx.AVD_BUDDY_FIXTURES.DEMO_WITNESS_VERDICT.dissent, deterministicGatePassed: false };
  h.ctx.AvdWorkbench.renderPlan(detFailPlan);
  const detExecBtn = findAll(h.byId['wb-plan-body'], (n) => n.tagName === 'BUTTON' && n.textContent === 'Confirm & Execute (Local)')[0];
  assert.equal(detExecBtn.disabled, true);

  // UTCM posture card shows sovereign unsupported badge on USGov
  h.ctx.AvdWorkbench.renderPosture({
    profileId: 'gov',
    cloud: 'usgov-gcchigh',
    planes: {
      azure: { status: 'ok', gapCount: 0, summaryCounters: {} },
      avd: { status: 'ok', gapCount: 0, summaryCounters: {} },
      entra: { status: 'ok', gapCount: 0, summaryCounters: {} },
      intune: { status: 'ok', gapCount: 0, summaryCounters: {} },
      m365: { status: 'ok', gapCount: 0, summaryCounters: {} },
      'power-platform': { status: 'ok', gapCount: 0, summaryCounters: {} }
    }
  });
  const postureText = collectText(h.byId['wb-posture-body']);
  assert.ok(postureText.includes('Unsupported in sovereign cloud'));
  assert.ok(postureText.includes('it-admins-mcp'));

  // Subtitle width fix avoids M365 truncation at 1200x800
  const css = readWb('app.css');
  assert.match(css, /\.wb-subtitle\s*\{[^}]*max-width:\s*34rem/);
  assert.ok(!css.match(/\.wb-subtitle\s*\{[^}]*max-width:\s*24rem/));
});

test('Phase 3: lazy clickops.js Tier isolation, Trusted Types allowlist, and Hosted five-plane-posture fetch', () => {
  const appJs = readWb('app.js');
  assert.ok(appJs.includes('url === "clickops.js?v=1"'));
  assert.ok(appJs.includes('url === "monitoring-card.js?v=2"'));
  assert.ok(appJs.includes('url === "sw.js"'));

  const wbJs = readWb('workbench.js');
  assert.ok(wbJs.includes('/api/artifacts/five-plane-posture'));
  assert.ok(wbJs.includes('clickops.js?v=1'));
  assert.ok(wbJs.includes('sha384-'));

  const clkJs = readWb('clickops.js');
  const clkCode = clkJs.replace(/\/\*[\s\S]*?\*\//g, '');
  assert.ok(!clkCode.includes('innerHTML'));
  assert.ok(!clkCode.includes('eval('));
  assert.ok(clkJs.includes('apiGap: true'));
  assert.ok(clkJs.includes('Witness'));

  const makeEl = (tag) => {
    const node = {
      tagName: String(tag).toUpperCase(),
      className: '',
      textContent: '',
      hidden: false,
      disabled: false,
      value: '',
      attrs: {},
      children: [],
      listeners: {},
      setAttribute(k, v) { this.attrs[k] = String(v); },
      appendChild(c) { this.children.push(c); return c; },
      replaceChildren(...cs) { this.children = [...cs]; },
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); }
    };
    return node;
  };

  const sandbox = {
    window: null,
    globalThis: null,
    document: { createElement: makeEl },
    fetch: async () => ({ ok: false, status: 404, json: async () => ({}) })
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(clkJs, sandbox);

  // Tier 0 / Tier 2 read-only: zero Commit or Preview buttons rendered.
  const roRoot = makeEl('div');
  sandbox.AVD_WORKBENCH_CLICKOPS.mount(roRoot, { isLocalExecuteAllowed: false, cloud: 'usgov-dod' });
  const roBtns = findAll(roRoot, (n) => n.tagName === 'BUTTON');
  assert.equal(roBtns.length, 0);
  const roText = collectText(roRoot);
  assert.ok(roText.includes('Read-only inspection'));
  assert.ok(roText.includes('Manual fallback steps'));

  // Tier 1 local: renders Preview, Witness, Commit (disabled), and typed confirmation input.
  const rwRoot = makeEl('div');
  sandbox.fetch = async (url) => {
    if (String(url) === '/api/local/clickops/runbooks') {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          cloud: 'commercial',
          runbooks: [{
            runbookId: 'clickops.m365.service-health-alert-prefs',
            title: 'M365 Service Health',
            plane: 'm365',
            riskTier: 'L2-Standard',
            apiGap: true,
            apiRecheckAfter: '2027-07-01',
            pinnedOrigin: 'https://admin.microsoft.com',
            runbookSha256: 'a'.repeat(64),
            manualFallbackSteps: ['Open M365 Admin Center.']
          }]
        })
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };
  sandbox.AVD_WORKBENCH_CLICKOPS.mount(rwRoot, { isLocalExecuteAllowed: true, cloud: 'commercial', getCsrfToken: () => 'csrf-t1' });
  return new Promise((r) => setTimeout(r, 20)).then(() => {
    const btns = findAll(rwRoot, (n) => n.tagName === 'BUTTON').map((n) => n.textContent);
    assert.ok(btns.includes('Preview (read-only)'));
    assert.ok(btns.includes('Witness'));
    assert.ok(btns.includes('Commit'));
    const commitBtn = findAll(rwRoot, (n) => n.tagName === 'BUTTON' && n.textContent === 'Commit')[0];
    assert.equal(commitBtn.disabled, true);
  });
});
