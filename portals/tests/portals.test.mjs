/* Community research project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const portalsRoot = resolve(fileURLToPath(new URL('..', import.meta.url)));
const repoRoot = resolve(portalsRoot, '..');
const read = (rel) => readFileSync(join(portalsRoot, rel), 'utf8');

test('portals/assets/theme.js preserves ds-v3.1.3 and matches MANIFEST.json, design-system.lock.json, and disclaimer.lock.json', () => {
  const manifest = JSON.parse(read('assets/MANIFEST.json'));
  const lock = JSON.parse(read('assets/design-system.lock.json'));
  const dlock = JSON.parse(read('assets/disclaimer.lock.json'));
  assert.equal(manifest.version, '3.1.3');
  assert.equal(lock.tag, 'ds-v3.1.3');

  const themeJs = read('assets/theme.js');
  assert.match(themeJs, /^\/\* avd-ops theme and drawer v3\.1\.3 /);
  const actualThemeSha = createHash('sha256').update(readFileSync(join(portalsRoot, 'assets/theme.js'))).digest('hex');
  assert.equal(actualThemeSha, manifest.files['theme.js']);
  assert.equal(actualThemeSha, lock.files['theme.js']);

  const actualDisclaimerSha = createHash('sha256').update(readFileSync(join(portalsRoot, 'assets/disclaimer.json'))).digest('hex');
  assert.equal(actualDisclaimerSha, dlock.sha256);
});

test('all four consolidated portals exist and refuse boot on *.github.io', () => {
  const entrypoints = [
    { portal: 'benchmark', html: 'benchmark/index.html', js: 'benchmark/portal.js' },
    { portal: 'deploy', html: 'deploy/index.html', js: 'deploy/deploy-page.js' },
    { portal: 'remediate', html: 'remediate/index.html', js: 'remediate/remediate-page.js' },
    { portal: 'workbench', html: 'workbench/index.html', js: 'workbench/app.js' }
  ];

  for (const ep of entrypoints) {
    assert.ok(existsSync(join(portalsRoot, ep.html)), `missing ${ep.html}`);
    assert.ok(existsSync(join(portalsRoot, ep.js)), `missing ${ep.js}`);
    const js = read(ep.js);
    const jsNoComments = js.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*/g, '');
    assert.match(js, /\.toLowerCase\(\)\.endsWith\(['"]\.github\.io['"]\)/, `${ep.js} missing *.github.io boot refusal`);
    assert.doesNotMatch(jsNoComments, /\beval\s*\(|new Function|innerHTML|outerHTML|insertAdjacentHTML|document\.write/, `${ep.js} uses unsafe DOM APIs`);

    const html = read(ep.html);
    for (const [, ref] of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
      if (/^(https?:|mailto:|#|\/\.auth\/|\.\/$)/.test(ref)) continue;
      const clean = ref.split('#')[0].split('?')[0];
      if (clean === 'federalavd-deploy-offline.zip') continue;
      const target = join(portalsRoot, dirname(ep.html), clean);
      assert.ok(existsSync(target), `${ep.html}: unresolved relative asset ${ref}`);
    }
  }
});

test('benchmark/portal.js halts initialization when location.hostname ends with .github.io', () => {
  const core = read('benchmark/benchmark-core.js');
  const portalJs = read('benchmark/portal.js');
  const appended = [];
  const fakeMain = {
    firstChild: null,
    removeChild() {},
    appendChild(node) { appended.push(node); }
  };
  const makeNode = () => ({
    attributes: {},
    children: [],
    textContent: '',
    setAttribute(k, v) { this.attributes[k] = v; },
    appendChild(c) { this.children.push(c); }
  });
  const ctx = {
    window: {},
    location: { hostname: 'avd-ops.github.io' },
    document: {
      readyState: 'complete',
      body: fakeMain,
      getElementById: (id) => (id === 'main' ? fakeMain : null),
      createElement: () => makeNode(),
      addEventListener() {}
    },
    fetch: () => { throw new Error('fetch must not be called on github.io'); }
  };
  ctx.window = ctx;
  vm.createContext(ctx);
  vm.runInContext(core, ctx);
  vm.runInContext(portalJs, ctx);
  assert.equal(appended.length, 1);
  assert.equal(appended[0].attributes.role, 'alert');
  assert.match(appended[0].children[0].textContent, /github\.io/i);
});

test('Zone B workbench.avd-ops.app is treated as live Zone B host (not demo-forced) and legacy mirror dirs are removed', () => {
  for (const rel of [
    'portals/workbench/app.js',
    'portals/workbench/workbench.js'
  ]) {
    const src = readFileSync(join(repoRoot, rel), 'utf8');
    assert.match(src, /\.toLowerCase\(\)\.endsWith\(["']\.github\.io["']\)/, `${rel} missing *.github.io boot refusal`);
    assert.doesNotMatch(
      src,
      /params\.get\("demo"\)\s*===\s*"1"[\s\S]{0,120}host\s*===\s*"workbench\.avd-ops\.app"/,
      `${rel} must not force workbench.avd-ops.app into demo mode`
    );
  }
  for (const mirror of [
    'workbench/buddy/app',
    'benchmark/site',
    'deploy/site',
    'workbench/remediate/site'
  ]) {
    assert.equal(existsSync(join(repoRoot, mirror)), false, `Legacy mirror ${mirror}/ must be removed`);
  }
});

test('all four portal index.html files have matching sha384 SRI hashes and crossorigin="anonymous"', () => {
  const portalHtmlFiles = [
    'workbench/index.html',
    'benchmark/index.html',
    'deploy/index.html',
    'remediate/index.html'
  ];

  for (const relHtml of portalHtmlFiles) {
    const htmlPath = join(portalsRoot, relHtml);
    const htmlDir = dirname(htmlPath);
    const html = readFileSync(htmlPath, 'utf8');
    const rawIntegrityCount = [...html.matchAll(/\sintegrity\s*=/gi)].length;
    let checked = 0;

    for (const [tag, tagName] of html.matchAll(/<(link|script)\b[^>]*>/gi)) {
      const kind = tagName.toLowerCase();
      const isStylesheet = kind === 'link' && /\srel\s*=\s*["']?stylesheet["']?(?=[\s/>])/i.test(tag);
      const refMatch = tag.match(/\s(?:href|src)\s*=\s*(["'])([^"']+)\1/i);
      if (!refMatch) continue;
      const rawRef = refMatch[2];
      if (/^(?:https?:|data:|mailto:|#)/i.test(rawRef)) continue;
      const integrityMatch = tag.match(/\sintegrity\s*=\s*(["'])([^"']+)\1/i);
      if (isStylesheet || kind === 'script') {
        assert.ok(integrityMatch, `${relHtml}: missing integrity attribute on ${tag}`);
      }
      if (!integrityMatch) continue;
      assert.match(integrityMatch[2], /^sha384-[A-Za-z0-9+/]{64}$/, `${relHtml}: invalid sha384 SRI value on ${rawRef}`);
      assert.match(tag, /\scrossorigin\s*=\s*(["'])anonymous\1/i, `${relHtml}: missing crossorigin="anonymous" on ${rawRef}`);
      assert.doesNotMatch(rawRef, /[\\]|%/, `${relHtml}: unsafe asset ref: ${rawRef}`);
      const cleanRef = rawRef.split('#')[0].split('?')[0];
      const targetPath = resolve(htmlDir, cleanRef);
      const rel = relative(portalsRoot, targetPath);
      assert.ok(rel && !rel.startsWith('..') && !isAbsolute(rel), `${relHtml}: SRI target escapes portals/: ${rawRef}`);
      assert.ok(existsSync(targetPath), `${relHtml}: SRI target missing: ${cleanRef}`);
      const actual = `sha384-${createHash('sha384').update(readFileSync(targetPath)).digest('base64')}`;
      assert.equal(integrityMatch[2], actual, `${relHtml}: SRI mismatch for ${cleanRef}`);
      checked += 1;
    }

    assert.ok(checked > 0, `expected at least one sha384 SRI tag in portals/${relHtml}`);
    assert.equal(checked, rawIntegrityCount, `every integrity attribute in portals/${relHtml} must be verified`);
  }
});

test('workbench.js skips /api/artifacts/* after /api/status 404 while keeping live demo-tier fetches', async () => {
  const wbSrc = read('workbench/workbench.js');

  async function runScenario(statusResponse, artifactStatus = 200) {
    const calls = [];
    const domReadyHandlers = [];
    const noop = () => {};
    const docEl = {
      dataset: {},
      setAttribute: noop,
      removeAttribute: noop
    };
    const fakeDocument = {
      documentElement: docEl,
      addEventListener(type, fn) {
        if (type === 'DOMContentLoaded') domReadyHandlers.push(fn);
      },
      getElementById: () => null,
      querySelectorAll: () => [],
      createElement: () => ({
        attributes: {},
        classList: { add: noop, remove: noop, toggle: noop, contains: () => false },
        setAttribute(k, v) { this.attributes[k] = v; },
        appendChild: noop,
        addEventListener: noop
      })
    };
    const ctx = {
      URL,
      URLSearchParams,
      console,
      Map,
      Set,
      Promise,
      HTMLButtonElement: function HTMLButtonElement() {},
      HTMLDialogElement: function HTMLDialogElement() {},
      location: {
        protocol: 'https:',
        hostname: 'workbench.avd-ops.app',
        pathname: '/',
        search: '',
        hash: ''
      },
      history: { replaceState: noop },
      localStorage: { getItem: () => null, setItem: noop, removeItem: noop },
      document: fakeDocument,
      fetch: async (url) => {
        calls.push(String(url));
        if (url === '/api/status') {
          return statusResponse;
        }
        return {
          status: artifactStatus,
          ok: artifactStatus >= 200 && artifactStatus < 300,
          json: async () => ({ schemaVersion: 'estate-posture/v1', payload: {} })
        };
      }
    };
    ctx.window = ctx;
    ctx.globalThis = ctx;
    vm.createContext(ctx);
    vm.runInContext(wbSrc, ctx);
    assert.equal(domReadyHandlers.length, 1);
    await domReadyHandlers[0]();
    await new Promise((r) => setImmediate(r));
    await ctx.AvdWorkbench.selectTab('plan');
    await new Promise((r) => setImmediate(r));
    return { calls, hasStatusPromise: Boolean(ctx.window.__avdWorkbenchStatusPromise) };
  }

  // Case 1: static hosting (/api/status -> 404) skips all /api/artifacts/* calls.
  const staticRes = await runScenario({ status: 404, ok: false, json: async () => null });
  assert.equal(staticRes.hasStatusPromise, true);
  assert.deepEqual(staticRes.calls, ['/api/status']);

  // Case 2: live Zone B server in demo tier (/api/status -> 200) still fetches /api/artifacts/*.
  const liveDemoRes = await runScenario({
    status: 200,
    ok: true,
    json: async () => ({ runtimeTier: 'demo', switchPosition: 'run' })
  });
  assert.equal(liveDemoRes.hasStatusPromise, true);
  assert.equal(liveDemoRes.calls.filter((u) => u === '/api/status').length, 1);
  assert.ok(liveDemoRes.calls.includes('/api/artifacts/posture'), 'expected live demo-tier /api/artifacts/posture fetch');
  assert.ok(liveDemoRes.calls.includes('/api/artifacts/plan'), 'expected live demo-tier /api/artifacts/plan fetch');
});
