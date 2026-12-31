/* Community research project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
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
