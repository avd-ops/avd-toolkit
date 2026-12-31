// Static portal pages in ../portals/ use the vendored avd-ops design system in ../portals/assets/,
// and legacy deploy/site/ has been removed in favor of consolidated portals/deploy/ (ADR 0084).
// Run: node --test "build/tests/portal/*.test.mjs"
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const portalsRoot = resolve(root, '../portals');
const readPortal = (f) => readFileSync(join(portalsRoot, f), 'utf8');

test('portals/assets holds a versioned copy of the avd-ops design system', () => {
  const css = readPortal('assets/avd-ops.css');
  assert.match(css, /^\/\* avd-ops design system v\d+\.\d+\.\d+ \(https:\/\/avd-ops\.dev\/, (?:avd-ops|nickprignano)\/avd-ops site\/assets\/avd-ops\.css\)/);
  for (const [, src] of css.matchAll(/url\("([^"]+)"\)/g)) assert.ok(existsSync(join(portalsRoot, 'assets', src)), src);
  assert.ok(existsSync(join(portalsRoot, 'assets/fonts/LICENSE')), 'font licenses');
  for (const f of ['mark.svg', 'favicon.svg']) assert.ok(existsSync(join(portalsRoot, 'assets/brand', f)), `brand/${f}`);
  const portal = readPortal('assets/avd-ops-portal.css');
  const v = (t, re) => (t.match(re) || [])[1];
  assert.equal(v(portal, /^\/\* avd-ops portal components (v\d+\.\d+\.\d+) /), v(css, /^\/\* avd-ops design system (v\d+\.\d+\.\d+) /), 'one version for both files');
  assert.equal(v(readPortal('assets/avd-ops-shell.css'), /^\/\* avd-ops app shell (v\d+\.\d+\.\d+) /), v(css, /^\/\* avd-ops design system (v\d+\.\d+\.\d+) /), 'one version for the shell');
  assert.equal(v(readPortal('assets/theme.js'), /^\/\* avd-ops theme and drawer (v\d+\.\d+\.\d+) /), v(css, /^\/\* avd-ops design system (v\d+\.\d+\.\d+) /), 'one version for theme.js');
});

test('the vendored files match the hashes in portals/assets/design-system.lock.json', () => {
  const lock = JSON.parse(readPortal('assets/design-system.lock.json'));
  assert.match(lock.tag, /^ds-v\d+\.\d+\.\d+$/);
  assert.match(lock.commit, /^[0-9a-f]{40}$/);
  assert.ok(readPortal('assets/avd-ops.css').startsWith(`/* avd-ops design system ${lock.tag.slice(3)} `), 'the lock names the copy\'s version');
  for (const [f, sha] of Object.entries(lock.files)) {
    assert.equal(createHash('sha256').update(readFileSync(join(portalsRoot, 'assets', f))).digest('hex'), sha, f);
  }
});

test('portals/deploy/index.html is CSP-safe and legacy deploy/site/ mirror is removed (ADR 0084)', () => {
  assert.equal(existsSync(join(root, 'site')), false, 'legacy deploy/site/ must be removed at HEAD (ADR 0084)');
  const h = readPortal('deploy/index.html');
  assert.match(h, /<meta name="referrer" content="no-referrer">/i, 'missing no-referrer meta tag');
  assert.match(h, /https:\/\/avd-ops\.app\/deploy\//, 'missing canonical deploy URL');
  assert.doesNotMatch(h, /http-equiv\s*=\s*["']?refresh/i, 'must contain zero meta refresh redirects');
  assert.doesNotMatch(h, /window\.location|location\.search|location\.hash/i, 'must not forward query or hash');
  assert.doesNotMatch(h, /<style\b|\sstyle\s*=|\son[a-z]+\s*=/i, 'no inline style or event handlers');
  assert.doesNotMatch(h, /fonts\.(googleapis|gstatic)\.com|<link[^>]+rel="stylesheet"[^>]+href="https?:/i, 'no external stylesheet or font');
  assert.match(h, /<link rel="stylesheet" href="\.\.\/assets\/avd-ops\.css"/);
  assert.match(h, /<link rel="icon" href="\.\.\/assets\/brand\/favicon\.svg"/);
});
