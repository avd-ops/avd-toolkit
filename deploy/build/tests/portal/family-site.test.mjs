// Consolidated deploy portal lives at ../portals/deploy/ (ADR 0084); legacy deploy/site/ mirror is removed.
// Run: node --test "build/tests/portal/*.test.mjs"
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../../', import.meta.url));
const portalsRoot = resolve(root, '../portals');
const readPortal = (f) => readFileSync(join(portalsRoot, f), 'utf8');

test('legacy deploy/site/ mirror is removed and consolidated portals/deploy/ exists', () => {
  assert.equal(existsSync(join(root, 'site')), false, 'deploy/site/ must be removed (ADR 0084)');
  assert.ok(existsSync(join(portalsRoot, 'deploy/index.html')), 'missing ../portals/deploy/index.html');
});

test('the consolidated deploy portal is a no-referrer page pointing to canonical avd-ops.app/deploy/', () => {
  const h = readPortal('deploy/index.html');
  assert.ok(h.includes('<meta name="referrer" content="no-referrer">'), 'missing no-referrer meta');
  assert.ok(h.includes('<link rel="canonical" href="https://avd-ops.app/deploy/">'), 'missing canonical URL');
  assert.doesNotMatch(h, /http-equiv="refresh"/i, 'must not auto-redirect');
  assert.ok(h.includes('href="https://avd-ops.app/deploy/"'), 'missing canonical deploy link');
  assert.doesNotMatch(h, /avd-ops\.github\.io/, 'retired github.io portal URL must not remain');
});

test('relative links in portals/deploy/index.html resolve cleanly', () => {
  const f = 'deploy/index.html';
  for (const [, href] of readPortal(f).matchAll(/(?:href|src)="([^"]+)"/g)) {
    const clean = href.split('#')[0].split('?')[0];
    if (/^(https?:|mailto:|#|\.\/$)/.test(clean) || clean === 'federalavd-deploy-offline.zip') continue;
    const target = join(portalsRoot, dirname(f), clean);
    assert.ok(existsSync(target) || existsSync(join(target, 'index.html')), `${f}: ${href}`);
  }
});
