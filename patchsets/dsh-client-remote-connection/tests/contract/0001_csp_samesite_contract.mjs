#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';

const pkgDir = process.argv[2];
assert.ok(pkgDir, 'Usage: node 0001_csp_samesite_contract.mjs <pkg_dir>');

const libIndex = fs.readFileSync(path.join(pkgDir, 'lib/index.js'), 'utf8');
const srcAuth = fs.readFileSync(path.join(pkgDir, 'src/remote-auth.ts'), 'utf8');

// 1. Both CSP headers in lib/index.js must contain worker-src 'self' blob:
//    between script-src and style-src while keeping default-src 'none' and frame-ancestors 'none'.
const cspMatches = [...libIndex.matchAll(/"content-security-policy"\s*:\s*"([^"]+)"/g)].map(m => m[1]);
assert.ok(cspMatches.length >= 2, `Expected >=2 CSP headers in lib/index.js, found ${cspMatches.length}`);

for (const csp of cspMatches) {
  assert.ok(csp.includes("default-src 'none'"), `default-src 'none' missing: ${csp}`);
  assert.ok(csp.includes("frame-ancestors 'none'"), `frame-ancestors 'none' missing: ${csp}`);
  assert.match(
    csp,
    /script-src [^;]+;\s*worker-src 'self' blob:;\s*style-src /,
    `worker-src 'self' blob: missing or misplaced: ${csp}`
  );
}

// 2. RemoteBrowserAuth cookie must use SameSite=Lax (never SameSite=Strict) in both src and lib.
assert.ok(libIndex.includes('HttpOnly; SameSite=Lax'), 'lib/index.js missing HttpOnly; SameSite=Lax');
assert.ok(!libIndex.includes('HttpOnly; SameSite=Strict'), 'lib/index.js still contains SameSite=Strict');
assert.ok(srcAuth.includes('HttpOnly; SameSite=Lax'), 'src/remote-auth.ts missing HttpOnly; SameSite=Lax');
assert.ok(!srcAuth.includes('HttpOnly; SameSite=Strict'), 'src/remote-auth.ts still contains SameSite=Strict');

console.log('PASS: dsh-client-remote-connection CSP & SameSite=Lax contract verified');
