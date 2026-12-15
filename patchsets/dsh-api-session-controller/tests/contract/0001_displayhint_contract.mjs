#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';

const pkgDir = process.argv[2];
assert.ok(pkgDir, 'Usage: node 0001_displayhint_contract.mjs <pkg_dir>');

const cacheTs = fs.readFileSync(path.join(pkgDir, 'src/client/sessions/list-display-cache.ts'), 'utf8');
const managerTs = fs.readFileSync(path.join(pkgDir, 'src/client/sessions/manager.ts'), 'utf8');
const listTs = fs.readFileSync(path.join(pkgDir, 'src/list.ts'), 'utf8');
const clientJs = fs.readFileSync(path.join(pkgDir, 'lib/client.js'), 'utf8');

// 1. Display hint cache module invariants
assert.ok(cacheTs.includes("dsh:session-list-display:v1"), 'Missing storage key v1');
assert.ok(cacheTs.includes('export function readDisplayHint'), 'Missing readDisplayHint export');
assert.ok(cacheTs.includes('export function writeDisplayHint'), 'Missing writeDisplayHint export');

// 2. SessionManager: display hint fallback only when summaries empty + delta descending sort
assert.ok(managerTs.includes('writeDisplayHint('), 'refreshList missing writeDisplayHint call');
assert.ok(managerTs.includes('readDisplayHint()'), 'buildListSnapshot missing readDisplayHint call');
assert.ok(
  managerTs.includes('right.updatedAt - left.updatedAt'),
  'applyListDelta missing updatedAt descending sort'
);

// 3. ApiSessionList.listDelta: snapshot put failure degrades to full: true
assert.ok(listTs.includes('full: true'), 'src/list.ts missing full: true fallback');

// 4. Built bundle reflects display hint cache (prevents src-only edit drift)
assert.ok(
  clientJs.includes('dsh:session-list-display:v1'),
  'lib/client.js bundle does not contain dsh:session-list-display:v1 (rebuild required)'
);

console.log('PASS: dsh-api-session-controller displayhint & delta resilience contract verified');
