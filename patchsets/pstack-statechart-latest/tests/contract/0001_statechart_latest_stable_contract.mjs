#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const repoDir = process.argv[2];
assert.ok(repoDir, 'Usage: node 0001_statechart_latest_stable_contract.mjs <repo_dir>');

const read = (rel) => fs.readFileSync(path.join(repoDir, rel), 'utf8');

const ir = read('pstack/skills/statechart/scripts/lean/ir.ts');
const toolchain = read('pstack/skills/statechart/scripts/lean/toolchain.ts');
const run = read('pstack/skills/statechart/scripts/run.ts');
const skillMd = read('pstack/skills/statechart/SKILL.md');
const leanDepsTest = read('pstack/skills/statechart/scripts/test/lean-deps.test.ts');

// 1. Lean toolchain pin must target v4.37.1 across ir.ts, SKILL.md, tests, and all 4 platform assets (paired filename<->sha256).
assert.match(ir, /export const SUPPORTED_LEAN = "v4\.37\.1" as const;/);
assert.doesNotMatch(ir, /v4\.34\.1/);

assert.match(skillMd, /v4\.37\.1/);
assert.doesNotMatch(skillMd, /v4\.34\.1/);

assert.match(leanDepsTest, /assertSupportedLean\("v4\.37\.1"\)/);
assert.doesNotMatch(leanDepsTest, /4\.34\.1/);
assert.doesNotMatch(leanDepsTest, /3013aba02bb8bf31b1cf8c9d956d60fb95bb1c10920dfe91abcaa59cb461ddac/);

const expectedAssets = [
  ['lean-4.37.1-darwin_aarch64.zip', '9a8b6e4ada5a92736a48dbb841fe7ce8a87a716adaa1b55cf84734e6c73f409d'],
  ['lean-4.37.1-darwin.zip', 'eca187bcedcdd372d6c675cda394c6005b36194c7bcc3e4ecd5799b308e7f156'],
  ['lean-4.37.1-linux.zip', '989267d989e6fa830df3106dc5fccddc97abf63e3ad9e19e697f47df62e5094c'],
  ['lean-4.37.1-linux_aarch64.zip', '8cb24d17a0aeab2d3d81b2113e31775e5130a5b0da61afd6f1f1675371ca2f21'],
];

for (const [filename, sha256] of expectedAssets) {
  const pairRe = new RegExp(
    `filename:\\s*"${filename.replaceAll('.', '\\.')}"\\s*,[\\s\\S]{0,120}?sha256:\\s*"${sha256}"`
  );
  assert.match(toolchain, pairRe, `missing paired filename/sha256 for ${filename}`);
}
assert.doesNotMatch(toolchain, /4\.34\.1/);
assert.doesNotMatch(toolchain, /3013aba02bb8bf31b1cf8c9d956d60fb95bb1c10920dfe91abcaa59cb461ddac/);

// 2. TLA+ TLC pin must target v1.8.0 with verified release sha256 and updated TupleValue golden wording.
assert.ok(
  run.includes(
    'http:tla2tools[url=https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar,checksum=sha256:9b36e67cd0e1200c7c9cb7cb33ee3b23ace9df55d15e90a9a939f04a5a771ea1]@1.8.0'
  ),
  'missing TLA+ v1.8.0 pin in run.ts'
);
assert.doesNotMatch(run, /v1\.7\.4/);

for (const dir of ['CounterGuard', 'TypeGuard']) {
  const report = read(`pstack/skills/statechart/scripts/test/corpus/${dir}/report.md`);
  assert.match(report, /Attempted to access index 3 of tuple\n<<"zero", "one">>\nwhich is out of bounds\./);
  assert.doesNotMatch(report, /which is out of domain\./);
}

// 3. Generated claude-code harness mirror must stay byte-identical to pstack source scripts.
for (const rel of [
  'skills/statechart/scripts/lean/ir.ts',
  'skills/statechart/scripts/lean/toolchain.ts',
  'skills/statechart/scripts/run.ts',
]) {
  assert.equal(
    read(`harness/pstack/claude-code/${rel}`),
    read(`pstack/${rel}`),
    `generated mirror drift detected for ${rel}`
  );
}

console.log('OK: pstack-statechart-latest contract verified (Lean v4.37.1 + TLA+ v1.8.0 + mirror parity)');
