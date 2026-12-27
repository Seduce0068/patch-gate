#!/usr/bin/env node
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const PINNED_COMMIT = '3f7f415a493a0d5d42c8a178469f0146e8e7f6a1';
const EXPECTED_GENERATOR_SHA256 = 'd158bb93afd0c67dffbf5a43592ca3958bc541c8664bb1a80bbca74827abda86';

const repoDir = process.argv[2];
assert.ok(repoDir, 'Usage: node 0001_statechart_latest_stable_contract.mjs <repo_dir>');

const read = (rel) => fs.readFileSync(path.join(repoDir, rel), 'utf8');

// 0. Verify target checkout HEAD and generator script SHA-256 before executing anything from repoDir.
const actualHead = execFileSync('git', ['-C', repoDir, 'rev-parse', 'HEAD'], {
  encoding: 'utf8',
  timeout: 10_000,
}).trim();
assert.equal(actualHead, PINNED_COMMIT, `unexpected repo HEAD ${actualHead} (expected ${PINNED_COMMIT})`);

const genScriptPath = path.join(repoDir, 'scripts/generate-pstack-harness-trees.mjs');
const genSha = crypto.createHash('sha256').update(fs.readFileSync(genScriptPath)).digest('hex');
assert.equal(
  genSha,
  EXPECTED_GENERATOR_SHA256,
  `generate-pstack-harness-trees.mjs sha256 mismatch: ${genSha}`
);

const ir = read('pstack/skills/statechart/scripts/lean/ir.ts');
const toolchain = read('pstack/skills/statechart/scripts/lean/toolchain.ts');
const run = read('pstack/skills/statechart/scripts/run.ts');
const skillMd = read('pstack/skills/statechart/SKILL.md');
const leanDepsTest = read('pstack/skills/statechart/scripts/test/lean-deps.test.ts');
const leanCliTest = read('pstack/skills/statechart/scripts/test/lean-cli.test.ts');
const leanLiveTest = read('pstack/skills/statechart/scripts/test/lean-live.test.ts');

// 1. Lean toolchain pin must target v4.37.1 across ir.ts, SKILL.md, and tests.
assert.match(ir, /export const SUPPORTED_LEAN = "v4\.37\.1" as const;/);
assert.match(skillMd, /v4\.37\.1/);
assert.match(leanDepsTest, /assertSupportedLean\("v4\.37\.1"\)/);
assert.match(leanCliTest, /statechart requires v4\\\.37\\\.1/);
assert.match(leanLiveTest, /live Lean v4\.37\.1 corpus parity:/);
assert.match(leanLiveTest, /leanprover\/lean4:v4\.37\.1/);

// 2. Strictly parse assets inside SUPPORTED_RELEASES: exact 4 platforms, exact key-set match, paired filename<->sha256.
const assetsMatch = toolchain.match(/assets:\s*\{([\s\S]*?)\n\s{4}\},/);
assert.ok(assetsMatch, 'assets block not found in toolchain.ts');
const assetsBody = assetsMatch[1];
const topLevelKeyPattern = /^ {6}(?:"([^"]+)"|'([^']+)'|([A-Za-z_$][\w$]*))\s*:\s*\{\s*$/;
const allTopLevelKeys = [];
for (const line of assetsBody.split('\n')) {
  if (!/^ {6}\S/.test(line) || /^ {6}\},\s*$/.test(line)) {
    continue;
  }
  const keyMatch = line.match(topLevelKeyPattern);
  assert.ok(keyMatch, `unexpected assets top-level line: ${JSON.stringify(line)}`);
  allTopLevelKeys.push(keyMatch[1] ?? keyMatch[2] ?? keyMatch[3]);
}
const expectedAssets = new Map([
  ['darwin_aarch64', ['lean-4.37.1-darwin_aarch64.zip', '9a8b6e4ada5a92736a48dbb841fe7ce8a87a716adaa1b55cf84734e6c73f409d']],
  ['darwin_x86_64', ['lean-4.37.1-darwin.zip', 'eca187bcedcdd372d6c675cda394c6005b36194c7bcc3e4ecd5799b308e7f156']],
  ['linux_x86_64', ['lean-4.37.1-linux.zip', '989267d989e6fa830df3106dc5fccddc97abf63e3ad9e19e697f47df62e5094c']],
  ['linux_aarch64', ['lean-4.37.1-linux_aarch64.zip', '8cb24d17a0aeab2d3d81b2113e31775e5130a5b0da61afd6f1f1675371ca2f21']],
]);
const assetEntries = [
  ...assetsBody.matchAll(
    /(\w+):\s*\{\s*\n\s*filename:\s*"([^"]+)",\s*\n\s*sha256:\s*"([0-9a-f]{64})",\s*\n\s*\},/g
  ),
];
assert.equal(allTopLevelKeys.length, 4, `expected exactly 4 asset keys, got ${allTopLevelKeys.join(', ')}`);
assert.deepEqual(
  [...allTopLevelKeys].sort(),
  [...expectedAssets.keys()].sort(),
  `asset key set mismatch: ${allTopLevelKeys.join(', ')}`
);
assert.equal(assetEntries.length, 4, `expected exactly 4 platform assets, got ${assetEntries.length}`);

const seenPlatforms = new Set();
for (const [, platform, filename, sha256] of assetEntries) {
  assert.ok(expectedAssets.has(platform), `unexpected platform ${platform}`);
  assert.ok(!seenPlatforms.has(platform), `duplicate platform ${platform}`);
  seenPlatforms.add(platform);
  const [expFile, expSha] = expectedAssets.get(platform);
  assert.equal(filename, expFile, `filename mismatch for ${platform}`);
  assert.equal(sha256, expSha, `sha256 mismatch for ${platform}`);
}

// 3. Positive assertions across all 10 lean-corpus goldens (v4.37.1 pin + omega Classical.choice axiom parity).
const corpusRoot = path.join(repoDir, 'pstack/skills/statechart/scripts/test/lean-corpus');
const corpusCases = fs
  .readdirSync(corpusRoot, { withFileTypes: true })
  .filter((e) => e.isDirectory())
  .map((e) => e.name)
  .sort();
assert.equal(corpusCases.length, 10, `expected 10 lean-corpus cases, got ${corpusCases.length}`);
const omegaClassicalCases = new Set(['Clean', 'EquationArms', 'InlineSubproof', 'Mutual']);
for (const name of corpusCases) {
  const facts = JSON.parse(read(`pstack/skills/statechart/scripts/test/lean-corpus/${name}/facts.json`));
  const report = read(`pstack/skills/statechart/scripts/test/lean-corpus/${name}/report.md`);
  assert.equal(facts.lean, 'v4.37.1', `${name}/facts.json must target v4.37.1`);
  assert.match(report, /Lean: `v4\.37\.1`/, `${name}/report.md must target v4.37.1`);
  if (omegaClassicalCases.has(name)) {
    assert.ok(facts.axioms.includes('Classical.choice'), `${name}/facts.json missing Lean v4.37.1 Classical.choice`);
    assert.match(report, /- `Classical\.choice` \(standard\)/, `${name}/report.md missing Lean v4.37.1 Classical.choice`);
  }
}

// 4. Recursively verify ZERO remaining v4.34.1 (plain or regex-escaped) or old Linux SHA across statechart trees.
const forbiddenRe = /4\\?\.34\\?\.1|3013aba02bb8bf31b1cf8c9d956d60fb95bb1c10920dfe91abcaa59cb461ddac/;
const walk = (dir) => {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
    } else {
      const content = fs.readFileSync(full, 'utf8');
      assert.doesNotMatch(content, forbiddenRe, `legacy Lean v4.34.1 reference found in ${path.relative(repoDir, full)}`);
    }
  }
};
walk(path.join(repoDir, 'pstack/skills/statechart'));
walk(path.join(repoDir, 'harness/pstack/claude-code/skills/statechart'));

// 5. TLA+ pin stays at upstream-compatible v1.7.4 (TLA+ v1.8.0 breaks SANY XML parser in frontends/spec.ts).
assert.match(run, /v1\.7\.4\/tla2tools\.jar/);

// 6. Run upstream canonical mirror parity check using process.execPath with timeout and decoded failure logs.
try {
  execFileSync(process.execPath, ['scripts/generate-pstack-harness-trees.mjs', '--check'], {
    cwd: repoDir,
    encoding: 'utf8',
    timeout: 30_000,
    stdio: 'pipe',
  });
} catch (err) {
  const details = [err.stdout, err.stderr].filter(Boolean).join('\n').trim();
  assert.fail(`generate-pstack-harness-trees.mjs --check failed: ${err.message}\n${details}`);
}

console.log('OK: pstack-statechart-latest contract verified (HEAD + generator SHA + Lean v4.37.1 + 10 goldens + mirror check + TLA+ v1.7.4)');
