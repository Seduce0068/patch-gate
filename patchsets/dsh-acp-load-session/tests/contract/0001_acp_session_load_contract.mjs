#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';

const pkgDir = process.argv[2];
assert.ok(pkgDir, 'Usage: node 0001_acp_session_load_contract.mjs <pkg_dir>');

const libIndexPath = path.join(pkgDir, 'lib/index.js');
const libIndex = fs.readFileSync(libIndexPath, 'utf8');

// 1. Patched ESM file must remain syntactically valid.
execFileSync(process.execPath, ['--check', libIndexPath], { stdio: 'pipe' });

// 2. initialize() must advertise loadSession: true while keeping mcpCapabilities: { http: true }.
assert.match(
  libIndex,
  /agentCapabilities:\s*\{\s*loadSession:\s*true,\s*mcpCapabilities:\s*\{\s*http:\s*true\s*\},/,
  'agentCapabilities missing loadSession: true before mcpCapabilities'
);

// 3. loadSession() must exist, delegate to resumeSession(), replay surface events, and return res.
assert.ok(libIndex.includes('async loadSession(params, signal) {'), 'loadSession method missing');
assert.ok(libIndex.includes('const res = await this.resumeSession(params, signal);'), 'loadSession must delegate to resumeSession');
assert.ok(libIndex.includes('sessionUpdate: "user_message_chunk"'), 'loadSession missing user_message_chunk replay');
assert.ok(libIndex.includes('await assistantUpdates(ctx, session, ev)'), 'loadSession missing assistantUpdates replay');
assert.ok(libIndex.includes('toolCallUpdate(ev)'), 'loadSession missing toolCallUpdate replay');
assert.ok(libIndex.includes('await toolResultUpdate(ctx, ev)'), 'loadSession missing toolResultUpdate replay');
assert.ok(libIndex.includes('activeToolCallIds'), 'loadSession missing activeToolCallIds filtering for tool/call');

// 4. ACP router must register methods.agent.session.load right alongside session.resume.
assert.ok(
  libIndex.includes('.onRequest(methods.agent.session.resume, ({ params, signal }) => implementation.resumeSession(params, signal)).onRequest(methods.agent.session.load, ({ params, signal }) => implementation.loadSession(params, signal))'),
  'ACP router missing methods.agent.session.load registration'
);

console.log('PASS: dsh-acp session/load capability, replay, and router contract verified');
