#!/usr/bin/env node
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const pkgDir = process.argv[2];
assert.ok(pkgDir, 'Usage: node 0001_summarizer_model_fallback_contract.mjs <pkg_dir>');

const configPath = path.join(pkgDir, 'lib/config.js');
const summarizePath = path.join(pkgDir, 'lib/summarize.js');

// 1. Patched ESM files must remain syntactically valid.
execFileSync(process.execPath, ['--check', configPath], { stdio: 'pipe' });
execFileSync(process.execPath, ['--check', summarizePath], { stdio: 'pipe' });

const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-enough-contract-'));
const prevHome = process.env.DSH_ENOUGH_HOME;
process.env.DSH_ENOUGH_HOME = tmpHome;

function makeAgent({ routedProvider = 'routed-p', routedModel = 'routed-m', optProvider = 'opt-p', optModel = 'opt-m' } = {}) {
  return {
    session: {
      id: 'sess-contract-1',
      requestHeader: () => ({
        config: {
          provider: routedProvider,
          model: routedModel,
        },
      }),
    },
    options: {
      provider: optProvider,
      model: optModel,
    },
  };
}

function makeInput() {
  return {
    messages: [
      { role: 'user', content: [{ type: 'text', text: 'Summarize this conversation.' }] },
    ],
  };
}

function makeCtx(handler) {
  const calls = [];
  return {
    calls,
    ctx: {
      llm: {
        stream(req) {
          calls.push({ provider: req.provider, model: req.model });
          return handler(req, calls.length);
        },
      },
    },
  };
}

async function* chunks(list) {
  for (const item of list) yield item;
}

try {
  const { DEFAULTS, loadConfig, saveConfig } = await import(pathToFileURL(configPath).href);
  const { summarizeEnough } = await import(pathToFileURL(summarizePath).href);

  // 2. Config defaults, whitespace-only/null treated as unset, trim + save/load merge semantics.
  assert.equal(DEFAULTS.summaryProvider, '');
  assert.equal(DEFAULTS.summaryModel, '');
  assert.equal(DEFAULTS.fallbackSummaryProvider, '');
  assert.equal(DEFAULTS.fallbackSummaryModel, '');

  const sanitizedFallback = loadConfig({
    summaryProvider: '   ',
    summaryModel: null,
    fallbackSummaryProvider: '\t\n',
    fallbackSummaryModel: '',
  });
  assert.equal(sanitizedFallback.summaryProvider, '');
  assert.equal(sanitizedFallback.summaryModel, '');
  assert.equal(sanitizedFallback.fallbackSummaryProvider, '');
  assert.equal(sanitizedFallback.fallbackSummaryModel, '');

  saveConfig({
    summaryProvider: '  opendesign-go  ',
    summaryModel: '  deepseek-v4.1-flash-eco-1214  ',
    fallbackSummaryProvider: '  opencode-go-responses  ',
    fallbackSummaryModel: '  iceman-contributor-free  ',
  });
  const loaded = loadConfig();
  assert.equal(loaded.summaryProvider, 'opendesign-go');
  assert.equal(loaded.summaryModel, 'deepseek-v4.1-flash-eco-1214');
  assert.equal(loaded.fallbackSummaryProvider, 'opencode-go-responses');
  assert.equal(loaded.fallbackSummaryModel, 'iceman-contributor-free');

  // Upstream merge semantics: whitespace-only patch keys are ignored by sanitize and do not overwrite saved values.
  saveConfig({ summaryProvider: '   ' });
  assert.equal(loadConfig().summaryProvider, 'opendesign-go');

  // 3. Preferred summaryProvider/summaryModel overrides session model.
  {
    const { ctx, calls } = makeCtx(() => chunks([
      { type: 'text-delta', text: 'Pinned summary' },
      { type: 'finish', reason: { kind: 'stop' } },
    ]));
    const res = await summarizeEnough(
      ctx,
      { ...DEFAULTS, summaryProvider: 'pref-p', summaryModel: 'pref-m' },
      makeInput(),
      makeAgent(),
    );
    assert.deepEqual(calls, [{ provider: 'pref-p', model: 'pref-m' }]);
    assert.equal(res.provider, 'pref-p');
    assert.equal(res.model, 'pref-m');
    assert.equal(res.summary[0].text, 'Pinned summary');
  }

  // 3b. Partial provider/model pairs are ignored to prevent cross-provider mismatches.
  {
    const { ctx, calls } = makeCtx(() => chunks([
      { type: 'text-delta', text: 'Routed after partial pair' },
      { type: 'finish', reason: { kind: 'stop' } },
    ]));
    const res = await summarizeEnough(
      ctx,
      {
        ...DEFAULTS,
        summaryProvider: 'pref-only',
        summaryModel: '',
        fallbackSummaryProvider: '',
        fallbackSummaryModel: 'fb-only',
      },
      makeInput(),
      makeAgent(),
    );
    assert.deepEqual(calls, [{ provider: 'routed-p', model: 'routed-m' }]);
    assert.equal(res.provider, 'routed-p');
    assert.equal(res.model, 'routed-m');
  }

  // 4. Priority order + deduplication: empty text -> stream error -> fallback succeeds.
  {
    const { ctx, calls } = makeCtx((req) => {
      if (req.model === 'pref-m') {
        return chunks([{ type: 'finish', reason: { kind: 'stop' } }]);
      }
      if (req.model === 'routed-m') {
        return (async function* () {
          throw new Error('upstream 502');
        })();
      }
      return chunks([
        { type: 'text-delta', text: 'Fallback summary' },
        { type: 'finish', reason: { kind: 'stop' } },
      ]);
    });
    const res = await summarizeEnough(
      ctx,
      {
        ...DEFAULTS,
        summaryProvider: 'pref-p',
        summaryModel: 'pref-m',
        fallbackSummaryProvider: 'fb-p',
        fallbackSummaryModel: 'fb-m',
      },
      makeInput(),
      makeAgent(),
    );
    assert.deepEqual(calls, [
      { provider: 'pref-p', model: 'pref-m' },
      { provider: 'routed-p', model: 'routed-m' },
      { provider: 'fb-p', model: 'fb-m' },
    ]);
    assert.equal(res.provider, 'fb-p');
    assert.equal(res.model, 'fb-m');
    assert.equal(res.summary[0].text, 'Fallback summary');
  }

  // 5. Finish failure falls back to next candidate (with deduplication when preferred == routed).
  {
    const { ctx, calls } = makeCtx((req) => {
      if (req.model === 'routed-m') {
        return chunks([
          { type: 'text-delta', text: 'partial' },
          { type: 'finish', reason: { kind: 'error', failure: { message: 'stream reset' } } },
        ]);
      }
      return chunks([
        { type: 'text-delta', text: 'Recovered summary' },
        { type: 'finish', reason: { kind: 'stop' } },
      ]);
    });
    const res = await summarizeEnough(
      ctx,
      {
        ...DEFAULTS,
        summaryProvider: 'routed-p',
        summaryModel: 'routed-m',
        fallbackSummaryProvider: 'fb-p',
        fallbackSummaryModel: 'fb-m',
      },
      makeInput(),
      makeAgent(),
    );
    assert.deepEqual(calls, [
      { provider: 'routed-p', model: 'routed-m' },
      { provider: 'fb-p', model: 'fb-m' },
    ]);
    assert.equal(res.provider, 'fb-p');
    assert.equal(res.model, 'fb-m');
  }

  // 6. Stream exception falls back cleanly.
  {
    const { ctx, calls } = makeCtx((req) => {
      if (req.model === 'pref-m') {
        throw new Error('sync stream boom');
      }
      return chunks([
        { type: 'text-delta', text: 'After exception' },
        { type: 'finish', reason: { kind: 'stop' } },
      ]);
    });
    const res = await summarizeEnough(
      ctx,
      {
        ...DEFAULTS,
        summaryProvider: 'pref-p',
        summaryModel: 'pref-m',
        fallbackSummaryProvider: 'fb-p',
        fallbackSummaryModel: 'fb-m',
      },
      makeInput(),
      makeAgent({ routedProvider: '', routedModel: '', optProvider: '', optModel: '' }),
    );
    assert.deepEqual(calls, [
      { provider: 'pref-p', model: 'pref-m' },
      { provider: 'fb-p', model: 'fb-m' },
    ]);
    assert.equal(res.provider, 'fb-p');
  }

  // 7. Pre-aborted signal aborts immediately with 0 stream calls (both custom reason and undefined reason).
  {
    const controller = new AbortController();
    const reason = new Error('user cancelled');
    reason.name = 'AbortError';
    controller.abort(reason);
    const { ctx, calls } = makeCtx(() => chunks([{ type: 'text-delta', text: 'unused' }]));
    await assert.rejects(
      () => summarizeEnough(
        ctx,
        { ...DEFAULTS, summaryProvider: 'pref-p', summaryModel: 'pref-m' },
        makeInput(),
        makeAgent(),
        controller.signal,
      ),
      (err) => err === reason && err.name === 'AbortError',
    );
    assert.equal(calls.length, 0);
  }
  {
    const { ctx, calls } = makeCtx(() => chunks([{ type: 'text-delta', text: 'unused' }]));
    await assert.rejects(
      () => summarizeEnough(
        ctx,
        { ...DEFAULTS, summaryProvider: 'pref-p', summaryModel: 'pref-m' },
        makeInput(),
        makeAgent(),
        { aborted: true, reason: undefined },
      ),
      (err) => err instanceof Error && err.name === 'AbortError' && /aborted/.test(err.message),
    );
    assert.equal(calls.length, 0);
  }

  // 8. Mid-stream abort rejects immediately without trying fallback (1 call).
  {
    const controller = new AbortController();
    const { ctx, calls } = makeCtx(() => (async function* () {
      yield { type: 'text-delta', text: 'partial' };
      controller.abort();
      yield { type: 'text-delta', text: 'more' };
    })());
    await assert.rejects(
      () => summarizeEnough(
        ctx,
        {
          ...DEFAULTS,
          summaryProvider: 'pref-p',
          summaryModel: 'pref-m',
          fallbackSummaryProvider: 'fb-p',
          fallbackSummaryModel: 'fb-m',
        },
        makeInput(),
        makeAgent(),
        controller.signal,
      ),
      (err) => err?.name === 'AbortError',
    );
    assert.equal(calls.length, 1);
  }

  // 9. Unset summary config uses session routed model; empty routed falls back to agent.options.
  {
    const { ctx, calls } = makeCtx(() => chunks([
      { type: 'text-delta', text: 'Routed ok' },
      { type: 'finish', reason: { kind: 'stop' } },
    ]));
    const res = await summarizeEnough(ctx, DEFAULTS, makeInput(), makeAgent());
    assert.deepEqual(calls, [{ provider: 'routed-p', model: 'routed-m' }]);
    assert.equal(res.provider, 'routed-p');
  }
  {
    const { ctx, calls } = makeCtx(() => chunks([
      { type: 'text-delta', text: 'Options ok' },
      { type: 'finish', reason: { kind: 'stop' } },
    ]));
    const res = await summarizeEnough(
      ctx,
      DEFAULTS,
      makeInput(),
      makeAgent({ routedProvider: '  ', routedModel: '', optProvider: 'opt-p', optModel: 'opt-m' }),
    );
    assert.deepEqual(calls, [{ provider: 'opt-p', model: 'opt-m' }]);
    assert.equal(res.provider, 'opt-p');
  }

  // 10. All candidates failing reports every tried pair, last error, and structured error.failures details.
  {
    const { ctx, calls } = makeCtx((req) => {
      if (req.model === 'pref-m') {
        return chunks([{ type: 'finish', reason: { kind: 'stop' } }]);
      }
      return (async function* () {
        throw new Error('rate limit');
      })();
    });
    await assert.rejects(
      () => summarizeEnough(
        ctx,
        {
          ...DEFAULTS,
          summaryProvider: 'pref-p',
          summaryModel: 'pref-m',
          fallbackSummaryProvider: 'fb-p',
          fallbackSummaryModel: 'fb-m',
        },
        makeInput(),
        makeAgent({ routedProvider: '', routedModel: '', optProvider: '', optModel: '' }),
      ),
      (err) => {
        assert.match(err.message, /pref-p\/pref-m, fb-p\/fb-m/);
        assert.match(err.message, /rate limit/);
        assert.deepEqual(err.failures, [
          {
            provider: 'pref-p',
            model: 'pref-m',
            detail: 'dsh-enough: handoff summarizer produced no text',
          },
          {
            provider: 'fb-p',
            model: 'fb-m',
            detail: 'rate limit',
          },
        ]);
        return true;
      },
    );
    assert.equal(calls.length, 2);
  }

  // 11. No candidate keeps original error message.
  {
    const { ctx } = makeCtx(() => chunks([]));
    await assert.rejects(
      () => summarizeEnough(
        ctx,
        DEFAULTS,
        makeInput(),
        makeAgent({ routedProvider: '', routedModel: '', optProvider: '', optModel: '' }),
      ),
      /no provider\/model available for handoff summarization/,
    );
  }

  console.log('PASS: dsh-enough summarizer model pinning, fallback, abort, and config contract verified');
} finally {
  if (prevHome === undefined) delete process.env.DSH_ENOUGH_HOME;
  else process.env.DSH_ENOUGH_HOME = prevHome;
  fs.rmSync(tmpHome, { recursive: true, force: true });
}
