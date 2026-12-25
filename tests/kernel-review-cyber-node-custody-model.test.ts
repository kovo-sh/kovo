/**
 * QA bug hunt 023a1b9f8 (P1): a pooled R3-05 Opus Cyber reviewer session runs on the NODE's cyber custody file, while
 * the host-side `proxy-model-mismatch` refusal (kernel-review-launcher.mts `proxyModelRefusal`) reads only the
 * coordinator's. The reviewer model now rides the session command (`--expected-model`), and the node's real
 * dispatch-worker refuses `proxy-model-mismatch` when its custody file pins another model: a typed Cyber outage the
 * route ladder records (the review waits), never a verdict and never a review on another model under
 * `Reviewed-by: claude-opus-5-6`. Clean twin: a node whose custody pin matches still runs the reviewer session.
 *
 * Real chain: runPooledRedblue -> the real kernel-review-loop -> fake pool scheduler (remote-exec runs the shipped node
 * driver) -> the real scripts/dispatch-worker.mjs -> a `claude` PATH-shim boundary (KOVO_DISPATCH_CLAUDE_BIN).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import { runPooledRedblue } from '../scripts/lib/kernel-post-review-pool-session.mts'
import {
  classifyReviewerSessionEnd,
  nextKernelReviewRoute,
  recordReviewerSessionEnd,
} from '../scripts/lib/kernel-review-route.mts'
import { schedulerPool } from '../scripts/lib/post-land-pool-verifier.mts'

const ROOT = resolve(import.meta.dirname, '..')
const DISPATCH_WORKER = join(ROOT, 'scripts', 'dispatch-worker.mjs')
const FAKE_POOL = join(ROOT, 'tests', 'helpers', 'fake-pool-scheduler.mts')
const T0 = Date.parse('2026-12-19T18:00:00.000Z')

/** The `claude` boundary: logs its argv, writes a verdict, prints a clean stream-json session on the pinned model. */
const CLAUDE_SHIM = `#!/usr/bin/env node
const fs = require('node:fs')
const a = process.argv.slice(2)
fs.appendFileSync(process.env.STUB_LOG, JSON.stringify({ args: a }) + '\\n')
const model = a[a.indexOf('--model') + 1]
if (process.env.KOVO_REDBLUE_VERDICT_FILE)
  fs.writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'APPROVED', findings: [] }))
const out = (v) => process.stdout.write(JSON.stringify(v) + '\\n')
out({ type: 'system', subtype: 'init', model, session_id: 's1' })
out({ type: 'assistant', message: { model, content: [{ type: 'text', text: 'VERDICT: APPROVED' }] } })
out({ type: 'result', subtype: 'success', is_error: false, result: 'VERDICT: APPROVED' })
`

const custody = (path: string, model: string) =>
  writeFileSync(
    path,
    `ANTHROPIC_BASE_URL=http://127.0.0.1:9\nANTHROPIC_API_KEY=test-only\nKOVO_CYBER_OPUS56_MODEL=${model}\n`,
    { mode: 0o600 },
  )

/** Process env the fake node inherits (runChild spawns with process.env), restored after the test. */
function nodeEnv(t: TestContext, vars: Record<string, string>) {
  const prior = Object.fromEntries(Object.keys(vars).map(k => [k, process.env[k]]))
  Object.assign(process.env, vars)
  t.after(() => {
    for (const [k, v] of Object.entries(prior)) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  })
}

async function cyberReview(t: TestContext, nodeModel: string) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-kr-cyber-node-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const wt = join(dir, 'wt')
  const gitEnv = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't' },
    ...{
      GIT_COMMITTER_EMAIL: 't@example.invalid',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
    },
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: wt, encoding: 'utf8', env: gitEnv })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  mkdirSync(join(wt, 'tests'), { recursive: true })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(wt, 'tests/kernel-property-fn-fp-fuzzer.test.ts'), '')
  writeFileSync(join(wt, 'kernel.txt'), 'v0\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(wt, 'kernel.txt'), 'v1\n')
  git('commit', '-q', '-am', 'kernel change')
  const head = git('rev-parse', 'HEAD')
  const shim = join(dir, 'bin', 'claude')
  mkdirSync(join(dir, 'bin'))
  writeFileSync(shim, CLAUDE_SHIM)
  chmodSync(shim, 0o755)
  const stubLog = join(dir, 'claude-calls.jsonl')
  // The coordinator's custody file pins the reviewer model: the host-side check passes either way.
  const hostCustody = join(dir, 'host-cyber.env')
  custody(hostCustody, 'claude-opus-5-6')
  const nodeCustody = join(dir, 'node-cyber.env')
  custody(nodeCustody, nodeModel)
  const env = {
    ...gitEnv,
    HOME: dir,
    KOVO_CYBER_ENV_FILE: hostCustody,
    KOVO_REDBLUE_DISPATCH_BIN: DISPATCH_WORKER,
    KOVO_FAKE_POOL_LOG: join(dir, 'pool.jsonl'),
  }
  nodeEnv(t, {
    HOME: dir,
    KOVO_CYBER_ENV_FILE: nodeCustody,
    KOVO_DISPATCH_CLAUDE_BIN: shim,
    KOVO_FAKE_POOL_LOG: env.KOVO_FAKE_POOL_LOG,
    STUB_LOG: stubLog,
  })
  const argv = [
    ...['--worktree', wt, '--base', base, '--bypass-id', 'k-cyber-node', '--max-rounds', '1'],
    ...['--max-fuzz-fixes', '0', '--fuzz-attested', head, '--log-dir', join(dir, 'logs')],
    ...['--reviewer-route', 'cyber'],
  ]
  const lines: string[] = []
  const pool = { ...schedulerPool(wt, FAKE_POOL), env }
  const res = await runPooledRedblue({ argv, env, pool, say: l => void lines.push(l) })
  const calls = existsSync(stubLog)
    ? readFileSync(stubLog, 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as { args: string[] })
    : []
  return { res, lines, calls, dir }
}

test('a pool node whose cyber custody pins another model refuses the review (proxy-model-mismatch outage)', async t => {
  const { res, lines, calls } = await cyberReview(t, 'claude-sonnet-5-5')
  assert.equal(res.transportFault, null, lines.join('\n'))
  assert.equal(res.opusOutage, 'proxy-model-mismatch', lines.join('\n'))
  assert.equal(calls.length, 0, 'no claude session ran on the mismatched model')
  assert.ok(
    lines.some(l => /R305_OPUS_REVIEWER_OUTAGE .*proxy-model-mismatch reviewer=cyber/.test(l)),
  )
  const e = classifyReviewerSessionEnd({ ...res, startedAt: T0 })
  assert.deepEqual(e, { kind: 'quota_outage', detail: 'proxy-model-mismatch' })
  // The route ladder records a Cyber outage: after an Opus safety stop the review waits (never a verdict).
  const state = mkdtempSync(join(tmpdir(), 'kovo-kr-cyber-node-state-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const stop = { kind: 'safety_stop', detail: 'reviewer=opus exit=42' } as const
  recordReviewerSessionEnd({
    stateDir: state,
    reviewId: 'k1',
    route: { kind: 'opus' },
    end: stop,
    now: T0,
  })
  recordReviewerSessionEnd({
    stateDir: state,
    reviewId: 'k1',
    route: { kind: 'cyber' },
    end: e,
    now: T0 + 1,
  })
  assert.equal(
    nextKernelReviewRoute({ stateDir: state, reviewId: 'k1', now: T0 + 2 }).route.kind,
    'wait',
  )
})

test('clean twin: a pool node whose cyber custody pins the reviewer model runs the review session', async t => {
  const { res, lines, calls } = await cyberReview(t, 'claude-opus-5-6')
  assert.equal(res.transportFault, null, lines.join('\n'))
  assert.equal(res.opusOutage, null, lines.join('\n'))
  assert.ok(calls.length >= 1, lines.join('\n'))
  for (const { args } of calls) assert.equal(args[args.indexOf('--model') + 1], 'claude-opus-5-6')
  assert.ok(
    lines.some(l => /R305_POOL_REVIEW_SESSION role=reviewer reviewer=cyber .*code=0/.test(l)),
  )
})
