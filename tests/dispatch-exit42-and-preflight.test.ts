/**
 * Avoidable exit-42 storms + serial job-done preflight, end to end over real processes (< 5s each):
 *   - `scripts/dispatch-worker.mjs` CLI against a PATH-free mock `claude` (KOVO_DISPATCH_CLAUDE_BIN): a deferred
 *     `<synthetic>` frame followed by a recovered result is clean (no kill, no 42); a real `safety_stops > 0`
 *     still kills immediately and exits 42 with a `stopKind` ledger row.
 *   - defensive-QA banner modes + `buildSafetyStopEntry` `stopKind`.
 *   - `spawnAllSync` launches the gate and the Opus review TOGETHER (a rendezvous both children must reach, so
 *     overlap is proven by ordering, never by wall-clock under load).
 *   - the seam worker rules carry the R6 real-process harness rule; an oversized brief logs SEAM_PREAMBLE_OMITTED.
 */
import { describe, test, type TestContext } from 'node:test'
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
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as contract from '../scripts/lib/seam-rules-contract.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const WORKER = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const brief = await load('scripts/check-worker-brief.mjs')
const pr = await load('scripts/lib/kovo-dispatch-preflight-review.mjs')
const vel = await load('scripts/lib/kovo-dispatch-velocity.mjs')

const MODEL = 'claude-opus-5-5'
const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function tmp(t: TestContext, prefix: string) {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/**
 * The host env minus every ambient KOVO_* / CLAUDE_CODE_* knob: a dispatcher or merge-gate host's own settings (a
 * compute-pool registry that parks `local`, pool-off, state dirs) never leak into a child under test.
 */
function hermeticEnv(): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('KOVO_') && !k.startsWith('CLAUDE_CODE_')) env[k] = v
  return env
}

function git(cwd: string, ...args: string[]) {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

type Frame = Record<string, unknown>
const init = { type: 'system', subtype: 'init', model: MODEL, session_id: 's' }
const synthetic = { type: 'assistant', message: { model: '<synthetic>', content: [] } }
const assistant = {
  type: 'assistant',
  message: { model: MODEL, content: [{ type: 'text', text: 'ok' }] },
}
const result = (extra: Frame = {}) => ({
  type: 'result',
  subtype: 'success',
  is_error: false,
  result: 'done',
  usage: { input_tokens: 1, output_tokens: 1 },
  modelUsage: { [MODEL]: {} },
  ...extra,
})

/**
 * Real worker CLI run against a mock `claude` whose attempt N emits `attempts[N]` (`frames`, then optional
 * `holdMs` before exiting `exit`). Returns the exit code, attempts made, wall-clock, handoff + ledger rows.
 */
function dispatch(
  t: TestContext,
  attempts: Array<{ frames: Frame[]; holdMs?: number; exit?: number }>,
) {
  const root = tmp(t, 'dispatch-exit42-')
  const wt = join(root, 'wt')
  mkdirSync(wt)
  git(wt, 'init', '-q', '-b', 'agents/exit42')
  writeFileSync(join(wt, 'README.md'), 'x\n')
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'base')
  const counter = join(root, 'attempts')
  const claude = join(root, 'mock-claude.mjs')
  writeFileSync(
    claude,
    `#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
const counter = ${JSON.stringify(counter)}
const n = existsSync(counter) ? Number(readFileSync(counter, 'utf8')) : 0
writeFileSync(counter, String(n + 1))
const attempts = ${JSON.stringify(attempts)}
const a = attempts[Math.min(n, attempts.length - 1)]
process.stdin.resume()
process.stdin.on('end', () => {
  for (const f of a.frames) process.stdout.write(JSON.stringify(f) + '\\n')
  setTimeout(() => process.exit(a.exit ?? 0), a.holdMs ?? 0)
})
`,
  )
  chmodSync(claude, 0o755)
  const state = join(root, 'state')
  const env = hermeticEnv()
  Object.assign(env, GIT_ENV, {
    KOVO_DISPATCH_CLAUDE_BIN: claude,
    KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
    KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0',
    KOVO_DISPATCH_AUTO_FALLBACK: 'none',
    KOVO_WORKER_MEM_CAP: '0',
    // No registry hooks: their sync-priorities refresh (a blocking <=5s spawnSync at exit + a detached one at
    // start) `git status`-es every worktree of this code checkout. Its NODE_TEST_CONTEXT guard never fires under
    // the fast-test runner's --test-isolation=none, so on a busy gate host 6 dispatches cost 30-55s.
    KOVO_WORKER_REGISTRY: '0',
    KOVO_STATE_DIR: state,
  })
  const started = Date.now()
  const r = spawnSync(process.execPath, [WORKER, '--worktree', wt, '--prompt', 'Task.'], {
    env,
    encoding: 'utf8',
    timeout: 20_000,
  })
  const elapsedMs = Date.now() - started
  const handoffPath = join(wt, '.kovo-handoff.json')
  const ledgerPath = join(state, brief.SAFETY_STOP_LEDGER_FILENAME)
  return {
    status: r.status,
    stderr: r.stderr,
    elapsedMs,
    attempts: Number(readFileSync(counter, 'utf8')),
    handoff: existsSync(handoffPath) ? JSON.parse(readFileSync(handoffPath, 'utf8')) : null,
    ledger: existsSync(ledgerPath)
      ? readFileSync(ledgerPath, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l))
      : [],
  }
}

describe('dispatch-worker: <synthetic> frames are deferred, real stops still fail closed', () => {
  test('<synthetic> then a recovered clean result: no kill, exit 0, one attempt, no handoff', t => {
    const r = dispatch(t, [{ frames: [init, synthetic, assistant, result()] }])
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.attempts, 1)
    assert.equal(r.handoff, null)
    assert.doesNotMatch(r.stderr, /killing claude/)
  })

  test('real safety_stops > 0 kills immediately and exits 42 with a stopKind ledger row', t => {
    const stop = { ...assistant, safety_stops: 1 }
    // The mock holds 60s, past dispatch()'s 20s spawnSync timeout: an unkilled claude ends in status null, not 42.
    const r = dispatch(t, [{ frames: [init, stop], holdMs: 60_000 }])
    assert.equal(r.status, 42, r.stderr)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'safety-stop-kill',
      ms: r.elapsedMs,
      budgetMs: 10_000,
    })
    assert.equal(r.attempts, 1, 'safety stops never retry')
    assert.match(r.stderr, /violation: safety_stops:1 — killing claude/)
    assert.equal(r.handoff?.stopKind, 'safety_stop')
    assert.equal(r.ledger.length, 1)
    assert.equal(r.ledger[0].stopKind, 'safety_stop')
  })
})

describe('defensive-QA banner modes + safety-stop ledger stopKind', () => {
  test('ops and review get the banner; the ledger entry records stopKind', () => {
    for (const mode of ['implement', 'research', 'ops', 'review']) {
      assert.ok(brief.DEFENSIVE_QA_BANNER_MODES.includes(mode), mode)
      assert.ok(
        brief.withDefensiveQaBanner('T.', { mode }).prompt.startsWith(brief.DEFENSIVE_QA_BANNER),
      )
    }
    const entry = brief.buildSafetyStopEntry({
      stream: 's',
      mode: 'ops',
      reason: 'r',
      stopKind: 'safety_stop',
      now: 0,
    })
    assert.equal(entry.stopKind, 'safety_stop')
    assert.equal(brief.buildSafetyStopEntry({ now: 0 }).stopKind, null)
  })
})

/**
 * Bash for one side of a two-child rendezvous in `dir`: stamp `<tag>-start`, announce `<tag>.up`, wait for
 * `<other>.up`, stamp `<tag>-end`. Children launched together always overlap whatever the host load (no fixed-sleep
 * window to outrun); a serial runner (or a gate that never launched) leaves the first child waiting out the bound
 * alone, so its interval closes before the second one opens and `overlapped` reads false. The bound is wall-clock
 * (bash SECONDS), not a poll count: on a loaded host each forked `sleep` costs far more than its nominal 20ms, and a
 * 500-poll loop ran past the 55s per-file test timeout.
 */
const RENDEZVOUS_WAIT_SEC = 10
function rendezvous(dir: string, tag: string, other: string) {
  const marks = join(dir, 'marks')
  return [
    `echo ${tag}-start $(date +%s%N) >> ${marks}`,
    `: > ${join(dir, `${tag}.up`)}`,
    `end=$((SECONDS + ${RENDEZVOUS_WAIT_SEC}))`,
    `while [ $SECONDS -lt $end ]; do [ -e ${join(dir, `${other}.up`)} ] && break; sleep 0.02; done`,
    `echo ${tag}-end $(date +%s%N) >> ${marks}`,
  ].join('; ')
}

function overlapped(dir: string, a: string, b: string) {
  const at: Record<string, bigint> = Object.fromEntries(
    readFileSync(join(dir, 'marks'), 'utf8')
      .trim()
      .split('\n')
      .map(l => l.split(' '))
      .map(([k, v]) => [k, BigInt(v)]),
  )
  return at[`${a}-start`] < at[`${b}-end`] && at[`${b}-start`] < at[`${a}-end`]
}

describe('job-done preflight: gate + Opus review run concurrently', () => {
  test('spawnAllSync runs the children together and keeps per-child results in order', t => {
    const dir = tmp(t, 'spawn-all-')
    const [a, b] = pr.spawnAllSync([
      { cmd: 'bash', args: ['-c', `${rendezvous(dir, 'gate', 'review')}; echo gate; exit 3`] },
      { cmd: 'bash', args: ['-c', `${rendezvous(dir, 'review', 'gate')}; echo review >&2`] },
    ])
    assert.ok(overlapped(dir, 'gate', 'review'), 'parallel, not serial')
    assert.deepEqual([a.status, a.stdout.trim()], [3, 'gate'])
    assert.deepEqual([b.status, b.stderr.trim()], [0, 'review'])
    const [missing] = pr.spawnAllSync([{ cmd: join(tmpdir(), 'no-such-binary-xyz'), args: [] }])
    assert.notEqual(missing.status, 0)
    assert.match(missing.stderr, /\[spawn-all\] ENOENT/)
  })
})

describe('seam-rule visibility gaps', () => {
  test('worker rules carry the R6 real-process (< 5s) harness test rule up front', () => {
    const r6 = contract.renderSeamWorkerRules(['R6']).join(' ')
    assert.match(r6, /real-process test/)
    assert.match(r6, /< 5s/)
    assert.ok(
      vel.SEAM_CONTRACT_PREAMBLE.includes(contract.renderSeamWorkerRules(['R6']).join('\n')),
    )
  })

  test('an oversized brief logs a structured SEAM_PREAMBLE_OMITTED line (sizes only, never the brief)', () => {
    const warned: string[] = []
    const prompt = `# Task\n${'y'.repeat(200)}\n`
    const out = vel.withSeamContractPreamble(prompt, {
      mode: 'implement',
      maxBytes: 300,
      warn: (l: string) => warned.push(l),
    })
    assert.deepEqual([out.applied, out.reason, out.prompt], [false, 'max-prompt-bytes', prompt])
    assert.equal(warned.length, 1)
    assert.match(
      warned[0],
      /^\[kovo-dispatch\] SEAM_PREAMBLE_OMITTED reason=max-prompt-bytes brief_bytes=\d+ /,
    )
    assert.match(warned[0], /max_bytes=300$/)
    assert.ok(!warned[0].includes('yyyy'))
  })
})
