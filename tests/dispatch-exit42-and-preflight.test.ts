/**
 * Avoidable exit-42 storms + serial job-done preflight, end to end over real processes (< 5s each):
 *   - `scripts/dispatch-worker.mjs` CLI against a PATH-free mock `claude` (KOVO_DISPATCH_CLAUDE_BIN): a deferred
 *     `<synthetic>` frame followed by a recovered result is clean (no kill, no 42); `<synthetic>` + `is_error`
 *     takes the in-worker transient retry; a real `safety_stops > 0` still kills immediately and exits 42 with a
 *     `stopKind` ledger row.
 *   - defensive-QA banner modes + `buildSafetyStopEntry` `stopKind`.
 *   - `spawnAllSync` / the default preflight chain launch the gate and the Opus review TOGETHER (max, not sum).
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
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('KOVO_') && !k.startsWith('CLAUDE_CODE_')) env[k] = v
  Object.assign(env, GIT_ENV, {
    KOVO_DISPATCH_CLAUDE_BIN: claude,
    KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
    KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0',
    KOVO_DISPATCH_AUTO_FALLBACK: 'none',
    KOVO_WORKER_MEM_CAP: '0',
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

  test('<synthetic> then is_error: the in-worker transient retry runs, then a clean session exits 0', t => {
    const r = dispatch(t, [
      {
        frames: [init, synthetic, result({ is_error: true, subtype: 'error_during_execution' })],
        exit: 1,
      },
      { frames: [init, assistant, result()] },
    ])
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.attempts, 2)
    assert.match(r.stderr, /transient error \(is_error:error_during_execution\); retrying once/)
    assert.equal(r.handoff, null)
  })

  test('<synthetic> then a bare clean-looking result (no real turn) is unrecovered: retried, never exit 0', t => {
    const bare = { frames: [init, synthetic, result()] }
    const once = dispatch(t, [bare, { frames: [init, assistant, result()] }])
    assert.equal(once.status, 0, once.stderr)
    assert.equal(once.attempts, 2, 'the bare synthetic session took the in-worker retry')
    const twice = dispatch(t, [bare])
    assert.equal(twice.status, 42, twice.stderr)
    assert.equal(twice.attempts, 2)
    assert.equal(twice.handoff?.stopKind, 'transient_synthetic')
  })

  test('two unrecovered <synthetic> blips: one retry, then exit 42 transient_synthetic (not model_downgrade)', t => {
    const r = dispatch(t, [{ frames: [init, synthetic], exit: 1 }])
    assert.equal(r.status, 42, r.stderr)
    assert.equal(r.attempts, 2)
    assert.equal(r.handoff?.stopKind, 'transient_synthetic')
    assert.equal(r.ledger.at(-1)?.stopKind, 'transient_synthetic')
  })

  test('real safety_stops > 0 kills immediately and exits 42 with a stopKind ledger row', t => {
    const stop = { ...assistant, safety_stops: 1 }
    const r = dispatch(t, [{ frames: [init, stop], holdMs: 15_000 }])
    assert.equal(r.status, 42, r.stderr)
    assert.ok(r.elapsedMs < 10_000, `killed before the 15s hold (${r.elapsedMs}ms)`)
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

describe('job-done preflight: gate + Opus review run concurrently', () => {
  const SLEEP_SEC = 0.6
  test('spawnAllSync finishes in ~max(t1, t2), not t1 + t2, and keeps per-child results in order', () => {
    const started = Date.now()
    const [a, b] = pr.spawnAllSync([
      { cmd: 'bash', args: ['-c', `sleep ${SLEEP_SEC}; echo gate; exit 3`] },
      { cmd: 'bash', args: ['-c', `sleep ${SLEEP_SEC}; echo review >&2`] },
    ])
    const elapsed = Date.now() - started
    assert.ok(elapsed >= SLEEP_SEC * 1000, `${elapsed}ms`)
    assert.ok(elapsed < 2 * SLEEP_SEC * 1000 - 100, `parallel, not serial (${elapsed}ms)`)
    assert.deepEqual([a.status, a.stdout.trim()], [3, 'gate'])
    assert.deepEqual([b.status, b.stderr.trim()], [0, 'review'])
    const [missing] = pr.spawnAllSync([{ cmd: join(tmpdir(), 'no-such-binary-xyz'), args: [] }])
    assert.notEqual(missing.status, 0)
    assert.match(missing.stderr, /\[spawn-all\] ENOENT/)
  })

  test('the default chain overlaps the real gate command and the real opus-diff-review CLI', t => {
    const root = tmp(t, 'preflight-par-')
    const repo = join(root, 'repo')
    mkdirSync(repo)
    git(repo, 'init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'base')
    const wt = join(root, 'wt')
    git(repo, 'worktree', 'add', '-q', '-b', 'agents/par', wt, 'main')
    mkdirSync(join(wt, 'scripts'))
    writeFileSync(join(wt, 'scripts', 'feature.mjs'), 'export const x = 1\n')
    git(wt, 'add', '-A')
    git(wt, 'commit', '-q', '-m', 'feature')
    const marks = join(root, 'marks')
    const stamp = (tag: string) =>
      `echo ${tag}-start $(date +%s%N) >> ${marks}; sleep ${SLEEP_SEC}; echo ${tag}-end $(date +%s%N) >> ${marks}`
    const reviewer = join(root, 'reviewer.sh')
    writeFileSync(
      reviewer,
      `#!/usr/bin/env bash\ncat >/dev/null\n${stamp('review')}\necho '{"verdict":"PASS","findings":[]}'\n`,
    )
    chmodSync(reviewer, 0o755)
    const lines: string[] = []
    const env = {
      ...process.env,
      ...GIT_ENV,
      KOVO_STATE_DIR: join(root, 'state'),
      KOVO_PREFLIGHT_GATE_CMD: stamp('gate'),
      KOVO_OPUS_REVIEW_CMD: reviewer,
      KOVO_REVIEW_QUEUE_FILE: join(root, 'review-queue.json'),
    }
    const job = { stream: 'par', mode: 'implement', branch: 'agents/par', localWorktree: wt }
    const out = pr.runPreflightReviewChain(job, {
      repoRoot: repo,
      env,
      say: (l: string) => lines.push(l),
    })
    assert.equal(out.ok, true, lines.join('\n'))
    assert.equal(out.noted, true, 'the reviewer PASS reached classifyRound + finishClean')
    assert.ok(
      lines.some(l => l.includes('gate=PASS review=PASS findings=0')),
      lines.join('\n'),
    )
    const at = Object.fromEntries(
      readFileSync(marks, 'utf8')
        .trim()
        .split('\n')
        .map(l => l.split(' '))
        .map(([k, v]) => [k, BigInt(v)]),
    )
    assert.ok(
      at['gate-start'] < at['review-end'] && at['review-start'] < at['gate-end'],
      'intervals overlap',
    )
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
