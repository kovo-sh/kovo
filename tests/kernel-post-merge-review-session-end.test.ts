/**
 * How a reviewer session ends, end to end through the real `scripts/lib/kernel-post-merge-review.mts` child
 * (pmr-3ac566270295): the dispatcher's argv (`reviewChildArgv`), a green pool fuzz and the real one-round
 * `kernel-review-loop.mjs` on the fake pool scheduler, with only the dispatch-worker session stood in.
 *   - an Opus session that exits 42 (after printing and writing APPROVED) is a safety stop: the attempt ledgers ONE
 *     `review_error { errorClass: transport_failed, tier: opus }` row, no verdict, and the route doc escalates the
 *     review to Opus Cyber;
 *   - the Cyber re-run that reaches a verdict settles the review (`review_done`) and drops the review's safety stops.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { reviewChildArgv } from '../scripts/lib/kernel-post-merge-review.mts'
import {
  KERNEL_REVIEW_ROUTE_FILE,
  recordReviewerSessionEnd,
} from '../scripts/lib/kernel-review-route.mts'
import { appendLedger, ledgerPath, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const SCRIPT = join(ROOT, 'scripts/lib/kernel-post-merge-review.mts')
const FAKE_POOL = join(ROOT, 'tests/helpers/fake-pool-scheduler.mts')
const ID = 'k-session-end'
const RID = `kernel-${ID}`

/** The reviewer prints and writes APPROVED, then dispatch-worker's safety stop / handoff exit 42. */
const STOP = `import { writeFileSync } from 'node:fs'
process.stdout.write('VERDICT: APPROVED\\n')
writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'APPROVED', findings: [] }))
process.stdout.write('[dispatch-worker] DONE status=handoff-postcommit exit=42\\n')
process.exitCode = 42
`
/** A clean session whose verdict is a P1-only rejection (settles ADVISORY: no approval gates, no fix-forward). */
const P1_VERDICT = `import { writeFileSync } from 'node:fs'
const finding = { file: 'kernel.txt', line: 1, summary: 'hardening note', classification: 'hardening_advisory', severity: 'P1' }
writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'REJECTED', findings: [finding] }))
process.stdout.write('VERDICT: REJECTED\\n')
`

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kpmr-end-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const gate = join(dir, 'gate')
  const standIn = join(dir, 'stand-in.mjs')
  mkdirSync(join(repo, 'tests'), { recursive: true })
  mkdirSync(gate, { recursive: true })
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't' },
    ...{ GIT_COMMITTER_EMAIL: 't@example.invalid', GIT_CONFIG_GLOBAL: '/dev/null' },
    GIT_CONFIG_NOSYSTEM: '1',
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: gate,
    KOVO_CYBER_ENV_FILE: join(dir, 'absent-cyber.env'),
    KOVO_R305_POOL_SCHEDULER_BIN: FAKE_POOL,
    KOVO_REDBLUE_DISPATCH_BIN: standIn,
    KOVO_FAKE_POOL_LOG: join(dir, 'pool.jsonl'),
    // A settled verdict would start the detached opus56 shadow review (its own suite covers it).
    KOVO_OPUS56_SHADOW: '0',
  }
  // The node-side `node --test` fuzz must run as a top-level runner, not a child of this test's runner.
  delete env.NODE_TEST_CONTEXT
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'tests/kernel-property-fn-fp-fuzzer.test.ts'), '')
  writeFileSync(join(repo, 'kernel.txt'), 'v0\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'kernel.txt'), 'v1\n')
  git('commit', '-q', '-am', 'kernel change')
  const head = git('rev-parse', 'HEAD')
  /** One dispatched attempt: the launcher's `review_started` row, then the real child on that route. */
  const attempt = (kind: 'opus' | 'cyber', session: string) => {
    writeFileSync(standIn, session)
    const route = { kind } as const
    const range = { reviewId: RID, base, head, landed: [head] }
    const ts = new Date().toISOString()
    appendLedger(ledgerPath(gate), [
      { kind: 'review_started', ...range, ts, backstopSec: 60, reviewer: route },
    ])
    const child = { id: ID, pendingSha: head, base, head, repoDir: repo, stateDir: gate, route }
    return spawnSync(process.execPath, [SCRIPT, ...reviewChildArgv(child)], {
      cwd: repo,
      encoding: 'utf8',
      env,
    })
  }
  const rows = (kind: 'review_error' | 'review_done') =>
    (readLedger(ledgerPath(gate)).records as readonly Record<string, unknown>[]).filter(
      r => r.kind === kind && r.reviewId === RID,
    )
  const routeDoc = () =>
    JSON.parse(readFileSync(join(gate, KERNEL_REVIEW_ROUTE_FILE), 'utf8')) as {
      safetyStops: Record<string, unknown>
    }
  return { gate, attempt, rows, routeDoc }
}

test('an Opus safety stop is one transport_failed review_error with its tier, never a verdict', t => {
  const f = fixture(t)
  const stopped = f.attempt('opus', STOP)
  assert.equal(stopped.status, 1, stopped.stderr)
  assert.doesNotMatch(stopped.stderr, /KERNEL_POST_REVIEW_INFRA/, stopped.stderr)
  assert.match(
    stopped.stderr,
    new RegExp(
      `R305_POST_MERGE_REVIEWER_SAFETY_STOP id=${ID} tier=opus safety_stop escalate=cyber`,
    ),
  )
  const errors = f.rows('review_error')
  assert.equal(errors.length, 1, JSON.stringify(errors))
  assert.equal(errors[0]!.errorClass, 'transport_failed')
  assert.equal(errors[0]!.tier, 'opus')
  assert.match(String(errors[0]!.reason), /^reviewer safety stop: /)
  assert.equal(f.rows('review_done').length, 0, 'a safety-stopped session is never a verdict')
  assert.deepEqual(Object.keys(f.routeDoc().safetyStops), [ID])
})

test('the Cyber re-run that reaches a verdict settles the review and drops its safety stops', t => {
  const f = fixture(t)
  // The prior Opus attempt's safety stop, as the child records it (escalates this review to Cyber).
  const stop = { kind: 'safety_stop', detail: 'reviewer=opus exit=42' } as const
  const at = Date.now() - 60_000
  const note = recordReviewerSessionEnd({
    stateDir: f.gate,
    reviewId: ID,
    route: { kind: 'opus' },
    end: stop,
    now: at,
  })
  assert.equal(note, 'tier=opus safety_stop escalate=cyber')
  assert.deepEqual(Object.keys(f.routeDoc().safetyStops), [ID])
  const settled = f.attempt('cyber', P1_VERDICT)
  assert.equal(settled.status, 0, settled.stderr)
  assert.match(settled.stderr, new RegExp(`R305_POST_MERGE_ADVISORY id=${ID} p1=1`), settled.stderr)
  const done = f.rows('review_done')
  assert.equal(done.length, 1, JSON.stringify(done))
  assert.equal(done[0]!.verdict, 'R305_ADVISORY')
  assert.equal(f.rows('review_error').length, 0, 'a verdict attempt writes no error row')
  assert.deepEqual(f.routeDoc().safetyStops, {}, 'the verdict drops the review safety stops')
})
