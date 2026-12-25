/**
 * R305-OPUS-ONLY safety-stop ladder of the async post-merge kernel review (scripts/lib/kernel-review-route.mts):
 *   - a standard-route exit 42 moves the SAME review to Opus Cyber, then (Cyber out or stopped) to `wait`; other
 *     reviews stay on Opus;
 *   - a safety-stopped session is never a verdict: the real loop, pool-placed, whose reviewer printed and wrote
 *     `VERDICT: APPROVED` before exit 42 classifies as `safety_stop` and records no verdict;
 *   - the hourly Opus probe that safety-stops re-stamps the outage and never clears it;
 *   - the hand-recorded `opusOutage` stopgap parses as a normal outage.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import { runPooledRedblue } from '../scripts/lib/kernel-post-review-pool-session.mts'
import {
  KERNEL_REVIEW_ROUTE_FILE,
  R305_GEMINI_SPILLOVER_OPUS_RETRY_MS,
  type KernelReviewerRoute,
  type ReviewerSessionEnd,
  classifyReviewerSessionEnd,
  kernelReviewRouteStatusLines,
  nextKernelReviewRoute,
  recordReviewerSessionEnd,
} from '../scripts/lib/kernel-review-route.mts'
import { ledgerPath } from '../scripts/lib/post-merge-review-ledger.mts'
import { schedulerPool } from '../scripts/lib/post-land-pool-verifier.mts'

const ROOT = resolve(import.meta.dirname, '..')
const LOOP = join(ROOT, 'scripts', 'kernel-review-loop.mjs')
const FAKE_POOL = join(ROOT, 'tests', 'helpers', 'fake-pool-scheduler.mts')
const T0 = Date.parse('2026-12-19T18:00:00.000Z')
const stateDir = (t: TestContext) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kr-stop-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const STOP: ReviewerSessionEnd = { kind: 'safety_stop', detail: 'reviewer=opus exit=42' }
const end = (
  dir: string,
  reviewId: string,
  route: KernelReviewerRoute,
  e: ReviewerSessionEnd,
  now: number,
) => recordReviewerSessionEnd({ stateDir: dir, reviewId, route, end: e, now })
const decide = (dir: string, reviewId: string, now: number) =>
  nextKernelReviewRoute({ stateDir: dir, reviewId, now })
const doc = (dir: string) => JSON.parse(readFileSync(join(dir, KERNEL_REVIEW_ROUTE_FILE), 'utf8'))

test('a standard-route exit 42 routes the same review to cyber, then (Cyber out) to wait', t => {
  const dir = stateDir(t)
  const note = end(dir, 'k1', { kind: 'opus' }, STOP, T0)
  assert.equal(note, 'tier=opus safety_stop escalate=cyber')
  assert.deepEqual(decide(dir, 'k1', T0 + 1), { route: { kind: 'cyber' }, probe: false })
  // Only that review left Opus: no outage was opened.
  assert.deepEqual(decide(dir, 'k2', T0 + 2), { route: { kind: 'opus' }, probe: false })
  assert.equal(doc(dir).opusOutage, null)
  // Cyber is out (a typed quota error): that review waits.
  const quota = { kind: 'quota_outage', detail: 'http=429 type=rate_limit_error' } as const
  end(dir, 'k1', { kind: 'cyber' }, quota, T0 + 3)
  const w = decide(dir, 'k1', T0 + 5).route
  assert.deepEqual(w, { kind: 'wait', reason: 'opus_safety_stop_cyber_outage' })
  assert.equal(existsSync(ledgerPath(dir)), false, 'a wait writes no ledger row')
  const lines = kernelReviewRouteStatusLines(dir)
  assert.match(lines[0]!, /kernel_review_route: opus cyber_outage since=.*last=reviewer=wait/)
  assert.match(lines.at(-1)!, /^ {4}k1: safety_stop tiers=opus escalate=cyber at=/)
})

test('a Cyber safety stop on top waits, and a verdict drops the record', t => {
  const dir = stateDir(t)
  end(dir, 'k1', { kind: 'opus' }, STOP, T0)
  const cyberStop = { kind: 'safety_stop', detail: 'reviewer=cyber exit=42' } as const
  assert.equal(
    end(dir, 'k1', { kind: 'cyber' }, cyberStop, T0 + 1),
    'tier=opus-cyber safety_stop escalate=wait',
  )
  assert.deepEqual(decide(dir, 'k1', T0 + 2).route, {
    kind: 'wait',
    reason: 'opus_safety_stop_cyber_safety_stop',
  })
  assert.match(
    kernelReviewRouteStatusLines(dir).at(-1)!,
    /k1: safety_stop tiers=opus,cyber escalate=wait/,
  )
  const verdict = { kind: 'verdict', status: 'approved', startedAt: T0 + 5 } as const
  end(dir, 'k1', { kind: 'cyber' }, verdict, T0 + 6)
  assert.deepEqual(doc(dir).safetyStops, {})
})

test('a stopped session is never a verdict: the real loop reviewer printed APPROVED, then exited 42', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kr-stop-loop-'))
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
  const bin = join(dir, 'stand-in.mjs')
  writeFileSync(
    bin,
    `import { writeFileSync } from 'node:fs'
process.stdout.write('VERDICT: APPROVED\\n')
writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: 'APPROVED', findings: [] }))
process.stdout.write('[dispatch-worker] DONE status=handoff-postcommit exit=42\\n')
process.exitCode = 42
`,
  )
  const env = {
    ...gitEnv,
    HOME: dir,
    KOVO_CYBER_ENV_FILE: join(dir, 'absent-cyber.env'),
    KOVO_REDBLUE_DISPATCH_BIN: bin,
    KOVO_FAKE_POOL_LOG: join(dir, 'pool.jsonl'),
  }
  const prior = process.env.KOVO_FAKE_POOL_LOG
  process.env.KOVO_FAKE_POOL_LOG = env.KOVO_FAKE_POOL_LOG
  t.after(() => {
    if (prior === undefined) delete process.env.KOVO_FAKE_POOL_LOG
    else process.env.KOVO_FAKE_POOL_LOG = prior
  })
  const argv = [
    ...['--worktree', wt, '--base', base, '--bypass-id', 'k-stop-fp', '--max-rounds', '1'],
    ...['--max-fuzz-fixes', '0', '--fuzz-attested', head, '--log-dir', join(dir, 'logs')],
  ]
  const lines: string[] = []
  const pool = { ...schedulerPool(wt, FAKE_POOL), env }
  const res = await runPooledRedblue({ argv, env, pool, say: l => void lines.push(l) })
  assert.equal(res.transportFault, null, lines.join('\n'))
  assert.equal(res.status, 'handoff')
  assert.equal(res.exit, 42)
  assert.match(res.safetyStop ?? '', /^reviewer=opus node=fake-node-1 exit=42/)
  const e = classifyReviewerSessionEnd({ ...res, startedAt: T0 })
  assert.equal(e.kind, 'safety_stop')
  // Even a loop that reported a verdict status alongside the stop stays a safety stop.
  assert.equal(
    classifyReviewerSessionEnd({ ...res, status: 'approved', exit: 0, startedAt: T0 }).kind,
    'safety_stop',
  )
  const state = stateDir(t)
  assert.equal(end(state, 'k1', { kind: 'opus' }, e, T0), 'tier=opus safety_stop escalate=cyber')
  assert.equal(existsSync(ledgerPath(state)), false, 'no verdict row')
  assert.doesNotMatch(readFileSync(join(state, KERNEL_REVIEW_ROUTE_FILE), 'utf8'), /APPROVED/)
  // The real loop CLI plans the next tier as Opus Cyber (dispatch-worker --model opus-cyber-56, reviewer-only args).
  const plan = spawnSync(
    process.execPath,
    [LOOP, ...argv, '--reviewer-route', 'cyber', '--dry-run'],
    {
      cwd: wt,
      encoding: 'utf8',
      env,
    },
  )
  assert.equal(plan.status, 0, plan.stderr)
  const p = JSON.parse(plan.stdout)
  assert.deepEqual(p.dispatchRoute, { kind: 'cyber', refusal: null })
  assert.deepEqual(p.reviewer.args.slice(1, 7), [
    '--tier',
    'standard',
    '--mode',
    'implement',
    '--model',
    'opus-cyber-56',
  ])
  assert.equal(p.author.args.includes('opus-cyber-56'), false)
})

test('the hourly probe that safety-stops re-stamps the Opus outage and never clears it', t => {
  const dir = stateDir(t)
  end(dir, 'k0', { kind: 'opus' }, { kind: 'quota_outage', detail: 'http=503 type=x' }, T0)
  const probeAt = T0 + R305_GEMINI_SPILLOVER_OPUS_RETRY_MS
  assert.deepEqual(decide(dir, 'k2', probeAt), { route: { kind: 'opus' }, probe: true })
  end(dir, 'k2', { kind: 'opus' }, STOP, probeAt + 5000)
  const o = doc(dir).opusOutage
  assert.equal(o.since, new Date(T0).toISOString())
  assert.equal(o.checkedAt, new Date(probeAt + 5000).toISOString())
  assert.equal(o.detail, 'http=503 type=x')
  // Held another hour: no review goes to Opus; every review (the stopped probe review too) climbs to Cyber.
  assert.deepEqual(decide(dir, 'k3', probeAt + 60_000).route, { kind: 'cyber' })
  assert.deepEqual(decide(dir, 'k2', probeAt + 61_000).route, { kind: 'cyber' })
})

test('the hand-recorded opusOutage stopgap parses as a normal outage', t => {
  for (const hand of [
    { opusOutage: { since: '2026-12-19T17:58:00Z', note: 'merge-ops: safety_stops' } },
    {
      schema: 'kovo.kernel-review-route.v1',
      opusOutage: {
        since: '2026-12-19T17:58:00Z',
        checkedAt: '2026-12-19T17:58:00Z',
        detail: 'merge-ops stopgap',
      },
      last: null,
    },
  ]) {
    const dir = stateDir(t)
    writeFileSync(join(dir, KERNEL_REVIEW_ROUTE_FILE), `${JSON.stringify(hand, null, 2)}\n`)
    assert.match(
      kernelReviewRouteStatusLines(dir)[0]!,
      /kernel_review_route: opus_outage since=2026-12-19T17:58:00Z .*next_opus_probe=2026-12-19T18:58:00.000Z/,
    )
    assert.deepEqual(decide(dir, 'k1', T0).route, { kind: 'cyber' })
    // An hour on, the probe stamps the outage it read (kept, never dropped by the rewrite).
    const probe = decide(dir, 'k3', Date.parse('2026-12-19T18:58:00Z'))
    assert.deepEqual(probe, { route: { kind: 'opus' }, probe: true })
    assert.equal(doc(dir).opusOutage.since, '2026-12-19T17:58:00Z')
    assert.equal(doc(dir).opusOutage.checkedAt, '2026-12-19T18:58:00.000Z')
  }
})
