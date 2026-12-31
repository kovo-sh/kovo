/**
 * A red kernel fast guard goes to repair after one re-run of its failed suite, not after the whole concurrent check
 * (scripts/lib/kovo-dispatch-kernel-overlap.mts). The real job-done hook, review chain, guard, flake recheck and, where it
 * has to be cancelled, the real pre-enqueue check child; the suite, sessions and check steps are scripted
 * (tests/helpers/kernel-review-steps-rig.ts), so an order is proven by who waits for whom.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { flakeRechecks } from '../scripts/lib/kovo-dispatch-flake-rechecks.mts'
import { defaultGit, startPreEnqueueCheck } from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'
import {
  BRANCH,
  kernelStepsRig,
  REVIEWER_COMMIT,
  SUITE,
  verdict,
} from './helpers/kernel-review-steps-rig.ts'

/** A line no child ever writes: the one that waits for it runs until it is killed. */
const FOREVER = ['never']
const PASSES = { says: verdict('pass'), commits: REVIEWER_COMMIT }
const RED = { exit: 1 }
const say = () => {}
type Rig = ReturnType<typeof kernelStepsRig>

const suiteRuns = (events: readonly string[]) =>
  events.filter(e => e.startsWith('suite:start')).length
const until = async (done: () => boolean) => {
  while (!done()) await new Promise(r => setTimeout(r, 20))
}
const suiteFailure: Extract<PreEnqueueResult, { ok: false }> = {
  ok: false,
  reason: 'fast-test',
  detail: 'red',
  failedFiles: [SUITE],
  firstError: 'red',
  elapsedMs: 1,
  selected: 1,
  deferredBuild: 0,
  selection: 'scoped',
}
const verdictRows = (rig: Rig) => {
  const dir = join(rig.env.KOVO_STATE_DIR!, 'pre-enqueue-verdicts')
  return existsSync(dir)
    ? readdirSync(dir).map(f => JSON.parse(readFileSync(join(dir, f), 'utf8')))
    : []
}
const assertNothingLeft = (rig: Rig) => {
  assert.deepEqual(rig.alive(), [], 'no scripted child runs any more')
  assert.equal(rig.git('worktree', 'list').split('\n').length, 1, rig.git('worktree', 'list'))
  const tmp = readdirSync(rig.env.KOVO_TMPDIR!)
  assert.deepEqual(
    tmp.filter(f => f.endsWith('.lock') || f.startsWith('kovo-pinned-grader')),
    [],
  )
  const { leases } = JSON.parse(readFileSync(rig.env.KOVO_POOL_LEASES_PATH!, 'utf8'))
  assert.deepEqual(leases, [])
}

test('a guard whose suite fails again cancels the review and the hanging check', async t => {
  const rig = kernelStepsRig(t, {
    suite: [{ ...RED, after: ['session:start:1', 'check:start:1'] }, RED],
    check: [{ after: FOREVER, leases: true }],
    fuzz: [{ after: FOREVER }],
    session: [{ after: FOREVER, writes: 'stray.txt' }],
  })
  const head = rig.tip()
  const { result, log, events } = await rig.jobDone({ real: 'all' })
  const endedAt = Date.now()
  assert.equal(result.detail, 'merge-failed', log)
  assert.equal(result.mergePending, undefined)
  assert.match(JSON.stringify(result.merge), /kernel-parity-pin/)
  assert.match(log, /KERNEL_REVIEW_PRE_GUARD_RECHECK job=feat ms=\d+ result=still-failing/)
  assert.match(log, /PRE_REVIEW_ABORT job=feat reason=fast-test/)
  assert.match(log, /PRE_ENQUEUE_CANCELLED job=feat why=guard/)
  assert.doesNotMatch(log, /CLEANUP_FAILED/)
  assert.equal(suiteRuns(events), 2)
  assert.ok(!events.some(e => /^(check|session|fuzz):end/.test(e)), events.join(','))
  assert.deepEqual([rig.tip(), rig.git('status', '--porcelain')], [head, ''])
  assertNothingLeft(rig)
  // The one row of the head is the guard's failure, on the heads its retry ran on.
  const [row, ...more] = verdictRows(rig)
  assert.deepEqual(more, [])
  assert.deepEqual([row.sha, row.main.sha], [head, rig.baseSha])
  assert.deepEqual([row.verdict.kind, row.verdict.failedFiles], ['failed', [SUITE]])
  assert.match(row.verdict.firstError, /pins hold[\s\S]*1 !== 0/)
  const redAt = Date.parse(/step=guard .* end=(\S+)/.exec(log)![1]!)
  t.diagnostic(`red guard to finished job: ${endedAt - redAt} ms`)
})

test('a cancelled check leaves no process, checkout, lease or verdict row', async t => {
  const rig = kernelStepsRig(t, { check: [{ after: FOREVER, leases: true }] })
  const { repo: repoRoot, env } = rig
  const job = { stream: 'feat', branch: BRANCH, localWorktree: repoRoot }
  const check = startPreEnqueueCheck(job, { repoRoot, git: defaultGit, env, say })
  const ended = check.done.then(
    () => 'verdict',
    () => 'none',
  )
  await until(() => rig.events().includes('check:start:1'))
  assert.equal(rig.git('worktree', 'list').split('\n').length, 2, 'the check holds a checkout')
  const ledger = readFileSync(env.KOVO_POOL_LEASES_PATH!, 'utf8')
  assert.equal(JSON.parse(ledger).leases.length, 1)
  await check.cancel('test')
  assert.equal(await ended, 'none')
  assertNothingLeft(rig)
  assert.deepEqual(verdictRows(rig), [])
})

test('a retry that fails again decides although the check has passed', async t => {
  const rig = kernelStepsRig(t, { suite: [RED, RED], session: [{ after: FOREVER }] })
  const { result, log } = await rig.jobDone({ real: 'rechecks' })
  assert.equal(result.detail, 'merge-failed', log)
  assert.equal(verdictRows(rig)[0].verdict.kind, 'failed')
})

test('a retry that passes waits for the check, which then contradicts the guard', async t => {
  const rig = kernelStepsRig(t, { suite: [RED, {}], session: [PASSES] })
  const pre = () => until(() => rig.events().includes('suite:end:2'))
  const { result, log } = await rig.jobDone({ real: 'rechecks', pre })
  assert.match(log, /PRE_GUARD_RECHECK job=feat ms=\d+ result=open why=recovered/)
  assert.match(log, /PRE_REVIEW_GUARD_CONTRADICTED/)
  assert.equal(result.mergePending, true, log)
})

test('the check’s failure of the same suite takes the retry’s answer while neither head moved', async t => {
  const rig = kernelStepsRig(t, { suite: [{}, {}] })
  const [queueDir, sha] = [rig.env.KOVO_STATE_DIR!, rig.tip()]
  const job = { stream: 'feat', branch: BRANCH, baseSha: rig.baseSha }
  const rechecks = flakeRechecks(job, { repoRoot: rig.repo, git: defaultGit, env: rig.env, say })
  assert.deepEqual(await rechecks.guard(suiteFailure), { kind: 'open', why: 'recovered' })
  assert.deepEqual(verdictRows(rig), [], 'the retry of the guard ledgers nothing')
  const failed = { ...suiteFailure, testedMain: rig.baseSha }
  recordPreEnqueueVerdict(queueDir, { branch: BRANCH, sha, result: failed })
  assert.equal((await rechecks.beside(failed)).kind, 'recovered')
  assert.equal(rechecks.now(failed).kind, 'recovered')
  assert.equal(suiteRuns(rig.events()), 1)
  assert.equal(verdictRows(rig)[0].verdict.kind, 'passed')
  rig.git(
    'update-ref',
    'refs/heads/main',
    rig.git('commit-tree', 'main^{tree}', '-p', 'main', '-m', 'x'),
  )
  assert.equal((await rechecks.beside({ ...failed })).kind, 'recovered')
  assert.equal(suiteRuns(rig.events()), 2, 'main moved: the suite runs again')
})

test('a check that fails elsewhere after a passing retry is the job failure', async t => {
  const rig = kernelStepsRig(t, { suite: [RED, {}], session: [{ after: FOREVER }] })
  const { result, log } = await rig.jobDone({ real: 'rechecks', preFails: true })
  assert.equal(result.detail, 'merge-failed', log)
  assert.match(log, /KERNEL_REVIEW_CANCELLED job=feat why=guard/)
})

test('a retry that finds no machine leaves the guard open', async t => {
  const rig = kernelStepsRig(t, { suite: [RED] })
  const { KOVO_POOL_OFF: _off, ...pooled } = rig.env
  const env = { ...pooled, KOVO_COMPUTE_POOL: '[{"name":"local","local":true,"disabled":true}]' }
  const job = { stream: 'feat', branch: BRANCH, baseSha: rig.baseSha }
  const host = { repoRoot: rig.repo, git: defaultGit, env, say }
  const r = await flakeRechecks(job, host).guard(suiteFailure)
  assert.equal(r.kind, 'open', JSON.stringify(r))
  assert.equal(suiteRuns(rig.events()), 0)
})

for (const preFails of [false, true])
  test(`an open guard waits for the check, which ${preFails ? 'fails' : 'passes'}`, async t => {
    const session = preFails ? { after: FOREVER } : PASSES
    const rig = kernelStepsRig(t, { suite: [RED], session: [session] })
    const guardRecheck = { kind: 'open', why: 'capacity-timeout' } as const
    const recheck = 'capacity-timeout'
    const { result, log } = await rig.jobDone({ preFails, guardRecheck, recheck })
    assert.match(log, /result=open why=capacity-timeout/)
    if (preFails) assert.equal(result.detail, 'merge-failed', log)
    else assert.equal(result.mergePending, true, log)
  })

test('a green guard retries nothing', async t => {
  const rig = kernelStepsRig(t, { suite: [{}], session: [PASSES] })
  const { result, log } = await rig.jobDone({ real: 'rechecks' })
  assert.equal(result.mergePending, true, log)
  assert.doesNotMatch(log, /PRE_GUARD_RECHECK|CANCELLED/)
})
