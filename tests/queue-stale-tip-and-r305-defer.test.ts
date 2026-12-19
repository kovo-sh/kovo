/**
 * KILL-RETRIES-AND-TRAIN-CHURN b pins.
 *   1. Dispatch queue `stale_tip` park (kovo-dispatch-lease-queue.mts + queue-stale-tip-reap.mts): an after-branch
 *      that already landed before the wait registered is reaped at once when the stream's recorded claim holder
 *      is dead, after the quiet window when no holder is recorded, and never while a live holder / live claim owns
 *      the stream. Real git repo + temp KOVO_STATE_DIR.
 *   2. R3-05 overlap (kovo-dispatch-kernel-overlap.mts + branch-tip-settle.mts): a passing review that wrote the
 *      branch supersedes the concurrent pre-enqueue check; the tip settles and ONE check runs on the settled sha,
 *      so only one PRE_ENQUEUE_FAIL reports.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { waitForQueuePreconditions } from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { acquireRepairClaim, repairClaimPath } from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import { dagRunsDir } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import {
  STALE_TIP_REAP_AFTER_SEC,
  staleTipReapVerdict,
} from '../scripts/lib/queue-stale-tip-reap.mts'
import { awaitSettledBranchTip } from '../scripts/lib/branch-tip-settle.mts'
import {
  type PreEnqueueRun,
  runKernelReviewOverlap,
} from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const deadPid = () => spawnSync(process.execPath, ['-e', '0']).pid!
const count = (lines: string[], re: RegExp) => lines.filter(l => re.test(l)).length

/** main + `agents/up` (one own commit) merged into main: a landed tip committed "now". */
function landedFixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-stale-tip-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  git('switch', '-q', '-c', 'agents/up')
  writeFileSync(join(repo, 'up.txt'), 'up\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'work up')
  git('switch', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/up (merge batch)', 'agents/up')
  const state = join(root, 'state')
  const env: Record<string, string> = {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    HOME: root,
  }
  return { repo, env, runs: dagRunsDir(env) }
}
type Fx = ReturnType<typeof landedFixture>

function recordHolder(fx: Fx, pid: number) {
  const lock = repairClaimPath('up', fx.env)
  mkdirSync(dirname(lock), { recursive: true })
  writeFileSync(`${lock}.holder`, `pid=${pid}\n`)
}

/** A wait registered AFTER the landing: the ref's tip is `stale_tip` for it. */
function opts(fx: Fx, lines: string[], over: Record<string, unknown> = {}) {
  return {
    registeredAt: new Date(Date.now() + 3_600_000).toISOString(),
    afterBranches: ['up'],
    waitLeases: false,
    requestedFiles: [] as string[],
    stateDir: fx.runs,
    repoDir: fx.repo,
    pollMs: 20,
    maxWaitSec: 1,
    log: (l: string) => lines.push(l),
    exclusive: false,
    claim: { kind: 'none' } as const,
    landingRecords: async () => [],
    env: fx.env,
    ...over,
  }
}

describe('queue stale_tip reap', () => {
  it('a dead recorded holder is reaped on the first poll and the job proceeds immediately', async () => {
    const fx = landedFixture()
    recordHolder(fx, deadPid())
    const lines: string[] = []
    const r = await waitForQueuePreconditions(opts(fx, lines))
    assert.equal(r.ok, true, lines.join('\n'))
    assert.equal(r.waitedSec, 0)
    assert.equal(count(lines, /QUEUE_WAIT /), 0, lines.join('\n'))
    assert.equal(
      count(lines, /QUEUE_LOCK_REAPED reason=stale_tip branch=up .*basis=dead-holder holder=dead:/),
      1,
    )
  })

  it('a live recorded holder is respected: the park holds to the wait ceiling, never reaped', async () => {
    const fx = landedFixture()
    recordHolder(fx, process.pid)
    const lines: string[] = []
    const r = await waitForQueuePreconditions(opts(fx, lines))
    assert.equal(r.ok, false)
    assert.match(lines.join('\n'), /QUEUE_WAIT_TIMEOUT .*branch:up\(stale_tip\)/)
    assert.equal(count(lines, /QUEUE_LOCK_REAPED/), 0)
  })

  it('a live claim owner keeps the stream in flight even with a stale tip', async () => {
    const fx = landedFixture()
    const claim = acquireRepairClaim('up', { env: fx.env })
    assert.ok(claim)
    try {
      const lines: string[] = []
      // A separate open file description: this process's own flock blocks the probe like another owner's.
      const r = await waitForQueuePreconditions(opts(fx, lines))
      assert.equal(r.ok, false)
      assert.match(lines.join('\n'), /claim-held:pid=/)
      assert.equal(count(lines, /QUEUE_LOCK_REAPED/), 0)
    } finally {
      claim.release()
    }
  })

  it('no holder record: parked until the quiet window expires, then reaped once', async () => {
    const fx = landedFixture()
    const lines: string[] = []
    let t = 0
    const now = () => (t += 60_000) // each clock read advances one minute
    const r = await waitForQueuePreconditions(opts(fx, lines, { now, maxWaitSec: 7200 }))
    assert.equal(r.ok, true, lines.join('\n'))
    assert.equal(count(lines, /QUEUE_WAIT .*branch:up\(stale_tip\)/), 1, lines.join('\n'))
    const reaped = lines.filter(l => /QUEUE_LOCK_REAPED/.test(l))
    assert.equal(reaped.length, 1)
    assert.match(reaped[0]!, /basis=expired holder=none/)
    assert.ok(Number(/quiet_s=(\d+)/.exec(reaped[0]!)![1]) >= STALE_TIP_REAP_AFTER_SEC)
  })

  it('verdict table: alive holds, dead reaps, unrecorded reaps only at the window', () => {
    assert.deepEqual(staleTipReapVerdict({ kind: 'alive', pid: 1 }, 1e9), { kind: 'hold' })
    assert.deepEqual(staleTipReapVerdict({ kind: 'dead', pid: 1 }, 0), {
      kind: 'reap',
      basis: 'dead-holder',
    })
    const none = { kind: 'unrecorded' } as const
    assert.deepEqual(staleTipReapVerdict(none, STALE_TIP_REAP_AFTER_SEC - 1), { kind: 'hold' })
    assert.deepEqual(staleTipReapVerdict(none, STALE_TIP_REAP_AFTER_SEC), {
      kind: 'reap',
      basis: 'expired',
    })
  })
})

const H0 = 'a'.repeat(40)
const H1 = 'b'.repeat(40)
const stats = { elapsedMs: 1, selected: 0, deferredBuild: 0, selection: 'scoped' } as const
const TSC_FAIL = {
  ...stats,
  ok: false,
  reason: 'tsc',
  detail: 'a.ts(1,1): error TS2322: nope',
  failedFiles: ['a.ts'],
  firstError: 'a.ts(1,1): error TS2322: nope',
} as unknown as PreEnqueueResult

describe('R3-05 overlap defers the pre-enqueue verdict to the settled tip', () => {
  it('settle primitive waits out an in-flight write, and fails closed on a tip that never settles', async () => {
    const seq = [H0, H1, H1]
    let i = 0
    let sleeps = 0
    let clock = 0
    const deps = {
      readHead: () => seq[Math.min(i++, seq.length - 1)]!,
      sleep: async (ms: number) => void ((sleeps += 1), (clock += ms)),
      now: () => clock,
      pollMs: 500,
      maxMs: 120_000,
    }
    assert.deepEqual(await awaitSettledBranchTip(deps), { kind: 'settled', head: H1 })
    assert.equal(sleeps, 2)
    let n = 0
    const moving = { ...deps, readHead: () => String(n++).padStart(40, '0') }
    const v = await awaitSettledBranchTip(moving)
    assert.equal(v.kind, 'unsettled')
  })

  it('a review that writes the branch mid-check -> one re-run on the settled sha, one PRE_ENQUEUE_FAIL', async () => {
    let head = H0
    const git = (_cwd: string, args: string[]) =>
      args[0] === 'rev-parse'
        ? { code: 0, stdout: head, stderr: '' }
        : { code: args[0] === 'merge-base' ? 0 : 1, stdout: '', stderr: '' }
    const runs: string[] = []
    const startPreEnqueue = async (say: (l: string) => void): Promise<PreEnqueueRun> => {
      const at = head
      runs.push(at)
      say(`[kovo-dispatch] PRE_ENQUEUE_FAIL feat reason=tsc head=${at.slice(0, 4)}`)
      return { pre: TSC_FAIL, headStart: at, headEnd: at, startedAt: 0, finishedAt: 1 }
    }
    const lines: string[] = []
    const r = await runKernelReviewOverlap({ branch: 'agents/feat', stream: 'feat' } as never, {
      runReview: () => ((head = H1), { ok: true, head: H1 }), // the reviewer + host Reviewed-by commits
      startPreEnqueue,
      preR305StaticGate: async () => null,
      preReviewGuard: () => null,
      recheckFlake: () => ({ kind: 'ineligible', why: 'unused' }),
      reviewFailureDetail: 'kernel-review-failed',
      git,
      repoRoot: '/nonexistent',
      say: l => lines.push(l),
    })
    const log = lines.join('\n')
    assert.deepEqual(runs, [H0, H1], 'the concurrent check + exactly one re-run on the settled sha')
    assert.equal(count(lines, /PRE_ENQUEUE_FAIL/), 1, log)
    assert.match(log, /PRE_ENQUEUE_FAIL feat reason=tsc head=bbbb/)
    assert.match(log, /KERNEL_REVIEW_OVERLAP_PRE_SUPERSEDED job=feat .*settled=bbbbbbbbbbbb/)
    assert.equal(r.pre?.ok, false)
  })
})
