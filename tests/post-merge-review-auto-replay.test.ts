/**
 * Infra-errored post-merge reviews replay automatically (post-merge-review-auto-replay.mts) once the reviewer
 * preflight passes, single-flight through the ledger fold (the claim `review_started` makes a range pending):
 *   - 3 auth_missing ranges + a passing preflight -> exactly 3 detached replay children, each in its own
 *     `kovo-pmr-<id>` systemd scope (a consumer stop never kills it); a second trigger -> 0 more;
 *   - a replay child whose spawn fails is ledgered `transport_failed`, so the next trigger replays it again;
 *   - a failing preflight -> 0 replays, one REVIEW_BLIND line, every range stays errored (still blocking);
 *   - a content verdict (review_done BLOCK), a `review_failed` error and a kernel-lane review are never replayed;
 *   - the real preflight faults on a missing reviewer CLI and on a missing Claude auth source.
 */
import assert from 'node:assert/strict'
import type { spawn } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import {
  type AutoReplayPreflight,
  autoReplayErroredReviews,
  reviewerPreflight,
} from '../scripts/lib/post-merge-review-auto-replay.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import type { ScopeProbe } from '../scripts/lib/post-merge-review-spawn.mts'
import { reviewHostUnitShim, withKernelReviewerHost } from './helpers/review-host-unit.ts'

const tmp = (t: TestContext, prefix: string) => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const range = (n: number, reviewId?: string) => {
  const base = `${n}`.repeat(40)
  const head = `${n + 1}`.repeat(40)
  return {
    reviewId: reviewId ?? ledger.reviewIdFor(base, head),
    base,
    head,
    landed: [`agents/b${n}`],
  }
}
const started = (n: number, ts: string, id?: string): ledger.LedgerRecord => ({
  kind: 'review_started',
  ...range(n, id),
  ts,
  backstopSec: 1830,
})
const errored = (
  n: number,
  ts: string,
  errorClass: ledger.ReviewErrorClass,
  id?: string,
): ledger.LedgerRecord => ({
  kind: 'review_error',
  gateFailures: [],
  ...range(n, id),
  ts,
  reason: 'x',
  errorClass,
})

/** User systemd answers the memcap probe (`systemd-run --version`, `systemctl --user show <slice>`). */
const systemdUp: ScopeProbe = {
  env: { KOVO_POOL_OFF: '1' },
  run: cmd => ({
    status: 0,
    stdout: cmd === 'systemctl' ? 'MemoryMax=infinity\n' : 'systemd 257\n',
  }),
  platform: 'linux',
}

function harness(t: TestContext, preflight: AutoReplayPreflight, o: { spawnFails?: boolean } = {}) {
  const stateDir = tmp(t, 'kovo-pmr-auto-replay-')
  const spawned: string[][] = []
  const lines: string[] = []
  let preflights = 0
  const spawnChild = ((cmd: string, args: string[]) => {
    spawned.push([cmd, ...args])
    const child = Object.assign(new EventEmitter(), { pid: 1, unref() {} })
    if (o.spawnFails)
      queueMicrotask(() => child.emit('error', Object.assign(new Error('x'), { code: 'EAGAIN' })))
    return child
  }) as unknown as typeof spawn
  const trigger = () =>
    autoReplayErroredReviews(
      { repo: stateDir, stateDir, trainQueue: join(stateDir, 'no-train-queue.json') },
      {
        trigger: 'landing',
        env: { KOVO_REVIEW_QUEUE_FILE: join(stateDir, 'review-queue.json') },
        nowMs: Date.parse('2026-12-16T10:00:00Z'),
        backstopSec: 1830,
        preflight: () => (preflights++, preflight),
        spawnChild,
        scopeProbe: systemdUp,
        say: l => lines.push(l),
      },
    )
  const file = ledger.ledgerPath(stateDir)
  const reviews = () => ledger.foldLedger(ledger.readLedger(file).records).reviews
  return { file, spawned, lines, trigger, reviews, preflights: () => preflights }
}

describe('post-merge review auto-replay', () => {
  test('3 auth_missing errors + passing preflight -> 3 replays; a second trigger -> 0 more', async t => {
    const h = harness(t, { kind: 'ready' })
    ledger.appendLedger(h.file, [
      ...[1, 3, 5].flatMap(n => [
        started(n, `2026-12-16T09:0${n}:00Z`),
        errored(n, `2026-12-16T09:0${n}:01Z`, 'auth_missing'),
      ]),
    ])
    const first = await h.trigger()
    assert.deepEqual(first, {
      kind: 'replayed',
      reviewIds: [1, 3, 5].map(n => range(n).reviewId),
    })
    assert.equal(h.spawned.length, 3)
    for (const [i, argv] of h.spawned.entries()) {
      const n = [1, 3, 5][i]!
      const head = argv.slice(0, argv.indexOf('--') + 2)
      assert.match(
        head[5]!,
        new RegExp(`^--unit=kovo-pmr-${range(n).reviewId}-[0-9a-z]+-[0-9a-f]{6}$`),
      )
      assert.deepEqual(head.toSpliced(5, 1), [
        ...['systemd-run', '--user', '--scope', '--quiet', '--collect'],
        ...['--slice=kovo-workers.slice', '--'],
        process.execPath,
      ])
      assert.ok(argv.some(a => a.endsWith('post-merge-review.mts')))
      const at = argv.indexOf('--branch')
      assert.equal(argv[at + 1], `agents/b${n}=${range(n).head}`, 'no queue ticket: the range head')
    }
    assert.deepEqual(
      h.reviews().map(r => r.state),
      ['pending', 'pending', 'pending'],
      'each replay is claimed before it spawns',
    )
    assert.equal(h.lines.filter(l => l.startsWith('POST_MERGE_REVIEW_AUTO_REPLAY ')).length, 3)
    assert.deepEqual(await h.trigger(), { kind: 'idle' })
    assert.equal(h.spawned.length, 3, 'single-flight: claimed ranges are not dispatched again')
    assert.equal(h.preflights(), 1)
  })

  test('a replay child whose spawn fails is ledgered transport_failed and replayed again', async t => {
    const h = harness(t, { kind: 'ready' }, { spawnFails: true })
    ledger.appendLedger(h.file, [errored(1, '2026-12-16T09:00:01Z', 'review_orphaned')])
    assert.deepEqual(await h.trigger(), { kind: 'replayed', reviewIds: [range(1).reviewId] })
    await new Promise(setImmediate)
    const [rv] = h.reviews()
    assert.deepEqual([rv?.state, rv?.errorClass], ['error', 'transport_failed'])
    assert.match(String(rv?.reason), /^auto-replay spawn-error: EAGAIN cmd=systemd-run/)
    assert.deepEqual(await h.trigger(), { kind: 'replayed', reviewIds: [range(1).reviewId] })
    assert.equal(h.spawned.length, 2, 'a spawn failure is infra: the next trigger re-dispatches it')
  })

  test('failing preflight -> 0 replays, one REVIEW_BLIND line, ranges stay errored', async t => {
    const h = harness(t, {
      kind: 'fault',
      fault: 'cli_missing',
      detail: 'reviewer CLI: claude: ENOENT',
    })
    ledger.appendLedger(h.file, [
      errored(1, '2026-12-16T09:00:01Z', 'auth_missing'),
      errored(3, '2026-12-16T09:00:02Z', 'review_orphaned'),
    ])
    const before = ledger.readLedger(h.file).records.length
    assert.deepEqual(await h.trigger(), { kind: 'blind', fault: 'cli_missing', errored: 2 })
    assert.equal(h.spawned.length, 0)
    assert.equal(h.lines.length, 1)
    assert.match(
      h.lines[0]!,
      /^REVIEW_BLIND trigger=landing auto_replay=0 errored=2 preflight=cli_missing: /,
    )
    assert.equal(ledger.readLedger(h.file).records.length, before, 'nothing claimed')
    assert.deepEqual(
      h.reviews().map(r => r.state),
      ['error', 'error'],
    )
  })

  test('a content BLOCK verdict, a review_failed error and a kernel review are never replayed', async t => {
    const h = harness(t, { kind: 'ready' })
    ledger.appendLedger(h.file, [
      errored(1, '2026-12-16T09:00:01Z', 'auth_missing'),
      {
        kind: 'review_done',
        ...range(1),
        ts: '2026-12-16T09:10:00Z',
        verdict: 'BLOCK',
        findings: 1,
        openP0: 1,
      },
      errored(3, '2026-12-16T09:00:02Z', 'review_failed'),
      errored(5, '2026-12-16T09:00:03Z', 'auth_missing', 'kernel-abc123'),
    ])
    assert.deepEqual(await h.trigger(), { kind: 'idle' })
    assert.equal(h.spawned.length, 0)
    assert.equal(h.preflights(), 0, 'no infra-errored range: the preflight is not even run')
  })

  test('the real reviewer preflight faults on a missing CLI and on a missing auth source', t => {
    const home = tmp(t, 'kovo-pmr-auto-replay-home-')
    const clean = (extra: Record<string, string>): NodeJS.ProcessEnv => ({ HOME: home, ...extra })
    const noCli = reviewHostUnitShim(t, { unitPath: tmp(t, 'kovo-pmr-auto-replay-empty-') })
    const cwd = home
    const missingCli = reviewerPreflight(clean({ PATH: noCli }), cwd)
    assert.equal(missingCli.kind === 'fault' && missingCli.fault, 'cli_missing')
    const host = withKernelReviewerHost(t, clean({ PATH: String(process.env.PATH) }))
    const noAuth = reviewerPreflight(host, cwd)
    assert.equal(noAuth.kind === 'fault' && noAuth.fault, 'auth_missing')
    assert.deepEqual(reviewerPreflight({ ...host, CLAUDE_CODE_OAUTH_TOKEN: 'tok' }, cwd), {
      kind: 'ready',
    })
  })
})
