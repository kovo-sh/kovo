/**
 * MAXIMIZE-FLEET-SATURATION a (part 2), real processes end to end: the war-room drainer auto-feeds a newer Proof-GT
 * replay through proof-gt-cluster-to-backlog, plans drum lanes first and backfills c60 / qa / infra rows only into
 * spare capacity (merge depth <= maxMergeQueueDepth, cluster headroom > 40%), and never writes systemd units (the
 * host-control-plane manifest owns them). The ssh (pool probe) and systemctl shims on PATH are the only stubs.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { describe } from 'node:test'
import type { TestContext } from 'node:test'
import { autoFeedProofGt } from '../scripts/lib/coord-backlog-drainer-autofeed.mts'
import {
  BACKFILL_HEADROOM_RATIO,
  clusterHeadroomRatio,
  spareCapacityGate,
} from '../scripts/lib/coord-backlog-drainer-backfill.mts'
import { quietDrops } from '../scripts/lib/coord-backlog-drainer-timer.mts'
import { readBacklog, writeFileAtomic } from '../scripts/lib/coord-backlog.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { queuePath } from '../scripts/lib/merge-train-queue.mjs'
import { compileCacheEnv, runNode } from './helpers/drainer-fixture.ts'

const ROOT = join(import.meta.dirname, '..')
const DRAINER = join(ROOT, 'scripts/coord-backlog-drainer.mts')
const GB_KB = 1024 * 1024
const HEALTHY = `0.1 0.1 64 ${256 * GB_KB} ${240 * GB_KB} 1 1`
const at = '2026-12-01T00:00:00.000Z'
const item = (id: string, options: Partial<BacklogItem> = {}): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: [`notes/${id}.md`],
  status: 'open',
  createdAt: at,
  updatedAt: at,
  ...options,
})
const REPLAY = {
  cases: ['app-a', 'app-b'].map((app, n) => ({
    id: `case-${n}`,
    app,
    verdict: 'BLOCKED_KERNEL_OR_SDK',
    rejectReason: 'victim_object_binding_missing',
  })),
}
const PGT_ID = 'pgt-blocked-victim_object_binding_missing'

function fixture(t: TestContext, probe = HEALTHY) {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-saturation-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\necho "${probe}"\n`, { mode: 0o700 })
  const systemctlLog = join(dir, 'systemctl.log')
  writeFileSync(
    join(bin, 'systemctl'),
    `#!/bin/sh\necho "$*" >> '${systemctlLog}'\n[ -z "$SYSTEMCTL_FAIL" ] || { echo boom >&2; exit 1; }\n`,
    { mode: 0o700 },
  )
  const env: NodeJS.ProcessEnv = {
    ...suiteStateEnv(dir),
    ...compileCacheEnv(),
    PATH: `${bin}:${process.env.PATH}`,
    HOME: dir,
    // Never the operator's real systemd user dir.
    XDG_CONFIG_HOME: join(dir, 'xdg'),
    TMPDIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
  }
  const backlog = join(dir, 'coord-backlog.jsonl')
  const drain = (...args: string[]) => runNode(t, [DRAINER, ...args], env)
  const events = (stdout: string) =>
    stdout
      .trim()
      .split('\n')
      .filter(Boolean)
      .map(line => JSON.parse(line) as Record<string, unknown>)
  const rows = (items: BacklogItem[]) =>
    writeFileAtomic(backlog, items.map(row => `${JSON.stringify(row)}\n`).join(''))
  const replay = join(dir, 'runs', 'proof-gt-latest.json')
  const writeReplay = (doc: unknown, mtimeSec: number) => {
    mkdirSync(join(dir, 'runs'), { recursive: true })
    writeFileSync(replay, typeof doc === 'string' ? doc : JSON.stringify(doc))
    utimesSync(replay, mtimeSec, mtimeSec)
  }
  const queue = (states: string[]) =>
    writeFileAtomic(
      queuePath(env),
      JSON.stringify({
        schema: 'kovo.merge-train-queue/v1',
        entries: states.map((state, n) => ({
          branch: `agents/q${n}`,
          state,
          enqueuedAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          ...(state === 'in_flight' ? { claimedBy: process.pid, claimedAt: at } : {}),
        })),
      }),
    )
  return { dir, env, backlog, drain, events, rows, replay, writeReplay, queue, systemctlLog }
}

test('spare-capacity gate: backfills above 40% headroom at merge depth <= max, yields otherwise', () => {
  const gate = (mergeQueueDepth: number, clusterHeadroom: number | null) =>
    spareCapacityGate({ mergeQueueDepth, maxMergeQueueDepth: 2, clusterHeadroom })
  assert.equal(BACKFILL_HEADROOM_RATIO, 0.4)
  assert.deepEqual(gate(2, 0.41), { kind: 'admit', clusterHeadroom: 0.41 })
  assert.deepEqual(gate(0, 0.9), { kind: 'admit', clusterHeadroom: 0.9 })
  assert.deepEqual(gate(3, 0.9), {
    kind: 'yield',
    reason: 'merge-queue-depth',
    mergeQueueDepth: 3,
    maxMergeQueueDepth: 2,
  })
  assert.deepEqual(gate(1, 0.4), { kind: 'yield', reason: 'low-headroom', clusterHeadroom: 0.4 })
  assert.deepEqual(gate(1, 0.1), { kind: 'yield', reason: 'low-headroom', clusterHeadroom: 0.1 })
  // No online node answered the probe: no measured headroom, never assumed free.
  assert.deepEqual(gate(0, null), { kind: 'yield', reason: 'low-headroom', clusterHeadroom: null })
  assert.equal(clusterHeadroomRatio([{ name: 'n', online: false }], [], 0), null)
})

test('--quiet drops routine no-op events only', () => {
  for (const status of ['blocked', 'backfill-yield', 'war-room-skipped', 'wave-held'])
    assert.equal(quietDrops({ status }), true, status)
  for (const status of ['dispatched', 'dispatch-failed', 'planned', 'proof-gt-autofeed', 'error'])
    assert.equal(quietDrops({ status }), false, status)
})

// Each test owns its mkdtemp dir, HOME and state root, and --once --dry-run takes no lock. The synchronous
// in-process auto-feed test runs last so the real-CLI children are already spawned while it blocks.
describe('drainer saturation', { concurrency: true }, () => {
  test('real CLI: the war room auto-feeds a fresh replay; a failing feed warns and the tick goes on', async t => {
    const { drain, events, rows, writeReplay } = fixture(t)
    rows([item('p0-row', { priority: 'p0' })])
    assert.equal((await drain('--mode', 'proof-gt-war-room')).code, 0)
    writeReplay(REPLAY, 1_000)
    const ok = await drain('--once', '--dry-run', '--json')
    assert.equal(ok.code, 0, ok.stderr)
    const out = events(ok.stdout)
    const feed = out.find(e => e.status === 'proof-gt-autofeed')
    assert.deepEqual([feed?.kind, feed?.dryRun], ['fed', true])
    assert.ok(out.some(e => e.status === 'planned'))

    writeReplay('{not json', 2_000)
    const bad = await drain('--once', '--dry-run', '--json')
    assert.equal(bad.code, 0, bad.stderr)
    assert.match(bad.stderr, /WARN proof-gt auto-feed failed/)
    const badOut = events(bad.stdout)
    assert.equal(badOut.find(e => e.status === 'proof-gt-autofeed')?.kind, 'failed')
    assert.ok(
      badOut.some(e => e.status === 'planned'),
      'the tick still plans after a failed feed',
    )

    // Balanced mode runs the feed only once the Proof-GT drum buffer is starved (no ready recall row).
    assert.equal((await drain('--mode', 'balanced')).code, 0)
    rows([item('p0-row', { priority: 'p0' }), item('ready-recall', { track: 'recall' })])
    const balanced = events((await drain('--once', '--dry-run', '--json')).stdout)
    assert.equal(
      balanced.some(e => e.status === 'proof-gt-autofeed'),
      false,
    )
    rows([item('p0-row', { priority: 'p0' })])
    const starved = events((await drain('--once', '--dry-run', '--json')).stdout)
    assert.equal(starved.find(e => e.status === 'proof-gt-autofeed')?.kind, 'failed')
  })

  test('real CLI: a loaded fleet yields the backfill pass (and --quiet hides the yield)', async t => {
    // 62 of 64 cores busy and 8 of 256 GB free: well under 40% headroom.
    const { drain, events, rows } = fixture(t, `62 62 64 ${256 * GB_KB} ${8 * GB_KB} 1 1`)
    rows([item('side-qa'), item('side-c60', { track: 'c60' })])
    assert.equal((await drain('--mode', 'proof-gt-war-room')).code, 0)
    const out = events((await drain('--once', '--dry-run', '--json')).stdout)
    const yieldEvent = out.find(e => e.status === 'backfill-yield')
    assert.equal(yieldEvent?.reason, 'low-headroom', JSON.stringify(out))
    assert.ok((yieldEvent?.clusterHeadroom as number) <= 0.4)
    assert.equal(
      out.some(e => e.status === 'planned'),
      false,
    )
    const quiet = await drain('--once', '--dry-run', '--json', '--quiet')
    assert.equal(quiet.code, 0, quiet.stderr)
    assert.equal(
      events(quiet.stdout).some(e => e.status === 'backfill-yield'),
      false,
    )
  })

  test('real CLI: drum rows plan before backfill on a healthy fleet; a deep train yields everything', async t => {
    const { drain, events, rows, queue } = fixture(t)
    rows([
      item('side-infra', { track: 'infra' }),
      item('drum-recall', { track: 'recall', priority: 'p2' }),
    ])
    assert.equal((await drain('--mode', 'proof-gt-war-room')).code, 0)
    queue(['queued', 'landed'])
    const r = await drain('--once', '--dry-run', '--json')
    const out = events(r.stdout)
    // Proof-GT ring-fence: with one live proof_gt stream of 2 coding slots, floor(0.3 x 2) = 0 background slots,
    // so the backfill row waits (proof-gt-ringfence.mts); it is never planned beside the drum row.
    assert.deepEqual(
      out.filter(e => e.status === 'planned').map(e => [e.lane, e.ids]),
      [['proof-gt', ['drum-recall']]],
      r.stderr,
    )
    assert.deepEqual(
      out.at(-1)?.status === 'blocked' && out.at(-1)?.reason,
      'no-headroom',
      r.stdout,
    )
    queue(['queued', 'in_flight'])
    const held = events((await drain('--once', '--dry-run', '--json')).stdout)
    assert.deepEqual(
      held.map(e => [e.status, e.reason]),
      [['blocked', 'merge-queue-depth']],
    )
  })

  test('real CLI: the drainer never writes systemd units (host-control-plane owns them)', async t => {
    // pmr-64711646f091: sync-host-control-plane is the single writer of kovo-coord-backlog-drainer.{service,timer}.
    const { dir, drain, systemctlLog } = fixture(t)
    for (const flag of ['--install-timer', '--print-timer']) {
      const r = await drain(flag)
      assert.equal(r.code, 2, `${flag}: ${r.stderr}`)
      assert.match(r.stderr, /Unknown option/)
    }
    assert.equal(existsSync(join(dir, 'xdg', 'systemd')), false, 'no unit file written')
    assert.equal(existsSync(systemctlLog), false, 'systemctl never invoked')
    const help = await drain('--help')
    assert.equal(help.code, 0)
    assert.equal(help.stdout.includes('timer'), false, help.stdout)
  })

  test('auto-feed: clusters a newer replay once (mtime cursor), retries failures, dry runs record nothing', t => {
    const { dir, env, backlog, writeReplay } = fixture(t)
    const statePath = join(dir, 'drainer-state.json')
    assert.equal(autoFeedProofGt(env, { dryRun: false }).kind, 'absent')

    writeReplay(REPLAY, 1_000)
    const dry = autoFeedProofGt(env, { dryRun: true })
    assert.deepEqual([dry.kind, existsSync(statePath)], ['fed', false])
    assert.equal(existsSync(backlog) ? readBacklog(backlog).length : 0, 0, 'a dry run files no row')

    const fed = autoFeedProofGt(env, { dryRun: false })
    assert.equal(fed.kind, 'fed')
    assert.equal(fed.kind === 'fed' && fed.added, 1)
    assert.deepEqual(
      readBacklog(backlog).map(row => [row.id, row.track, row.priority]),
      [[PGT_ID, 'recall', 'p0']],
    )
    assert.equal(JSON.parse(readFileSync(statePath, 'utf8')).proofGtLatestMtimeMs, 1_000_000)
    assert.equal(autoFeedProofGt(env, { dryRun: false }).kind, 'current')

    // A newer replay reruns the (idempotent) clustering: the tracked cluster adds nothing.
    writeReplay(REPLAY, 2_000)
    const again = autoFeedProofGt(env, { dryRun: false })
    assert.deepEqual([again.kind, again.kind === 'fed' && again.added], ['fed', 0])

    // A malformed newer replay fails safe: reported, cursor untouched, retried next tick.
    writeReplay('{not json', 3_000)
    const failed = autoFeedProofGt(env, { dryRun: false })
    assert.equal(failed.kind, 'failed')
    assert.match(
      failed.kind === 'failed' ? failed.detail : '',
      /^proof-gt-cluster-to-backlog: exited 1 without a verdict: /,
    )
    assert.equal(JSON.parse(readFileSync(statePath, 'utf8')).proofGtLatestMtimeMs, 2_000_000)
    assert.equal(autoFeedProofGt(env, { dryRun: false }).kind, 'failed')

    writeFileSync(statePath, '{"schema":"other"}')
    writeReplay(REPLAY, 4_000)
    assert.equal(autoFeedProofGt(env, { dryRun: false }).kind, 'failed')
  })
})
