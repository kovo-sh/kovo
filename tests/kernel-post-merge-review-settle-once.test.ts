/**
 * One settle per (reviewId, base, head) for the async R3-05 kernel post-review (kovo-devbox 2026-12-17 04:18-04:46Z:
 * one settled review re-ran 4x over the same c64000ae..28badcea range, ~30 duplicate P0s). Replays that ledger shape
 * (incident `findings_filed` rows without a range included) through the real dispatcher and the real review child:
 *   - a settled range launches 0 review runs across any number of landings, even once Merge Ops closed every P0;
 *   - a new range of a settled id is still a fresh review (R3-05 unchanged);
 *   - one id on several landed commits dispatches once per pass (the pass reads its ledger snapshot once);
 *   - a review child started for a settled range anyway (stale / racing launcher) never reaches the pool or the
 *     reviewer: it ledgers `review_skipped { reason: range_settled }`, which also closes its start (no orphan).
 * Real git + check-kernel-review.ts scan; the child spawn is a recorder, the pool scheduler a marker-writing stub.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { dispatchKernelPostReviews } from '../scripts/lib/kernel-post-merge-review.mts'
import {
  type LedgerRecord,
  appendLedger,
  findOrphanedReviews,
  ledgerPath,
  readLedger,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { withKernelReviewerHost } from './helpers/review-host-unit.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHILD = join(REPO_ROOT, 'scripts/lib/kernel-post-merge-review.mts')
const ID = 'r305-settle-once-fix-c637ec1a-f3305a786e80'
const RID = `kernel-${ID}`
/** Per real-process child; a hang guard, not a latency budget. */
const CHILD_HANG_GUARD_MS = 20_000

function sandbox(t: TestContext, pendingCommits = 1) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-r305-settle-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, state, home] = ['repo', 'state', 'home'].map(d => join(root, d))
  for (const d of [repo, state, home]) mkdirSync(d, { recursive: true })
  const poolMarker = join(root, 'pool-invoked')
  const pool = join(root, 'pool-stub.mjs')
  writeFileSync(
    pool,
    `import { writeFileSync } from 'node:fs'\nwriteFileSync(${JSON.stringify(poolMarker)}, '1')\n`,
  )
  const base: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 'r305', GIT_AUTHOR_EMAIL: 'r305@test.local' },
    ...{ GIT_COMMITTER_NAME: 'r305', GIT_COMMITTER_EMAIL: 'r305@test.local' },
    ...{ GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1', HOME: home },
    ...{ KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state, KOVO_WORKER_MEM_CAP: '0' },
    KOVO_R305_POOL_SCHEDULER_BIN: pool,
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'NODE_TEST_CONTEXT', 'CI'])
    delete base[k]
  const env = withKernelReviewerHost(t, base)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', 'agents/fix')
  for (let i = 0; i < pendingCommits; i += 1) {
    writeFileSync(join(repo, 'a.txt'), `a${i}\n`)
    git('commit', '-q', '-am', `fix ${i}\n\nPost-review: pending ${ID}`)
  }
  const pending = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', 'Merge agents/fix (merge batch)', 'agents/fix')
  const m = git('rev-parse', 'HEAD')
  const range = { reviewId: RID, base: git('rev-parse', `${m}^1`), head: m, landed: [pending] }
  const ledger = ledgerPath(state)
  const spawned: string[][] = []
  const recorder = ((cmd: string, argv: string[]) => {
    spawned.push([cmd, ...argv])
    return Object.assign(new EventEmitter(), { pid: 4242, unref: () => {} })
  }) as unknown as typeof spawn
  /** One main landing (a later commit on top of M) and the dispatcher pass it triggers. */
  const land = async (n: number, dryRun = false) => {
    git('commit', '-q', '--allow-empty', '-m', `landing ${n}`)
    return dispatchKernelPostReviews({
      ...{ repoDir: repo, stateDir: state, landingSha: git('rev-parse', 'HEAD'), dryRun, env },
      ...{ say: () => {}, spawnChild: recorder },
    })
  }
  return { root, repo, state, env, pending, range, ledger, spawned, land, poolMarker }
}

type Range = { reviewId: string; base: string; head: string; landed: string[] }
/** The incident's settled review: 4 P0s filed in one write, then every P0 closed by hand (Merge Ops). */
function seedSettled(ledger: string, range: Range, shape: 'range' | 'legacy') {
  const ts = '2026-12-17T04:21:00.000Z'
  const ids = [1, 2, 3, 4].map(n => `${RID}-p0-${String(n).repeat(10)}`)
  const finding = (id: string): LedgerRecord => ({
    kind: 'finding',
    id,
    ...range,
    ...{ severity: 'P0', ruleId: 'R3-05', file: 'src/server/kernel/anti-abuse.ts', line: 1 },
    ...{
      edge: null,
      proof: 'invariant: replay',
      branch: null,
      blame: 'replay',
      status: 'open',
      ts,
    },
  })
  const done = { verdict: 'R305_REJECTED', findings: 4, openP0: 4, tier: 'opus' }
  const filed = { kind: 'findings_filed', reviewId: RID, ids, ts }
  appendLedger(ledger, [
    { kind: 'review_started', ...range, ts, backstopSec: 14_400 },
    ...ids.map(finding),
    { kind: 'review_done', ...range, ts, ...done },
    // A pre-fix row carries no range: the parse boundary binds it to its review_done's range.
    (shape === 'range' ? { ...filed, base: range.base, head: range.head } : filed) as LedgerRecord,
    ...ids.map(id => ({
      kind: 'close' as const,
      id,
      by: 'merge-ops-manual',
      verdict: { kind: 'fix' as const },
      ts,
    })),
  ])
}

for (const shape of ['range', 'legacy'] as const) {
  test(`ledger replay (${shape} settlement): a settled range launches 0 review runs across landings`, async t => {
    const s = sandbox(t)
    seedSettled(s.ledger, s.range, shape)
    const before = readLedger(s.ledger)
    assert.equal(before.malformed, 0)
    for (const n of [1, 2, 3, 4])
      assert.deepEqual(await s.land(n), [{ kind: 'findings_filed', id: ID }], `landing ${n}`)
    assert.deepEqual(s.spawned, [])
    assert.equal(readLedger(s.ledger).records.length, before.records.length, 'nothing ledgered')
  })
}

test('a new range of a settled review id is a fresh R3-05 review', async t => {
  const s = sandbox(t)
  seedSettled(s.ledger, { ...s.range, base: s.pending }, 'range')
  assert.deepEqual(await s.land(1, true), [
    { kind: 'dispatched', id: ID, base: s.range.base, head: s.range.head },
  ])
})

test('one review id on several landed commits dispatches once per pass', async t => {
  const s = sandbox(t, 2)
  assert.deepEqual(await s.land(1), [
    { kind: 'dispatched', id: ID, base: s.range.base, head: s.range.head },
    { kind: 'in_flight', id: ID },
  ])
  assert.equal(s.spawned.length, 1)
  const starts = readLedger(s.ledger).records.filter(r => r.kind === 'review_started')
  assert.equal(starts.length, 1)
  assert.deepEqual(await s.land(2), [
    { kind: 'in_flight', id: ID },
    { kind: 'in_flight', id: ID },
  ])
})

test('a review child started for a settled range skips before the pool or the reviewer', t => {
  const s = sandbox(t)
  seedSettled(s.ledger, s.range, 'legacy')
  // The stale launcher's own start row, then the real child process it spawned.
  const startedAt = '2026-12-17T04:23:00.000Z'
  appendLedger(s.ledger, [{ kind: 'review_started', ...s.range, ts: startedAt, backstopSec: 1 }])
  const args = ['run', '--review-id', ID, '--pending-sha', s.pending, '--base', s.range.base]
  args.push('--head', s.range.head, '--repo-dir', s.repo, '--state-dir', s.state)
  const r = spawnSync(process.execPath, [CHILD, ...args], {
    ...{ cwd: s.repo, env: s.env, encoding: 'utf8' },
    timeout: CHILD_HANG_GUARD_MS,
  })
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stderr, new RegExp(`R305_POST_MERGE_SETTLED id=${ID} prior=findings_filed`))
  assert.equal(existsSync(s.poolMarker), false, 'the pool fuzz never ran')
  const { records } = readLedger(s.ledger)
  const tail = records.at(-1)
  assert.equal(tail?.kind, 'review_skipped')
  assert.deepEqual(tail?.kind === 'review_skipped' && [tail.reason, tail.base, tail.head], [
    'range_settled',
    s.range.base,
    s.range.head,
  ])
  assert.equal(records.filter(x => x.kind === 'finding').length, 4, 'no new P0')
  assert.equal(records.filter(x => x.kind === 'review_done').length, 1, 'no second verdict')
  // Its skip closes the stale start: never an orphaned (replayable, release-blocking) review error.
  assert.deepEqual(
    findOrphanedReviews(records, Date.parse(startedAt) + 86_400_000, () => null),
    [],
  )
})
