/**
 * QA bug-hunt 10845539f: an in-flight async R3-05 kernel post-review blocks re-dispatch of its id whatever range a
 * fast-forward landing computes. Before the one review state machine (post-merge-review-state.mts), a
 * `review_started` after a settled rejection left the fold `done`: with every P0 closed, each later fast-forward
 * landing whose range differed from the settled one (a newly stamped main tip moves the FF base) dispatched the
 * same id again while its re-run was still in flight.
 * Real git (fast-forward landings, `refs/notes/merge-gate` stamps) + check-kernel-review.ts scan through the real
 * dispatcher; the child spawn is a recorder.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { dispatchKernelPostReviews } from '../scripts/lib/kernel-post-merge-review.mts'
import {
  type LedgerRecord,
  appendLedger,
  ledgerPath,
  readLedger,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { withKernelReviewerHost } from './helpers/review-host-unit.ts'

const ID = 'r305-ff-same-id-fix-0b1c2d3e-5a6b7c8d9e0f'
const RID = `kernel-${ID}`

function sandbox(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-r305-ff-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, state, home] = ['repo', 'state', 'home'].map(d => join(root, d))
  for (const d of [repo, state, home]) mkdirSync(d, { recursive: true })
  const base: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 'r305', GIT_AUTHOR_EMAIL: 'r305@test.local' },
    ...{ GIT_COMMITTER_NAME: 'r305', GIT_COMMITTER_EMAIL: 'r305@test.local' },
    ...{ GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1', HOME: home },
    ...{ KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state, KOVO_WORKER_MEM_CAP: '0' },
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'NODE_TEST_CONTEXT', 'CI'])
    delete base[k]
  const env = withKernelReviewerHost(t, base)
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const stamp = (sha: string) =>
    git('notes', '--ref=refs/notes/merge-gate', 'add', '-f', '-m', 'PASS', sha)
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const tip0 = git('rev-parse', 'HEAD')
  stamp(tip0)
  // The fix branch: an unstamped helper commit, then the pending commit; landed by fast-forward.
  git('checkout', '-q', '-b', 'agents/fix')
  writeFileSync(join(repo, 'a.txt'), 'a1\n')
  git('commit', '-q', '-am', 'fix helper')
  const helper = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'a.txt'), 'a2\n')
  git('commit', '-q', '-am', `fix\n\nPost-review: pending ${ID}`)
  const pending = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--ff-only', 'agents/fix')
  const spawned: string[][] = []
  const recorder = ((cmd: string, argv: string[]) => {
    spawned.push([cmd, ...argv])
    return Object.assign(new EventEmitter(), { pid: 4242, unref: () => {} })
  }) as unknown as typeof spawn
  /** One fast-forward main landing (a new stamped tip) and the dispatcher pass it triggers. */
  const land = async (n: number) => {
    git('commit', '-q', '--allow-empty', '-m', `landing ${n}`)
    const tip = git('rev-parse', 'HEAD')
    stamp(tip)
    return dispatchKernelPostReviews({
      ...{ repoDir: repo, stateDir: state, landingSha: tip, dryRun: false, env },
      ...{ say: () => {}, spawnChild: recorder },
    })
  }
  return { ledger: ledgerPath(state), tip0, helper, pending, spawned, land, stamp }
}

/** An earlier attempt of the id settled (rejected, findings filed) over another range; every P0 closed since. */
function seedSettledElsewhere(ledger: string, range: { base: string; head: string }) {
  const ts = '2026-12-17T04:21:00.000Z'
  const r = { reviewId: RID, ...range, landed: [range.head] }
  const p0 = `${RID}-p0-aaaaaaaaaa`
  appendLedger(ledger, [
    { kind: 'review_started', ...r, ts, backstopSec: 14_400 },
    {
      ...{
        kind: 'finding',
        id: p0,
        ...r,
        severity: 'P0',
        ruleId: 'R3-05',
        file: 'src/server/kernel/x.ts',
      },
      ...{ line: 1, edge: null, proof: 'p', branch: null, blame: 'b', status: 'open', ts },
    } as LedgerRecord,
    {
      kind: 'review_done',
      ...r,
      ts,
      verdict: 'R305_REJECTED',
      findings: 1,
      openP0: 1,
      tier: 'opus',
    },
    { kind: 'findings_filed', reviewId: RID, base: range.base, head: range.head, ids: [p0], ts },
    { kind: 'close', id: p0, by: 'merge-ops-manual', verdict: { kind: 'fix' }, ts },
  ])
}

test('a fast-forward re-run in flight blocks every later landing, whatever range it computes', async t => {
  const s = sandbox(t)
  seedSettledElsewhere(s.ledger, { base: s.helper, head: s.pending })
  // Landing 1: the FF range (newest stamped ancestor tip0 .. pending) is not the settled one: one fresh attempt.
  assert.deepEqual(await s.land(1), [{ kind: 'dispatched', id: ID, base: s.tip0, head: s.pending }])
  assert.equal(s.spawned.length, 1)
  // Landing 2: same range, its attempt is in flight.
  assert.deepEqual(await s.land(2), [{ kind: 'in_flight', id: ID }])
  // Landing 3: a stamp moves the FF base (helper is now a stamped tip), so the range differs: still in flight.
  s.stamp(s.helper)
  assert.deepEqual(await s.land(3), [{ kind: 'in_flight', id: ID }])
  assert.equal(s.spawned.length, 1, 'one review run for the id, never a duplicate')
  const starts = readLedger(s.ledger).records.filter(r => r.kind === 'review_started')
  assert.equal(starts.length, 2, 'the seeded attempt + exactly one re-run')
})
