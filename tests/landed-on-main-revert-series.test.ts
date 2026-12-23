/**
 * `landedOnMain` judges the COMBINED effect of the live reverts naming a landing's commits, on real git repos:
 *   1. a multi-commit landing (merge or fast-forward) undone by `git revert <c_n> … <c_1>` (one revert per commit) is
 *      `pending` (`reverted_on_mainline`), also when later commits rewrite lines earlier ones added and when one revert
 *      covers several consecutive commits;
 *   2. clean twins stay landed: a series reverting only some of the commits, a series whose revert a later commit
 *      reapplied, and a series naming commits outside the landing;
 *   3. its consumers read the same verdict: the dispatcher's `--after-branch` queue gate (`waitForQueuePreconditions`)
 *      stays parked behind a series-reverted prerequisite, and the merge train's until_landed hold release
 *      (`gitTipOnMain`) keeps a hold whose target was reverted (one revert or a series); un-reverted twins release;
 *   3b. a target ticket landed before the hold was set (an older round) never releases it, neither by its ticket nor
 *      by its tip on main (`holdVerdict`, `activeHold`); a landing stamped after the hold does;
 *   4. the series judgment stays linear in git reads: one chain read, and at most one segment diff and one revert diff
 *      per revert naming the landing (structural invariants only).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type GitRun, landedOnMain, spawnGitRun } from '../scripts/lib/landed-on-main.mts'
import { waitForQueuePreconditions } from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { gitTipOnMain, holdVerdict } from '../scripts/lib/merge-train-hold-sweep.mts'
import { activeHold, type OperatorHold } from '../scripts/lib/merge-train-operator.mts'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_NOSYSTEM: '1',
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', args, { cwd, env: GIT_ENV, encoding: 'utf8' }).trim()

const BRANCH = 'agents/series'

/** A one-commit `main` plus `BRANCH` carrying one commit per `edits` entry (file -> content), left checked out on main. */
function landingRepo(edits: ReadonlyArray<Readonly<Record<string, string>>>) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-landed-series-')))
  roots.push(dir)
  git(dir, 'init', '-q', '-b', 'main')
  writeFileSync(join(dir, 'a.txt'), 'a\n')
  git(dir, 'add', '.')
  git(dir, 'commit', '-q', '-m', 'init')
  git(dir, 'checkout', '-q', '-b', BRANCH)
  const commits = edits.map((files, i) => {
    for (const [f, text] of Object.entries(files)) writeFileSync(join(dir, f), text)
    git(dir, 'add', '.')
    git(dir, 'commit', '-q', '-m', `c${i + 1}`)
    return git(dir, 'rev-parse', 'HEAD')
  })
  git(dir, 'checkout', '-q', 'main')
  return { dir, commits, tip: commits.at(-1)! }
}

const mergeNoFf = (dir: string) =>
  git(dir, 'merge', '-q', '--no-ff', '-m', `Merge ${BRANCH} (merge batch)`, BRANCH)

/** `git revert` of `shas` in the order given (one revert commit each, git's `This reverts commit` line). */
const revertEach = (dir: string, ...shas: string[]) => {
  for (const sha of shas) git(dir, 'revert', '--no-edit', sha)
  return git(dir, 'rev-parse', 'HEAD')
}

const judge = (dir: string, tip: string, run: GitRun = spawnGitRun(dir)) =>
  landedOnMain(
    {
      branch: BRANCH,
      tipRefs: [`refs/heads/${BRANCH}`],
      mainRefs: ['refs/heads/main'],
      landingRecords: [],
      witnessedTip: null,
      freshness: { kind: 'exact-tip', tip },
    },
    run,
  )

const reverted = (tip: string) => ({ kind: 'pending', tip, reason: 'reverted_on_mainline' })

const TWO_FILES: ReadonlyArray<Record<string, string>> = [
  { 'one.txt': 'one\n' },
  { 'two.txt': 'two\n' },
]

describe('a per-commit revert series undoes a multi-commit landing', () => {
  it('merge landing: git revert c2 c1 is reverted_on_mainline', () => {
    const r = landingRepo(TWO_FILES)
    mergeNoFf(r.dir)
    assert.equal(judge(r.dir, r.tip).kind, 'landed')
    revertEach(r.dir, r.commits[1]!, r.commits[0]!)
    assert.deepEqual(judge(r.dir, r.tip), reverted(r.tip))
  })

  it('fast-forward landing: the same series is reverted_on_mainline', () => {
    const r = landingRepo(TWO_FILES)
    git(r.dir, 'merge', '-q', '--ff-only', BRANCH)
    const v = judge(r.dir, r.tip)
    assert.equal(v.kind === 'landed' && v.via, 'fast-forward', JSON.stringify(v))
    revertEach(r.dir, r.commits[1]!, r.commits[0]!)
    assert.deepEqual(judge(r.dir, r.tip), reverted(r.tip))
  })

  it('later commits rewriting earlier lines: reverting newest first undoes the landing', () => {
    const r = landingRepo([
      { 'one.txt': 'x\ny\n' },
      { 'one.txt': 'x\nY\n' },
      { 'one.txt': 'X\nY\n', 'two.txt': 'two\n' },
    ])
    mergeNoFf(r.dir)
    revertEach(r.dir, r.commits[2]!, r.commits[1]!, r.commits[0]!)
    assert.deepEqual(judge(r.dir, r.tip), reverted(r.tip))
  })

  it('one revert covering c3+c2 plus one reverting c1 tiles the chain', () => {
    const r = landingRepo([{ 'one.txt': 'one\n' }, { 'two.txt': 'two\n' }, { 'three.txt': '3\n' }])
    mergeNoFf(r.dir)
    git(r.dir, 'revert', '--no-commit', r.commits[2]!, r.commits[1]!)
    const lines = [2, 1].map(i => `This reverts commit ${r.commits[i]}.`).join('\n')
    git(r.dir, 'commit', '-q', '-m', `Revert c3 and c2\n\n${lines}`)
    assert.equal(judge(r.dir, r.tip).kind, 'landed', 'c1 still stands')
    revertEach(r.dir, r.commits[0]!)
    assert.deepEqual(judge(r.dir, r.tip), reverted(r.tip))
  })
})

describe('clean twins: a series that does not undo the whole landing stays landed', () => {
  it('reverting only some of the commits is a partial revert', () => {
    const r = landingRepo([{ 'one.txt': 'one\n' }, { 'two.txt': 'two\n' }, { 'three.txt': '3\n' }])
    mergeNoFf(r.dir)
    revertEach(r.dir, r.commits[2]!, r.commits[0]!)
    const v = judge(r.dir, r.tip)
    assert.equal(v.kind === 'landed' && v.via, 'merge', JSON.stringify(v))
  })

  it('a reapplied series member (revert of a revert) revives the landing', () => {
    const r = landingRepo(TWO_FILES)
    mergeNoFf(r.dir)
    git(r.dir, 'revert', '--no-edit', r.commits[1]!)
    const revertC2 = git(r.dir, 'rev-parse', 'HEAD')
    revertEach(r.dir, r.commits[0]!)
    assert.deepEqual(judge(r.dir, r.tip), reverted(r.tip))
    revertEach(r.dir, revertC2)
    assert.equal(judge(r.dir, r.tip).kind, 'landed')
  })

  it('a series naming commits outside the landing never vetoes it', () => {
    const r = landingRepo(TWO_FILES)
    mergeNoFf(r.dir)
    const other = ['u1.txt', 'u2.txt'].map(f => {
      writeFileSync(join(r.dir, f), `${f}\n`)
      git(r.dir, 'add', '.')
      git(r.dir, 'commit', '-q', '-m', f)
      return git(r.dir, 'rev-parse', 'HEAD')
    })
    revertEach(r.dir, other[1]!, other[0]!)
    assert.equal(judge(r.dir, r.tip).kind, 'landed')
  })
})

describe("the dispatcher's --after-branch gate stays parked behind a series-reverted prerequisite", () => {
  /** One poll of the real queue gate (`maxWaitSec: 0`): `ok`, or the pending reason it parks on. */
  async function gate(dir: string, registeredAt: string) {
    const state = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-landed-series-state-')))
    roots.push(state)
    const r = await waitForQueuePreconditions({
      afterBranches: [BRANCH],
      waitLeases: false,
      requestedFiles: [],
      exclusive: false,
      stateDir: join(state, 'dag-runs'),
      repoDir: dir,
      pollMs: 1,
      maxWaitSec: 0,
      log: () => {},
      registeredAt,
      missingGraceMs: 3_600_000,
      env: { KOVO_STATE_DIR: state },
      nodeId: 'downstream',
      claim: { kind: 'none' },
      landingRecords: async () => [],
    })
    if (r.ok) r.release()
    return r.ok ? 'ready' : r.pending
  }

  it('clean twin: the merged prerequisite releases the dependent', async () => {
    const registeredAt = new Date(Date.now() - 5_000).toISOString()
    const r = landingRepo(TWO_FILES)
    mergeNoFf(r.dir)
    assert.equal(await gate(r.dir, registeredAt), 'ready')
  })

  it('a per-commit revert series keeps the dependent parked (reverted_on_mainline)', async () => {
    const registeredAt = new Date(Date.now() - 5_000).toISOString()
    const r = landingRepo(TWO_FILES)
    mergeNoFf(r.dir)
    revertEach(r.dir, r.commits[1]!, r.commits[0]!)
    assert.match(
      await gate(r.dir, registeredAt),
      new RegExp(`branch:${BRANCH}\\(.*reverted_on_mainline`),
    )
  })
})

describe('an until_landed hold is released by a landing, never by a reverted one', () => {
  const hold: OperatorHold = {
    branch: 'agents/held',
    untilLanded: BRANCH,
    at: new Date().toISOString(),
    reason: '',
  }
  const verdict = (dir: string) =>
    holdVerdict(hold, [], {
      nowMs: Date.now(),
      tipOnMain: gitTipOnMain(dir),
      liveDispatcher: () => false,
    })

  it('clean twin: the merged target releases the hold', () => {
    const r = landingRepo(TWO_FILES)
    mergeNoFf(r.dir)
    assert.deepEqual(verdict(r.dir), { kind: 'release', reason: 'until_landed' })
  })

  it('a target whose merge was reverted keeps the hold', () => {
    const r = landingRepo(TWO_FILES)
    mergeNoFf(r.dir)
    git(r.dir, 'revert', '--no-edit', '-m', '1', 'HEAD')
    assert.deepEqual(verdict(r.dir), { kind: 'keep' })
  })

  it('a target undone by a per-commit revert series keeps the hold', () => {
    const r = landingRepo(TWO_FILES)
    mergeNoFf(r.dir)
    revertEach(r.dir, r.commits[1]!, r.commits[0]!)
    assert.deepEqual(verdict(r.dir), { kind: 'keep' })
  })
})

describe('an until_landed hold is released only by a target landing settled after the hold', () => {
  const at = '2026-01-02T00:00:00.000Z'
  const hold: OperatorHold = { branch: 'agents/held', untilLanded: BRANCH, at, reason: '' }
  const facts = (tipOnMain: boolean) => ({
    nowMs: Date.parse(at) + 1000,
    tipOnMain: () => tipOnMain,
    liveDispatcher: () => false,
  })
  const target = (updatedAt: string | null) => ({ branch: BRANCH, state: 'landed', updatedAt })
  const queued = { branch: 'agents/held', state: 'queued' }

  it('a target landed before the hold keeps it, even with the old round tip on main', () => {
    const entries = [target('2026-01-01T00:00:00.000Z'), queued]
    for (const tip of [false, true])
      assert.deepEqual(holdVerdict(hold, entries, facts(tip)), { kind: 'keep' })
    assert.equal(activeHold({ entries, holds: [hold] }, 'agents/held'), hold)
  })

  it('clean twin: a target landed after the hold releases it', () => {
    const entries = [target('2026-01-03T00:00:00.000Z'), queued]
    assert.deepEqual(holdVerdict(hold, entries, facts(false)), {
      kind: 'release',
      reason: 'until_landed',
    })
    assert.equal(activeHold({ entries, holds: [hold] }, 'agents/held'), null)
  })

  it('an unstamped landed target falls through to the git tip fact', () => {
    const entries = [target(null), queued]
    assert.deepEqual(holdVerdict(hold, entries, facts(false)), { kind: 'keep' })
    assert.deepEqual(holdVerdict(hold, entries, facts(true)), {
      kind: 'release',
      reason: 'until_landed',
    })
  })
})

describe('the series judgment stays linear in git reads', () => {
  it('one chain read; per naming revert at most one segment diff and one own diff', () => {
    const N = 8
    const r = landingRepo(Array.from({ length: N }, (_, i) => ({ [`f${i}.txt`]: `${i}\n` })))
    mergeNoFf(r.dir)
    revertEach(r.dir, ...[...r.commits].reverse())
    const calls: string[][] = []
    const base = spawnGitRun(r.dir)
    const counted: GitRun = args => {
      calls.push(args)
      return base(args)
    }
    assert.deepEqual(judge(r.dir, r.tip, counted), reverted(r.tip))
    const chainReads = calls.filter(a => a[0] === 'rev-list' && a.includes('--reverse'))
    assert.equal(chainReads.length, 1)
    const diffs = calls.filter(a => a[0] === 'diff').length
    // the whole-landing inverse, plus per revert its own diff and its segment's change
    assert.ok(diffs <= 1 + 2 * N, `${diffs} diffs for ${N} reverts`)
  })
})
