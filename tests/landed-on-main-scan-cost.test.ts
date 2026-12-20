/**
 * The revert scan of `landedOnMain` costs O(N + M) git reads for N tickets against M revert commits, never N x M
 * (the 2026-12-20 merge-train consumer hang: the orphan sweep judged ~5,500 landed tickets, each rescanning
 * `base..main` with a git spawn per revert pair). Real repo, counting GitRun wrapper; structural invariants only:
 *   1. one revert-history read per main head, however many tickets are judged (no per-ticket whole-history walk);
 *   2. 40 tickets cost below 40x one ticket, and each extra ticket costs fewer reads than there are revert commits;
 *   3. a warm pass (same head) rereads no history and no revert commit;
 *   4. verdicts are unchanged: a reverted ticket is `reverted_on_mainline`, the clean twins stay landed;
 *   5. `spawnGitRun` hands every caller of one repo the same GitRun, so per-ticket callers share the index.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  type GitRun,
  type LandedOnMain,
  landedOnMain,
  spawnGitRun,
} from '../scripts/lib/landed-on-main.mts'

const TICKETS = 40
const REVERTS = 30

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 't',
      GIT_AUTHOR_EMAIL: 't@t',
      GIT_COMMITTER_NAME: 't',
      GIT_COMMITTER_EMAIL: 't@t',
    },
  }).trim()

interface Ticket {
  readonly branch: string
  readonly sha: string
}

/** `TICKETS` merge-train landings, then `REVERTS` reverted unrelated commits, then a revert of ticket 0's merge. */
function buildRepo(): { dir: string; tickets: Ticket[] } {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-landed-scan-cost-')))
  roots.push(dir)
  git(dir, 'init', '-q', '-b', 'main')
  writeFileSync(join(dir, 'a.txt'), 'a\n')
  git(dir, 'add', '.')
  git(dir, 'commit', '-q', '-m', 'init')
  const tickets: Ticket[] = []
  const merges: string[] = []
  for (let i = 0; i < TICKETS; i++) {
    const branch = `agents/t${i}`
    git(dir, 'checkout', '-q', '-b', branch, 'main')
    writeFileSync(join(dir, `t${i}.txt`), `${i}\n`)
    git(dir, 'add', '.')
    git(dir, 'commit', '-q', '-m', `t${i}`)
    tickets.push({ branch, sha: git(dir, 'rev-parse', 'HEAD') })
    git(dir, 'checkout', '-q', 'main')
    git(dir, 'merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    merges.push(git(dir, 'rev-parse', 'HEAD'))
  }
  for (let i = 0; i < REVERTS; i++) {
    writeFileSync(join(dir, `u${i}.txt`), `${i}\n`)
    git(dir, 'add', '.')
    git(dir, 'commit', '-q', '-m', `unrelated ${i}`)
    git(dir, 'revert', '--no-edit', 'HEAD')
  }
  git(dir, 'revert', '--no-edit', '-m', '1', merges[0]!)
  return { dir, tickets }
}

/** A GitRun that counts its calls (and the revert-history reads among them). */
function counting(run: GitRun) {
  const calls: string[][] = []
  const counted: GitRun = args => {
    calls.push(args)
    return run(args)
  }
  const historyReads = () => calls.filter(a => a[0] === 'log' && a.some(x => x.startsWith('--grep='))).length
  return { counted, calls, historyReads }
}

/** The orphan sweep's query (merge-train-orphan-lock landedChangedFiles): the train witnessed the ticket sha. */
const judge = (t: Ticket, run: GitRun): LandedOnMain =>
  landedOnMain(
    {
      branch: t.branch,
      tipRefs: [`refs/heads/${t.branch}`],
      mainRefs: ['refs/heads/main'],
      landingRecords: [],
      witnessedTip: t.sha,
      freshness: { kind: 'exact-tip', tip: t.sha },
    },
    run,
  )

describe('landedOnMain revert scan cost is linear in tickets + revert commits', () => {
  const { dir, tickets } = buildRepo()
  const base = spawnGitRun(dir)

  it('one history read per main head; 40 tickets cost far below 40x one ticket', () => {
    const one = counting(base)
    judge(tickets[TICKETS - 1]!, one.counted)
    const all = counting(base)
    const verdicts = tickets.map(t => judge(t, all.counted))

    assert.equal(one.historyReads(), 1)
    assert.equal(all.historyReads(), 1, 'no ticket walks the history on its own')
    assert.ok(
      all.calls.length < TICKETS * one.calls.length,
      `${TICKETS} tickets: ${all.calls.length} calls vs 1 ticket: ${one.calls.length}`,
    )
    const perExtraTicket = (all.calls.length - one.calls.length) / (TICKETS - 1)
    assert.ok(
      perExtraTicket < REVERTS,
      `each extra ticket costs ${perExtraTicket} calls, not one per revert commit (${REVERTS})`,
    )

    assert.deepEqual(verdicts[0], {
      kind: 'pending',
      tip: tickets[0]!.sha,
      reason: 'reverted_on_mainline',
    })
    for (const v of verdicts.slice(1)) assert.equal(v.kind === 'landed' && v.via, 'merge')
  })

  it('a warm pass on the same head rereads no history and no revert commit', () => {
    const warm = counting(base)
    for (const t of tickets) judge(t, warm.counted)
    const reverts = new Set(
      git(dir, 'log', '--format=%H', '--grep=This reverts commit ', 'main').split('\n'),
    )
    const cold = warm.calls.length
    for (const t of tickets) judge(t, warm.counted)
    const second = warm.calls.slice(cold)
    assert.equal(warm.historyReads(), 1, 'the second pass reread no history')
    // `merge-base --is-ancestor <tip> <main chain commit>` is the landing-commit search along main's first-parent
    // chain (which holds revert commits); every other read naming a revert commit belongs to the per-head index.
    const revertReads = second.filter(a => a[0] !== 'merge-base' && a.some(x => reverts.has(x)))
    assert.deepEqual(revertReads, [], 'revert commits are read once per head, never per ticket')
  })

  it('every caller of one repo shares the same GitRun (per-ticket spawnGitRun callers share the index)', () => {
    assert.equal(spawnGitRun(dir), base)
    assert.equal(spawnGitRun(`${dir}/.`), base)
  })
})
