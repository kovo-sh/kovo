/**
 * DAG / queue deadlock fail-fast (ENCODE-LANDING-SPEED b), on real git repos:
 *   1. an `afterBranches` target that is missing locally AND on `origin`, not landed, with zero live presence fails
 *      fast (DEADLOCK_MISSING_AFTER_BRANCH) after the grace window; any presence (a live merge-train ticket, a ref on
 *      `origin`) or an unexpired grace keeps the normal wait;
 *   2. a failed `dependsOn` upstream whose stream or numbered retry (`<stream>-r<N>`) merged on main since the DAG
 *      started satisfies its dependents (DAG_PREREQ_SATISFIED_BY_RETRY): the skipped dependents run;
 *   3. a reverted landing never satisfies them, nor reads as landed to `branchLandedOnMainline`: git's
 *      `This reverts commit <merge-sha>` or the merge train's red-revert `Revert-of: <pre>..<merge>` (landed as
 *      `Merge agents/revert-<M8>`) on any trusted mainline ref; a reapplied landing and an unrelated revert stay landed;
 *   4. the one landed-on-main predicate (`landedOnMain`) agrees (QA 558fcd95b proof, agents/bh-proof-558fcd95b-2);
 *   5. a PARTIAL full-sha `Revert-of: <merge>` revert (gate repair / P0 fix-forward undoing a subset of the files)
 *      keeps the landing landed and its milestone reaches SIGNOFF_DUE (dispatch settle in-process,
 *      `pending-signoffs.mts overdue --check-git` via its `main()` under the child's isolated env; case 7 keeps one
 *      real-process run); the same trailer undoing every file vetoes it;
 *   6. the revert scan costs O(N + M) git reads for N tickets against M revert commits, never N x M (the 2026-12-20
 *      merge-train consumer hang): one revert-history read per main head, 40 tickets below 40x one ticket, a warm
 *      pass rereading no revert commit, and one shared GitRun per repo (counting GitRun; structural invariants only).
 *   7. a merged branch whose ref housekeeping GC deleted still reads as landed to `branchLandedOnMainline` from its
 *      mainline `Merge <branch>` commit (QA 0c835546a), so `overdue --check-git` still fires; no merge evidence is
 *      `unknown`, a sibling's merge never stands in, and a reverted landing stays not landed.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  appendFileSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { waitForQueuePreconditions } from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import {
  branchLandedOnMainline,
  retryStreamLandedOnMainline,
} from '../scripts/lib/kovo-dispatch-dag-landed.mts'
import {
  REVERT_OF_TRAILER_KEY,
  revertOfTrailer,
} from '../scripts/lib/merge-train-red-revert-record.mts'
import {
  type GitRun,
  type LandedOnMain,
  landedOnMain,
  spawnGitRun,
} from '../scripts/lib/landed-on-main.mts'
import { createDispatchSignoffs } from '../scripts/lib/kovo-dispatch-signoff.mts'
import { loadPendingSignoffs, main as pendingSignoffsMain } from '../scripts/pending-signoffs.mts'
import { nodeReadiness } from '../scripts/lib/kovo-dispatch-dag-order.mts'

type RunDag = (
  nodes: readonly object[],
  options: Record<string, unknown>,
) => Promise<Map<string, unknown>>
const { DAG_SKIPPED, runDag } = (await import(
  new URL('../scripts/lib/kovo-dispatch-dag.mjs', import.meta.url).href
)) as { DAG_SKIPPED: string; runDag: RunDag }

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

const tempDir = (prefix: string) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(dir)
  return dir
}

/** Built once per file on first use; every case gets its own full copy (objects, index, reflogs, config). */
const lazyTemplate = (build: () => string) => {
  let dir: string | undefined
  return (prefix: string) => {
    dir ??= build()
    const copy = tempDir(prefix)
    cpSync(dir, copy, { recursive: true, preserveTimestamps: true })
    return copy
  }
}

const fixtureTemplate = lazyTemplate(() => {
  const root = tempDir('kovo-dag-deadlock-template-')
  const origin = join(root, 'origin.git')
  const seed = join(root, 'seed')
  git(root, 'init', '-q', '--bare', '-b', 'main', origin)
  git(root, 'init', '-q', '-b', 'main', seed)
  writeFileSync(join(seed, 'a.txt'), 'a\n')
  git(seed, 'add', '.')
  git(seed, 'commit', '-q', '-m', 'init')
  git(seed, 'remote', 'add', 'origin', origin)
  git(seed, 'push', '-q', 'origin', 'main')
  git(root, 'clone', '-q', origin, join(root, 'repo'))
  return root
})

/** A bare `origin` with one `main` commit and a clone of it; `stateDir` is the sandboxed KOVO_STATE_DIR. */
function fixture() {
  const root = fixtureTemplate('kovo-dag-deadlock-')
  const origin = join(root, 'origin.git')
  const seed = join(root, 'seed')
  const repo = join(root, 'repo')
  git(seed, 'remote', 'set-url', 'origin', origin)
  git(repo, 'remote', 'set-url', 'origin', origin)
  const stateDir = join(root, 'state')
  mkdirSync(stateDir)
  return { root, seed, repo, stateDir }
}

function waitIn(
  f: ReturnType<typeof fixture>,
  over: { missingGraceMs: number; maxWaitSec: number },
) {
  const lines: string[] = []
  const run = waitForQueuePreconditions({
    afterBranches: ['agents/renamed-away'],
    waitLeases: false,
    requestedFiles: [],
    exclusive: false,
    stateDir: join(f.stateDir, 'dag-runs'),
    repoDir: f.repo,
    pollMs: 1,
    log: l => lines.push(l),
    registeredAt: new Date().toISOString(),
    env: { KOVO_STATE_DIR: f.stateDir },
    nodeId: 'downstream',
    claim: { kind: 'none' },
    landingRecords: async () => [],
    ...over,
  })
  return { run, lines }
}

describe('afterBranches missing-branch deadlock fail-fast', () => {
  it('fails fast with DEADLOCK_MISSING_AFTER_BRANCH once the grace passed with zero presence', async () => {
    const f = fixture()
    const { run, lines } = waitIn(f, { missingGraceMs: 0, maxWaitSec: 3600 })
    const r = await run
    assert.equal(r.ok, false)
    assert.equal(!r.ok && r.reason, 'deadlock-missing-after-branch')
    const line = lines.find(l => l.includes('DEADLOCK_MISSING_AFTER_BRANCH'))
    assert.ok(line, lines.join('\n'))
    assert.match(line, / id=downstream branch=agents\/renamed-away /)
  })

  it('keeps the normal wait while the grace window is open', async () => {
    const f = fixture()
    const { run, lines } = waitIn(f, { missingGraceMs: 3_600_000, maxWaitSec: 0 })
    const r = await run
    assert.equal(!r.ok && r.reason, 'timeout')
    assert.ok(!lines.some(l => l.includes('DEADLOCK_MISSING_AFTER_BRANCH')))
  })

  it('keeps waiting while a live merge-train ticket names the branch', async () => {
    const f = fixture()
    const entries = [{ branch: 'agents/renamed-away', state: 'queued' }]
    const queue = { schema: 'kovo.merge-train-queue/v1', entries }
    writeFileSync(join(f.stateDir, 'merge-train-queue.json'), JSON.stringify(queue))
    const { run, lines } = waitIn(f, { missingGraceMs: 0, maxWaitSec: 0 })
    const r = await run
    assert.equal(!r.ok && r.reason, 'timeout')
    assert.ok(
      lines.some(l => l.includes('missing:merge-train:queued')),
      lines.join('\n'),
    )
  })

  /** A back-pressure park of the producer stream (merge-train-pressure ledger row) owned by `ownerPid`. */
  function parkProducer(f: ReturnType<typeof fixture>, ownerPid: number) {
    const prediction = { oldestWaitMin: 30 }
    const row = { v: 1, at: new Date().toISOString(), kind: 'park', stream: 'renamed-away' }
    const park = {
      ...row,
      priority: 'normal',
      mode: 'implement',
      ownerPid,
      position: 1,
      prediction,
    }
    writeFileSync(join(f.stateDir, 'dispatch-backpressure.jsonl'), `${JSON.stringify(park)}\n`)
  }

  it('keeps waiting while the producer is parked by merge-train back-pressure (pre-claim)', async () => {
    const f = fixture()
    parkProducer(f, process.pid)
    const { run, lines } = waitIn(f, { missingGraceMs: 0, maxWaitSec: 0 })
    const r = await run
    assert.equal(!r.ok && r.reason, 'timeout')
    assert.ok(!lines.some(l => l.includes('DEADLOCK_MISSING_AFTER_BRANCH')), lines.join('\n'))
    assert.ok(
      lines.some(l => l.includes(`missing:pressure-park:pid=${process.pid}`)),
      lines.join('\n'),
    )
  })

  it('still fails fast when the back-pressure park owner is dead', async () => {
    const f = fixture()
    parkProducer(f, 2 ** 22 + 7)
    const { run } = waitIn(f, { missingGraceMs: 0, maxWaitSec: 3600 })
    const r = await run
    assert.equal(!r.ok && r.reason, 'deadlock-missing-after-branch')
  })

  it('keeps waiting when origin advertises the branch (not yet fetched)', async () => {
    const f = fixture()
    git(f.seed, 'checkout', '-q', '-b', 'agents/renamed-away')
    writeFileSync(join(f.seed, 'b.txt'), 'b\n')
    git(f.seed, 'add', '.')
    git(f.seed, 'commit', '-q', '-m', 'wip')
    git(f.seed, 'push', '-q', 'origin', 'agents/renamed-away')
    const { run, lines } = waitIn(f, { missingGraceMs: 0, maxWaitSec: 0 })
    const r = await run
    assert.equal(!r.ok && r.reason, 'timeout')
    assert.ok(!lines.some(l => l.includes('DEADLOCK_MISSING_AFTER_BRANCH')))
  })
})

/** A merge commit `Merge <branch> (merge batch)` on the clone's main. */
function mergeOnMain(repo: string, branch: string) {
  git(repo, 'checkout', '-q', '-b', branch, 'main')
  writeFileSync(join(repo, `${branch.replaceAll('/', '_')}.txt`), 'x\n')
  git(repo, 'add', '.')
  git(repo, 'commit', '-q', '-m', 'work')
  git(repo, 'checkout', '-q', 'main')
  git(repo, 'merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
}

describe('retry landing satisfies a failed dependsOn upstream', () => {
  it('retryStreamLandedOnMainline matches the stream or a numbered retry, never a sibling name', () => {
    const f = fixture()
    const since = new Date(Date.now() - 60_000).toISOString()
    mergeOnMain(f.repo, 'agents/foo-bar')
    mergeOnMain(f.repo, 'agents/foo-rx')
    assert.equal(retryStreamLandedOnMainline({ repoRoot: f.repo, stream: 'foo', since }), null)
    mergeOnMain(f.repo, 'agents/foo-r2')
    assert.equal(
      retryStreamLandedOnMainline({ repoRoot: f.repo, stream: 'foo', since }),
      'agents/foo-r2',
    )
    const future = new Date(Date.now() + 3_600_000).toISOString()
    assert.equal(
      retryStreamLandedOnMainline({ repoRoot: f.repo, stream: 'foo', since: future }),
      null,
    )
  })

  it('nodeReadiness treats a retry-satisfied failed upstream as met', () => {
    const node = { dependsOn: ['foo'] }
    const failed = new Map([['foo', { status: 'failed' }]])
    assert.deepEqual(nodeReadiness(node, failed), { kind: 'skip', upstream: 'foo' })
    const retried = new Map([['foo', { status: 'failed', satisfiedByRetry: 'agents/foo-r2' }]])
    assert.deepEqual(nodeReadiness(node, retried), { kind: 'ready' })
  })

  it('runDag unskips transitive dependents once the retry lands while the DAG is alive', async () => {
    let landed = false
    let releaseSlow = () => {}
    const slowDone = new Promise<void>(r => (releaseSlow = r))
    const ran: string[] = []
    const lines: string[] = []
    const nodes = [
      { id: 'foo', dependsOn: [], job: { stream: 'foo' } },
      { id: 'bar', dependsOn: ['foo'], job: { stream: 'bar' } },
      { id: 'baz', dependsOn: ['bar'], job: { stream: 'baz' } },
      { id: 'slow', dependsOn: [], job: { stream: 'slow' } },
    ]
    const runNode = async (n: { id: string }) => {
      ran.push(n.id)
      if (n.id === 'foo') return { exit: 1, detail: 'failed' }
      if (n.id === 'slow') {
        await slowDone
        return { exit: 0 }
      }
      return { exit: 0 }
    }
    const done = runDag(nodes, {
      runNode,
      say: (l: string) => {
        lines.push(l)
        if (l.includes('DAG_SKIP id=baz')) {
          landed = true // the manual retry lands after the skip cascade
          setTimeout(() => setTimeout(releaseSlow, 50), 0)
        }
      },
      retryLanded: (n: { id: string }) => (landed && n.id === 'foo' ? 'agents/foo-r2' : null),
      retryPollMs: 5,
    })
    const results = (await done) as Map<string, { status: string; satisfiedByRetry?: string }>
    assert.ok(
      lines.some(l => l.includes('DAG_PREREQ_SATISFIED_BY_RETRY id=foo branch=agents/foo-r2')),
    )
    assert.equal(results.get('foo')?.status, 'failed')
    assert.equal(results.get('foo')?.satisfiedByRetry, 'agents/foo-r2')
    assert.equal(results.get('bar')?.status, 'ok')
    assert.equal(results.get('baz')?.status, 'ok')
    assert.deepEqual(ran.sort(), ['bar', 'baz', 'foo', 'slow'])
  })

  it('runDag keeps dependents skipped when no retry lands', async () => {
    const nodes = [
      { id: 'foo', dependsOn: [], job: { stream: 'foo' } },
      { id: 'bar', dependsOn: ['foo'], job: { stream: 'bar' } },
    ]
    const results = (await runDag(nodes, {
      runNode: async (n: { id: string }) => ({ exit: n.id === 'foo' ? 1 : 0 }),
      retryLanded: () => null,
      retryPollMs: 5,
    })) as Map<string, { status: string }>
    assert.equal(results.get('bar')?.status, DAG_SKIPPED)
  })
})

const revertTemplate = lazyTemplate(() => {
  const dir = tempDir('kovo-dag-landed-revert-template-')
  git(dir, 'init', '-q', '-b', 'main')
  writeFileSync(join(dir, 'a.txt'), 'a\n')
  git(dir, 'add', '.')
  git(dir, 'commit', '-q', '-m', 'init')
  return dir
})

/** A one-commit `main` repo for the revert-aware landing cases. */
const revertRepo = (): string => revertTemplate('kovo-dag-landed-revert-')

/**
 * `pending-signoffs.mts main(args)` in-process with `process.env` swapped for exactly `env` (the isolated env the
 * spawned CLI had: no global gitconfig via HOME, no inherited GIT_* vars) for the synchronous call; returns stdout.
 */
function ledgerMain(env: Readonly<Record<string, string>>, args: readonly string[]): string {
  const saved = { ...process.env }
  const swap = (to: Readonly<Record<string, string | undefined>>) => {
    for (const k of Object.keys(process.env)) delete process.env[k]
    Object.assign(process.env, to)
  }
  let out = ''
  let err = ''
  swap(env)
  try {
    const code = pendingSignoffsMain(args, {
      env,
      stdout: { write: c => (out += c) },
      stderr: { write: c => (err += c) },
    })
    assert.equal(code, 0, err)
  } finally {
    swap(saved)
  }
  return out
}

/** `mergeOnMain` returning the merge sha. */
function mergeShaOnMain(dir: string, branch: string): string {
  mergeOnMain(dir, branch)
  return git(dir, 'rev-parse', 'HEAD')
}

const revert = (dir: string, sha: string) => {
  git(dir, 'revert', '--no-edit', '-m', '1', sha)
  return git(dir, 'rev-parse', 'HEAD')
}

describe('retryStreamLandedOnMainline is revert-aware', () => {
  const since = new Date(Date.now() - 60_000).toISOString()

  it('merged -> landed; reverted -> not landed; an -r2 merge after the revert -> landed', () => {
    const dir = revertRepo()
    const m = mergeShaOnMain(dir, 'agents/foo')
    assert.equal(retryStreamLandedOnMainline({ repoRoot: dir, stream: 'foo', since }), 'agents/foo')
    revert(dir, m)
    assert.equal(retryStreamLandedOnMainline({ repoRoot: dir, stream: 'foo', since }), null)
    mergeOnMain(dir, 'agents/foo-r2')
    assert.equal(
      retryStreamLandedOnMainline({ repoRoot: dir, stream: 'foo', since }),
      'agents/foo-r2',
    )
  })

  it('a revert subject alone never counts; a reverted revert (reapply) restores the landing', () => {
    const dir = revertRepo()
    const m = mergeShaOnMain(dir, 'agents/bar')
    git(dir, 'commit', '-q', '--allow-empty', '-m', `Revert "Merge agents/bar (merge batch)"`)
    assert.equal(retryStreamLandedOnMainline({ repoRoot: dir, stream: 'bar', since }), 'agents/bar')
    const r = revert(dir, m)
    assert.equal(retryStreamLandedOnMainline({ repoRoot: dir, stream: 'bar', since }), null)
    revert(dir, r)
    assert.equal(retryStreamLandedOnMainline({ repoRoot: dir, stream: 'bar', since }), 'agents/bar')
  })
})

describe('a revert on any trusted mainline ref vetoes the landing', () => {
  it('a stale local main never outvotes a revert already on origin/main', () => {
    const dir = revertRepo()
    const m = mergeShaOnMain(dir, 'agents/baz')
    const stale = git(dir, 'rev-parse', 'HEAD')
    revert(dir, m)
    git(dir, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
    git(dir, 'reset', '-q', '--hard', stale)
    const since = new Date(Date.now() - 60_000).toISOString()
    assert.equal(retryStreamLandedOnMainline({ repoRoot: dir, stream: 'baz', since }), null)
  })
})

/** The merge train's red-revert of `pre..merge` exactly as buildRevert writes it, landed as `Merge agents/revert-<M8>`. */
function landRedRevert(dir: string, pre: string, merge: string) {
  const subject = git(dir, 'log', '-1', '--format=%s', merge)
  const msg = `Revert "${subject}"\n\nRed-revert: gate red\n${revertOfTrailer(pre, merge)}\n`
  const sha = git(dir, 'commit-tree', `${pre}^{tree}`, '-p', merge, '-m', msg)
  const revertBranch = `agents/revert-${merge.slice(0, 8)}`
  git(dir, 'update-ref', `refs/heads/${revertBranch}`, sha)
  git(dir, 'merge', '-q', '--no-ff', '-m', `Merge ${revertBranch} (merge batch)`, revertBranch)
}

describe('the merge-train red-revert (Revert-of: <pre>..<merge>) vetoes a landing', () => {
  const since = new Date(Date.now() - 60_000).toISOString()

  it('retryStreamLandedOnMainline: a red-reverted retry landing no longer satisfies the edge', () => {
    const dir = revertRepo()
    const pre = git(dir, 'rev-parse', 'HEAD')
    const m = mergeShaOnMain(dir, 'agents/foo-r2')
    assert.equal(
      retryStreamLandedOnMainline({ repoRoot: dir, stream: 'foo', since }),
      'agents/foo-r2',
    )
    landRedRevert(dir, pre, m)
    assert.throws(() => git(dir, 'show', 'HEAD:agents_foo-r2.txt'))
    assert.equal(retryStreamLandedOnMainline({ repoRoot: dir, stream: 'foo', since }), null)
  })

  it('branchLandedOnMainline: a red-reverted landing is not landed', () => {
    const dir = revertRepo()
    const baseSha = git(dir, 'rev-parse', 'HEAD')
    const m = mergeShaOnMain(dir, 'agents/qux')
    const where = { repoRoot: dir, branch: 'agents/qux', baseSha }
    assert.equal(branchLandedOnMainline(where).kind, 'landed')
    landRedRevert(dir, baseSha, m)
    assert.deepEqual(branchLandedOnMainline(where), {
      kind: 'not_landed',
      reason: 'reverted_on_mainline',
    })
  })
})

describe('branchLandedOnMainline is revert-aware (ancestry alone is not a landing)', () => {
  it('git revert -m 1 -> not landed; reapply -> landed; an unrelated revert never vetoes', () => {
    const dir = revertRepo()
    const baseSha = git(dir, 'rev-parse', 'HEAD')
    const m = mergeShaOnMain(dir, 'agents/quux')
    const where = { repoRoot: dir, branch: 'agents/quux', baseSha }
    writeFileSync(join(dir, 'unrelated.txt'), 'u\n')
    git(dir, 'add', '.')
    git(dir, 'commit', '-q', '-m', 'unrelated')
    revert(dir, git(dir, 'rev-parse', 'HEAD'))
    assert.equal(branchLandedOnMainline(where).kind, 'landed')
    const r = revert(dir, m)
    assert.deepEqual(branchLandedOnMainline(where), {
      kind: 'not_landed',
      reason: 'reverted_on_mainline',
    })
    revert(dir, r)
    assert.equal(branchLandedOnMainline(where).kind, 'landed')
  })

  it('a revert on origin/main vetoes a stale local main', () => {
    const dir = revertRepo()
    const baseSha = git(dir, 'rev-parse', 'HEAD')
    const m = mergeShaOnMain(dir, 'agents/corge')
    revert(dir, m)
    git(dir, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
    git(dir, 'reset', '-q', '--hard', m)
    assert.deepEqual(branchLandedOnMainline({ repoRoot: dir, branch: 'agents/corge', baseSha }), {
      kind: 'not_landed',
      reason: 'reverted_on_mainline',
    })
  })
})

describe('landedOnMain is revert-aware (agrees with branchLandedOnMainline)', () => {
  const probes = (dir: string, branch: string, baseSha: string) => {
    const tip = git(dir, 'rev-parse', `refs/heads/${branch}`)
    const v = landedOnMain(
      {
        branch,
        tipRefs: [`refs/heads/${branch}`],
        mainRefs: ['refs/heads/main'],
        landingRecords: [],
        witnessedTip: null,
        freshness: { kind: 'exact-tip', tip },
      },
      spawnGitRun(dir),
    )
    return { v, tip, dag: branchLandedOnMainline({ repoRoot: dir, branch, baseSha }) }
  }
  const reverted = { kind: 'not_landed', reason: 'reverted_on_mainline' }

  it('clean twin: a merged, un-reverted branch is landed via merge on both probes', () => {
    const dir = revertRepo()
    const baseSha = git(dir, 'rev-parse', 'HEAD')
    mergeShaOnMain(dir, 'agents/lom-a')
    const { v, dag } = probes(dir, 'agents/lom-a', baseSha)
    assert.equal(v.kind === 'landed' && v.via, 'merge')
    assert.equal(dag.kind, 'landed')
  })

  it("git revert of the merge ('This reverts commit') is not a landing", () => {
    const dir = revertRepo()
    const baseSha = git(dir, 'rev-parse', 'HEAD')
    revert(dir, mergeShaOnMain(dir, 'agents/lom-b'))
    const { v, tip, dag } = probes(dir, 'agents/lom-b', baseSha)
    assert.deepEqual(v, { kind: 'pending', tip, reason: 'reverted_on_mainline' })
    assert.deepEqual(dag, reverted)
  })

  it("merge-train red revert ('Revert-of: <pre>..<post>') is not a landing", () => {
    const dir = revertRepo()
    const pre = git(dir, 'rev-parse', 'HEAD')
    landRedRevert(dir, pre, mergeShaOnMain(dir, 'agents/lom-c'))
    const { v, tip, dag } = probes(dir, 'agents/lom-c', pre)
    assert.deepEqual(v, { kind: 'pending', tip, reason: 'reverted_on_mainline' })
    assert.deepEqual(dag, reverted)
  })
})

describe('a partial Revert-of: revert keeps the landing landed (QA 558fcd95b defect 2)', () => {
  const STREAM = 'partial-x'
  const BRANCH = `agents/${STREAM}`

  /** A two-file landing merged --no-ff onto main; `revertFiles` lands a full-sha fix-forward on main + origin/main. */
  function landedRepo() {
    const dir = revertRepo()
    const base = git(dir, 'rev-parse', 'HEAD')
    git(dir, 'checkout', '-q', '-b', BRANCH)
    writeFileSync(join(dir, 'one.txt'), 'one\n')
    writeFileSync(join(dir, 'two.txt'), 'two\n')
    git(dir, 'add', '.')
    git(dir, 'commit', '-q', '-m', 'work')
    const tip = git(dir, 'rev-parse', 'HEAD')
    git(dir, 'checkout', '-q', 'main')
    const merge = mergeShaOnMainOf(dir, BRANCH)
    const ledger = join(dir, '.ledger', 'pending-signoffs.jsonl')
    const env = { PATH: process.env.PATH ?? '', HOME: dir, KOVO_PENDING_SIGNOFFS_PATH: ledger }
    const revertFiles = (...files: string[]) => {
      git(dir, 'rm', '-q', ...files)
      git(dir, 'commit', '-q', '-m', `fix-forward\n\n${REVERT_OF_TRAILER_KEY} ${merge}`)
      git(dir, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
    }
    return { dir, base, tip, env, revertFiles }
  }
  type Landed = ReturnType<typeof landedRepo>

  /** `git merge --no-ff` of an existing branch, returning the merge sha. */
  function mergeShaOnMainOf(dir: string, branch: string) {
    git(dir, 'merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    return git(dir, 'rev-parse', 'HEAD')
  }

  const probes = (r: Landed) => ({
    v: landedOnMain(
      {
        branch: BRANCH,
        tipRefs: [`refs/heads/${BRANCH}`],
        mainRefs: ['refs/heads/main', 'refs/remotes/origin/main'],
        landingRecords: [],
        witnessedTip: null,
        freshness: { kind: 'exact-tip', tip: r.tip },
      },
      spawnGitRun(r.dir),
    ),
    dag: branchLandedOnMainline({ repoRoot: r.dir, branch: BRANCH, baseSha: r.base }),
  })

  /** Dispatch launch + settle of one implement job's milestone: the ledger row status and the say lines. */
  function settle(r: Landed) {
    const lines: string[] = []
    const job = { stream: STREAM, mode: 'implement', originRoom: 'room-p', milestoneId: 'm' }
    const s = createDispatchSignoffs([job], { env: r.env, say: l => lines.push(l) })
    s.launch({ runId: 'run-1', baseSha: r.base })
    s.settle({ repoRoot: r.dir })
    return { status: loadPendingSignoffs(r.env.KOVO_PENDING_SIGNOFFS_PATH)[0]?.status, lines }
  }

  /** `pending-signoffs.mts <args>` in-process (case 7 keeps the real-process run). */
  const ledgerCli = (r: Landed, ...args: string[]) => ledgerMain(r.env, args)

  it('single-file fix-forward: landed on every probe, milestone reaches SIGNOFF_DUE', () => {
    const r = landedRepo()
    r.revertFiles('one.txt')
    const { v, dag } = probes(r)
    assert.equal(v.kind === 'landed' && v.via, 'merge', JSON.stringify(v))
    assert.equal(dag.kind, 'landed', JSON.stringify(dag))
    const s = settle(r)
    assert.equal(s.status, 'SIGNOFF_DUE', s.lines.join('\n'))
    assert.ok(s.lines.some(l => l.includes('SIGNOFF_DUE room=room-p milestone=m')))
  })

  it('overdue --check-git surfaces the partially reverted milestone', () => {
    const r = landedRepo()
    r.revertFiles('two.txt')
    ledgerCli(
      r,
      'register',
      '--room',
      'room-p',
      '--milestone',
      'm',
      '--branches',
      BRANCH,
      '--base',
      r.base,
    )
    assert.match(
      ledgerCli(r, 'overdue', '--check-git', '--repo', r.dir),
      /^OVERDUE reason=branches_landed open {2}room=room-p {2}milestone=m/,
    )
  })

  it('twin: the same trailer on a revert of every file vetoes the landing on every probe', () => {
    const r = landedRepo()
    r.revertFiles('one.txt', 'two.txt')
    const { v, dag } = probes(r)
    assert.deepEqual(v, { kind: 'pending', tip: r.tip, reason: 'reverted_on_mainline' })
    assert.deepEqual(dag, { kind: 'not_landed', reason: 'reverted_on_mainline' })
    const s = settle(r)
    assert.equal(s.status, 'open')
    assert.ok(
      s.lines.some(l => l.includes(`SIGNOFF_PENDING room=room-p milestone=m unlanded=${BRANCH}`)),
    )
    assert.equal(ledgerCli(r, 'overdue', '--check-git', '--repo', r.dir), 'no overdue sign-offs\n')
  })
})

describe('branchLandedOnMainline after housekeeping GC deleted the branch ref (QA 0c835546a)', () => {
  const where = (dir: string, branch: string, baseSha: string) => ({
    repoRoot: dir,
    branch,
    baseSha,
  })
  const gc = (dir: string, branch: string) => git(dir, 'branch', '-D', branch)

  it('a branch merged into main whose ref was then deleted reads as landed', () => {
    const dir = revertRepo()
    const baseSha = git(dir, 'rev-parse', 'HEAD')
    mergeShaOnMain(dir, 'agents/gc-a')
    const tip = git(dir, 'rev-parse', 'refs/heads/agents/gc-a')
    gc(dir, 'agents/gc-a')
    assert.equal(git(dir, 'branch', '--list', 'agents/gc-a'), '')
    assert.deepEqual(branchLandedOnMainline(where(dir, 'agents/gc-a', baseSha)), {
      kind: 'landed',
      ref: 'refs/heads/main',
      tip,
    })
  })

  it('a deleted ref with no merge evidence is unknown, never landed', () => {
    const dir = revertRepo()
    const baseSha = git(dir, 'rev-parse', 'HEAD')
    git(dir, 'checkout', '-q', '-b', 'agents/gc-b')
    writeFileSync(join(dir, 'b.txt'), 'b\n')
    git(dir, 'add', '.')
    git(dir, 'commit', '-q', '-m', 'work')
    git(dir, 'checkout', '-q', 'main')
    gc(dir, 'agents/gc-b')
    assert.deepEqual(branchLandedOnMainline(where(dir, 'agents/gc-b', baseSha)), {
      kind: 'unknown',
      reason: 'ref_gone_no_merge_evidence',
    })
  })

  it("a sibling's merge (agents/gc-c-r2) never stands in for the deleted agents/gc-c", () => {
    const dir = revertRepo()
    const baseSha = git(dir, 'rev-parse', 'HEAD')
    mergeShaOnMain(dir, 'agents/gc-c-r2')
    gc(dir, 'agents/gc-c-r2')
    assert.equal(branchLandedOnMainline(where(dir, 'agents/gc-c', baseSha)).kind, 'unknown')
  })

  it('a landing older than the base (reused stream name) is not this work', () => {
    const dir = revertRepo()
    mergeShaOnMain(dir, 'agents/gc-d')
    gc(dir, 'agents/gc-d')
    const baseSha = git(dir, 'rev-parse', 'HEAD')
    assert.equal(branchLandedOnMainline(where(dir, 'agents/gc-d', baseSha)).kind, 'unknown')
  })

  it('a reverted landing stays not landed after the ref is gone', () => {
    const dir = revertRepo()
    const baseSha = git(dir, 'rev-parse', 'HEAD')
    revert(dir, mergeShaOnMain(dir, 'agents/gc-e'))
    gc(dir, 'agents/gc-e')
    assert.deepEqual(branchLandedOnMainline(where(dir, 'agents/gc-e', baseSha)), {
      kind: 'not_landed',
      reason: 'reverted_on_mainline',
    })
  })

  it('overdue --check-git (real process) surfaces the open milestone after branch GC', () => {
    const dir = revertRepo()
    const base = git(dir, 'rev-parse', 'HEAD')
    const cli = fileURLToPath(new URL('../scripts/pending-signoffs.mts', import.meta.url))
    const ledger = join(dir, '.ledger', 'pending-signoffs.jsonl')
    const env = { PATH: process.env.PATH ?? '', HOME: dir, KOVO_PENDING_SIGNOFFS_PATH: ledger }
    const run = (...args: string[]) => ledgerMain(env, args)
    const runProcess = (...args: string[]) =>
      execFileSync(process.execPath, [cli, ...args], { env, encoding: 'utf8' })
    run(
      'register',
      '--room',
      'gc-room',
      '--milestone',
      'm',
      '--branches',
      'agents/gc-f',
      '--base',
      base,
    )
    assert.equal(run('overdue', '--check-git', '--repo', dir), 'no overdue sign-offs\n')
    mergeShaOnMain(dir, 'agents/gc-f')
    gc(dir, 'agents/gc-f')
    assert.match(
      runProcess('overdue', '--check-git', '--repo', dir),
      /^OVERDUE reason=branches_landed open {2}room=gc-room {2}milestone=m/,
    )
  })
})

// 6. landedOnMain revert scan cost: O(N + M) git reads for N tickets against M revert commits, never N x M.
const TICKETS = 40
const REVERTS = 30

interface Ticket {
  readonly branch: string
  readonly sha: string
}

/** git's object id of a `kind` object with `body`. */
const objectId = (kind: string, body: Buffer) =>
  createHash('sha1')
    .update(Buffer.concat([Buffer.from(`${kind} ${body.length}\0`), body]))
    .digest('hex')

/**
 * `TICKETS` merge-train landings, then `REVERTS` reverted unrelated commits, then a revert of ticket 0's merge.
 * The history goes in as ONE `git fast-import` stream with the exact commits porcelain makes (`git merge --no-ff -m`,
 * `git revert --no-edit HEAD`'s `This reverts commit <sha>.` body, so every id is computed up front) plus the reflogs
 * `checkout -b` / `commit` / `merge` write; ticket 0's revert stays a real `git revert -m 1`.
 */
function scanCostRepo(): { dir: string; tickets: Ticket[] } {
  const dir = tempDir('kovo-landed-scan-cost-')
  git(dir, 'init', '-q', '-b', 'main')
  const ZERO = '0'.repeat(40)
  const stream: string[] = []
  const out = (s: string) => stream.push(s)
  let marks = 0
  const nextMark = () => `:${++marks}`
  /** One fast-import blob per distinct content, emitted before the first commit naming it. */
  const blobs = new Map<string, { mark: string; id: string }>()
  const blob = (content: string) => {
    const hit = blobs.get(content)
    if (hit) return hit
    const b = { mark: nextMark(), id: objectId('blob', Buffer.from(content)) }
    blobs.set(content, b)
    out(`blob\nmark ${b.mark}\ndata ${Buffer.byteLength(content)}\n${content}\n`)
    return b
  }
  let at = Math.floor(Date.now() / 1000) - 1000
  const reflog: { ref: string; old: string; id: string; ts: number; msg: string }[] = []
  const files = new Map<string, string>()
  /** fast-import names a commit of this stream only by its mark, never by its (computed) id. */
  const commitMarks = new Map<string, string>()
  const commit = (ref: string, parents: readonly string[], msg: string): string => {
    const names = [...files.keys()].sort()
    const tree = objectId(
      'tree',
      Buffer.concat(
        names.flatMap(n => [
          Buffer.from(`100644 ${n}\0`),
          Buffer.from(blob(files.get(n)!).id, 'hex'),
        ]),
      ),
    )
    const ts = at++
    const who = `t <t@t> ${ts} +0000`
    const head = [
      `tree ${tree}`,
      ...parents.map(p => `parent ${p}`),
      `author ${who}`,
      `committer ${who}`,
    ]
    const id = objectId('commit', Buffer.from(`${head.join('\n')}\n\n${msg}`))
    const mark = nextMark()
    commitMarks.set(id, mark)
    out(
      `commit ${ref}\nmark ${mark}\nauthor ${who}\ncommitter ${who}\ndata ${Buffer.byteLength(msg)}\n${msg}\n`,
    )
    const [first, ...merges] = parents
    if (first) out(`from ${commitMarks.get(first)}\n`)
    for (const m of merges) out(`merge ${commitMarks.get(m)}\n`)
    out('deleteall\n')
    for (const n of names) out(`M 100644 ${blob(files.get(n)!).mark} ${n}\n`)
    out('\n')
    return id
  }
  const log = (ref: string, old: string, id: string, msg: string) =>
    reflog.push({ ref, old, id, ts: at - 1, msg })

  files.set('a.txt', 'a\n')
  let main = commit('refs/heads/main', [], 'init\n')
  log('refs/heads/main', ZERO, main, 'commit (initial): init')
  const tickets: Ticket[] = []
  const merges: string[] = []
  for (let i = 0; i < TICKETS; i++) {
    const branch = `agents/t${i}`
    const ref = `refs/heads/${branch}`
    reflog.push({ ref, old: ZERO, id: main, ts: at, msg: 'branch: Created from main' })
    files.set(`t${i}.txt`, `${i}\n`)
    const sha = commit(ref, [main], `t${i}\n`)
    log(ref, main, sha, `commit: t${i}`)
    tickets.push({ branch, sha })
    const merge = commit('refs/heads/main', [main, sha], `Merge ${branch} (merge batch)\n`)
    log('refs/heads/main', main, merge, `merge ${branch}: Merge made by the 'ort' strategy.`)
    merges.push((main = merge))
  }
  for (let i = 0; i < REVERTS; i++) {
    files.set(`u${i}.txt`, `${i}\n`)
    const work = commit('refs/heads/main', [main], `unrelated ${i}\n`)
    log('refs/heads/main', main, work, `commit: unrelated ${i}`)
    files.delete(`u${i}.txt`)
    const subject = `Revert "unrelated ${i}"`
    const r = commit('refs/heads/main', [work], `${subject}\n\nThis reverts commit ${work}.\n`)
    log('refs/heads/main', work, r, `revert: ${subject}`)
    main = r
  }
  out('done\n')
  execFileSync('git', ['fast-import', '--quiet', '--done'], {
    cwd: dir,
    env: GIT_ENV,
    input: stream.join(''),
  })
  for (const e of reflog) {
    const file = join(dir, '.git', 'logs', e.ref)
    mkdirSync(dirname(file), { recursive: true })
    appendFileSync(file, `${e.old} ${e.id} t <t@t> ${e.ts} +0000\t${e.msg}\n`)
  }
  // The computed ids name what git stored: the tip id hashes the whole chain (every revert body's sha included).
  assert.equal(
    git(dir, 'rev-parse', 'main'),
    main,
    'fast-import history matches the computed commit ids',
  )
  git(dir, 'reset', '-q', '--hard', 'main')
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
  const historyReads = () => historyReadsIn(calls)
  return { counted, calls, historyReads }
}
const historyReadsIn = (calls: readonly string[][]) =>
  calls.filter(a => a[0] === 'log' && a.some(x => x.startsWith('--grep='))).length

/** The orphan sweep's query (merge-train-orphan-lock landedChangedFiles): the train witnessed the ticket sha. */
const judgeTicket = (t: Ticket, run: GitRun): LandedOnMain =>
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
  const { dir, tickets } = scanCostRepo()
  const base = spawnGitRun(dir)
  /**
   * The cold 40-ticket pass on a fresh counting GitRun (so its own empty revert index), run once on first use and
   * shared: case 1 judges its cost, case 2 reruns the same tickets on the same GitRun as its warm pass.
   */
  let coldMemo:
    | { warm: ReturnType<typeof counting>; calls: string[][]; verdicts: LandedOnMain[] }
    | undefined
  const coldPass = () => {
    if (coldMemo) return coldMemo
    const warm = counting(base)
    const verdicts = tickets.map(t => judgeTicket(t, warm.counted))
    return (coldMemo = { warm, calls: [...warm.calls], verdicts })
  }

  it('one history read per main head; 40 tickets cost far below 40x one ticket', () => {
    const one = counting(base)
    judgeTicket(tickets[TICKETS - 1]!, one.counted)
    const { calls: allCalls, verdicts } = coldPass()

    assert.equal(one.historyReads(), 1)
    assert.equal(historyReadsIn(allCalls), 1, 'no ticket walks the history on its own')
    assert.ok(
      allCalls.length < TICKETS * one.calls.length,
      `${TICKETS} tickets: ${allCalls.length} calls vs 1 ticket: ${one.calls.length}`,
    )
    const perExtraTicket = (allCalls.length - one.calls.length) / (TICKETS - 1)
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
    const { warm, calls: coldCalls } = coldPass()
    const reverts = new Set(
      git(dir, 'log', '--format=%H', '--grep=This reverts commit ', 'main').split('\n'),
    )
    const cold = coldCalls.length
    assert.equal(warm.calls.length, cold, 'the warm GitRun has seen exactly the cold pass')
    for (const t of tickets) judgeTicket(t, warm.counted)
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
