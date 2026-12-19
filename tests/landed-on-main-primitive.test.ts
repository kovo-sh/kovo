/**
 * QA bug-hunt 77b38ef76: the ONE landed-on-main primitive (scripts/lib/landed-on-main.mts) plus the two fail-open
 * neighbours fixed with it: the parked-dispatcher go-claim (kovo-dispatch-queue-claim.mts) and `withMergeLock`
 * keeping the work's outcome when the lock release fails. Real git in a temp repo; no network, no LLM.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  type LandedOnMainQuery,
  type LandingRecord,
  landedOnMain,
  readTrainLandingRecords,
  spawnGitRun,
} from '../scripts/lib/landed-on-main.mts'
import { tryQueueClaim } from '../scripts/lib/kovo-dispatch-queue-claim.mts'

const lockMod = (await import(
  new URL('../scripts/lib/kovo-dispatch-merge-lock.mjs', import.meta.url).href
)) as {
  withMergeLock(dir: string, fn: () => unknown, deps?: Record<string, unknown>): Promise<unknown>
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function repo() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-landed-on-main-')))
  roots.push(root)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', root, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'core.logAllRefUpdates', 'true')
  const commit = (file: string) => {
    writeFileSync(join(root, file), `${file}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', file)
    return git('rev-parse', 'HEAD')
  }
  commit('base')
  /** `agents/<name>` cut from main with `n` own commits; back on main afterwards. */
  const branch = (name: string, n: number) => {
    git('switch', '-q', '-c', `agents/${name}`)
    for (let i = 0; i < n; i++) commit(`${name}-${i}`)
    git('switch', '-q', 'main')
    return git('rev-parse', `agents/${name}`)
  }
  const check = (name: string, over: Partial<LandedOnMainQuery> = {}) =>
    landedOnMain(
      {
        branch: `agents/${name}`,
        tipRefs: [`refs/heads/agents/${name}`],
        mainRefs: ['refs/heads/main'],
        landingRecords: [],
        witnessedTip: null,
        freshness: { kind: 'committed-since', since: '2000-01-01T00:00:00.000Z' },
        ...over,
      },
      spawnGitRun(root),
    )
  return { root, git, commit, branch, check }
}

describe('landedOnMain (real git)', () => {
  it('a commit-less (freshly cut) branch is no_own_commits, never landed', () => {
    const r = repo()
    const tip = r.branch('fresh', 0)
    assert.deepEqual(r.check('fresh'), { kind: 'no_own_commits', tip })
    r.commit('main-moves-on') // still an ancestor of main, still not a landing
    assert.deepEqual(r.check('fresh'), { kind: 'no_own_commits', tip })
  })

  it('own commits: pending off main, landed by merge or by fast-forward (reflog fork point)', () => {
    const r = repo()
    const fork = r.git('rev-parse', 'main')
    const merged = r.branch('merged', 2)
    const ff = r.branch('ff', 1)
    assert.deepEqual(r.check('merged'), { kind: 'pending', tip: merged, reason: 'not_on_main' })
    r.git('merge', '-q', '--ff-only', 'agents/ff')
    r.commit('later')
    r.git('merge', '-q', '--no-ff', '-m', 'Merge agents/merged (merge batch)', 'agents/merged')
    const mergeCommit = r.git('rev-parse', 'main')
    r.commit('after-merge') // landedAt stays the commit that brought the tip in, not main's head
    assert.deepEqual(r.check('merged'), {
      kind: 'landed',
      via: 'merge',
      tip: merged,
      mainRef: 'refs/heads/main',
      base: fork,
      landedAt: mergeCommit,
    })
    assert.deepEqual(r.check('ff'), {
      kind: 'landed',
      via: 'fast-forward',
      tip: ff,
      mainRef: 'refs/heads/main',
      base: fork,
      landedAt: ff,
    })
  })

  it('a first-parent tip without a reflog is pending fork_point_unknown unless its tip was witnessed', () => {
    const r = repo()
    const tip = r.branch('nolog', 1)
    r.git('merge', '-q', '--ff-only', 'agents/nolog')
    unlinkSync(join(r.root, '.git', 'logs', 'refs', 'heads', 'agents', 'nolog'))
    assert.deepEqual(r.check('nolog'), { kind: 'pending', tip, reason: 'fork_point_unknown' })
    const witnessed = r.check('nolog', { witnessedTip: tip })
    assert.equal(witnessed.kind === 'landed' && witnessed.via, 'fast-forward')
  })

  it('a reused stream name with a different tip is not landed (old subject and record do not count)', () => {
    const r = repo()
    const old = r.branch('reuse', 1)
    r.git('merge', '-q', '--no-ff', '-m', 'Merge agents/reuse (merge batch)', 'agents/reuse')
    r.git('branch', '-q', '-D', 'agents/reuse')
    const records: LandingRecord[] = [{ branch: 'agents/reuse', sha: old }]
    const fresh = r.branch('reuse', 0)
    assert.notEqual(fresh, old)
    assert.deepEqual(r.check('reuse', { landingRecords: records }), {
      kind: 'no_own_commits',
      tip: fresh,
    })
    r.git('branch', '-q', '-D', 'agents/reuse')
    assert.deepEqual(r.check('reuse', { landingRecords: records }), { kind: 'missing' })
  })

  it('committed-since: a tip committed before `since` is stale on every arm (merge, fast-forward, record)', () => {
    const r = repo()
    const merged = r.branch('m', 1)
    const ff = r.branch('f', 1)
    r.git('merge', '-q', '--ff-only', 'agents/f')
    r.git('merge', '-q', '--no-ff', '-m', 'Merge agents/m (merge batch)', 'agents/m')
    const record = r.branch('rec', 1)
    const records = [{ branch: 'agents/rec', sha: record }]
    const past = { kind: 'committed-since', since: '2000-01-01T00:00:00.000Z' } as const
    const future = {
      kind: 'committed-since',
      since: new Date(Date.now() + 3_600_000).toISOString(),
    } as const
    assert.equal(r.check('m', { freshness: past }).kind, 'landed')
    assert.equal(r.check('f', { freshness: past }).kind, 'landed')
    assert.equal(r.check('rec', { freshness: past, landingRecords: records }).kind, 'landed')
    assert.deepEqual(r.check('m', { freshness: future }), {
      kind: 'pending',
      tip: merged,
      reason: 'stale_tip',
    })
    assert.deepEqual(r.check('f', { freshness: future }), {
      kind: 'pending',
      tip: ff,
      reason: 'stale_tip',
    })
    assert.deepEqual(r.check('rec', { freshness: future, landingRecords: records }), {
      kind: 'pending',
      tip: record,
      reason: 'stale_tip',
    })
    assert.throws(
      () => r.check('m', { freshness: { kind: 'committed-since', since: 'yesterday-ish' } }),
      /not ISO-8601/,
    )
  })

  it('QA 05f8bdf44: exact-tip binds the one tip; a witnessed tip is exempt from committed-since', () => {
    const r = repo()
    const old = r.branch('x', 1)
    r.git('merge', '-q', '--no-ff', '-m', 'Merge agents/x (merge batch)', 'agents/x')
    assert.equal(r.check('x', { freshness: { kind: 'exact-tip', tip: old } }).kind, 'landed')
    const other = { kind: 'exact-tip', tip: 'f'.repeat(40) } as const
    assert.deepEqual(r.check('x', { freshness: other }), {
      kind: 'pending',
      tip: old,
      reason: 'other_tip',
    })
    const since = new Date(Date.now() + 3_600_000).toISOString()
    const future = { kind: 'committed-since', since } as const
    const later = r.branch('y', 1)
    // Off main, a stale tip reads not_on_main (so a waiter can witness it), never stale_tip.
    assert.deepEqual(r.check('y', { freshness: future }), {
      kind: 'pending',
      tip: later,
      reason: 'not_on_main',
    })
    r.git('merge', '-q', '--no-ff', '-m', 'Merge agents/y (merge batch)', 'agents/y')
    assert.equal(r.check('y', { freshness: future }).kind, 'pending')
    // Seen off main at/after the anchor: its landing is newer than the anchor, whatever its commit time.
    assert.equal(r.check('y', { freshness: future, witnessedTip: later }).kind, 'landed')
  })

  it('a landing record counts only for this branch AND this tip (squash landing)', () => {
    const r = repo()
    const tip = r.branch('squash', 1)
    r.git('merge', '-q', '--squash', 'agents/squash')
    r.git('commit', '-q', '-m', 'Merge agents/squash (merge batch)')
    assert.equal(r.check('squash').kind, 'pending', 'a merge subject alone is no landing')
    const wrongTip = [{ branch: 'agents/squash', sha: 'f'.repeat(40) }]
    const wrongBranch = [{ branch: 'agents/other', sha: tip }]
    assert.equal(
      r.check('squash', { landingRecords: [...wrongTip, ...wrongBranch] }).kind,
      'pending',
    )
    assert.deepEqual(
      r.check('squash', { landingRecords: [{ branch: 'agents/squash', sha: tip }] }),
      {
        kind: 'landed',
        via: 'landing-record',
        tip,
        mainRef: null,
        base: null,
        landedAt: null, // squashed: no main commit contains the tip
      },
    )
  })

  it('readTrainLandingRecords keeps only MERGED landed tickets with a full sha', () => {
    const r = repo()
    const file = join(r.root, 'merge-train-queue.json')
    assert.deepEqual(readTrainLandingRecords(file), [], 'absent queue file: no records')
    const sha = 'a'.repeat(40)
    const entries = [
      { branch: 'agents/a', sha, state: 'landed', status: 'MERGED' },
      { branch: 'agents/b', sha, state: 'landed', status: 'NOOP' },
      { branch: 'agents/c', sha, state: 'queued', status: null },
      { branch: 'agents/d', sha: 'abc', state: 'landed', status: 'MERGED' },
    ]
    writeFileSync(file, JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries }))
    assert.deepEqual(readTrainLandingRecords(file), [{ branch: 'agents/a', sha }])
    writeFileSync(file, '{')
    assert.throws(() => readTrainLandingRecords(file))
  })
})

describe('queue go-claim', () => {
  it('two dispatchers racing for one stream: exactly one claims; the other claims after release', () => {
    const r = repo()
    const runs = join(r.root, 'runs')
    mkdirSync(runs)
    const deps = (pid: number) => ({
      pid,
      isPidAlive: () => true,
      overlap: (a: string, b: string) => a === b,
    })
    const mine = { streams: ['agents/s'], files: [], exclusive: true, key: 'k' }
    const a = tryQueueClaim(runs, mine, deps(101))
    const b = tryQueueClaim(runs, { ...mine, streams: ['s'] }, deps(102))
    assert.equal(a.kind, 'claimed')
    assert.deepEqual(b, { kind: 'blocked', why: 'claim:101(stream:s)' })
    const excl = (stream: string) => ({
      streams: [stream],
      files: ['x.ts'],
      exclusive: true,
      key: 'k',
    })
    const c = tryQueueClaim(runs, excl('other'), deps(103))
    assert.equal(c.kind, 'claimed', 'disjoint streams and leases both proceed')
    const d = tryQueueClaim(runs, excl('d'), deps(104))
    assert.deepEqual(d, { kind: 'blocked', why: 'claim:103(x.ts)' })
    // Optimistic leases: two NON-exclusive reservations over the same file both proceed.
    const soft = (stream: string) => ({
      streams: [stream],
      files: ['y.ts'],
      exclusive: false,
      key: 'k',
    })
    assert.equal(tryQueueClaim(runs, soft('e'), deps(105)).kind, 'claimed')
    assert.equal(tryQueueClaim(runs, soft('g'), deps(106)).kind, 'claimed')
    if (a.kind === 'claimed') a.release()
    const again = { streams: ['s'], files: [], exclusive: true, key: 'k' }
    assert.equal(tryQueueClaim(runs, again, deps(102)).kind, 'claimed')
  })

  it('a dead holder reservation is pruned on sight', () => {
    const r = repo()
    const runs = join(r.root, 'runs')
    const dead = spawnSync(process.execPath, ['-e', '0']).pid!
    const alive = (pid: number) => pid !== dead
    const overlap = (a: string, b: string) => a === b
    const mine = { streams: ['s'], files: [], exclusive: true, key: 'k' }
    assert.equal(
      tryQueueClaim(runs, mine, { pid: dead, isPidAlive: () => true, overlap }).kind,
      'claimed',
    )
    assert.equal(
      tryQueueClaim(runs, mine, { pid: 202, isPidAlive: alive, overlap }).kind,
      'claimed',
    )
  })
})

describe('withMergeLock release failure', () => {
  it(
    'keeps the work result and logs MERGE_LOCK_RELEASE_FAILED',
    { skip: process.getuid?.() === 0 },
    async () => {
      const r = repo()
      const lock = join(r.root, 'kovo-dispatch-merge.lock')
      const lines: string[] = []
      try {
        const out = await lockMod.withMergeLock(
          lock,
          () => {
            chmodSync(lock, 0o500) // owner.json can no longer be unlinked: the release throws EACCES
            return 'gate-result'
          },
          { say: (l: string) => lines.push(l) },
        )
        assert.equal(out, 'gate-result')
        assert.match(
          lines.join('\n'),
          /MERGE_LOCK_RELEASE_FAILED lock=.*kovo-dispatch-merge\.lock error=/,
        )
      } finally {
        chmodSync(lock, 0o700)
      }
    },
  )
})
