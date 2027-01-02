/**
 * The kernel-review checks of one landing group run beside each other in the preflight (merge-batch-preflight.mts):
 *   - every check is under way before any answers, each on its own range and its own commit, with no worktree made for it;
 *   - the first refused member in compose order is settled, and everything composed on top of it is merged and checked
 *     again without it: what those checks (or merges) said before names nothing;
 *   - no check and no worktree outlives the preflight, whichever way it ends.
 * Hermetic: real temp git repo + real runMergeBatch; injected kernel review, gate and clock.
 */
import { type TestContext, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { setImmediate as loopTurn } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { ReviewedTree } from '../scripts/lib/kernel-check-offload.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'together',
  GIT_AUTHOR_EMAIL: 'together@test.local',
  GIT_COMMITTER_NAME: 'together',
  GIT_COMMITTER_EMAIL: 'together@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const NAMES = ['b1', 'b2', 'b3', 'b4']
const PASS = { kind: 'pass', ok: true, note: '' }

type Row = { branch: string; status: string; sha: string; note: string; outcome: string }
type ReviewReq = ReviewedTree & { base: string; branch: string; stop: AbortSignal | null }
/** What the preflight asks: always about a commit. */
type CommitReq = Extract<ReviewReq, { kind: 'commit' }>
type Review = (r: CommitReq) => object | Promise<object>

/** main plus `b1`..`b4`, each adding `<name>.txt`; `files` replaces what a branch writes. */
function scratch(t: TestContext, files: Readonly<Record<string, Record<string, string>>> = {}) {
  const [repo, stateDir, tmp] = ['repo', 'state', 'tmp'].map(k =>
    mkdtempSync(join(tmpdir(), `kovo-reviews-together-${k}-`)),
  ) as [string, string, string]
  const before = process.env.KOVO_TMPDIR
  process.env.KOVO_TMPDIR = tmp // the preflight's worktrees go here, so a leaked one is seen
  t.after(() => {
    if (before === undefined) delete process.env.KOVO_TMPDIR
    else process.env.KOVO_TMPDIR = before
    for (const d of [repo, stateDir, tmp]) rmSync(d, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (content: Record<string, string>, msg: string) => {
    for (const [f, text] of Object.entries(content)) writeFileSync(join(repo, f), text)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit({ 'base.txt': 'base\n' }, 'base')
  for (const n of NAMES) {
    git('checkout', '-q', '-b', n, 'main')
    commit(files[n] ?? { [`${n}.txt`]: `${n}\n` }, n)
  }
  git('checkout', '-q', 'main')
  return { repo, stateDir, tmp, git, main: git('rev-parse', 'main') }
}
type Env = ReturnType<typeof scratch>

/** The members whose file the commit `sha` holds. */
const inCommit = (e: Env, sha: string) => {
  const files = e.git('ls-tree', '--name-only', sha).split('\n')
  return NAMES.filter(n => files.includes(`${n}.txt`))
}

/** One batch of the four; `review` answers the preflight's checks only (a landing tip's review passes). */
async function runBatch(e: Env, review: Review, now: () => number = Date.now) {
  let stderr = ''
  const realWrite = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderr += String(chunk)
    return true
  }) as typeof process.stderr.write
  try {
    const s = await mb.runMergeBatch(
      {
        repo: e.repo,
        branches: NAMES,
        base: 'main',
        remoteGate: 'off',
        stateDir: e.stateDir,
        opusReview: false,
      },
      {
        gate: async () => ({ ok: true }),
        kernelReview: (r: ReviewReq) => (r.kind === 'commit' ? review(r) : PASS),
        landingChecks: async () => ({ ok: true, reason: '' }),
        skipSync: true,
        now,
      },
    )
    const rows = Object.fromEntries((s.results as Row[]).map(r => [r.branch, r]))
    return { rows: rows as Record<string, Row>, stderr }
  } finally {
    process.stderr.write = realWrite
  }
}

function assertNoWorktreeLeft(e: Env) {
  assert.deepEqual(readdirSync(e.tmp), [], 'no worktree folder is left')
  assert.equal(e.git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
}

const statuses = (rows: Record<string, Row>) => NAMES.map(n => rows[n]?.status)

/** A check that ends only when it is stopped. */
const untilStopped = (r: CommitReq) =>
  new Promise<object>((_, rej) => {
    assert.ok(r.stop, 'a check beside others can be stopped')
    r.stop.addEventListener('abort', () => rej(r.stop?.reason), { once: true })
  })

test('all four checks are under way before one answers, each on its own range and tree', async t => {
  const e = scratch(t)
  const allStarted = Promise.withResolvers<void>()
  const release = Promise.withResolvers<void>()
  const seen: { branch: string; base: string; head: string; tree: string[] }[] = []
  let started = 0
  let clock = 1_000_000
  const batch = runBatch(
    e,
    async r => {
      if (++started === NAMES.length) allStarted.resolve()
      await release.promise // every later merge is done by now
      const tree = inCommit(e, r.commit)
      seen.push({ branch: r.branch, base: r.base, head: r.commit, tree })
      return PASS
    },
    () => clock,
  )
  await allStarted.promise
  await loopTurn() // the preflight waits for the first answer
  clock += 6000
  release.resolve()
  const { rows, stderr } = await batch

  assert.deepEqual(statuses(rows), ['MERGED', 'MERGED', 'MERGED', 'MERGED'])
  const of = (b: string) => seen.find(s => s.branch === b)!
  assert.equal(seen.length, NAMES.length, 'one check per branch')
  assert.equal(of('b1').base, e.main)
  for (const [i, n] of NAMES.entries()) {
    assert.deepEqual(of(n).tree, NAMES.slice(0, i + 1), `${n} reads the tree of its own merge`)
    assert.deepEqual(inCommit(e, of(n).head), NAMES.slice(0, i + 1))
    if (i > 0) assert.equal(of(n).base, of(NAMES[i - 1]!).head, `${n} starts where the last ended`)
  }
  assert.match(stderr, /\bpreflight_review:6\.0\b/, 'the wall time of the wait, not the sum')
  assertNoWorktreeLeft(e)
})

test('a group of four makes no worktree besides the one it merges in', async t => {
  const e = scratch(t)
  const during: string[][] = []
  const { rows } = await runBatch(e, async r => {
    await loopTurn()
    during.push(readdirSync(e.tmp))
    assert.equal(e.git('rev-parse', `${r.commit}^{commit}`), r.commit, 'an exact commit')
    return PASS
  })
  assert.deepEqual(statuses(rows), ['MERGED', 'MERGED', 'MERGED', 'MERGED'])
  assert.equal(during.length, NAMES.length)
  for (const dirs of during) {
    assert.equal(dirs.length, 1, dirs.join())
    assert.match(dirs[0]!, /^kovo-merge-batch-pre-/)
  }
  assertNoWorktreeLeft(e)
})

test('a violation blocks its member; those composed on top of it are checked again without it', async t => {
  const e = scratch(t)
  const seen: { branch: string; on: string[] }[] = []
  const { rows } = await runBatch(e, r => {
    const on = inCommit(e, r.base)
    seen.push({ branch: r.branch, on })
    if (r.branch === 'b2') return { kind: 'violation', ok: false, note: 'own refusal' }
    if (r.branch === 'b3' && on.includes('b2'))
      return { kind: 'violation', ok: false, note: 'only because of b2' }
    return PASS
  })
  assert.deepEqual(statuses(rows), ['MERGED', 'BLOCKED_KERNEL_REVIEW', 'MERGED', 'MERGED'])
  assert.equal(rows.b2?.note, 'own refusal')
  const on = (b: string) => seen.filter(s => s.branch === b).map(s => s.on)
  assert.deepEqual(on('b1'), [[]], 'the member ahead keeps its answer')
  assert.deepEqual(on('b2'), [['b1'], []], 'refused in the batch, then alone')
  assert.deepEqual(on('b3'), [['b1', 'b2'], ['b1']])
  assert.deepEqual(on('b4'), [
    ['b1', 'b2', 'b3'],
    ['b1', 'b3'],
  ])
  assert.deepEqual(inCommit(e, 'main'), ['b1', 'b3', 'b4'])
  assertNoWorktreeLeft(e)
})

test('a pass given on top of a refused member does not count: the new check decides', async t => {
  const e = scratch(t)
  const { rows } = await runBatch(e, r => {
    const refused = r.branch === 'b2' || (r.branch === 'b3' && !inCommit(e, r.base).includes('b2'))
    return refused ? { kind: 'violation', ok: false, note: `${r.branch} refused` } : PASS
  })
  assert.deepEqual(statuses(rows), [
    'MERGED',
    'BLOCKED_KERNEL_REVIEW',
    'BLOCKED_KERNEL_REVIEW',
    'MERGED',
  ])
})

test('an infra fault re-queues its member unblamed and stops the checks on top of it', async t => {
  const e = scratch(t)
  let stopped = 0
  const { rows, stderr } = await runBatch(e, r => {
    if (r.branch === 'b2')
      return { kind: 'infra_fault', ok: false, fault: 'no_verdict', note: 'checker lost' }
    if (!inCommit(e, r.base).includes('b2')) return PASS
    r.stop?.addEventListener('abort', () => (stopped += 1))
    return untilStopped(r)
  })
  assert.deepEqual(statuses(rows), ['MERGED', 'GATE_UNAVAILABLE', 'MERGED', 'MERGED'])
  assert.equal(rows.b2?.outcome, 'infra_fault')
  assert.match(rows.b2?.note ?? '', /review faulted: checker lost/)
  assert.equal(stopped, 2)
  assert.equal(stderr.match(/MERGE_INFRA_FAULT/g)?.length, 1, 'a stopped check is no fault')
  assertNoWorktreeLeft(e)
})

test('a merge conflict in the middle is deferred and the others go on', async t => {
  const e = scratch(t, {
    b1: { 'b1.txt': 'b1\n', 'shared.txt': 'one\n' },
    b3: { 'b3.txt': 'b3\n', 'shared.txt': 'three\n' },
  })
  const seen: string[] = []
  const { rows } = await runBatch(e, r => {
    seen.push(`${r.branch} on ${inCommit(e, r.base).join()}`)
    return PASS
  })
  assert.deepEqual(statuses(rows), ['MERGED', 'MERGED', 'CONFLICT_DEFERRED', 'MERGED'])
  assert.match(rows.b3?.note ?? '', /an earlier batch branch/)
  assert.deepEqual(seen.sort(), ['b1 on ', 'b2 on b1', 'b4 on b1,b2'])
  assertNoWorktreeLeft(e)
})

test('a conflict with a refused member alone is not held against the later one', async t => {
  const e = scratch(t, {
    b2: { 'b2.txt': 'b2\n', 'shared.txt': 'two\n' },
    b3: { 'b3.txt': 'b3\n', 'shared.txt': 'three\n' },
  })
  const { rows } = await runBatch(e, r =>
    r.branch === 'b2' ? { kind: 'violation', ok: false, note: 'own refusal' } : PASS,
  )
  assert.deepEqual(statuses(rows), ['MERGED', 'BLOCKED_KERNEL_REVIEW', 'MERGED', 'MERGED'])
})

test('a check that throws ends the run with no check running and no worktree left', async t => {
  const e = scratch(t)
  let running = 0
  const batch = runBatch(e, async r => {
    if (r.branch === 'b1') return PASS
    if (r.branch === 'b2') throw new Error('checker broke')
    running += 1
    try {
      return await untilStopped(r)
    } finally {
      await loopTurn() // a stopped child takes a moment to end
      running -= 1
    }
  })
  await assert.rejects(batch, /checker broke/)
  assert.equal(running, 0)
  assertNoWorktreeLeft(e)
  assert.equal(e.git('rev-parse', 'main'), e.main, 'nothing landed')
})
