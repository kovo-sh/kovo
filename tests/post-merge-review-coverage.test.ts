/**
 * Landed commits no review row holds (scripts/lib/post-merge-review-coverage.mts): the release check blocks on them, and
 * the next batch or consumer start reviews each landing by itself (post-merge-review-gaps.mts). Real CLIs, git and ledger.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { type CommitGraph, coverageOf } from '../scripts/lib/post-merge-review-coverage.mts'
import { reviewGaps, reviewGapsAtConsumerStart } from '../scripts/lib/post-merge-review-gaps.mts'
import { type LedgerRecord, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'
import { reviewStart } from './helpers/force-land-in-process.ts'
import { landsOnlyA, world } from './helpers/killed-merge-batch.ts'
import { ABSENT, ENV, fixture, TS } from './helpers/release-scope-rig.ts'
import { startForTest } from './helpers/spawn-async.ts'

type Fixture = ReturnType<typeof fixture>
const DAEMON = resolve(import.meta.dirname, '../scripts/merge-queue-daemon.mjs')

const done = (base: string, head: string): LedgerRecord => ({
  ...{ kind: 'review_done', reviewId: `rv-${base}-${head}`, base, head, landed: ['agents/a'] },
  ...{ ts: TS, verdict: 'PASS', findings: 0, openP0: 0 },
})
/** Lands `branch`, which changes `file`, on main with a merge of its own; no review row. */
function land(f: Fixture, branch: string, file: string) {
  f.git('branch', branch, 'main')
  mkdirSync(dirname(join(f.repo, file)), { recursive: true })
  const own = f.write(branch, file, `${branch}\n`, `feat: ${branch}`)
  const base = f.git('rev-parse', 'main')
  f.git('merge', '-q', '--no-ff', '-m', `Merge branch '${branch}' into HEAD`, branch)
  return { base, own, landing: f.git('rev-parse', 'main') }
}
const unreviewed = (f: Fixture, commit: string) => {
  const { code, json } = f.check('--commit', commit)
  const { coverage } = json
  assert.equal(coverage.kind, 'read')
  assert.equal(code, coverage.unreviewed.length > 0 ? 1 : 0)
  return coverage.unreviewed.map((u: { commits: string[] }) => u.commits)
}

test('control: a batch that runs to its end starts the review of what it landed', async t => {
  const pc = world(t)
  const batch = await landsOnlyA(pc)
  batch.answer('b', false)
  const [code] = await batch.closed
  assert.equal(code, 0, batch.err())
  assert.equal(pc.reviewsOf(pc.shas.a), 1, 'the review of A is started')
  assert.equal(pc.releaseCheck().passes, false, 'a release waits for it')
  pc.reviewsEnd()
  const { passes, out } = pc.releaseCheck()
  assert.ok(passes, out)
  pc.stayedHere()
})

test('a commit whose batch was killed after its push is reviewed, or holds the release', async t => {
  const pc = world(t)
  const first = await landsOnlyA(pc)
  first.kill()
  const [, signal] = await first.closed
  assert.equal(signal, 'SIGKILL')
  const killed = pc.releaseCheck()
  assert.ok(!killed.passes && killed.out.includes(`UNREVIEWED ${pc.shas.a}`), killed.out)

  const second = pc.batch('b')
  assert.equal(await second.gates(), 'b')
  second.answer('b', true)
  const [code] = await second.closed
  assert.equal(code, 0, second.err())
  assert.ok(pc.onOrigin(pc.shas.b), second.err())
  pc.reviewsEnd()
  assert.ok(pc.reviewsOf(pc.shas.b) > 0, 'the second batch has its review')

  pc.stayedHere()

  const isReviewed = pc.reviewsOf(pc.shas.a) > 0
  const { passes, out } = pc.releaseCheck()
  assert.ok(isReviewed || !passes, `nothing reviews A, and the release check passes: ${out}`)
  assert.ok(isReviewed && passes, `the next batch reviews A, and the release is free: ${out}`)
})

test('a landing path that wrote no row blocks the release that holds it, named with its review', t => {
  const f = fixture(t)
  f.file(done(f.m[0], f.m[4]))
  const { base, own, landing } = land(f, 'agents/heal', 'src/heal.ts')
  const after = f.commit('later')
  f.file(done(landing, after))
  assert.deepEqual(unreviewed(f, after), [[landing, own]])
  assert.equal(f.check('--commit', after, '--snapshot-pending-wait').code, 1)
  const { code, lines } = f.checkText('--commit', after)
  const line = lines.find(l => l.startsWith('UNREVIEWED '))
  assert.equal(code, 1)
  assert.ok(
    line?.includes(own) && line.includes(`--base ${base} --head ${landing} `),
    lines.join('\n'),
  )
  assert.deepEqual(unreviewed(f, f.m[4]), [], 'an older release does not hold it')
  f.file(done(base, landing))
  assert.deepEqual(unreviewed(f, after), [])
})

test("a fast-forwarded branch whose range was reviewed leaves no gap on main's line", t => {
  const f = fixture(t)
  f.file(done(f.m[0], f.m[4]))
  f.git('checkout', '-q', '-b', 'agents/ff')
  const own = ['one', 'two', 'three'].map(f.commit)
  f.git('checkout', '-q', 'main')
  f.git('merge', '-q', '--ff-only', 'agents/ff')
  assert.deepEqual(unreviewed(f, own[2]!), [[own[0]], [own[1]], [own[2]]], 'control: no row yet')
  f.file(done(f.m[4], own[2]!))
  assert.deepEqual(unreviewed(f, own[2]!), [])
})

test('a release from inside a reviewed range passes, and so does one with commits of its own', t => {
  const f = fixture(t)
  f.file(done(f.m[0], f.m[4]))
  assert.deepEqual(unreviewed(f, f.m[2]), [])
  assert.deepEqual(unreviewed(f, f.release), [])
  const { code, lines } = f.checkText('--commit', f.release)
  const own = lines.filter(l => l.startsWith('NOT_LANDED '))
  assert.deepEqual([code, own.length], [0, 1])
  assert.ok(own[0]!.includes(f.release))
})

test('a row that names a commit git does not know holds nothing', t => {
  const f = fixture(t)
  f.file(done(f.m[0], f.m[1]), done(ABSENT, f.m[4]), done(f.m[1], ABSENT))
  assert.deepEqual(unreviewed(f, f.m[4]), [[f.m[2]], [f.m[3]], [f.m[4]]])
})

test('a history git cannot read whole, or a repository without main, blocks', t => {
  const f = fixture(t)
  f.file(done(f.m[0], f.m[4]))
  const shallow = join(f.dir, 'shallow')
  const args = ['clone', '-q', '--depth', '2', `file://${f.repo}`, shallow]
  execFileSync('git', args, { env: ENV, stdio: 'pipe' })
  const cut = f.checkIn(shallow, '--commit', f.m[4])
  assert.deepEqual([cut.code, cut.json.coverage.kind], [1, 'unreadable'])
  f.git('checkout', '-q', '--detach')
  f.git('branch', '-D', 'main')
  const { code, json } = f.check('--commit', f.m[4])
  assert.deepEqual([code, json.coverage.kind], [1, 'unreadable'])
})

/** Two landings without a row, and a reviewed one between them. */
function twoGaps(t: TestContext) {
  const f = fixture(t)
  f.file(done(f.m[0], f.m[4]))
  const old = land(f, 'agents/old', 'src/old.ts')
  const between = f.commit('between')
  f.file(done(old.landing, between))
  const late = land(f, 'agents/late', 'src/late.ts')
  const state = join(f.dir, 'state')
  const queueFile = join(state, 'review-queue.json')
  return { f, old, late, target: { repo: f.repo, base: 'main', stateDir: state, queueFile } }
}
const started = (f: Fixture) =>
  readLedger(f.ledger).records.flatMap(r =>
    r.kind === 'review_started' ? [[r.base, r.head, ...r.landed]] : [],
  )

test('each gap is reviewed by itself, from its first parent, and only once', t => {
  const { f, old, late, target } = twoGaps(t)
  const review = reviewStart()
  const said: string[] = []
  const say = (line: string) => void said.push(line)
  reviewGaps(target, review.start, say)
  const ranges = [
    [old.base, old.landing, 'agents/old'],
    [late.base, late.landing, 'agents/late'],
  ]
  assert.deepEqual(started(f), ranges, said.join('\n'))
  assert.ok(review.children[0]!.includes(`agents/old=${old.own}`))
  reviewGaps(target, review.start, say)
  assert.deepEqual([started(f), review.children.length], [ranges, 2])
})

test('a consumer start leaves a running landing to its batch, and reviews the gaps of a dead one', t => {
  const { f, target } = twoGaps(t)
  const review = reviewStart()
  const said: string[] = []
  const at = (pid: number | null) =>
    reviewGapsAtConsumerStart(
      target,
      () => pid,
      review.start,
      line => void said.push(line),
    )
  at(4242)
  assert.deepEqual(started(f), [])
  assert.match(said.join('\n'), /POST_MERGE_REVIEW_GAPS_LEFT .*pid=4242/)
  at(null)
  assert.equal(started(f).length, 2)
})

test('the real consumer writes the row of a landing without one when it starts', async t => {
  const f = fixture(t)
  f.file(done(f.m[0], f.m[4]))
  // Only a test file: the real start ledgers it as skipped, so no review child runs. Were one to run, it has a stub for a
  // reviewer and no credential.
  const { base, landing } = land(f, 'agents/heal', 'tests/heal.test.ts')
  const state = join(f.dir, 'state')
  const bin = join(f.dir, 'bin')
  mkdirSync(bin)
  for (const program of ['ssh', 'claude', 'codex', 'gemini', 'agy', 'rsync'])
    writeFileSync(join(bin, program), '#!/bin/sh\nexit 1\n', { mode: 0o755 })
  const pool = join(f.dir, 'pool.json')
  writeFileSync(pool, JSON.stringify({ nodes: [{ name: 'local', local: true }] }))
  const env = {
    ...{ ...ENV, HOME: f.dir, PATH: `${bin}:${process.env.PATH}`, KOVO_SSH_BIN: join(bin, 'ssh') },
    ...{ KOVO_POOL_CONFIG: pool, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
    ...{ KOVO_TMPDIR: join(f.dir, 'tmp'), KOVO_NO_OPUS_REVIEW: undefined },
    ...{ KOVO_POST_MERGE_P0_AUTODISPATCH: '0', KOVO_OPUS_REVIEW_CMD: 'exit 1' },
    ...{ KOVO_DISPATCH_CLAUDE_BIN: join(bin, 'claude'), KOVO_COMPUTE_POOL: undefined },
    ...{ ANTHROPIC_AUTH_TOKEN: undefined, ANTHROPIC_API_KEY: undefined },
    ...{ ANTHROPIC_BASE_URL: undefined, CLAUDE_CODE_OAUTH_TOKEN: undefined },
  }
  const args = [DAEMON, '--daemon', '--no-push', '--repo', f.repo, '--remote-gate', 'local']
  const { child, stop } = startForTest(t, process.execPath, [...args, '--interval', '3600'], {
    ...{ cwd: f.repo, env },
  })
  let err = ''
  child.stderr?.on('data', chunk => (err += String(chunk)))
  const rows = () => readLedger(f.ledger).records.slice(1)
  while (rows().length === 0 && child.exitCode === null) await delay(20)
  await stop()
  const [r, ...more] = rows()
  assert.deepEqual(more, [], err)
  assert.ok(r?.kind === 'review_skipped', err)
  assert.deepEqual(
    [r.base, r.head, r.landed, r.reason],
    [base, landing, ['agents/heal'], 'no_prod_files'],
  )
})

test('the ranges hold exactly what git says they hold, over random histories', () => {
  let seed = 7
  const random = (n: number) => (seed = (seed * 48271) % 2147483647) % n
  for (let round = 0; round < 200; round += 1) {
    const n = 30
    // Index 0 is the newest; a parent always comes later, and the last commit is the only root.
    const parents = Array.from({ length: n }, (_, i) => {
      if (i === n - 1) return []
      const pick = () => i + 1 + random(Math.min(6, n - 1 - i))
      return [...new Set(random(3) === 0 ? [pick(), pick()] : [pick()])]
    })
    const shas = parents.map((_, i) => String(i).padStart(40, '0'))
    const graph: CommitGraph = { shas, parents, indexOf: sha => shas.indexOf(sha) }
    const history = (i: number): Set<number> => {
      const seen = new Set([i])
      for (const c of seen) for (const p of parents[c]!) seen.add(p)
      return seen
    }
    const pairs = Array.from({ length: 4 }, () => [random(n), random(n)] as const)
    const ranges = [[n - 1, n - 1] as const, ...pairs]
    const held = new Set(
      ranges.flatMap(([b, h]) => {
        const before = history(b)
        return [...history(h)].filter(i => !before.has(i))
      }),
    )
    const want = [...history(0)].filter(i => i !== n - 1 && !held.has(i)).map(i => shas[i]!)
    const rows = ranges.map(([b, h]) => ({ base: shas[b]!, head: shas[h]! }))
    const { unreviewed } = coverageOf(graph, rows, [shas[0]!], [shas[0]!])
    assert.deepEqual(unreviewed.flatMap(u => u.commits).sort(), want.sort(), `round ${round}`)
  }
})
