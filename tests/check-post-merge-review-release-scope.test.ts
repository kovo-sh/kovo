/**
 * `check-post-merge-review.mts --fail-on-open --commit <sha>`: a release, from `main` or from a `release/v*` branch, is
 * blocked by every open P0 whose code it may hold (by ancestry, `git cherry-pick -x`, or because the P0 is about a revert
 * that brought old code back), by every closed P0 whose code it may hold without the fix, and by nothing else. A history
 * that starts from a snapshot of an older one is judged as one with it. Real CLI, real git history, real ledger.
 * Fixes and cherry-picks: tests/check-post-merge-review-release-fixes.test.ts; reverts: ...-release-reverts.test.ts and
 * ...-release-landings.test.ts; snapshots: ...-release-snapshots.test.ts.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { scanLedger } from '../scripts/check-post-merge-review.mts'
import type { LedgerRecord } from '../scripts/lib/post-merge-review-ledger.mts'
import { fakeTool } from './helpers/fake-tool.ts'
import { ABSENT, ENV, fixture, p0, reasons, TS } from './helpers/release-scope-rig.ts'

test('without --commit every open P0 blocks, and the output names no release scope', t => {
  const f = fixture(t)
  f.file(p0('before-cut', f.m[0], f.m[1]), p0('after-cut', f.m[3], f.m[4]))
  const { code, json } = f.check()
  assert.deepEqual([code, json.ok, json.openP0Count], [1, false, 2])
  assert.ok(!('releaseScope' in json))
})

test('a missing or unreadable ledger never passes, and the output names its path', t => {
  const f = fixture(t)
  const fails = (why: RegExp, ...args: string[]) => {
    const { code, json, stderr } = f.check(...args)
    assert.deepEqual([code, json.ok], [1, false], stderr)
    for (const text of [json.error, stderr]) {
      assert.match(text, why)
      assert.doesNotMatch(text, /\n {4}at /, 'one line, no stack')
    }
  }
  const modes = [[], ['--snapshot-pending-wait'], ['--commit', f.release], ['--list-open']]
  for (const mode of modes) fails(new RegExp(`${f.ledger} does not exist`), ...mode)
  const typo = join(f.dir, 'reviews.jsonl')
  f.file(p0('after-cut', f.m[3], f.m[4]))
  fails(new RegExp(`${typo} does not exist`), '--ledger', typo)
  for (const mode of modes) fails(new RegExp(`${f.dir} cannot be read`), '--ledger', f.dir, ...mode)
  assert.throws(() => scanLedger(typo), /does not exist/)
  writeFileSync(typo, '')
  assert.match(f.check('--ledger', typo).stderr, /coord-backlog\.jsonl does not exist/)
  writeFileSync(join(f.dir, 'coord-backlog.jsonl'), '')
  assert.equal(f.check('--ledger', typo).code, 0, 'a ledger that is there and holds nothing passes')
})

test('--dry-run is a usage error in every mode that would run for real, and nothing is written', t => {
  const f = fixture(t)
  f.file(p0('open', f.m[3], f.m[4]))
  const before = readFileSync(f.ledger, 'utf8')
  const run = (...args: string[]) =>
    f.checkWith({ KOVO_POST_MERGE_P0_AUTODISPATCH: '0' }, f.repo, ...args)
  const close = ['--close', 'open', '--by', f.m[4]]
  for (const mode of [close, ['--dispatch-open'], ['--fail-on-open'], ['--list-open']]) {
    const { code, json, stderr } = run(...mode, '--dry-run')
    assert.deepEqual([code, json], [2, null], stderr)
    assert.match(stderr, /--dry-run requires --replay-errors/)
    assert.equal(readFileSync(f.ledger, 'utf8'), before)
  }
  assert.equal(run('--replay-errors', '--dry-run').json.dryRun, true, 'the one mode that has it')
  assert.equal(readFileSync(f.ledger, 'utf8'), before)
  assert.equal(run(...close).code, 0, 'and --close without it closes')
  assert.notEqual(readFileSync(f.ledger, 'utf8'), before)
})

test('a P0 whose reviewed range is outside the release is excluded and reported', t => {
  const f = fixture(t)
  f.file(p0('after-cut', f.m[2], f.m[4]), p0('kernel', f.m[2], f.m[4], { landed: [f.m[3]] }))
  const { code, json, stderr } = f.check('--commit', f.release)
  assert.deepEqual([code, json.ok, json.openP0Count, json.open], [0, true, 0, []], stderr)
  const { commit, blocking, excludedCount, excluded } = json.releaseScope
  assert.deepEqual([commit, blocking, excludedCount], [f.release, [], 2])
  assert.deepEqual(
    excluded.map((x: { id: string }) => x.id),
    ['after-cut', 'kernel'],
  )
  assert.equal(f.check('--commit', f.release, '--snapshot-pending-wait').code, 0)
  assert.equal(f.check().code, 1, 'main stays blocked')
  assert.equal(f.check('--commit', f.m[4]).code, 1, 'and so does a release that holds the code')
})

test('a P0 whose code is in the release blocks, whole or in part', t => {
  const f = fixture(t)
  f.file(
    p0('whole', f.m[0], f.m[1]),
    p0('part', f.m[1], f.m[3]),
    p0('kernel', f.m[2], f.m[4], { landed: [f.m[1]] }),
    p0('after-cut', f.m[3], f.m[4]),
  )
  for (const wait of [[], ['--snapshot-pending-wait']]) {
    const { code, json } = f.check('--commit', f.release, ...wait)
    assert.deepEqual([code, json.ok, json.openP0Count], [1, false, 3])
    assert.deepEqual(
      json.releaseScope.blocking.map((b: { id: string; reason: string }) => [b.id, b.reason]),
      [
        ['whole', 'in_release'],
        ['part', 'partly_in_release'],
        ['kernel', 'in_release'],
      ],
    )
    assert.equal(json.releaseScope.excludedCount, 1)
  }
})

test('a P0 git cannot place blocks as unknown_ancestry', t => {
  const f = fixture(t)
  const [, , , m3, m4] = f.m
  f.file(
    p0('no-head', m3, m4, { head: undefined }),
    p0('empty-head', m3, ''),
    p0('malformed-head', m3, 'main'),
    p0('absent-head', m3, ABSENT),
    p0('absent-base', ABSENT, m4),
    p0('no-base', m3, m4, { base: undefined }),
    p0('absent-landed', m3, m4, { landed: [ABSENT] }),
    p0('no-landed', m3, m4, { landed: undefined }),
  )
  const { code, json } = f.check('--commit', f.release)
  assert.deepEqual([code, json.openP0Count, json.releaseScope.excludedCount], [1, 8, 0])
  for (const b of json.releaseScope.blocking) assert.equal(b.reason, 'unknown_ancestry', b.id)
})

test('a shallow clone excludes nothing', t => {
  const f = fixture(t)
  f.file(p0('after-cut', f.m[3], f.m[4]))
  const shallow = join(f.dir, 'shallow')
  const args = ['clone', '-q', '--depth', '3', '--no-single-branch', `file://${f.repo}`, shallow]
  execFileSync('git', args, { env: ENV, stdio: 'pipe' })
  const { code, json } = f.checkIn(shallow, '--commit', f.release)
  assert.deepEqual([code, json.releaseScope.blocking[0].reason], [1, 'unknown_ancestry'])
})

test('a release commit that does not resolve fails, even with nothing open', t => {
  const f = fixture(t)
  for (const bad of [ABSENT, 'release/v1', 'nonsense']) {
    const { code, json, stderr } = f.check('--commit', bad)
    assert.deepEqual([code, json.ok], [1, false], bad)
    assert.match(stderr, /does not resolve to a commit/)
  }
  assert.equal(f.check('--commit').code, 2, 'a missing value is a usage error')
  assert.equal(f.check('--commit', f.release, '--list-open').code, 2, 'only the gate takes it')
})

test('review errors, pending reviews and unparsable lines still block a scoped check', t => {
  const range = { base: 'a'.repeat(40), head: 'b'.repeat(40), landed: ['agents/a'], ts: TS }
  const started: LedgerRecord = {
    ...{ kind: 'review_started', reviewId: 'rv-1', ...range, backstopSec: 60, reviewer: null },
  }
  const errored: LedgerRecord = {
    ...{ kind: 'review_error', reviewId: 'rv-1', ...range, reason: 'r', gateFailures: [] },
    errorClass: 'review_failed',
  }
  for (const write of [
    (f: ReturnType<typeof fixture>) => f.file(started),
    (f: ReturnType<typeof fixture>) => f.file(started, errored),
    (f: ReturnType<typeof fixture>) => appendFileSync(f.ledger, 'not json\n'),
  ]) {
    const f = fixture(t)
    write(f)
    for (const commit of [f.release, f.m[2]]) {
      const { code, json } = f.check('--commit', commit)
      assert.deepEqual([code, json.ok, json.openP0Count], [1, false, 0])
    }
  }
})

test('a release commit on main is judged like one on a release branch', t => {
  const f = fixture(t)
  f.file(p0('held', f.m[0], f.m[1]), p0('part', f.m[1], f.m[3]), p0('after-cut', f.m[2], f.m[4]))
  const judge = (commit: string) => {
    const { code, json } = f.check('--commit', commit)
    assert.ok(!('onMain' in json.releaseScope))
    return [code, json.openP0Count, json.releaseScope.excludedCount, reasons(json)]
  }
  const older = [
    ['held', 'in_release'],
    ['part', 'partly_in_release'],
  ]
  const tip = ['held', 'part', 'after-cut'].map(id => [id, 'in_release'])
  assert.deepEqual(judge(f.m[0]), [0, 0, 3, []], 'before all of them')
  assert.deepEqual(judge(f.m[2]), [1, 2, 1, older], 'an older main commit')
  assert.deepEqual(judge(f.release), [1, 2, 1, older], 'the branch cut there')
  assert.deepEqual(judge(f.m[4]), [1, 3, 0, tip], 'the main tip')
  f.git('update-ref', 'refs/remotes/origin/main', f.m[0])
  assert.deepEqual(judge(f.m[2]), [1, 2, 1, older], 'a stale origin/main')
  assert.equal(f.check().json.openP0Count, 3, 'without --commit all of them block')
})

test('a main commit: what git cannot place or read blocks', t => {
  const f = fixture(t)
  const [m0, , m2, m3, m4] = f.m
  f.file(p0('after-cut', m3, m4))
  assert.equal(f.check('--commit', m2).code, 0)
  const shallow = join(f.dir, 'shallow')
  execFileSync('git', ['clone', '-q', '--depth', '3', `file://${f.repo}`, shallow], {
    ...{ env: ENV, stdio: 'pipe' },
  })
  const unread = [['after-cut', 'unknown_ancestry']]
  const cut = f.checkIn(shallow, '--commit', m2)
  assert.deepEqual([cut.code, reasons(cut.json)], [1, unread], 'a shallow clone')
  const real = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  const bin = join(f.dir, 'bin')
  mkdirSync(bin)
  for (const broken of ['rev-list', 'log', 'cat-file']) {
    fakeTool(join(bin, 'git'), `[ "$1" = ${broken} ] && exit 128\nexec '${real}' "$@"\n`)
    const PATH = `${bin}:${process.env.PATH}`
    const { code, json } = f.checkWith({ PATH }, f.repo, '--commit', m2)
    assert.deepEqual([code, reasons(json)], [1, unread], `git ${broken} fails`)
  }
  f.file(p0('absent-head', m0, ABSENT), p0('absent-base', ABSENT, m4))
  assert.deepEqual(reasons(f.check('--commit', m2).json), [
    ['absent-head', 'unknown_ancestry'],
    ['absent-base', 'unknown_ancestry'],
  ])
})
