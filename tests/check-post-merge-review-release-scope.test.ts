/**
 * `check-post-merge-review.mts --fail-on-open --commit <sha>`: a release cut from a `release/v*` branch is blocked by
 * every open P0 whose code it may hold (by ancestry or `git cherry-pick -x`), by every closed P0 whose code it may hold
 * without the fix, and by nothing else. Real CLI, real git history, real ledger.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import type { FindingRecord, LedgerRecord } from '../scripts/lib/post-merge-review-ledger.mts'

const CLI = resolve(import.meta.dirname, '..', 'scripts/check-post-merge-review.mts')
const TS = '2026-01-01T00:00:00.000Z'
const ABSENT = 'f'.repeat(40)
const ENV: NodeJS.ProcessEnv = {
  ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_'))),
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

/** main is m0..m4; `release/v1` leaves it at m2 with one fix of its own. */
function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-release-scope-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [repo, state] = [join(dir, 'repo'), join(dir, 'state')]
  mkdirSync(repo)
  mkdirSync(state)
  const git = (...args: string[]): string =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t.local', ...args], {
      ...{ cwd: repo, env: ENV, encoding: 'utf8', stdio: 'pipe' },
    }).trim()
  const commit = (message: string): string => {
    git('commit', '-q', '--allow-empty', '-m', message)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const m = ['m0', 'm1', 'm2', 'm3', 'm4'].map(commit) as [string, string, string, string, string]
  git('checkout', '-q', '-b', 'release/v1', m[2])
  const release = commit('fix')
  git('checkout', '-q', 'main')
  const ledger = join(state, 'post-merge-reviews.jsonl')
  const check = (root: string, ...args: string[]) => {
    const argv = [CLI, '--fail-on-open', '--json', '--root', root, '--state-dir', state, ...args]
    const env = { ...ENV, HOME: dir, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
    const done = spawnSync(process.execPath, argv, { cwd: dir, env, encoding: 'utf8' })
    return { code: done.status, stderr: done.stderr, json: JSON.parse(done.stdout || 'null') }
  }
  /** Copies commits onto `release/v1` with `git cherry-pick -x`; returns its new tip. */
  const pick = (...args: string[]): string => {
    git('checkout', '-q', 'release/v1')
    git('cherry-pick', '-x', '--allow-empty', ...args)
    const tip = git('rev-parse', 'HEAD')
    git('checkout', '-q', 'main')
    return tip
  }
  return {
    ...{ dir, repo, m, release, ledger, git, commit, pick },
    file: (...records: LedgerRecord[]) =>
      appendFileSync(ledger, records.map(r => `${JSON.stringify(r)}\n`).join('')),
    check: (...args: string[]) => check(repo, ...args),
    checkIn: check,
  }
}

const p0 = (id: string, base: string, head: string, over: object = {}): FindingRecord => ({
  ...{ kind: 'finding', id, reviewId: `rv-${id}`, severity: 'P0', ruleId: 'R6', status: 'open' },
  ...{ file: 'src/a.ts', line: 1, edge: null, proof: 'p', branch: 'agents/a', blame: 'single' },
  ...{ landed: ['agents/a'], base, head, ts: TS },
  ...over,
})

const closed = (id: string, by: string): LedgerRecord => ({
  ...{ kind: 'close', id, by, verdict: { kind: 'fix' }, ts: TS },
})
const reasons = (json: { releaseScope: { blocking: Array<{ id: string; reason: string }> } }) =>
  json.releaseScope.blocking.map(b => [b.id, b.reason])

test('without --commit every open P0 blocks, and the output names no release scope', t => {
  const f = fixture(t)
  f.file(p0('before-cut', f.m[0], f.m[1]), p0('after-cut', f.m[3], f.m[4]))
  const { code, json } = f.check()
  assert.deepEqual([code, json.ok, json.openP0Count], [1, false, 2])
  assert.ok(!('releaseScope' in json))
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
    const { code, json } = f.check('--commit', f.release)
    assert.deepEqual([code, json.ok, json.openP0Count], [1, false, 0])
  }
})

test('an open P0 on a cherry-picked commit blocks, whether it is the head, a landed sha or inside the range', t => {
  const f = fixture(t)
  const m5 = f.commit('m5')
  const [, , m2, m3, m4] = f.m
  f.file(
    p0('head', m2, m3),
    p0('inside', m2, m4),
    p0('landed', m4, m5, { landed: [m3] }),
    p0('not-picked', m3, m5),
  )
  assert.equal(f.check('--commit', f.release).code, 0, 'nothing is picked yet')
  const tip = f.pick(m3)
  for (const wait of [[], ['--snapshot-pending-wait']]) {
    const { code, json } = f.check('--commit', tip, ...wait)
    assert.deepEqual([code, json.ok, json.openP0Count], [1, false, 3])
    assert.deepEqual(reasons(json), [
      ['head', 'in_release'],
      ['inside', 'partly_in_release'],
      ['landed', 'in_release'],
    ])
    assert.deepEqual(
      json.releaseScope.excluded.map((x: { id: string }) => x.id),
      ['not-picked'],
    )
  }
})

test('a cherry-picked merge brings every commit it merged', t => {
  const f = fixture(t)
  f.git('checkout', '-q', '-b', 'side')
  const base = f.m[4]
  const side = f.commit('side')
  f.git('checkout', '-q', 'main')
  f.git('merge', '-q', '--no-ff', '-m', 'Merge side', 'side')
  const tip = f.pick('-m', '1', f.git('rev-parse', 'main'))
  f.file(p0('side', base, side))
  const { code, json } = f.check('--commit', tip)
  assert.deepEqual([code, reasons(json)], [1, [['side', 'in_release']]])
})

test('a closed P0 blocks while the release holds its code without its fix', t => {
  const f = fixture(t)
  const [m0, m1, m2, m3, m4] = f.m
  const fix = f.commit('fix-forward')
  const tip = f.pick(m3)
  f.file(
    ...[p0('by-ancestry', m0, m1), p0('by-pick', m2, m3), p0('not-held', m3, m4)],
    ...[p0('no-fix', m0, m1), p0('unplaced', ABSENT, m4), p0('minor', m0, m1, { severity: 'P1' })],
    ...['by-ancestry', 'by-pick', 'not-held', 'unplaced', 'minor'].map(id => closed(id, fix)),
    closed('no-fix', ABSENT),
  )
  for (const wait of [[], ['--snapshot-pending-wait']]) {
    const { code, json } = f.check('--commit', tip, ...wait)
    const { closedBlockingCount } = json.releaseScope
    assert.deepEqual([code, json.ok, json.openP0Count, closedBlockingCount], [1, false, 0, 4])
    assert.deepEqual(reasons(json), [
      ['by-ancestry', 'fix_not_in_release'],
      ['by-pick', 'fix_not_in_release'],
      ['no-fix', 'fix_not_in_release'],
      ['unplaced', 'unknown_ancestry'],
    ])
  }
  assert.equal(f.check().code, 0, 'without --commit a closed P0 never blocks')
})

test('a closed P0 passes once the release holds its fix, by ancestry or cherry-pick', t => {
  const f = fixture(t)
  const [m0, m1, m2, m3] = f.m
  const fix = f.commit('fix-forward')
  f.file(p0('by-ancestry', m0, m1), p0('by-pick', m2, m3), p0('fixed-before-cut', m0, m1))
  f.file(closed('by-ancestry', fix), closed('by-pick', fix), closed('fixed-before-cut', m2))
  assert.deepEqual(reasons(f.check('--commit', f.pick(m3)).json), [
    ['by-ancestry', 'fix_not_in_release'],
    ['by-pick', 'fix_not_in_release'],
  ])
  const { code, json, stderr } = f.check('--commit', f.pick(fix))
  assert.deepEqual([code, json.ok, json.releaseScope.blocking], [0, true, []], stderr)
})

test('a cherry-pick whose source is not in the repo leaves nothing excluded', t => {
  const f = fixture(t)
  f.file(p0('after-cut', f.m[3], f.m[4]))
  f.git('checkout', '-q', 'release/v1')
  const tip = f.commit(`fix\n\n(cherry picked from commit ${ABSENT})`)
  const { code, json } = f.check('--commit', tip)
  assert.deepEqual([code, json.ok, reasons(json)], [1, false, [['after-cut', 'unknown_ancestry']]])
  assert.match(json.releaseScope.blocking[0].detail, new RegExp(ABSENT))
})
