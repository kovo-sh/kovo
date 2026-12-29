/**
 * `check-post-merge-review.mts --fail-on-open --commit <sha>`: a release cut from a `release/v*` branch is blocked by
 * every open P0 whose code it may hold (by ancestry or `git cherry-pick -x`), by every closed P0 whose code it may hold
 * without the fix, and by nothing else. A release commit on `main` is blocked by every open P0. Real CLI, real git history, real ledger.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  appendFileSync,
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import { scanLedger } from '../scripts/check-post-merge-review.mts'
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
  const checkWith = (over: NodeJS.ProcessEnv, root: string, ...args: string[]) => {
    const argv = [CLI, '--fail-on-open', '--json', '--root', root, '--state-dir', state, ...args]
    const env = { ...ENV, HOME: dir, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state, ...over }
    const done = spawnSync(process.execPath, argv, { cwd: dir, env, encoding: 'utf8' })
    return { code: done.status, stderr: done.stderr, json: JSON.parse(done.stdout || 'null') }
  }
  const check = (root: string, ...args: string[]) => checkWith({}, root, ...args)
  /** Commits `file` with `body` on `branch`; returns the new tip. */
  const write = (branch: string, file: string, body: string, message: string): string => {
    git('checkout', '-q', branch)
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    const tip = commit(message)
    git('checkout', '-q', 'main')
    return tip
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
    ...{ dir, repo, m, release, ledger, git, commit, pick, write },
    file: (...records: LedgerRecord[]) =>
      appendFileSync(ledger, records.map(r => `${JSON.stringify(r)}\n`).join('')),
    check: (...args: string[]) => check(repo, ...args),
    checkIn: check,
    checkWith,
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

test('a closed P0 passes on a picked merge only when the pick carries what the merge brought to main', t => {
  /** `release/v1` holds the defect; main merges `agents/fix`, whose commit closes the P0, beside other work. */
  const merged = () => {
    const f = fixture(t)
    const defect = f.write('release/v1', 'a.txt', 'defect', 'defect')
    f.git('checkout', '-q', '-B', 'main', defect)
    f.git('checkout', '-q', '-b', 'agents/fix')
    f.git('checkout', '-q', 'main')
    const fix = f.write('agents/fix', 'a.txt', 'fixed', 'fix')
    f.write('main', 'b.txt', 'other work', 'other work')
    f.git('merge', '-q', '--no-ff', '-m', 'Merge agents/fix', 'agents/fix')
    f.file(p0('p0', f.git('rev-parse', `${defect}^`), defect), closed('p0', fix))
    return { ...f, merge: f.git('rev-parse', 'main') }
  }
  const verdict = (f: ReturnType<typeof merged>, tip: string) => {
    const { code, json } = f.check('--commit', tip)
    return [f.git('show', `${tip}:a.txt`), code, reasons(json)]
  }
  const blocked = [['p0', 'fix_not_in_release']]
  const right = merged()
  assert.deepEqual(verdict(right, right.git('rev-parse', 'release/v1')), ['defect', 1, blocked])
  assert.deepEqual(verdict(right, right.pick('-m', '1', right.merge)), ['fixed', 0, []])
  const wrongSide = merged()
  const tip = wrongSide.pick('-m', '2', wrongSide.merge)
  assert.deepEqual(verdict(wrongSide, tip), ['defect', 1, blocked], 'the pick names the merge')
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

test('a pick already on main when the release left it is not traced, whatever sha it names', t => {
  const f = fixture(t)
  const fork = f.commit(`old\n\n(cherry picked from commit ${ABSENT})`)
  f.git('checkout', '-q', '-b', 'release/v2')
  const tip = f.commit('release only')
  f.git('checkout', '-q', 'main')
  const after = f.commit('after the cut')
  f.file(p0('after-cut', fork, after))
  const { code, json, stderr } = f.check('--commit', tip)
  assert.deepEqual([code, reasons(json), json.releaseScope.excludedCount], [0, [], 1], stderr)
  f.git('checkout', '-q', 'release/v2')
  const picked = f.commit(`new\n\n(cherry picked from commit ${ABSENT})`)
  assert.deepEqual(reasons(f.check('--commit', picked).json), [['after-cut', 'unknown_ancestry']])
})

test('a closed P0 whose closing commit was rebased away passes on a Fixes-post-merge line', t => {
  const f = fixture(t)
  const [id, other] = ['pmr-0123456789ab', 'pmr-ba9876543210']
  f.file(p0(id, f.m[0], f.m[1]), p0(other, f.m[0], f.m[1]), closed(id, ABSENT))
  f.file(closed(other, ABSENT))
  assert.deepEqual(reasons(f.check('--commit', f.release).json), [
    [id, 'fix_not_in_release'],
    [other, 'fix_not_in_release'],
  ])
  f.git('checkout', '-q', 'release/v1')
  const tip = f.commit(`fix: a\n\nFixes-post-merge: ${id}\n\nCo-Authored-By: t <t@t.local>`)
  assert.deepEqual(reasons(f.check('--commit', tip).json), [[other, 'fix_not_in_release']])
})

test('a closed P0 passes when the release holds the exact patch of its closing commit', t => {
  const f = fixture(t)
  f.git('branch', 'pre-rebase', f.m[0])
  const fix = f.write('pre-rebase', 'a.ts', 'fixed\n', 'fix a')
  const wrong = f.write('pre-rebase', 'b.ts', 'fixed\n', 'fix b')
  f.file(p0('same', f.m[0], f.m[1]), p0('differs', f.m[0], f.m[1]))
  f.file(closed('same', fix), closed('differs', wrong))
  const both = [
    ['same', 'fix_not_in_release'],
    ['differs', 'fix_not_in_release'],
  ]
  assert.deepEqual(reasons(f.check('--commit', f.release).json), both)
  f.write('release/v1', 'b.ts', 'fixed another way\n', 'fix b')
  const tip = f.write('release/v1', 'a.ts', 'fixed\n', 'fix a, rebased')
  const { code, json } = f.check('--commit', tip)
  assert.deepEqual([code, reasons(json)], [1, [['differs', 'fix_not_in_release']]])
})

test('a release commit on main is blocked by every open P0', t => {
  const f = fixture(t)
  f.file(p0('held', f.m[0], f.m[1]), p0('after-cut', f.m[3], f.m[4]))
  const judge = (root: string, commit: string) => {
    const { code, json } = f.checkIn(root, '--commit', commit)
    return [code, json.openP0Count, json.releaseScope.onMain, json.releaseScope.excludedCount]
  }
  assert.deepEqual(judge(f.repo, f.m[2]), [1, 2, true, 0], 'an older main commit')
  assert.deepEqual(judge(f.repo, f.m[4]), [1, 2, true, 0], 'the main tip')
  assert.deepEqual(reasons(f.check('--commit', f.m[2]).json), [
    ['held', 'on_main'],
    ['after-cut', 'on_main'],
  ])
  assert.deepEqual(judge(f.repo, f.release), [1, 1, false, 1], 'a release branch')
  f.git('update-ref', 'refs/remotes/origin/main', f.m[0])
  assert.deepEqual(judge(f.repo, f.m[2]), [1, 2, true, 0], 'a stale origin/main relaxes nothing')
  f.git('update-ref', 'refs/remotes/origin/main', f.m[4])
  f.git('checkout', '-q', '--detach')
  f.git('branch', '-q', '-D', 'main')
  assert.deepEqual(judge(f.repo, f.m[2]), [1, 2, true, 0], 'only origin/main')
  f.git('update-ref', '-d', 'refs/remotes/origin/main')
  assert.deepEqual(judge(f.repo, f.release), [1, 2, null, 0], 'no main to compare with')
})

test('the number of git processes does not grow with the closed P0s of the same reviewed ranges', t => {
  const f = fixture(t)
  const real = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  const [bin, log] = [join(f.dir, 'bin'), join(f.dir, 'git.log')]
  mkdirSync(bin)
  writeFileSync(join(bin, 'git'), `#!/bin/sh\necho x >> '${log}'\nexec '${real}' "$@"\n`)
  chmodSync(join(bin, 'git'), 0o755)
  f.git('branch', 'pre-rebase', f.m[0])
  const lost = f.write('pre-rebase', 'a.ts', 'fixed\n', 'fix a')
  const file = (from: number, to: number) => {
    for (let i = from; i < to; i += 1) {
      f.file(p0(`fixed-${i}`, f.m[0], f.m[1]), closed(`fixed-${i}`, f.m[2]))
      f.file(p0(`after-${i}`, f.m[2], f.m[3]), closed(`after-${i}`, f.m[4]))
      f.file(p0(`lost-${i}`, f.m[0], f.m[1]), closed(`lost-${i}`, lost))
    }
  }
  const spawns = () => {
    writeFileSync(log, '')
    const PATH = `${bin}:${process.env.PATH}`
    const { json } = f.checkWith({ PATH }, f.repo, '--commit', f.release)
    return {
      git: readFileSync(log, 'utf8').length / 2,
      blocking: json.releaseScope.blocking.length,
    }
  }
  file(0, 1)
  const one = spawns()
  assert.ok(one.git > 0, 'the shim is in use')
  assert.equal(one.blocking, 1)
  file(1, 100)
  assert.deepEqual(spawns(), { git: one.git, blocking: 100 })
})
