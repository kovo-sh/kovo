/**
 * `check-post-merge-review.mts --fail-on-open --commit <sha>`: a release, from `main` or from a `release/v*` branch, is
 * blocked by every open P0 whose code it may hold (by ancestry, `git cherry-pick -x`, or because the P0 is about a revert
 * that brought old code back), by every closed P0 whose code it may hold without the fix, and by nothing else. A history
 * that starts from a snapshot of an older one is judged as one with it. Real CLI, real git history, real ledger.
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
    for (const commit of [f.release, f.m[2]]) {
      const { code, json } = f.check('--commit', commit)
      assert.deepEqual([code, json.ok, json.openP0Count], [1, false, 0])
    }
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

test('a main commit: a closed P0 blocks until the commit holds the fix', t => {
  const f = fixture(t)
  f.file(p0('p0', f.m[0], f.m[1]), closed('p0', f.m[3]))
  const judge = (commit: string) => reasons(f.check('--commit', commit).json)
  assert.deepEqual(judge(f.m[0]), [], 'before the defect')
  assert.deepEqual(judge(f.m[2]), [['p0', 'fix_not_in_release']])
  assert.deepEqual(judge(f.m[3]), [], 'the fix itself')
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
    writeFileSync(
      join(bin, 'git'),
      `#!/bin/sh\n[ "$1" = ${broken} ] && exit 128\nexec '${real}' "$@"\n`,
    )
    chmodSync(join(bin, 'git'), 0o755)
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

/** The reason each of `commits` is blocked for the only P0 of the ledger; null when it passes. */
const why = (f: ReturnType<typeof fixture>, ...commits: string[]) =>
  commits.map(commit => {
    const { code, json } = f.check('--commit', commit)
    const [blocking] = json.releaseScope.blocking
    assert.equal(code, blocking ? 1 : 0)
    return blocking?.reason ?? null
  })

test('a P0 filed against a revert blocks a main commit from before the reverted change', t => {
  for (const closing of [false, true]) {
    const f = fixture(t)
    const old = f.write('main', 'a.txt', 'old', 'old code')
    f.git('checkout', '-q', '-b', 'agents/x')
    f.write('agents/x', 'a.txt', 'new', 'x')
    f.git('merge', '-q', '--no-ff', '-m', 'Merge agents/x', 'agents/x')
    const x = f.git('rev-parse', 'main')
    const between = f.commit('between')
    const revert = f.write('main', 'a.txt', 'old', `take x back\n\nRevert-of: ${x}`)
    const fix = f.write('main', 'a.txt', 'fixed', 'fix')
    f.file(p0('p0', between, revert), ...(closing ? [closed('p0', fix)] : []))
    const held = closing ? 'fix_not_in_release' : 'in_release'
    assert.deepEqual(why(f, f.m[4], old, x, between, revert, fix), [
      ...['restored_by_revert', 'restored_by_revert', null, null, held],
      closing ? null : 'in_release',
    ])
    const [blocking] = f.check('--commit', old).json.releaseScope.blocking
    assert.match(blocking.detail, new RegExp(`^${revert} reverts ${x}; the release holds neither`))
    if (closing) assert.match(blocking.detail, new RegExp(`closed by ${fix}`))
    assert.equal(f.check('--commit', old, '--snapshot-pending-wait').code, 1)
  }
})

test('every reverted change a commit names counts, in each spelling the repository reads', t => {
  const f = fixture(t)
  const [m0, m1, m2, m3, m4] = f.m
  const both = f.commit(`both\n\nRevert-of: ${m1}\nrevert-of: ${m3.slice(0, 12)}`)
  f.file(p0('p0', m4, both))
  assert.deepEqual(why(f, m0, m1, m2, m3, m4), [
    ...['restored_by_revert', 'restored_by_revert', 'restored_by_revert', null, null],
  ])
  const [blocking] = f.check('--commit', m2).json.releaseScope.blocking
  assert.match(blocking.detail, new RegExp(`reverts ${m3}`), 'it names the one that is missing')
  const range = fixture(t)
  const tip = range.commit(`range\n\nRevert-of: ${range.m[1]}..${range.m[3]}`)
  range.file(p0('p0', range.m[4], tip))
  assert.deepEqual(why(range, range.m[1], range.m[2], range.m[3]), [
    ...['restored_by_revert', 'restored_by_revert', null],
  ])
  const plain = fixture(t)
  const x = plain.write('main', 'a.txt', 'x', 'x')
  plain.git('revert', '--no-edit', x)
  plain.file(p0('p0', x, plain.git('rev-parse', 'HEAD')))
  assert.deepEqual(why(plain, plain.m[4], x), ['restored_by_revert', null], 'git revert')
  const kernel = fixture(t)
  const landed = kernel.commit(`landed\n\nRevert-of: ${kernel.m[3]}`)
  const next = kernel.commit('next')
  kernel.file(p0('p0', landed, next, { landed: [landed] }))
  assert.deepEqual(why(kernel, kernel.m[2], kernel.m[3]), ['restored_by_revert', null])
})

test('a reverted change that is not in the repository cannot be placed', t => {
  const f = fixture(t)
  const fix = 'e'.repeat(40)
  const revert = f.commit(`revert\n\nRevert-of: ${f.m[1]}\nRevert-of: ${ABSENT}`)
  f.file(p0('open', f.m[4], revert), p0('closed', f.m[4], revert), closed('closed', fix))
  const { code, json } = f.check('--commit', f.m[2])
  assert.equal(code, 1)
  for (const id of ['open', 'closed'])
    assert.ok(reasons(json).some(r => r[0] === id && r[1] === 'unknown_ancestry'))
  assert.match(json.releaseScope.blocking[0].detail, new RegExp(ABSENT))
})

test('a release that holds the reverted change only as a cherry-pick holds it', t => {
  const f = fixture(t)
  const x = f.write('main', 'a.txt', 'x', 'x')
  const revert = f.write('main', 'a.txt', 'old', `revert\n\nRevert-of: ${x}`)
  f.file(p0('p0', x, revert))
  assert.deepEqual(why(f, f.release), ['restored_by_revert'])
  const picked = f.pick(x)
  assert.deepEqual(why(f, picked), [null])
  f.git('checkout', '-q', 'release/v1')
  f.git('revert', '--no-edit', picked)
  const undone = f.git('rev-parse', 'HEAD')
  assert.deepEqual(why(f, undone), ['restored_by_revert'], 'and gave the copy up again')
  f.git('checkout', '-q', 'main')
})

test('a picked merge counts as the reverted change only with what it changed on main', t => {
  const merged = () => {
    const f = fixture(t)
    f.git('checkout', '-q', '-b', 'agents/x')
    f.git('checkout', '-q', 'main')
    const inner = f.write('agents/x', 'a.txt', 'x', 'x')
    f.write('main', 'b.txt', 'other work', 'other work')
    f.git('merge', '-q', '--no-ff', '-m', 'Merge agents/x', 'agents/x')
    return { ...f, inner, merge: f.git('rev-parse', 'main') }
  }
  for (const named of ['merge', 'inner'] as const)
    for (const [side, verdict] of [
      ['1', null],
      ['2', 'restored_by_revert'],
    ] as const) {
      const f = merged()
      f.file(p0('p0', f.merge, f.commit(`revert\n\nRevert-of: ${f[named]}`)))
      assert.deepEqual(why(f, f.pick('-m', side, f.merge)), [verdict], `-m ${side}, ${named}`)
    }
})

test('a release that reverted the change itself holds the old code again', t => {
  const f = fixture(t)
  f.git('checkout', '-q', '-b', 'agents/x')
  const inner = f.write('agents/x', 'a.txt', 'x', 'x')
  f.git('checkout', '-q', 'main')
  f.git('merge', '-q', '--no-ff', '-m', 'Merge agents/x', 'agents/x')
  const x = f.git('rev-parse', 'main')
  f.git('branch', 'release/v2', x)
  const revert = f.commit(`revert\n\nRevert-of: ${x}`)
  f.file(p0('p0', x, revert))
  assert.deepEqual(why(f, x), [null])
  f.git('checkout', '-q', 'release/v2')
  const own = f.commit(`own revert, by the commit the merge brought\n\nRevert-of: ${inner}`)
  assert.deepEqual(why(f, own), ['restored_by_revert'])
  assert.match(f.check('--commit', own).json.releaseScope.blocking[0].detail, /reverts too/)
})

test('a revert of a revert: each P0 is judged by the revert it was filed against', t => {
  const f = fixture(t)
  const x = f.commit('x')
  const first = f.commit(`undo x\n\nRevert-of: ${x}`)
  const again = f.commit(`x again\n\nRevert-of: ${first}`)
  const third = f.commit(`undo x again\n\nRevert-of: ${x}`)
  const at = [f.m[4], x, first, again]
  const verdicts = (base: string, head: string) => {
    writeFileSync(f.ledger, '')
    f.file(p0('p0', base, head))
    return why(f, ...at)
  }
  const back = 'restored_by_revert'
  assert.deepEqual(verdicts(x, first), [back, null, 'in_release', 'in_release'])
  // x runs again after `again`: a release with x and not `first` has that code. One from before x blocks without need.
  assert.deepEqual(verdicts(first, again), [back, back, null, 'in_release'])
  // Between the first two reverts x is in the history but its old code is live; after `again` git cannot tell.
  assert.deepEqual(verdicts(again, third), [back, null, back, back])
})

test('a P0 filed against a change that was reverted later blocks while the release runs the change', t => {
  const f = fixture(t)
  const x = f.commit('x')
  const between = f.commit('between')
  const revert = f.commit(`undo x\n\nRevert-of: ${x}`)
  f.file(p0('p0', f.m[4], x))
  assert.deepEqual(why(f, f.m[4], x, between, revert), [
    ...[null, 'in_release', 'in_release', 'in_release'],
  ])
  f.file(closed('p0', revert))
  const unfixed = 'fix_not_in_release'
  assert.deepEqual(why(f, f.m[4], x, between, revert), [null, unfixed, unfixed, null])
})

/** Runs the check of `commit` with every git process counted. */
function spawnCounter(f: ReturnType<typeof fixture>, commit: string) {
  const real = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  const [bin, log] = [join(f.dir, 'bin'), join(f.dir, 'git.log')]
  mkdirSync(bin)
  writeFileSync(join(bin, 'git'), `#!/bin/sh\necho x >> '${log}'\nexec '${real}' "$@"\n`)
  chmodSync(join(bin, 'git'), 0o755)
  return () => {
    writeFileSync(log, '')
    const PATH = `${bin}:${process.env.PATH}`
    const { json } = f.checkWith({ PATH }, f.repo, '--commit', commit)
    return {
      git: readFileSync(log, 'utf8').length / 2,
      blocking: json.releaseScope.blocking.length,
    }
  }
}

test('the number of git processes does not grow with the closed P0s of the same reviewed ranges', t => {
  const f = fixture(t)
  const spawns = spawnCounter(f, f.release)
  f.git('branch', 'pre-rebase', f.m[0])
  const lost = f.write('pre-rebase', 'a.ts', 'fixed\n', 'fix a')
  const revert = f.commit(`revert\n\nRevert-of: ${f.m[3]}`)
  const file = (from: number, to: number) => {
    for (let i = from; i < to; i += 1) {
      f.file(p0(`fixed-${i}`, f.m[0], f.m[1]), closed(`fixed-${i}`, f.m[2]))
      f.file(p0(`after-${i}`, f.m[2], f.m[3]), closed(`after-${i}`, f.m[4]))
      f.file(p0(`lost-${i}`, f.m[0], f.m[1]), closed(`lost-${i}`, lost))
      f.file(p0(`revert-${i}`, f.m[4], revert), closed(`revert-${i}`, lost))
    }
  }
  file(0, 1)
  const one = spawns()
  assert.ok(one.git > 0, 'the shim is in use')
  assert.equal(one.blocking, 2)
  file(1, 100)
  assert.deepEqual(spawns(), { git: one.git, blocking: 200 })
})

/**
 * `old` is a history of its own, tree by tree: o0, code, x, undo (reverts x), fix, tip. `main` starts anew at `root`: a
 * snapshot of `tip` when `joined`, else a tree no commit of `old` has. `release` is a commit of it.
 */
function twoHistories(t: TestContext, { joined }: { joined: boolean }) {
  const f = fixture(t)
  f.git('checkout', '-q', '--orphan', 'old')
  const o0 = f.commit('o0')
  const code = f.write('old', 'a.txt', 'defect', 'code')
  const x = f.write('old', 'b.txt', 'x', 'x')
  const undo = f.write('old', 'b.txt', 'before x', `undo x\n\nRevert-of: ${x}`)
  const fix = f.write('old', 'a.txt', 'fixed', 'fix')
  const tip = f.write('old', 'c.txt', 'more', 'tip')
  f.git('checkout', '-q', '--orphan', 'fresh', tip)
  if (!joined) writeFileSync(join(f.repo, 'c.txt'), 'changed while copying')
  f.git('add', '-A')
  const root = f.commit('initial public root')
  f.git('branch', '-f', 'main', root)
  const release = f.write('main', 'd.txt', 'new work', 'new work')
  return { ...f, o0, code, x, undo, fix, tip, root, release }
}

test('a release that starts from a snapshot holds the history up to the commit with the same tree', t => {
  const f = twoHistories(t, { joined: true })
  const side = (name: string, from: string, file: string, message = name) => {
    f.git('branch', name, from)
    return f.write(name, file, name, message)
  }
  const sideFix = side('side-fix', f.code, 'a.txt')
  const unmerged = side('unmerged', f.tip, 'e.txt')
  const rebased = side('rebased', f.code, 'z.txt')
  const lineFix = 'pmr-0123456789ab'
  f.write('main', 'e.txt', 'line', `line\n\nFixes-post-merge: ${lineFix}`)
  const release = f.git('rev-parse', 'main')
  f.file(
    ...[p0('fixed', f.o0, f.code), closed('fixed', f.fix)],
    ...[p0('side-fix', f.o0, f.code), closed('side-fix', sideFix)],
    ...[p0('lost-fix', f.o0, f.code), closed('lost-fix', ABSENT)],
    ...[p0(lineFix, f.o0, f.code), closed(lineFix, rebased)],
    ...[p0('new-fix', f.o0, f.code), closed('new-fix', f.release)],
    ...[p0('revert', f.x, f.undo), closed('revert', f.fix)],
    ...[p0('unmerged', f.tip, unmerged), p0('open', f.o0, f.code)],
  )
  const { json } = f.check('--commit', release)
  assert.deepEqual(reasons(json), [
    ['open', 'in_release'],
    ['side-fix', 'fix_not_in_release'],
    ['lost-fix', 'fix_not_in_release'],
  ])
  assert.deepEqual(
    json.releaseScope.excluded.map((e: { id: string }) => e.id),
    ['unmerged'],
  )
})

test('a revert and its reverted change from before the snapshot are both in the release', t => {
  const f = twoHistories(t, { joined: true })
  f.git('branch', 'side', f.undo)
  const again = f.write('side', 'b.txt', 'x', `x again\n\nRevert-of: ${f.undo}`)
  const undoX = f.write('side', 'b.txt', 'before x', `undo x again\n\nRevert-of: ${f.x}`)
  f.file(p0('p0', f.undo, again), closed('p0', ABSENT))
  assert.deepEqual(why(f, f.release), [null], 'the release holds the reverted revert')
  writeFileSync(f.ledger, '')
  f.file(p0('p0', again, undoX), closed('p0', ABSENT))
  assert.deepEqual(why(f, f.release), ['restored_by_revert'], 'it reverted x before the snapshot')
})

test('a commit made after the snapshot undoes a change made before it', t => {
  const f = twoHistories(t, { joined: true })
  f.git('branch', 'side', f.tip)
  const undo = f.write('side', 'a.txt', 'defect', `undo fix\n\nRevert-of: ${f.fix}`)
  f.file(p0('p0', f.tip, undo))
  assert.deepEqual(why(f, f.release), [null])
  const own = f.write('main', 'a.txt', 'defect', `own undo\n\nRevert-of: ${f.fix}`)
  assert.deepEqual(why(f, own), ['restored_by_revert'])
})

test('a range from a new commit to an old branch holds only what the old branch added', t => {
  const f = twoHistories(t, { joined: true })
  f.git('branch', 'side', f.tip)
  f.file(p0('p0', f.release, f.write('side', 'e.txt', 'e', 'side')))
  assert.deepEqual(why(f, f.release), [null])
})

test('an old commit that came back to the tree of the snapshot is later than the snapshot', t => {
  const f = twoHistories(t, { joined: true })
  const fix = f.write('old', 'a.txt', 'fixed better', 'a second fix')
  const back = f.write('old', 'a.txt', 'fixed', 'without it again')
  assert.equal(f.git('rev-parse', `${back}^{tree}`), f.git('rev-parse', `${f.root}^{tree}`))
  f.file(p0('p0', f.o0, f.code), closed('p0', fix))
  assert.deepEqual(why(f, f.release), ['fix_not_in_release'])
})

test('without an identical tree the histories stay apart, and old code blocks', t => {
  const f = twoHistories(t, { joined: false })
  f.file(
    ...[p0('open', f.o0, f.code), p0('fixed', f.o0, f.code), closed('fixed', f.fix)],
    ...[p0('revert', f.x, f.undo), closed('revert', f.fix)],
    ...[p0('new-fix', f.o0, f.code), closed('new-fix', f.release)],
  )
  const { json } = f.check('--commit', f.release)
  assert.deepEqual(reasons(json), [
    ['open', 'unknown_ancestry'],
    ['fixed', 'unknown_ancestry'],
    ['revert', 'unknown_ancestry'],
  ])
  for (const b of json.releaseScope.blocking) assert.match(b.detail, /shares no commit with/)
})

test('a revert the release does not hold still blocks when both histories are joined', t => {
  const f = twoHistories(t, { joined: true })
  const x = f.write('main', 'b.txt', 'new x', 'new x')
  const undo = f.write('main', 'b.txt', 'before x', `undo new x\n\nRevert-of: ${x}`)
  const fix = f.write('main', 'b.txt', 'fixed', 'fix')
  f.file(p0('p0', x, undo), closed('p0', fix))
  assert.deepEqual(why(f, f.release, x, undo, fix), [
    ...['restored_by_revert', null, 'fix_not_in_release', null],
  ])
})

const [OWN, REVERT] = ['agents/redirect-touch', 'agents/fix-p0']
const SESSION = 'src/transport/fork-session.ts'
const GATE = 'src/transport/liveness-gate.ts'

/**
 * `main` gets x after the release was cut, then one landing: `agents/fix-p0` reverts x and `agents/redirect-touch` brings
 * the defect. `over` changes one thing about the landing or the finding `p0`.
 */
function landing(
  t: TestContext,
  over: {
    /** What the revert commit does besides `Revert-of:`; by default it writes GATE. */
    readonly revert?: (f: ReturnType<typeof fixture>) => void
    /** The branch the revert is committed on. */
    readonly on?: string
    /** Commits more on the finding's branch, which is checked out. */
    readonly own?: (f: ReturnType<typeof fixture>) => void
    /** Merges the branches into main, which is checked out at x. */
    readonly merge?: (f: ReturnType<typeof fixture>, land: (branch: string) => void) => void
    readonly finding?: Partial<FindingRecord>
  } = {},
) {
  const f = fixture(t)
  mkdirSync(join(f.repo, 'src/transport'), { recursive: true })
  const body = (what: string) => `${what}\n${'a line both versions have\n'.repeat(20)}`
  for (const file of [SESSION, GATE]) f.write('main', file, body('old'), `add ${file}`)
  const release = f.git('rev-parse', 'main')
  const x = f.write('main', GATE, body('x'), 'x')
  const land = (branch: string) =>
    f.git('merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
  for (const branch of [OWN, REVERT]) f.git('branch', branch, x)
  f.write(OWN, SESSION, body('defect'), 'defect')
  f.git('checkout', '-q', OWN)
  over.own?.(f)
  f.git('checkout', '-q', over.on ?? REVERT)
  if (over.revert) over.revert(f)
  else writeFileSync(join(f.repo, GATE), body('old'))
  f.git('add', '-A')
  const revert = f.commit(`fix\n\nRevert-of: ${x}`)
  if (over.on) f.write(REVERT, 'other.txt', 'other', 'other work')
  f.git('checkout', '-q', 'main')
  if (over.merge) over.merge(f, land)
  else for (const branch of [REVERT, OWN]) land(branch)
  const finding = p0('p0', x, f.git('rev-parse', 'main'), {
    ...{ file: SESSION, branch: OWN, blame: 'blame', landed: [REVERT, OWN], ...over.finding },
  })
  f.file(finding)
  return { ...f, release, x, revert, finding }
}
const BACK = 'restored_by_revert'
const verdictOf = (t: TestContext, over: Parameters<typeof landing>[1]) => {
  const f = landing(t, over)
  return why(f, f.release)[0]
}

test('a revert another branch of the landing brought does not block a finding it has nothing to do with', t => {
  const f = landing(t)
  assert.deepEqual(why(f, f.release, f.x, f.revert), [null, null, 'partly_in_release'])
  f.file(closed('p0', ABSENT))
  assert.deepEqual(why(f, f.release, f.revert), [null, 'fix_not_in_release'], 'a closed one too')
})

test('what main brought into the branch of a finding is no change of that branch', t => {
  const same = (f: ReturnType<typeof fixture>) => writeFileSync(join(f.repo, 'main.txt'), 'same')
  const f = landing(t, {
    revert: same,
    own: g => {
      g.write('main', 'main.txt', 'same', 'before the landing')
      g.git('checkout', '-q', OWN)
      g.git('merge', '-q', '--no-ff', '-m', 'Merge main', 'main')
    },
  })
  assert.deepEqual(why(f, f.release), [BACK], 'it came with the branch when the range holds it')
  writeFileSync(f.ledger, '')
  f.file({ ...f.finding, base: f.git('rev-parse', 'main^^') })
  assert.deepEqual(why(f, f.release), [null])
})

/** The findings of `variants` that block the release of `landing(t)`, all filed at once. */
const blockingOf = (t: TestContext, variants: ReadonlyArray<Partial<FindingRecord>>) => {
  const f = landing(t)
  f.file(...variants.map((v, i) => ({ ...f.finding, ...v, id: `v${i}` })))
  const got = new Map(reasons(f.check('--commit', f.release).json).map(([id, why]) => [id, why]))
  return variants.map((v, i) => [v, got.get(`v${i}`) ?? null])
}

test('a revert of a landing counts unless git blame found the branch of the finding', t => {
  const other = ['none', 'hunk', 'file', 'single', 'git blame', ''].map(blame => ({ blame }))
  assert.deepEqual(blockingOf(t, [{ blame: 'blame' }, ...other]), [
    [{ blame: 'blame' }, null],
    ...other.map(v => [v, BACK]),
  ])
})

test('a revert of a landing counts unless another branch brought it', t => {
  const cases: Record<string, Parameters<typeof landing>[1]> = {
    'on the branch of the finding': { on: OWN },
    'on main itself': { on: 'main' },
    'on one of two branches of the finding': { finding: { branch: `${OWN},${REVERT}` } },
    'on a branch the finding has no name for': { finding: { branch: null } },
    'on a branch the landing does not name': { finding: { landed: [OWN] } },
    'on a branch that landed without a merge': {
      merge: (f, land) => {
        f.git('merge', '-q', '--ff-only', REVERT)
        land(OWN)
      },
    },
    'on a branch the one of the finding was built on': {
      own: f => f.git('branch', '-f', REVERT, OWN),
      merge: (f, land) => {
        f.git('checkout', '-q', OWN)
        f.git('merge', '-q', '--no-ff', '-m', 'take the other branch in', REVERT)
        f.commit('more')
        f.git('checkout', '-q', 'main')
        for (const branch of [REVERT, OWN]) land(branch)
      },
    },
  }
  for (const branch of [REVERT, OWN])
    cases[`beside a second merge of ${branch}`] = {
      merge: (f, land) => {
        for (const b of [REVERT, OWN]) land(b)
        f.write(branch, 'again.txt', 'again', 'again')
        land(branch)
      },
    }
  for (const [name, over] of Object.entries(cases)) assert.equal(verdictOf(t, over), BACK, name)
})

test('a revert of a landing counts when it touches a file the finding could name', t => {
  const names = [
    GATE,
    `${GATE}:42`,
    'transport/liveness-gate.ts',
    'liveness-gate.ts',
    'liveness-gate',
  ]
  const inText = [...names, `see (\`${GATE}\`), then`, 'Liveness-gate, line 3']
  const naming = ['file', 'edge', 'proof'].flatMap(k => inText.map(name => ({ [k]: name })))
  const others = ['my-liveness-gate.ts', 'liveness-gate-store', 'liveness', `${SESSION}:12`]
  const clear = ['file', 'edge', 'proof'].flatMap(k => others.map(name => ({ [k]: name })))
  assert.deepEqual(blockingOf(t, [...naming, ...clear]), [
    ...naming.map(v => [v, BACK]),
    ...clear.map(v => [v, null]),
  ])
  const renamed = (from: string, to: string) =>
    verdictOf(t, {
      revert: f => f.git('mv', from, to),
      finding: { proof: 'liveness-gate.ts' },
    })
  assert.equal(renamed(GATE, 'src/new-name.ts'), BACK, 'the old name of a renamed file')
  assert.equal(renamed('src/transport', 'src/moved'), BACK, 'in a renamed folder')
  const to = (f: ReturnType<typeof fixture>) => f.git('mv', GATE, 'src/new-name.ts')
  assert.equal(verdictOf(t, { revert: to, finding: { proof: 'new-name' } }), BACK, 'the new name')
  assert.equal(verdictOf(t, { revert: to }), null, 'neither name')
})

test('a revert of a landing counts when it touches a file the branch of the finding changed', t => {
  const change = (f: ReturnType<typeof fixture>, file: string, body: string) => {
    writeFileSync(join(f.repo, file), body)
    f.git('add', '-A')
    f.commit(`change ${file}`)
  }
  const shared = 'src/transport/shared.ts'
  const both = {
    revert: (f: ReturnType<typeof fixture>) => writeFileSync(join(f.repo, shared), 'same'),
  }
  assert.equal(verdictOf(t, both), null, 'only the revert touches it')
  const own = (f: ReturnType<typeof fixture>) => change(f, shared, 'same')
  assert.equal(verdictOf(t, { ...both, own }), BACK, 'both do')
  const undone = (f: ReturnType<typeof fixture>) => {
    change(f, shared, 'same')
    f.git('rm', '-q', shared)
    f.commit('and gone again')
  }
  assert.equal(verdictOf(t, { ...both, own: undone }), BACK, 'the branch took its change back')
  const inMerge = {
    merge: (f: ReturnType<typeof fixture>, land: (branch: string) => void) => {
      for (const branch of [REVERT, OWN]) land(branch)
      writeFileSync(join(f.repo, GATE), 'changed by the merge')
      f.git('commit', '-q', '-a', '--amend', '--no-edit')
    },
  }
  assert.equal(verdictOf(t, inMerge), BACK, 'the merge of the branch changed it')
})

test('one unrelated revert of a landing does not clear another one', t => {
  const f = landing(t, {
    merge: (g, land) => {
      const third = 'agents/third'
      g.git('branch', third, 'main')
      g.write(
        third,
        SESSION.replace('.ts', '.test.ts'),
        'old',
        `undo\n\nRevert-of: ${g.git('rev-parse', 'main')}`,
      )
      for (const branch of [REVERT, OWN, third]) land(branch)
    },
    finding: { landed: [REVERT, OWN, 'agents/third'] },
  })
  assert.deepEqual(why(f, f.release), [BACK])
  const [blocking] = f.check('--commit', f.release).json.releaseScope.blocking
  assert.match(blocking.detail, new RegExp(`^${f.git('rev-parse', 'agents/third')} reverts`))
})

test('the number of git processes does not grow with the findings that have an unrelated revert', t => {
  const f = landing(t)
  const spawns = spawnCounter(f, f.release)
  const one = spawns()
  assert.equal(one.blocking, 0)
  for (let i = 0; i < 50; i += 1) {
    f.file({ ...f.finding, id: `open-${i}` }, { ...f.finding, id: `closed-${i}` })
    f.file(closed(`closed-${i}`, ABSENT))
  }
  assert.deepEqual(spawns(), one)
})
