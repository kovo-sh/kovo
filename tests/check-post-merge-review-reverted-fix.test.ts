/**
 * `check-post-merge-review.mts --fail-on-open --commit <sha>`: a closed P0 whose fix the release reverted is open for that
 * release (infra-9e35c06246), unless the faulty code went too. Real CLI, real git history, real ledger.
 *
 * On main a `Revert-of: <landing>` trailer mostly declares a partial rewrite to the stale-revert guard, so a landing counts
 * as reverted only when git shows it. The last cases are the shapes of the fixes main reverted on purpose.
 */
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import type { LedgerRecord } from '../scripts/lib/post-merge-review-ledger.mts'
import { ABSENT, closed, fixture, p0, reasons } from './helpers/release-scope-rig.ts'

const ID = 'pmr-0123456789ab'
const REVERTED = [[ID, 'fix_reverted']]
const LINES = ['one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight']
/** Eight lines, those named in `over` changed. */
const text = (over: Record<string, string> = {}) => LINES.map(l => `${over[l] ?? l}\n`).join('')

/** `main` with a file, a landed defect in it (`agents/bad`), and the fix; `ledger` holds the closed finding. */
function reverting(t: TestContext) {
  const f = fixture(t)
  const land = (branch: string, ...files: [file: string, body: string, message: string][]) => {
    f.git('checkout', '-q', '-b', branch, 'main')
    const commits = files.map(([file, body, message]) => f.write(branch, file, body, message))
    f.git('merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    return { commits, tip: commits.at(-1)!, merge: f.git('rev-parse', 'main') }
  }
  const base = f.write('main', 'a.ts', text(), 'a')
  const bad = land('agents/bad', ['a.ts', text({ two: 'DEFECT' }), 'feature'])
  const finding = (over: object = {}) => p0(ID, base, bad.merge, { ...BAD, ...over })
  const verdict = (commit: string) => reasons(f.check('--commit', commit).json)
  const head = () => f.git('rev-parse', 'main')
  return { ...f, land, base, bad, finding, verdict, head }
}
const BAD = { file: 'a.ts', branch: 'agents/bad', landed: ['agents/bad'] }
const FIXED = text({ two: 'fixed' })
const DEFECT = text({ two: 'DEFECT' })

test('a fix that was reverted is open for the release, until the revert is reverted', t => {
  for (const line of ['', `\n\nFixes-post-merge: ${ID}`]) {
    const f = reverting(t)
    const fix = f.write('main', 'a.ts', FIXED, `fix${line}`)
    f.file(f.finding(), closed(ID, fix))
    f.git('revert', '--no-edit', fix)
    const revert = f.head()
    f.git('revert', '--no-edit', revert)
    const again = f.head()
    const third = f.write('main', 'a.ts', DEFECT, `out again\n\nRevert-of: ${again.slice(0, 12)}`)
    assert.deepEqual([fix, revert, again, third].map(f.verdict), [[], REVERTED, [], REVERTED])
    const { json, code } = f.check('--commit', revert)
    assert.deepEqual([code, json.ok, json.releaseScope.closedBlockingCount], [1, false, 1])
    assert.match(
      json.releaseScope.blocking[0].detail,
      new RegExp(`${fix} is reverted by ${revert}`),
    )
  }
})

test('a landing that was reverted as a whole takes its fix back, in each spelling', t => {
  const spellings: Record<string, (f: ReturnType<typeof reverting>, merge: string) => void> = {
    'git revert -m 1': (f, merge) => f.git('revert', '--no-edit', '-m', '1', merge),
    trailer: (f, merge) => {
      f.git('revert', '--no-commit', '-m', '1', merge)
      f.commit(`take it back\n\nRevert-of: ${merge}`)
    },
    range: (f, merge) => {
      f.git('revert', '--no-commit', '-m', '1', merge)
      f.commit(`red-revert\n\nRevert-of: ${f.git('rev-parse', `${merge}^1`)}..${merge}`)
    },
  }
  for (const [name, revert] of Object.entries(spellings))
    for (const by of ['commit', 'landing'] as const) {
      const f = reverting(t)
      // The second commit rewrites the fix, so only the landing as a whole is changed back line by line.
      const { commits, merge } = f.land(
        'agents/fix',
        ['a.ts', text({ two: 'first try' }), 'fix'],
        ['a.ts', FIXED, 'better'],
      )
      f.file(f.finding(), closed(ID, by === 'commit' ? commits[0]! : merge))
      f.write('main', 'b.ts', 'later work\n', 'later work')
      f.write('main', 'a.ts', text({ two: 'fixed', eight: 'later' }), 'later work in the file')
      const before = f.head()
      revert(f, merge)
      const undone = f.head()
      f.git('revert', '--no-edit', undone)
      const verdicts = [before, undone, f.head()].map(f.verdict)
      assert.deepEqual(verdicts, [[], REVERTED, []], `${name}, closed by the ${by}`)
    }
})

test('a commit that names the landing of a fix but rewrites only a part of it takes nothing back', t => {
  const f = reverting(t)
  const { tip, merge } = f.land(
    'agents/fix',
    ['a.ts', text({ two: 'fixed', three: 'checked' }), 'fix'],
    ['b.ts', 'other\n', 'other work'],
  )
  const fix = f.git('rev-parse', `${tip}^`)
  f.file(f.finding(), closed(ID, fix))
  const elsewhere = f.write('main', 'b.ts', 'changed\n', `rewrite\n\nRevert-of: ${merge}`)
  const part = text({ two: 'fixed', three: 'checked again' })
  const inFile = f.write('main', 'a.ts', part, `rewrite\n\nRevert-of: ${merge}`)
  assert.deepEqual([elsewhere, inFile].map(f.verdict), [[], []])
  const g = reverting(t)
  const both = g.land('agents/fix', ['a.ts', FIXED, 'fix'], ['b.ts', 'other\n', 'other work'])
  g.file(g.finding(), closed(ID, both.commits[0]!))
  const kept = g.write('main', 'a.ts', DEFECT, `only the fix goes\n\nRevert-of: ${both.merge}`)
  assert.deepEqual(g.verdict(kept), REVERTED, 'every line of the fix is back, the rest stays')
})

test('a fix that landed again after its revert counts, and so does another commit that names the finding', t => {
  const f = reverting(t)
  const fix = f.write('main', 'a.ts', FIXED, 'fix')
  f.file(f.finding(), closed(ID, fix))
  f.git('revert', '--no-edit', fix)
  assert.deepEqual(f.verdict(f.head()), REVERTED)
  assert.deepEqual(f.verdict(f.write('main', 'a.ts', FIXED, 'the same patch again')), [])
  f.git('revert', '--no-edit', 'HEAD')
  assert.deepEqual(f.verdict(f.head()), REVERTED, 'and that one was reverted too')
  const other = text({ two: 'fixed another way' })
  const named = f.write('main', 'a.ts', other, `fix\n\nFixes-post-merge: ${ID}`)
  assert.deepEqual(f.verdict(named), [])
  const g = reverting(t)
  const first = g.write('main', 'a.ts', FIXED, `fix\n\nFixes-post-merge: ${ID}`)
  g.file(g.finding(), closed(ID, first))
  const message = `another way\n\nRevert-of: ${first}\nFixes-post-merge: ${ID}`
  assert.deepEqual(g.verdict(g.write('main', 'a.ts', other, message)), [], 'one commit does both')
})

test('a fix that a release branch holds only as a copy is judged by the reverts of the copy', t => {
  for (const how of ['the copy', 'the original', 'a picked revert'] as const)
    for (const picked of [true, false]) {
      const f = reverting(t)
      f.git('branch', '-f', 'release/v1', 'main')
      f.commit('main goes on')
      const fix = f.write('main', 'a.ts', FIXED, 'fix')
      f.file(f.finding(), closed(ID, fix))
      const copy = picked ? f.pick(fix) : f.write('release/v1', 'a.ts', FIXED, 'the same patch')
      assert.deepEqual(f.verdict(copy), [])
      let tip: string
      if (how === 'a picked revert')
        tip = f.pick(f.write('main', 'a.ts', DEFECT, `out\n\nRevert-of: ${fix}`))
      else
        tip = f.write(
          'release/v1',
          'a.ts',
          DEFECT,
          `out\n\nRevert-of: ${how === 'the copy' ? copy : fix}`,
        )
      assert.deepEqual(f.verdict(tip), REVERTED, `${how}, ${picked ? 'cherry-pick' : 'patch'}`)
    }
})

test('a reverted fix does not block a release without the faulty code', t => {
  const f = reverting(t)
  f.git('checkout', '-q', '-b', 'release/v2', f.base)
  const fix = f.write('release/v2', 'b.ts', 'guard\n', `fix\n\nFixes-post-merge: ${ID}`)
  f.file(f.finding(), closed(ID, fix))
  f.git('checkout', '-q', 'release/v2')
  f.git('revert', '--no-edit', fix)
  const tip = f.head() && f.git('rev-parse', 'release/v2')
  assert.deepEqual(f.verdict(tip), [])
})

test('a reverted fix does not count when the faulty change was reverted too, by the same commit or another', t => {
  const f = reverting(t)
  const fix = f.write('main', 'a.ts', FIXED, 'fix')
  f.file(f.finding(), closed(ID, fix))
  f.git('revert', '--no-edit', fix)
  const revert = f.head()
  f.git('revert', '--no-edit', '-m', '1', f.bad.merge)
  const gone = f.head()
  f.git('revert', '--no-edit', gone)
  assert.deepEqual([revert, gone, f.head()].map(f.verdict), [REVERTED, [], REVERTED])
  const g = reverting(t)
  const second = g.write('main', 'a.ts', FIXED, 'fix')
  g.file(g.finding(), closed(ID, second))
  const names = `Revert-of: ${second}\nRevert-of: ${g.bad.merge}`
  const rewritten = text({ two: 'a rule that needs neither' })
  assert.deepEqual(g.verdict(g.write('main', 'a.ts', rewritten, `both\n\n${names}`)), [])
})

test('a revert of another branch of the landing leaves the fault', t => {
  const f = reverting(t)
  const other = f.land('agents/other', ['b.ts', 'other\n', 'other'])
  const fix = f.write('main', 'a.ts', FIXED, 'fix')
  const landed = ['agents/bad', 'agents/other']
  const message = `both\n\nRevert-of: ${fix}\nRevert-of: ${other.merge}`
  f.file(p0(ID, f.base, other.merge, { ...BAD, landed, blame: 'blame' }), closed(ID, fix))
  assert.deepEqual(f.verdict(f.write('main', 'a.ts', DEFECT, message)), REVERTED)
})

test('a finding goes with its file when the revert of the fix deletes it, not when it is renamed or comes back', t => {
  const drop = (f: ReturnType<typeof reverting>, fix: string, rename: boolean) => {
    if (rename) f.git('mv', 'a.ts', 'moved.ts')
    else f.git('rm', '-q', 'a.ts')
    return f.commit(`the file goes\n\nRevert-of: ${fix}`)
  }
  for (const rename of [false, true]) {
    const f = reverting(t)
    const fix = f.write('main', 'a.ts', FIXED, 'fix')
    f.file(f.finding(), closed(ID, fix))
    assert.deepEqual(f.verdict(drop(f, fix, rename)), rename ? REVERTED : [])
    if (!rename) assert.deepEqual(f.verdict(f.write('main', 'a.ts', DEFECT, 'back')), REVERTED)
  }
})

test('a finding is asked about once: --close with a reason settles it for every later release', t => {
  const f = reverting(t)
  const fix = f.write('main', 'a.ts', FIXED, 'fix')
  f.file(f.finding(), closed(ID, fix), p0('open', f.base, f.bad.merge, BAD))
  const caller = f.write('main', 'a.ts', DEFECT, `its caller came\n\nRevert-of: ${fix}`)
  const close = (...args: string[]) => f.checkWith({}, f.repo, '--close', ...args)
  const asked = [...REVERTED, ['open', 'in_release']]
  assert.deepEqual(new Set(f.verdict(caller)), new Set(asked))
  const refused = (why: RegExp, code: number, ...args: string[]) => {
    const before = readFileSync(f.ledger, 'utf8')
    const done = close(...args)
    assert.equal(done.code, code, done.stderr)
    assert.match(done.stderr, why)
    assert.equal(readFileSync(f.ledger, 'utf8'), before)
  }
  refused(/already closed/, 1, ID, '--by', caller)
  refused(/already closed by/, 1, ID, '--by', fix, '--reason', 'r')
  refused(/only a closed one/, 1, 'open', '--by', caller, '--reason', 'r')
  refused(/--reason requires/, 2, ID, '--by', caller, '--reason', ' ')
  const done = close(ID, '--by', caller, '--reason', 'the caller it missed landed')
  assert.equal(done.code, 0, done.stderr)
  const row = JSON.parse(readFileSync(f.ledger, 'utf8').trim().split('\n').at(-1)!)
  assert.deepEqual(row.verdict, { kind: 'fix_reverted', reason: 'the caller it missed landed' })
  const later = f.commit('later')
  const left = [['open', 'in_release']]
  assert.deepEqual(
    [fix, caller, later].map(f.verdict),
    [left, left, left],
    'the old fix still counts',
  )
  assert.deepEqual(f.verdict(f.bad.merge), [...left, [ID, 'fix_not_in_release']])
})

test('a reverted fix whose finding git cannot place blocks as unknown_ancestry', t => {
  const f = reverting(t)
  const fix = f.write('main', 'a.ts', FIXED, 'fix')
  f.file(f.finding({ head: ABSENT }), closed(ID, fix))
  f.git('revert', '--no-edit', fix)
  assert.deepEqual([fix, f.head()].map(f.verdict), [[], [[ID, 'unknown_ancestry']]])
})

/** The shape of each fix main reverted on purpose: what it gives, and the history that gives it. */
type Shape = (f: ReturnType<typeof reverting>) => readonly LedgerRecord[]
const SHAPES: Record<string, readonly ['asked once' | 'told by rule', Shape]> = {
  'dead code removed as the fix, then restored with its caller': [
    'asked once',
    f => {
      const fix = f.write('main', 'a.ts', text(), `drop it\n\nRevert-of: ${f.bad.merge}`)
      writeFileSync(join(f.repo, 'caller.ts'), 'caller\n')
      f.write('main', 'a.ts', DEFECT, `restore it for its caller\n\nRevert-of: ${fix}`)
      return [f.finding(), closed(ID, fix)]
    },
  ],
  'dead code removed as the fix, then restored naming the fix and its landing': [
    'asked once',
    f => {
      const { tip, merge } = f.land('agents/fix', [
        'a.ts',
        text(),
        `drop it\n\nRevert-of: ${f.bad.merge}`,
      ])
      f.write('main', 'a.ts', DEFECT, `restore\n\nRevert-of: ${merge}\nRevert-of: ${tip}`)
      return [f.finding(), closed(ID, tip)]
    },
  ],
  'a retired gate case restored as the fix, then retired with the code it covers': [
    'asked once',
    f => {
      const fix = f.write('main', 'a.ts', text(), `restore\n\nRevert-of: ${f.bad.merge}`)
      f.git('checkout', '-q', '-b', 'agents/retire', f.bad.merge)
      f.write('agents/retire', 'c.ts', 'retired\n', 'retire the code')
      f.git('checkout', '-q', 'agents/retire')
      f.git('merge', '-q', '--no-commit', '--no-ff', 'main')
      writeFileSync(join(f.repo, 'a.ts'), DEFECT)
      f.git('add', '-A')
      f.git('commit', '-q', '-m', `Merge main into agents/retire\n\nRevert-of: ${fix}`)
      f.git('checkout', '-q', 'main')
      f.git('merge', '-q', '--no-ff', '-m', 'Merge agents/retire (merge batch)', 'agents/retire')
      return [f.finding(), closed(ID, fix)]
    },
  ],
  'a merge of main into a branch that deleted the file of the finding': [
    'told by rule',
    f => {
      f.git('checkout', '-q', '-b', 'agents/cut')
      f.git('rm', '-q', 'a.ts')
      f.commit('delete the join')
      f.git('checkout', '-q', 'main')
      const { tip, merge } = f.land('agents/fix', ['a.ts', FIXED, 'narrow the join'])
      f.git('checkout', '-q', 'agents/cut')
      f.git('merge', '-q', '-s', 'ours', '--no-commit', 'main')
      const names = `Revert-of: ${tip.slice(0, 10)}\nRevert-of: ${merge.slice(0, 12)}`
      f.git('commit', '-q', '-m', `Merge main into agents/cut\n\n${names}`)
      f.git('checkout', '-q', 'main')
      f.git('merge', '-q', '--no-ff', '-m', 'Merge agents/cut (merge batch)', 'agents/cut')
      return [f.finding(), closed(ID, tip)]
    },
  ],
  'a rule deleted together with the two repairs it needed': [
    'told by rule',
    f => {
      const [other, kernel] = ['pmr-ba9876543210', { landed: [f.bad.tip], blame: 'none' }]
      const first = f.write('main', 'a.ts', FIXED, `one\n\nFixes-post-merge: ${ID}`)
      const next = f.land('agents/next', ['a.ts', text({ two: 'next defect' }), 'position rule'])
      const repair = text({ two: 'next fixed' })
      const second = f.write('main', 'a.ts', repair, `two\n\nFixes-post-merge: ${other}`)
      const all = [f.bad.tip, first, next.tip, second].map(c => `Revert-of: ${c}`).join('\n')
      f.write('main', 'a.ts', text({ two: 'the stated limit' }), `delete the rule\n\n${all}`)
      const range = { file: 'a.ts', branch: 'agents/next', landed: [next.tip], blame: 'none' }
      return [
        p0(ID, f.base, f.bad.tip, { ...BAD, ...kernel }),
        p0(other, first, next.merge, range),
        closed(ID, first),
        closed(other, second),
      ]
    },
  ],
  'a landing taken back with the test that pinned it': [
    'told by rule',
    f => {
      const pin = f.write('main', 'pin.test.ts', 'pin\n', `pin\n\nFixes-post-merge: ${ID}`)
      f.git('rm', '-q', 'pin.test.ts')
      const names = `Revert-of: ${f.bad.merge}\nRevert-of: ${pin}`
      f.write('main', 'a.ts', text({ eight: 'kept a rename' }), `take it back\n\n${names}`)
      return [f.finding(), closed(ID, pin)]
    },
  ],
  'a range that starts at the fix does not contain it': [
    'told by rule',
    f => {
      const fix = f.write('main', 'a.ts', FIXED, 'fix')
      const next = f.write('main', 'b.ts', 'orphan\n', 'next')
      f.write('main', 'b.ts', 'less\n', `drop orphans\n\nRevert-of: ${fix}..${next}`)
      return [f.finding(), closed(ID, fix)]
    },
  ],
}
for (const [name, [gives, shape]] of Object.entries(SHAPES))
  test(`${gives}: ${name}`, t => {
    const f = reverting(t)
    f.file(...shape(f))
    assert.deepEqual(f.verdict(f.head()), gives === 'asked once' ? REVERTED : [])
  })
