/**
 * `check-post-merge-review.mts --fail-on-open --commit <sha>`: a P0 closed by a landing whose branch reverted its own first
 * try before it landed. The landing holds the final fix, so only a revert after the landing takes it back. Real CLI, real
 * git history, real ledger.
 */
import assert from 'node:assert/strict'
import { type TestContext, test } from 'node:test'
import { closed, fixture, p0, reasons } from './helpers/release-scope-rig.ts'

const ID = 'pmr-0123456789ab'
const text = (two: string) => `one\n${two}\nthree\n`

/** `main` with a landed defect, and `agents/fix` landed as: first try, revert of it, real fix. The landing closes the P0. */
function closedByLanding(t: TestContext, after = { file: 'a.ts', text: text('fixed') }) {
  const f = fixture(t)
  const land = (branch: string) => {
    f.git('checkout', '-q', 'main')
    f.git('merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    return f.git('rev-parse', 'main')
  }
  const base = f.write('main', 'a.ts', text('two'), 'a')
  f.git('checkout', '-q', '-b', 'agents/bad', 'main')
  f.write('agents/bad', 'a.ts', text('DEFECT'), 'feature')
  const bad = land('agents/bad')
  f.git('checkout', '-q', '-b', 'agents/fix', 'main')
  const firstTry = f.write('agents/fix', 'a.ts', text('first try'), 'fix')
  f.git('checkout', '-q', 'agents/fix')
  f.git('revert', '--no-edit', firstTry)
  f.write('agents/fix', after.file, after.text, 'fix it properly')
  const landing = land('agents/fix')
  f.file(
    p0(ID, base, bad, { file: 'a.ts', branch: 'agents/bad', landed: ['agents/bad'] }),
    closed(ID, landing),
  )
  return { ...f, landing, verdict: (c: string) => reasons(f.check('--commit', c).json) }
}

test('a landing that closes a P0 holds its fix when its branch reverted only its own first try', t => {
  const f = closedByLanding(t)
  assert.equal(
    f.git('show', `${f.landing}:a.ts`),
    text('fixed').trim(),
    'the landing holds the fix',
  )
  const later = f.write('main', 'b.ts', 'later work\n', 'later work')
  assert.deepEqual([f.landing, later].map(f.verdict), [[], []])
})

test('the same landing reverted on main after it landed leaves the P0 open', t => {
  const f = closedByLanding(t)
  f.git('revert', '--no-edit', '-m', '1', f.landing)
  assert.equal(f.git('show', 'main:a.ts'), text('DEFECT').trim(), 'the defect is back')
  assert.deepEqual(f.verdict(f.git('rev-parse', 'main')), [[ID, 'fix_reverted']])
})

test('a landing whose branch took its only try back, and then did something else, holds no fix', t => {
  const f = closedByLanding(t, { file: 'notes.md', text: 'why it was hard\n' })
  assert.equal(f.git('show', `${f.landing}:a.ts`), text('DEFECT').trim(), 'the defect is there')
  assert.deepEqual(f.verdict(f.landing), [[ID, 'fix_reverted']])
})
