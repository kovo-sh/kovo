/**
 * `scripts/static-invariants/no-answer-from-catch.mts`: a change adds no `catch` to product code that turns a failure into a
 * plain value. The cases judge one file, or a tree with a base given as files; the last one runs the real CLI over a real
 * git repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import ts from 'typescript-v6'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant, scanCatchAnswers } from '../scripts/static-invariants/no-answer-from-catch.mts'
import { blRepo } from './helpers/bl-ratchet-fixture.ts'

const answers = (src: string): string[] =>
  scanCatchAnswers(ts.createSourceFile('a.ts', src, ts.ScriptTarget.Latest, true)).map(
    a => a.answer,
  )
/** A function whose `catch` block is `block`; `after` follows the `try`. */
const caught = (block: string, after = ''): string =>
  `async function f(x) {\n  let rows\n  try { rows = await read(x) } catch ${block}\n  ${after}\n  return rows\n}\n`

describe('refused', () => {
  const plain = ['null', 'undefined', 'void 0', 'false', 'true', '0', '-1', "''", '[]', '{}']
  for (const value of [...plain, 'new Map()', 'new Set([])', '[] as string[]', 'x ? null : []'])
    test(`a catch that returns ${value}`, () => {
      assert.deepEqual(answers(caught(`{ return ${value} }`)), [`\`${value}\``])
      assert.deepEqual(answers(`export const f = () => read().catch(() => (${value}))\n`), [
        `\`(${value})\``,
      ])
    })

  const blocks: Record<string, [string, string]> = {
    'the error is bound but not read': ['(error) { return null }', '`null`'],
    'the error is only voided': ['(error) { void error; return null }', '`null`'],
    'a property has the name of the error': ['(error) { log(x.error); return null }', '`null`'],
    'something else is told': ["{ count('failed'); return null }", '`null`'],
    'a plain value is assigned': ['{ rows = [] }', '`rows = []`'],
    'a plain value is assigned twice': ['{ rows = x.rows = null }', '`rows = x.rows = null`'],
    'the block is empty': ['{ /* best effort */ }', 'nothing'],
    'only some paths tell': ['(error) { if (x.verbose) log(error); return null }', '`null`'],
    'both sides of the narrowing are plain': [
      '(error) { if (isMissing(error)) return null; return [] }',
      '`null`',
    ],
    'an else side answers': ['(error) { if (x) { throw error } else { } return [] }', '`[]`'],
    'every case of a switch is plain': [
      '(error) { switch (error.code) { case 1: return null; default: return false } }',
      '`null`',
    ],
    'an inner clean-up does not change it': [
      '{ try { await x.end() } finally { } return null }',
      '`null`',
    ],
  }
  for (const [what, [block, answer]] of Object.entries(blocks))
    test(what, () => assert.deepEqual(answers(caught(block)), [answer]))

  test('an idle block in a loop, and one that skips the rest of its function', () => {
    const loop =
      'function f(xs) {\n  for (const x of xs) { try { use(x) } catch { continue } }\n}\n'
    assert.deepEqual(answers(loop), ['nothing'])
    const skips =
      "function f(x) {\n  try { use(x) } catch { return }\n  throw new Error('used')\n}\n"
    assert.deepEqual(answers(skips), ['nothing'])
  })

  test('an empty catch after a returning try, when the next statement is a plain answer', () => {
    const f = 'function f(x) {\n  try { return read(x) } catch {}\n  return null\n}\n'
    assert.deepEqual(answers(f), ['nothing'])
  })

  test('rejection handlers: second argument of then, a function expression, a step nobody waits for', () => {
    const src =
      'export const a = read().then(r => r, () => [])\n' +
      'export const b = read().catch(function () { return null })\n' +
      'async function f() {\n  await save().catch(() => {})\n  void save().catch(() => undefined)\n  done()\n}\n'
    assert.deepEqual(answers(src), ['`[]`', '`null`', 'nothing', '`undefined`'])
  })
})

describe('accepted', () => {
  const blocks: Record<string, string> = {
    'thrown again': '(error) { rows = null; throw error }',
    'another error is thrown': "{ throw new Error('unreadable') }",
    'passed on, then a plain value': '(error) { report(error); return [] }',
    'passed on through a local':
      '(error) { const code = codeOf(error); log({ code }); return null }',
    'passed on destructured': '({ message }) { log(message); return null }',
    'a part of the answer': "(error) { return { kind: 'unreadable', error } }",
    'a part of what is assigned': '(error) { rows = failed(error) }',
    'one known case is the answer': '(error) { if (isMissing(error)) return null; throw error }',
    'the rest is thrown first': "(error) { if (error.code !== 'ENOENT') throw error; return null }",
    'the rest is passed on':
      '(error) { if (isMissing(error)) return null; report(error); return [] }',
    'a known case of a switch':
      "(error) { switch (error.code) { case 'ENOENT': return null; default: throw error } }",
    'a known state': '(error) { if (x.aborted) return null; throw error }',
    'a name without the error': "{ return { kind: 'unreadable' } }",
    'a text that is a name': "{ return 'unreadable' }",
    'another step': '{ return readOther(x) }',
    'a counter': '{ x.lost += 1 }',
    'an act under a condition': "{ if (!x.closed) show('not loaded') }",
  }
  for (const [what, block] of Object.entries(blocks))
    test(what, () => assert.deepEqual(answers(caught(block)), []))

  test('an idle catch with nothing after it, or before a throw', () => {
    assert.deepEqual(answers('function f(x) {\n  try { close(x) } catch {}\n}\n'), [])
    const cleanup =
      'async function f(x) {\n  await close(x).catch(() => null)\n  throw x.error\n}\n'
    assert.deepEqual(answers(cleanup), [])
  })

  test('an empty catch after a returning try, when another way to answer follows', () => {
    const f = 'function f(x) {\n  try { return json(x) } catch {}\n  return page(x)\n}\n'
    assert.deepEqual(answers(f), [])
  })

  test('a promise its holder still waits for, and tryResult', () => {
    const src =
      'function f(x) {\n  const work = run(x)\n  x.tail = work.catch(() => {})\n  return work\n}\n' +
      "export const parse = t => tryResult(() => JSON.parse(t), () => 'not_json')\n"
    assert.deepEqual(answers(src), [])
  })
})

describe('only what the base does not have is a violation', () => {
  const MANIFEST = 'scripts/kernel-manifest.json'
  const KERNEL = 'src/server/kernel/oracle.ts'
  const manifest = { [MANIFEST]: JSON.stringify({ files: [KERNEL] }) }
  const OLD = caught('{ return null }')
  const judge = (t: TestContext, now: FixtureFiles, base: FixtureFiles = {}): readonly string[] => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-catch-answer-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    for (const [rel, text] of Object.entries({ ...manifest, ...now })) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return invariant.check(createRepoContext(root, { kind: 'files', files: base }))
  }

  test('a new place, with file, line and accepted form', t => {
    const [found, ...more] = judge(t, { 'src/a.tsx': OLD })
    assert.deepEqual(more, [])
    assert.ok(found!.startsWith('src/a.tsx:3 a failure is answered with `null`'), found)
    assert.match(found!, /tryResult\(.*if \(isMissing\(error\)\) return null; throw error/)
    assert.equal(judge(t, { 'packages/cli/src/a.mjs': OLD }).length, 1)
  })

  test('an old place passes: left, in another layout, edited where it stands, moved, removed', t => {
    const base = { 'src/a.ts': OLD }
    const same = OLD.replace('{ return null }', '{\n    return null\n  }') + 'export {}\n'
    for (const text of [OLD, same, OLD.replace('null', '[]'), 'export {}\n'])
      assert.deepEqual(judge(t, { 'src/a.ts': text }, base), [])
    assert.deepEqual(judge(t, { 'packages/cli/src/b.ts': OLD }, base), [])
  })

  test('a copy of an old place, and a second place beside it, fail', t => {
    const base = { 'src/a.ts': OLD }
    assert.equal(judge(t, { ...base, 'src/b.ts': OLD }, base).length, 1)
    assert.equal(judge(t, { 'src/a.ts': OLD + OLD.replace('null', '[]') }, base).length, 1)
  })

  test('kernel files, tests and scripts are not judged; a missing kernel list is no pass', t => {
    const at = (dir: string) => `${dir}/a.ts`
    assert.deepEqual(judge(t, { [KERNEL]: OLD, [at('tests')]: OLD, [at('scripts')]: OLD }), [])
    assert.throws(() => judge(t, { [MANIFEST]: '', 'src/a.ts': OLD }), SyntaxError)
  })

  test('the real CLI over real git: an old place moves, a new one fails, no base is a failure', t => {
    const { KOVO_GATE_BASE_REF: _base, ...inherited } = process.env
    const runner = join(import.meta.dirname, '../scripts/check-repo-invariants.mts')
    const r = blRepo(t, { ...manifest, 'src/a.ts': OLD })
    const cli = (env: Record<string, string> = {}) =>
      spawnSync(process.execPath, [runner, '--root', r.dir, '--only', invariant.id], {
        ...{ encoding: 'utf8', timeout: 30_000, env: { ...inherited, ...env } },
      })
    r.commit({ 'src/a.ts': null, 'src/b.ts': OLD })
    const moved = cli()
    assert.equal(moved.status, 0, moved.stderr)
    assert.match(cli({ KOVO_GATE_BASE_REF: 'no-such-ref' }).stderr, /could not judge .*no-such-ref/)
    r.write({ 'src/a.ts': OLD })
    const copied = cli()
    assert.equal(copied.status, 1)
    assert.match(copied.stderr, /FAIL \[no-answer-from-catch\] src\/[ab]\.ts:3 /)
  })
})
