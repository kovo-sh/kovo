/**
 * QA d0fc1d6d8 (class fix): `pureArg` is default-deny. A call argument may be INVOKED by the callee, so it is pure only
 * when it is a literal / declaration-free expression or resolves to a same-file function whose body is pure; member
 * access, conditional, element access, call result, spread, and any unresolved shape are effects (module observable).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import ts from 'typescript-v6'
import { declarationOnly } from '../scripts/lib/test-impact-barrel-symbols.mts'

const pure = (text: string): boolean =>
  declarationOnly(
    ts.createSourceFile('m.ts', text, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS),
  )
const IMPORT = "import { reg, pick, make, fns, flag } from './r.ts'\n"

test('every non-literal, unresolved callback shape is an effect', () => {
  const shapes: Readonly<Record<string, string>> = {
    member: "['a'].map(reg.register)",
    conditional: "['a'].map(flag ? pick.a : pick.b)",
    'conditional of pure locals': "['a'].map(flag ? len : len)",
    element: "['a'].map(fns[0])",
    'element by string': "['a'].map(fns['register'])",
    'call result': "['a'].map(make())",
    'pure-method call result': "['a'].map(fns.get('k'))",
    spread: '[1].concat(...fns)',
    'logical operand': "['a'].map(fns || len)",
    'object literal value': 'JSON.stringify({ toJSON: reg.register })',
    'object shorthand': 'JSON.stringify({ reg })',
    'object method': 'JSON.stringify({ toJSON() { return 1 } })',
    'array element': "['a'].concat([reg.register])",
    'template span': 'String(`${reg}`)',
  }
  for (const [label, init] of Object.entries(shapes))
    assert.equal(
      pure(`${IMPORT}const len = (s: string) => s.length\nexport const R = ${init}\n`),
      false,
      label,
    )
})

test('clean twin: literal arguments and pure same-file callbacks stay declaration-only', () => {
  const src = [
    'const len = (s: string) => s.length',
    "export const KEYS = new Set(['x', 'y'])",
    "export const U = new URL('https://example.test/a')",
    'export const O = Object.freeze({ a: 1, b: `x${2}`, c: [true, null], d: -1 + 2, len })',
    "export const L = ['a', 'bb'].map(len).map(n => n * 2)",
    '',
  ].join('\n')
  assert.equal(pure(src), true)
})
