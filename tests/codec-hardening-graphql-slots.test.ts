/**
 * GraphQL inline-literal hardening of the one spec parser (`core/graphql/lexer.ts`): multi-definition operation
 * selection, string / block-string / big-number literals, and nesting-budget fail-closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { parseGraphqlExecutableDocument } from '../src/server/core/graphql/lexer.ts'

/** `[argument path, value]` of every inline literal; an invalid, over-budget or ambiguous document exposes none. */
function literalArgs(doc: string, operationName: string | null): [string, unknown][] {
  const parsed = parseGraphqlExecutableDocument(doc, operationName)
  if (!parsed.ok || parsed.selected.kind === 'ambiguous') return []
  return parsed.literalSpans.map(span => [span.keyPath.join('.'), span.value])
}

test('GQL-04: every top-level ( opens variable definitions across multi-definition documents', () => {
  const fragFirst = literalArgs(
    'fragment F on T { a } query Q($s: String = "a)b") { user(id: 1) { ...F } }',
    null,
  )
  assert.deepEqual(
    fragFirst,
    [['id', 1]],
  )
  const multiOpDoc = 'query A { a(x: 1) } query B($lim: Int = 5, $on: Boolean = true) { b(y: "z") }'
  // Literal spans cover the whole document once `operationName` resolves the selection unambiguously.
  assert.deepEqual(
    literalArgs(multiOpDoc, 'B'),
    [
      ['x', 1],
      ['y', 'z'],
    ],
  )
  // Ambiguous (no / unknown `operationName`): nothing would execute, so no inline slot is exposed (fail closed).
  assert.deepEqual(literalArgs(multiOpDoc, null), [])
  assert.deepEqual(literalArgs(multiOpDoc, 'C'), [])
})

test('GQL-09: string escapes, block strings, and unsafe integers decode losslessly', () => {
  const doc = [
    'query {',
    '  f(tab: "a\tb", uni: "\\u00e9\\u{1F600}", esc: "x\\ny\\"z\\\\",',
    '    block: """',
    '      hello',
    '        world \\""" end',
    '    """,',
    '    big: 9007199254740993, neg: -9007199254740993, huge: 1e400, safe: 42, flt: 1.5)',
    '}',
  ].join('\n')
  const values = Object.fromEntries(
    literalArgs(doc, null),
  )
  assert.deepEqual(values, {
    tab: 'a\tb',
    uni: 'é😀',
    esc: 'x\ny"z\\',
    block: 'hello\n  world """ end',
    big: '9007199254740993',
    neg: '-9007199254740993',
    huge: '1e400',
    safe: 42,
    flt: 1.5,
  })
  // A spec-invalid escape makes the whole document invalid: no slot is guessed out of it.
  assert.deepEqual(literalArgs('query { f(bad: "\\q", ok: 1) }', null), [])
})

test('GQL-13: deep argument values within the parser nesting budget stay slots; over-budget documents fail closed', () => {
  const deep = `${'{k: '.repeat(20)}"}]{ ignored"${' }'.repeat(20)}`
  const doc = `query { a(deep: ${deep}, after: 7) { id } b(x: 9) { id } }`
  const spans = literalArgs(doc, null)
  assert.deepEqual(
    spans,
    [
      [['deep', ...Array.from({ length: 20 }, () => 'k')].join('.'), '}]{ ignored'],
      ['after', 7],
      ['x', 9],
    ],
  )
  const overBudget = `query { a(deep: ${'{k: '.repeat(30)}1${' }'.repeat(30)}, after: 7) { id } }`
  assert.deepEqual(literalArgs(overBudget, null), [])
})
