/**
 * Extraction-scoped TS parse / dead-code mask memo (`src/server/discovery/audit/ts-parse-memo.ts`): content-keyed reuse
 * only inside an open scope, never across scopes, and memoized masks equal unmemoized ones.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import ts from 'typescript-v6'
import { maskDeadCode } from '../src/server/discovery/audit/dead-code-mask.ts'
import { parseTsSource, withAuditParseMemo } from '../src/server/discovery/audit/ts-parse-memo.ts'

const SRC = 'function f(x: number) {\n  // note\n  if (false) { g() }\n  return x\n  h()\n}\n'

test('a scope shares one tree per (plain kind, text) across names; nothing outlives the scope', () => {
  const [a, b, c, d] = withAuditParseMemo(() => [
    parseTsSource('a.ts', SRC, false),
    parseTsSource('dir/b.ts', SRC, true, ts.ScriptKind.TS),
    parseTsSource('c.tsx', SRC, true),
    parseTsSource('x.d.ts', SRC, true),
  ])
  assert.equal(a, b)
  assert.notEqual(a, c, 'TSX is a different script kind')
  assert.notEqual(a, d, 'declaration files key on their exact name')
  assert.notEqual(
    parseTsSource('a.ts', SRC, false),
    parseTsSource('a.ts', SRC, false),
    'no scope: fresh parses',
  )
  assert.notEqual(
    withAuditParseMemo(() => parseTsSource('a.ts', SRC, true)),
    a,
    'scopes never share trees',
  )
})

test('memoized dead-code masks equal unmemoized masks for every syntax', () => {
  for (const syntax of ['typescript', 'lexical'] as const) {
    const plain = maskDeadCode(SRC, syntax)
    const [first, second] = withAuditParseMemo(() => [
      maskDeadCode(SRC, syntax),
      maskDeadCode(SRC, syntax),
    ])
    assert.equal(first, plain)
    assert.equal(second, plain)
    assert.equal(plain.length, SRC.length)
  }
  assert.ok(!maskDeadCode(SRC).includes('note') && !maskDeadCode(SRC).includes('h()'))
})
