/**
 * QA bc0a9429d P2: a callback passed BY IDENTIFIER (`xs.map(register)`) runs during evaluation. `declarationOnly`
 * accepts it only when the name resolves to a same-file function whose body passes the same purity check; an
 * effectful local, an imported function, or any other name is an effect (fail closed: the module is observable).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import ts from 'typescript-v6'
import { declarationOnly } from '../scripts/lib/test-impact-barrel-symbols.mts'

const parse = (text: string): ts.SourceFile =>
  ts.createSourceFile('m.ts', text, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)

test('xs.map(register) where register mutates module state is not pure', () => {
  const src = [
    'const seen: string[] = []',
    'function register(k: string): string {',
    '  seen.push(k)',
    '  return k',
    '}',
    "export const KEYS = ['a', 'b'].map(register)",
    '',
  ].join('\n')
  assert.equal(declarationOnly(parse(src)), false)
  // An imported callback's body is unknown: not pure either.
  const imported = "import { register } from './r.ts'\nexport const KEYS = ['a'].map(register)\n"
  assert.equal(declarationOnly(parse(imported)), false)
  const arrowLocal =
    "const seen = new Set<string>()\nconst add = (k: string) => seen.add(k)\nexport const K = ['a'].map(add)\n"
  assert.equal(declarationOnly(parse(arrowLocal)), false)
})

test('positive control: a pure same-file callback by identifier stays declaration-only', () => {
  const src = [
    'function len(s: string): number {',
    '  return s.length',
    '}',
    'const twice = (n: number) => n * 2',
    "export const LENS = ['a', 'bb'].map(len).map(twice)",
    '',
  ].join('\n')
  assert.equal(declarationOnly(parse(src)), true)
})
