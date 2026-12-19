/**
 * Bitter-Lesson scanner accounting: line hits, AST regex definitions, identifier references,
 * `@syntactic-regex` exemptions, and frozen wordlist sets are each counted on their own axis.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { blSubdirOf, scanBlHeuristicFiles } from '../scripts/lib/bl-audit-debt.mts'

const root = mkdtempSync(join(tmpdir(), 'bl-acct-'))
after(() => rmSync(root, { recursive: true, force: true }))
function write(rel: string, lines: string[]): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), lines.join('\n'))
}

write('top.ts', ['export const plain = 1'])
write('defs/only-def.ts', ['export const x = /abc/'])
write('refs/deep/uses.ts', [
  "const p = new RegExp('a')",
  "export const q = p.test('a')",
  'export const r = p.source',
])
write('exempt/tagged.ts', [
  '// @syntactic-regex: wire separator',
  'const SEP_RE = /;/',
  "export const W = new Set(['a', 'b'])",
  '// @syntactic-regex: wire tokens',
  "export const T = Object.freeze(['c'])",
  "export const u = SEP_RE.test('x')",
  'export const N = new Set([1])',
])
write('exempt/tagged.test.ts', ['export const Z_RE = /z/'])

describe('bl inventory accounting', () => {
  it('separates hits, definitions, references, exemptions, and wordlist sets', () => {
    assert.deepEqual(
      scanBlHeuristicFiles(root).map(f => ({ ...f })),
      [
        {
          file: 'defs/only-def.ts',
          loc: 1,
          regexHits: 1,
          wordlistSets: 0,
          regexDefinitions: 1,
          regexReferences: 0,
        },
        {
          file: 'exempt/tagged.ts',
          loc: 7,
          regexHits: 1,
          wordlistSets: 1,
          regexDefinitions: 0,
          regexReferences: 1,
        },
        {
          file: 'refs/deep/uses.ts',
          loc: 3,
          regexHits: 1,
          wordlistSets: 0,
          regexDefinitions: 1,
          regexReferences: 2,
        },
        {
          file: 'top.ts',
          loc: 1,
          regexHits: 0,
          wordlistSets: 0,
          regexDefinitions: 0,
          regexReferences: 0,
        },
      ],
    )
  })
  it('maps files to their ratchet subdir', () => {
    assert.equal(blSubdirOf('top.ts'), '<root>')
    assert.equal(blSubdirOf('defs/only-def.ts'), 'defs')
    assert.equal(blSubdirOf('refs/deep/uses.ts'), 'refs')
  })
})
