// Whitespace-only regex literals are exempt from the bl-heuristic ratchet; semantic regexes / wordlists still count.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { scanBlHeuristicFiles } from '../scripts/lib/bl-audit-debt.mts'
import { isWhitespaceOnlyRegexLiteral } from '../scripts/lib/bl-whitespace-regex.mts'

function scan(src: string) {
  const root = mkdtempSync(join(tmpdir(), 'bl-ws-'))
  try {
    mkdirSync(join(root, 'core'))
    writeFileSync(join(root, 'core', 'a.ts'), src)
    return scanBlHeuristicFiles(root)[0]!
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

describe('bl ratchet whitespace exemption', () => {
  it('whitespace / line-break splits do not count as regexHits', () => {
    const f = scan(
      [
        'export const a = (s: string) => s.split(/\\s+/)',
        'export const b = (s: string) => s.split(/\\r?\\n/g)',
        "export const c = (s: string) => s.replace(/^\\s+|\\s+$/g, '')",
        'export const d = (s: string) => /^\\s+$/.test(s)',
      ].join('\n'),
    )
    assert.equal(f.regexHits, 0)
    assert.equal(f.regexDefinitions, 0)
  })

  it('semantic regexes and wordlists still count', () => {
    const f = scan(
      [
        'export const a = (s: string) => /admin|owner/i.test(s)',
        'export const b = (s: string) => /\\/api\\/users/.test(s)',
        'export const c = (s: string) => s.split(/\\s+,/)',
        'export const d = (s: string) => /\\w+\\s/.test(s)',
        "export const W = new Set(['admin', 'owner'])",
        'export const R = Object.freeze([/\\s+/])',
      ].join('\n'),
    )
    assert.equal(f.regexHits, 4)
    assert.equal(f.wordlistSets, 2)
  })

  it('pattern classifier is tight', () => {
    for (const ok of ['/\\s+/', '/\\s+/g', '/\\r?\\n/', '/^\\s+$/', '/[\\s\\n]{2,}/'])
      assert.ok(isWhitespaceOnlyRegexLiteral(ok), ok)
    for (const bad of [
      '/a\\s+/',
      '/\\s+/i',
      '/\\d+/',
      '/(?:\\s)/',
      '/ +/',
      '/\\s+-/',
      '/^$/',
      '/\\s,/',
      '/\\s{a}/',
    ])
      assert.ok(!isWhitespaceOnlyRegexLiteral(bad), bad)
  })
})
