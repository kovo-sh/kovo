/**
 * Compact `kovo.bl-heuristic-baseline/v1` codec: the committed baseline round-trips through the compact layout
 * (deep-equal on `JSON.parse`, < 500 lines, every line <= 120 columns, two file entries per line), the layout is a
 * fixed point of decode/encode, and over-wide or odd-count tables keep valid JSON.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { BlHeuristicBaseline } from '../scripts/lib/bl-audit-debt.mts'
import {
  decodeBlHeuristicBaseline,
  formatBlHeuristicBaseline,
} from '../scripts/lib/bl-baseline-format.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const COMMITTED = join(ROOT, 'scripts', 'bl-heuristic-baseline.json')

function decodeOk(text: string): BlHeuristicBaseline {
  const d = decodeBlHeuristicBaseline(text, 'fixture')
  assert.equal(d.kind, 'ok', d.kind === 'invalid_input' ? d.reason : '')
  if (d.kind !== 'ok') throw new Error('unreachable')
  return d.baseline
}

describe('bl baseline compact format', () => {
  it('round-trips the committed baseline in < 500 lines of <= 120 columns', () => {
    const text = readFileSync(COMMITTED, 'utf8')
    const compact = formatBlHeuristicBaseline(decodeOk(text))
    assert.deepEqual(JSON.parse(compact), JSON.parse(text))
    const lines = compact.trimEnd().split('\n')
    assert.ok(lines.length < 500, `compact baseline is ${lines.length} lines`)
    const wide = lines.filter(l => l.length > 120)
    assert.deepEqual(wide, [], 'no packed line exceeds 120 columns')
    assert.ok(compact.endsWith('}\n'))
    assert.equal(formatBlHeuristicBaseline(decodeOk(compact)), compact, 'layout is a fixed point')
  })

  it('packs two entries per line, keeps an over-wide entry alone, and emits empty tables as {}', () => {
    const long = `${'x'.repeat(70)}/deep.ts`
    const b: BlHeuristicBaseline = {
      schema: 'kovo.bl-heuristic-baseline/v1',
      root: 'src/server',
      total: { regexHits: 7, wordlistSets: 0 },
      subdirs: {
        '<root>': { regexHits: 3, wordlistSets: 0 },
        [long.split('/')[0]!]: { regexHits: 4, wordlistSets: 0 },
      },
      files: { regexHits: { 'a.ts': 1, 'b.ts': 2, [long]: 4 }, wordlistSets: {} },
    }
    const text = formatBlHeuristicBaseline(b)
    assert.deepEqual(JSON.parse(text), b)
    const lines = text.split('\n')
    assert.ok(lines.includes('      "a.ts": 1, "b.ts": 2,'), text)
    assert.ok(lines.includes(`      "${long}": 4`), text)
    assert.ok(lines.includes('    "wordlistSets": {}'), text)
    assert.ok(lines.includes('  "total": { "regexHits": 7, "wordlistSets": 0 },'), text)
    assert.equal(formatBlHeuristicBaseline(decodeOk(text)), text)
  })
})
