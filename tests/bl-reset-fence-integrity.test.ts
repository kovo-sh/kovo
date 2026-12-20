/**
 * The merge-train shrink-only reset (ratchet-regen-fence.mts `fenceRatchetRegen`) on the bl-heuristic baseline: a
 * live-shim-pooled regen can lower a subdir total while raising one of its files. The fence's per-key projection
 * lowers each key independently, so the subset must be re-derived through the baseline codec: it then passes the
 * strict integrity decode and keeps every per-file and subdir count at or below base. A carried copy that fails its
 * codec is reported as defective (the reset discards it and regenerates from the base copy).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  type BlHeuristicBaseline,
  buildBlHeuristicBaseline,
  parseBlHeuristicBaseline,
} from '../scripts/lib/bl-audit-debt.mts'
import { formatBlHeuristicBaseline } from '../scripts/lib/bl-baseline-format.mts'
import { fenceRatchetRegen, ratchetCopyDefect } from '../scripts/lib/ratchet-regen-fence.mts'

type Files = Record<string, { regexHits: number; wordlistSets: number }>

function baseline(files: Files): BlHeuristicBaseline {
  const zeroFree = (m: 'regexHits' | 'wordlistSets') =>
    Object.fromEntries(Object.entries(files).flatMap(([f, c]) => (c[m] ? [[f, c[m]]] : [])))
  const regexHits = zeroFree('regexHits')
  const wordlistSets = zeroFree('wordlistSets')
  const total = { regexHits: 0, wordlistSets: 0 }
  const subdirs: Record<string, { regexHits: number; wordlistSets: number }> = {}
  for (const [f, c] of Object.entries(files)) {
    const sub = (subdirs[f.split('/')[0]!] ??= { regexHits: 0, wordlistSets: 0 })
    sub.regexHits += c.regexHits
    sub.wordlistSets += c.wordlistSets
    total.regexHits += c.regexHits
    total.wordlistSets += c.wordlistSets
  }
  return {
    schema: 'kovo.bl-heuristic-baseline/v1',
    root: 'src',
    total,
    subdirs,
    files: { regexHits, wordlistSets },
  }
}

function tmpFile(t: TestContext, text: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'bl-reset-fence-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'bl-heuristic-baseline.json')
  writeFileSync(file, text)
  return file
}

/** Every per-file and subdir count of `b` is at or below `base`'s (absent = 0). */
function assertNoneAbove(b: BlHeuristicBaseline, base: BlHeuristicBaseline): void {
  for (const m of ['regexHits', 'wordlistSets'] as const) {
    for (const [f, n] of Object.entries(b.files[m]))
      assert.ok(n <= (base.files[m][f] ?? 0), `files.${m}.${f} ${n} > base`)
    for (const [s, c] of Object.entries(b.subdirs))
      assert.ok(c[m] <= (base.subdirs[s]?.[m] ?? 0), `subdirs.${s}.${m} ${c[m]} > base`)
    assert.ok(b.total[m] <= base.total[m], `total.${m} > base`)
  }
}

test('fenced subset of a pooled regen re-derives subdirs and passes integrity, none above base', t => {
  const base = baseline({
    'boundary/a.ts': { regexHits: 10, wordlistSets: 2 },
    'boundary/b.ts': { regexHits: 5, wordlistSets: 1 },
    'boundary/c.ts': { regexHits: 4, wordlistSets: 0 },
    'core/d.ts': { regexHits: 3, wordlistSets: 1 },
  })
  const baseText = formatBlHeuristicBaseline(base)
  // The pooled regen: boundary shrinks overall (19/3 -> 14/3) while b.ts rises and c.ts disappears.
  const out = baseline({
    'boundary/a.ts': { regexHits: 4, wordlistSets: 1 },
    'boundary/b.ts': { regexHits: 10, wordlistSets: 2 },
    'core/d.ts': { regexHits: 3, wordlistSets: 1 },
  })
  const file = tmpFile(t, formatBlHeuristicBaseline(out))
  const v = fenceRatchetRegen(file, baseText, baseText, () => {
    parseBlHeuristicBaseline(readFileSync(file, 'utf8'), file) // throws on integrity mismatch
    return { kind: 'passed' } as const
  })
  assert.equal(v.kind, 'shrink-subset', JSON.stringify(v))
  const text = readFileSync(file, 'utf8')
  const kept = parseBlHeuristicBaseline(text, file)
  assertNoneAbove(kept, base)
  assert.deepEqual(kept.files.regexHits, { 'boundary/a.ts': 4, 'boundary/b.ts': 5, 'core/d.ts': 3 })
  assert.deepEqual(kept.subdirs.boundary, { regexHits: 9, wordlistSets: 2 })
  assert.deepEqual(kept.total, { regexHits: 12, wordlistSets: 3 })
  assert.equal(text, formatBlHeuristicBaseline(kept), 'written in the codec layout')
})

test('a carried copy that fails integrity is a defect; a consistent copy and a non-bl copy are not', () => {
  const ok = baseline({ 'boundary/a.ts': { regexHits: 2, wordlistSets: 1 } })
  assert.equal(ratchetCopyDefect(formatBlHeuristicBaseline(ok)), null)
  const drifted = { ...ok, subdirs: { boundary: { regexHits: 7, wordlistSets: 1 } } }
  assert.match(ratchetCopyDefect(JSON.stringify(drifted)) ?? '', /integrity mismatch/)
  assert.match(ratchetCopyDefect('{') ?? '', /not JSON/)
  assert.equal(ratchetCopyDefect('{"allowed":["x"]}\n'), null)
  // buildBlHeuristicBaseline is the generator's own builder: its output is never a defect.
  assert.equal(ratchetCopyDefect(formatBlHeuristicBaseline(buildBlHeuristicBaseline('src', []))), null)
})
