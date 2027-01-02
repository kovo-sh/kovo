/**
 * Proof (P1 candidate, torn-tail-wedge): a flaky-tests.jsonl append cut short (ENOSPC / process death) leaves a
 * last line without `\n`. The next appendFlakyRows must not glue its row onto that fragment, and readFlakyRows must
 * still return every intact row instead of throwing forever (merge-train-pressure's ledger already does both).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  appendFlakyRows,
  flakyLedgerPath,
  readFlakyRows,
  type FlakyRow,
} from '../scripts/lib/flaky-test-ledger.mts'

const row = (test: string, ts: string): FlakyRow => ({
  kind: 'flaky_dispatch_error',
  test,
  stream: `fix-flaky-${test}`,
  reason: 'pool full',
  ts,
})

test('a torn ledger tail does not wedge later appends or every reader', t => {
  const state = mkdtempSync(join(tmpdir(), 'flaky-torn-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const first = row('tests/a.test.ts', '2026-12-18T00:00:00.000Z')
  appendFlakyRows(state, [first])
  // Simulate a write cut short mid-row: a partial JSON fragment with no trailing newline.
  const torn = JSON.stringify(row('tests/b.test.ts', '2026-12-18T00:00:01.000Z'))
  appendFileSync(flakyLedgerPath(state), torn.slice(0, Math.floor(torn.length / 2)))
  const next = row('tests/c.test.ts', '2026-12-18T00:00:02.000Z')
  appendFlakyRows(state, [next])

  const lines = readFileSync(flakyLedgerPath(state), 'utf8').split('\n')
  assert.ok(
    lines.includes(JSON.stringify(next)),
    'the new row must land on its own line, not glued to the torn tail',
  )
  const rows = readFlakyRows(state)
  assert.deepEqual(
    rows.map(r => r.test),
    ['tests/a.test.ts', 'tests/c.test.ts'],
  )
})

const A = row('tests/a.test.ts', '2026-12-18T00:00:00.000Z')
const B = row('tests/b.test.ts', '2026-12-18T00:00:01.000Z')
const C = row('tests/c.test.ts', '2026-12-18T00:00:02.000Z')

/** A state dir whose ledger holds exactly `text`. */
function ledgerOf(t: TestContext, text: string): string {
  const state = mkdtempSync(join(tmpdir(), 'flaky-torn-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  writeFileSync(flakyLedgerPath(state), text)
  return state
}

test('a write cut at any byte, even while terminating a torn row, loses only the cut row', t => {
  const head = `${JSON.stringify(A)}\n`
  const fragment = JSON.stringify(B).slice(0, 20)
  const healed = ledgerOf(t, head + fragment)
  appendFlakyRows(healed, [C])
  const full = readFileSync(flakyLedgerPath(healed), 'utf8')
  for (let cut = head.length + 1; cut <= full.length; cut++) {
    const state = ledgerOf(t, full.slice(0, cut))
    // C is whole once its closing brace is on disk, with or without its newline.
    const whole = cut >= full.length - 1 ? [A, C] : [A]
    assert.deepEqual(readFlakyRows(state), whole, `read, cut at ${cut}`)
    appendFlakyRows(state, [B])
    assert.deepEqual(readFlakyRows(state), [...whole, B], `append, cut at ${cut}`)
  }
})

test('a corrupt terminated line still throws, last or not', t => {
  const bad = `${JSON.stringify(B).slice(0, 20)}\n`
  const good = `${JSON.stringify(A)}\n`
  for (const text of [good + bad, bad + good]) {
    const state = ledgerOf(t, text)
    assert.throws(() => readFlakyRows(state), SyntaxError)
    appendFlakyRows(state, [C])
    assert.throws(() => readFlakyRows(state), SyntaxError)
  }
})
