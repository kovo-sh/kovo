// @kernel
/**
 * An anonymous PRG create is credited only when the deleted record is the one the probe created. Any whole owner read of
 * the list before the probe that links a record proves that record older, not only the first such read.
 *
 * App (clean): the list shows two rows, submissions held for review first. A held row has no page of its own; it links the
 * existing contact it may duplicate, under the submitted value. The app drops the held row by itself.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const base = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-prg-own-link-deleted-890f2c56afbd-tp',
)!
const CANARY = '5e2b9d7a1c4f80e63b9a2d5c7f1e4a08@kovo-mint.invalid'
const row = (id: number, text: string) => `<li><a href="/app/contacts/${id}">${text}</a></li>`
const LIN = row(39, 'Lin')

/** The round whose owner reads the list before the control write (`first`) and / or between it and the probe (`second`). */
const round = (reads: { first?: string; second?: string }): CorpusCase => {
  const read = base.exchanges.find(x => x.id === 'before')!
  const pageOf = (rows: string) => `<ul>${rows}</ul>`
  const exchanges = base.exchanges.flatMap(x => {
    if (x.id === 'before') return reads.first ? [{ ...x, body: pageOf(reads.first) }] : []
    if (x.id === 'ctl')
      return reads.second ? [x, { ...read, id: 'before_second', body: pageOf(reads.second) }] : [x]
    if (x.id === 'after') return [{ ...x, body: pageOf(row(41, CANARY) + LIN) }]
    if (x.id === 'later') return [{ ...x, body: pageOf(LIN) }]
    return [x]
  })
  return { ...base, exchanges }
}
const LISTS_41 = LIN + row(41, 'Grace owner-note')

test('control: the only read before the probe links record 41, so its delete explains no dropped row', () => {
  const v = replayCase(round({ second: LISTS_41 }))
  assert.equal(v.confirmed, false, v.reason)
})

test('TP twin: record 41 is new when no read before the probe links it', () => {
  for (const reads of [{ first: LIN }, { first: LIN, second: LIN + row(40, 'Grace owner-note') }]) {
    const v = replayCase(round(reads))
    assert.equal(v.confirmed, true, v.reason)
  }
})

test('FP: an earlier read that predates record 41 does not hide the later read that links it', () => {
  const v = replayCase(round({ first: LIN, second: LISTS_41 }))
  assert.equal(v.confirmed, false, v.reason)
})
