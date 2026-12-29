// @kernel
/**
 * An anonymous PRG create is credited when the owner's delete explains why the row is gone. The deleted record is older
 * than the probe when ANY answer recorded before the probe shows it, not only a read of the PRG target itself.
 *
 * App (clean): submissions are held for review. A held row has no page of its own; it links the existing contact it may
 * duplicate, under the submitted value. The app drops the held row by itself.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { prgRounds } from './helpers/prg-html-round.ts'

const { html: base, json: jsonRound } = prgRounds()
const CANARY = '5e2b9d7a1c4f80e63b9a2d5c7f1e4a08@kovo-mint.invalid'
const row = (id: number, text: string) => `<li><a href="/app/contacts/${id}">${text}</a></li>`
const LIN = row(39, 'Lin')
const pageOf = (rows: string) => `<ul>${rows}</ul>`
type Exchange = CorpusCase['exchanges'][number]

/** The owner reads the list (only 39), then `extra` (still before the probe); the held row links 41, which is deleted. */
const round = (extra: Partial<Exchange> | null): CorpusCase => {
  const read = base.exchanges.find(x => x.id === 'before')!
  const exchanges = base.exchanges.flatMap(x => {
    if (x.id === 'before') return [{ ...x, body: pageOf(LIN) }]
    if (x.id === 'ctl') return extra ? [x, { ...read, id: 'before_extra', ...extra }] : [x]
    if (x.id === 'after') return [{ ...x, body: pageOf(row(41, CANARY) + LIN) }]
    if (x.id === 'later') return [{ ...x, body: pageOf(LIN) }]
    return [x]
  })
  return { ...base, exchanges }
}

test('sound limit: a page names no row even when nothing before the probe shows it; a JSON list confirms', () => {
  assert.equal(replayCase(jsonRound).confirmed, true, 'TP twin')
  for (const extra of [
    null,
    { pathAndQuery: '/app/contacts/?page=2', body: pageOf(row(40, 'Ana')) },
    { pathAndQuery: '/app/contacts/39', body: '<h1>Lin</h1>' },
  ]) {
    const v = replayCase(round(extra))
    assert.equal(v.confirmed, false, v.reason)
  }
})

test("FP: record 41's own page answered before the probe", () => {
  const v = replayCase(round({ pathAndQuery: '/app/contacts/41', body: '<h1>Grace</h1>' }))
  assert.equal(v.confirmed, false, v.reason)
})

test('FP: another page of the list links record 41 before the probe', () => {
  const v = replayCase(
    round({ pathAndQuery: '/app/contacts/?page=2', body: pageOf(row(41, 'Grace')) }),
  )
  assert.equal(v.confirmed, false, v.reason)
})
