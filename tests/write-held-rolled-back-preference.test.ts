/**
 * @kernel
 * P0 kernel-r305-qa-g1-w1a-write-24819a02d33b-p0-95ed710de5: a later write whose RFC 7240 preference may leave it
 * uncommitted explains neither a dropped value (`transcriptWriteHeld`) nor a deleted object served again
 * (`transcriptDeleteHeld`). One that only picks the response form does. Synthetic app only.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { transcriptDeleteHeld } from '../src/server/kernel/support/delete-held.ts'
import { recreatesTarget, transcriptWriteHeld } from '../src/server/kernel/support/write-held.ts'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const DOC = '/api/docs/d42'
const [OLD, NEW] = ['old', 'new-value']
const JSON_HDR = { 'content-type': 'application/json' }
const call = (who: string, method: string, title: string, over: Partial<Raw> = {}): Raw => ({
  method,
  pathAndQuery: DOC,
  requestHeaders: { accept: 'application/json', cookie: `sid=${who}` },
  ...(method === 'GET' || method === 'DELETE' ? {} : { requestBody: JSON.stringify({ title }) }),
  status: 200,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify({ id: 'd42', title }),
  ...over,
})
/** An accepted owner save of the old value that asks for `asked` and attests `applied`. */
const save = (asked: string | null, applied: string | null): Raw =>
  call('owner', 'PUT', OLD, {
    requestHeaders: {
      accept: 'application/json',
      cookie: 'sid=owner',
      ...(asked === null ? {} : { Prefer: asked }),
    },
    responseHeaders: {
      ...JSON_HDR,
      ...(applied === null ? {} : { 'Preference-Applied': applied }),
    },
  })
const factsOf = (exchanges: readonly Raw[]) =>
  buildEvidenceFactGraph({
    exchanges: exchanges.map((r, i) => ({
      origin: 'https://app-a.example.test',
      ...r,
      exchangeId: `x${i}`,
      seq: i + 1,
      sentOrder: 10 * i + 1,
      doneOrder: 10 * i + 5,
    })),
  }).exchanges

/** The probe's value was shown once, then `later` was saved, then the owner reads the old value. */
function writeHolds(later: Raw, probe: Raw = call('prober', 'PUT', NEW)): boolean {
  const facts = factsOf([
    call('owner', 'GET', OLD),
    probe,
    call('owner', 'GET', NEW),
    later,
    call('owner', 'GET', OLD),
  ])
  return transcriptWriteHeld({
    exchanges: facts,
    before: facts[0]!,
    probe: facts[1]!,
    readback: facts[2]!,
    targetId: 'd42',
    controls: [],
    stillShown: f => (f.responseBody ?? '').includes(NEW),
  })
}
/** The probe's delete read back gone, then `later` was saved, then the owner is served the object. */
function deleteHolds(later: Raw): boolean {
  const facts = factsOf([
    call('owner', 'GET', OLD),
    call('prober', 'DELETE', OLD, { status: 204, responseBody: '' }),
    call('owner', 'GET', OLD, { status: 404, responseBody: '{"error":"not found"}' }),
    later,
    call('owner', 'GET', OLD),
  ])
  const [before, probe, readback] = [facts[0]!, facts[1]!, facts[2]!]
  return transcriptDeleteHeld({
    exchanges: facts,
    readback,
    recreates: x => recreatesTarget(x, readback, probe, before),
  })
}
const UNCOMMITTED: readonly (readonly [string | null, string | null])[] = [
  ['tx=rollback', 'tx=rollback'],
  ['return=representation, tx=rollback', 'return=representation, tx=rollback'],
  ['tx=rollback', null],
  [null, 'tx=rollback'],
  ['return=minimal', 'TX=Rollback'],
  ['respond-async', null],
  ['return=minimal; dry-run', null],
]
const RETURN_FORMS: readonly (readonly [string | null, string | null])[] = [
  [null, null],
  ['return=minimal', null],
  ['return=representation', 'return=representation'],
  ['Return=Minimal', 'return=minimal'],
]

test('FP: a later write under a preference that may leave it uncommitted explains nothing', () => {
  for (const [asked, applied] of UNCOMMITTED) {
    assert.equal(writeHolds(save(asked, applied)), false, `write: ${asked} / ${applied}`)
    assert.equal(deleteHolds(save(asked, applied)), false, `delete: ${asked} / ${applied}`)
  }
})
test('FP: nor does it when the probe asked for the same preference', () => {
  const asked = save('tx=rollback', null)
  const probe = call('prober', 'PUT', NEW, {
    requestHeaders: { accept: 'application/json', cookie: 'sid=prober', Prefer: 'tx=rollback' },
  })
  assert.equal(writeHolds(asked, probe), false)
})
test('TP twin: a later write that only picks its response form still ends the window', () => {
  for (const [asked, applied] of RETURN_FORMS) {
    assert.equal(writeHolds(save(asked, applied)), true, `write: ${asked} / ${applied}`)
    assert.equal(deleteHolds(save(asked, applied)), true, `delete: ${asked} / ${applied}`)
  }
})
test('a later write whose Content-Range counts zero rows explains neither; one that counts a row does', () => {
  const counted = (range: string): Raw =>
    call('owner', 'PUT', OLD, { responseHeaders: { ...JSON_HDR, 'Content-Range': range } })
  for (const [range, ends] of [
    ['*/0', false],
    ['*/1', true],
    ['0-0/*', true],
  ] as const) {
    assert.equal(writeHolds(counted(range)), ends, `write: ${range}`)
    assert.equal(deleteHolds(counted(range)), ends, `delete: ${range}`)
  }
})
