/**
 * @kernel
 * An owner restore under an RFC 7240 §4.2 `return=minimal` / `return=representation` preference commits like a plain one, so
 * it explains why the probe's value is gone. Every other preference explains nothing: one that may leave the write
 * uncommitted, a parameterized or unknown one, and a PostgREST token (`recall-ee253ad20c`, an accepted sound limit).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { transcriptDeleteHeld } from '../src/server/kernel/support/delete-held.ts'
import { recreatesTarget, transcriptWriteHeld } from '../src/server/kernel/support/write-held.ts'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const [OLD, NEW] = ['old', 'new-value']
const JSON_HDR = { 'content-type': 'application/json' }
const call = (who: string, method: string, title: string, over: Partial<Raw> = {}): Raw => ({
  method,
  pathAndQuery: '/api/docs/d42',
  requestHeaders: { accept: 'application/json', cookie: `sid=${who}` },
  ...(method === 'GET' || method === 'DELETE' ? {} : { requestBody: JSON.stringify({ title }) }),
  status: 200,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify({ id: 'd42', title }),
  ...over,
})
/** An accepted owner restore of the old value that asks for `asked` and attests `applied`. */
const restore = (asked: string | null, applied: string | null): Raw =>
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
function writeHolds(later: Raw): boolean {
  const facts = factsOf([
    call('owner', 'GET', OLD),
    call('prober', 'PUT', NEW),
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
type Preferences = readonly (readonly [asked: string | null, applied: string | null])[]
const judge = (cases: Preferences, held: boolean): void => {
  for (const [asked, applied] of cases) {
    assert.equal(writeHolds(restore(asked, applied)), held, `write: ${asked} / ${applied}`)
    assert.equal(deleteHolds(restore(asked, applied)), held, `delete: ${asked} / ${applied}`)
  }
}

test('TP: a restore under an RFC 7240 response form ends the window', () => {
  judge(
    [
      [null, null],
      ['return=minimal', null],
      ['Return=Representation', 'return=representation'],
    ],
    true,
  )
})
test('sound limit: a restore under a PostgREST preference explains nothing', () => {
  judge(
    [
      ['resolution=merge-duplicates,return=representation', null],
      ['resolution=merge-duplicates, return=minimal', 'resolution=merge-duplicates'],
      ['Resolution=Merge-Duplicates', 'return=minimal'],
      ['return=headers-only', null],
      ['count=exact', 'count=exact'],
      ['count=planned', null],
      ['count=estimated', null],
      ['count=none', null],
      ['missing=default', 'missing=default'],
      ['tx=commit', 'tx=commit'],
    ],
    false,
  )
})
test('FP: a restore that may have been rolled back, deferred or ignored explains nothing', () => {
  judge(
    [
      ['resolution=merge-duplicates,tx=rollback', null],
      ['resolution=merge-duplicates', 'tx=rollback'],
      ['tx=commit, tx=rollback', null],
      ['respond-async', null],
      ['count=exact, respond-async', null],
      ['resolution=ignore-duplicates', null],
      ['return=representation', 'resolution=ignore-duplicates'],
    ],
    false,
  )
})
test('FP: nor does one under a parameterized, unknown or empty preference', () => {
  judge(
    [
      ['return=minimal; dry-run', null],
      ['resolution=merge-duplicates;dry-run', null],
      ['count=exact', 'count=exact; partial'],
      ['x-app-mode=preview', null],
      ['return=minimal, x-app-mode=preview', null],
      ['return=minimal,', null],
    ],
    false,
  )
})
