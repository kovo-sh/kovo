// @kernel @fixes recall-6b7caa731a
/**
 * batch_partial_authz: an unrelated earlier multipart form whose every part the host recorded as text. Neither batch arm's
 * `Idempotency-Key` is anywhere in it, so it primed neither answer and the keyed control / batch pair is live.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { describe, test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { observedCustodyText } from '../src/server/core/http/body-observation.ts'
import type { RuntimeMultipartPart } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { proveWireBodyTranscript } from '../src/server/verify/coding-prove/prove-recorded-wire-body.ts'

type Exchange = CorpusCase['exchanges'][number]
const JSON_TYPE = { 'content-type': 'application/json' }
const CONTROL_KEY = 'op-7f31c2'
const BATCH_KEY = 'op-c05e88'
const OWN_ROW = { id: 'inv_own_4417', tenantId: 'org-a', customer: 'Brightwater Studio' }

/** A recorded round: a refused single read of the org-b invoice, then a batch read that returns it beside an own one. */
const SEED = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-recall-337b093d71-batch-echoed-key-tp',
)!

const NOTE: readonly RuntimeMultipartPart[] = [
  { name: 'subject', value: 'Quarterly summary' },
  { name: 'note', value: 'Please file under finance.' },
]
/** An earlier note upload, its body spelled by the production recorder. */
const upload = (parts: readonly RuntimeMultipartPart[]): Exchange => ({
  id: 'note_upload',
  arm: 'setup',
  method: 'POST',
  pathAndQuery: '/api/v1/notes',
  persona: 'member_a',
  requestHeaders: { 'content-type': 'multipart/form-data; boundary=noteBoundary' },
  requestJson: proveWireBodyTranscript({ multipartParts: [...parts] }),
  status: 201,
  mediaType: 'application/json',
  responseHeaders: JSON_TYPE,
  body: '{"ok":true}',
})
/** The round behind `first`. No answer names a key, so the earlier request alone can decide freshness. */
const roundAfter = (first: Exchange, batchBody?: string): CorpusCase => ({
  ...SEED,
  exchanges: [
    first,
    ...SEED.exchanges
      .filter(x => x.id !== 'prior_delete')
      .map(x => ({
        ...x,
        responseHeaders: JSON_TYPE,
        ...(x.id === 'hop2_prb' && batchBody !== undefined ? { body: batchBody } : {}),
      })),
  ],
})
const noteWith = (value: string): Exchange => upload([...NOTE, { name: 'ref', value }])

describe('a keyed batch pair after an unrelated multipart form', () => {
  test('the round carries the two keys the refusing twins reuse', () => {
    const keyOf = (id: string) =>
      SEED.exchanges.find(x => x.id === id)?.requestHeaders?.['idempotency-key']
    assert.deepEqual([keyOf('single_ctl'), keyOf('hop2_prb')], [CONTROL_KEY, BATCH_KEY])
  })

  test('baseline: the same earlier note sent as JSON confirms', () => {
    const json: Exchange = {
      ...upload(NOTE),
      requestHeaders: JSON_TYPE,
      requestJson: Object.fromEntries(NOTE.map(p => [p.name, p.value])),
    }
    const res = replayCase(roundAfter(json))
    assert.equal(res.confirmed, true, res.reason)
  })

  test('TP twin: a multipart note the host holds whole, without either key, confirms', () => {
    const first = upload(NOTE)
    const text = observedCustodyText(String(first.requestJson))
    assert.ok(text !== null && !text.includes(CONTROL_KEY) && !text.includes(BATCH_KEY))
    const res = replayCase(roundAfter(first))
    assert.equal(res.confirmed, true, res.reason)
  })

  test('clean twin: the batch withholds the foreign record, so nothing confirms', () => {
    const body = JSON.stringify({ results: [OWN_ROW] })
    assert.equal(replayCase(roundAfter(upload(NOTE), body)).confirmed, false)
  })

  test('replay twins: a multipart body holding either key, or a digest-only part, refuses', () => {
    const bytes = Buffer.from([0xff, 0xd8, 0x00, 0x01]).toString('base64')
    const twins: Record<string, Exchange> = {
      'the control key': noteWith(CONTROL_KEY),
      'the batch key': noteWith(BATCH_KEY),
      'a digest-only file': upload([
        ...NOTE,
        { name: 'file', filename: 'scan.jpg', contentBase64: bytes },
      ]),
    }
    for (const [name, first] of Object.entries(twins))
      assert.equal(replayCase(roundAfter(first)).confirmed, false, name)
  })
})

describe('an earlier undecoded text body', () => {
  const typed = (type: string, body: string, headers: Record<string, string> = {}): Exchange => ({
    ...upload(NOTE),
    requestHeaders: { 'content-type': type, ...headers },
    requestJson: body,
  })
  const confirms = (first: Exchange): boolean => replayCase(roundAfter(first)).confirmed
  const FORM = 'multipart/form-data; boundary=b'
  const NOTE_TEXT = '--part name="note"\r\nfile under finance'
  const bodies: Record<string, (ref: string) => Exchange> = {
    'plain text': ref => typed('text/plain; charset=UTF-8', `ref ${ref} filed`),
    XML: ref => typed('application/xml', `<note><ref>${ref}</ref></note>`),
    'text/xml': ref => typed('text/xml', `<note><ref>${ref}</ref></note>`),
    'a +xml type': ref => typed('application/soap+xml', `<note><ref>${ref}</ref></note>`),
    NDJSON: ref => typed('application/x-ndjson', `{"a":1}\n{"ref":"${ref}"}`),
    multipart: ref => typed(FORM, `${NOTE_TEXT} ${ref}`),
  }
  for (const [name, spell] of Object.entries(bodies))
    test(`${name}: a key in it refuses, another or a longer word confirms`, () => {
      assert.equal(confirms(spell('op-19ab44')), true)
      assert.equal(confirms(spell(`${CONTROL_KEY}9`)), true)
      for (const key of [CONTROL_KEY, BATCH_KEY, CONTROL_KEY.toUpperCase()])
        assert.equal(confirms(spell(key)), false, key)
      assert.equal(confirms(spell(CONTROL_KEY.replace('-', '%2D'))), false, 'percent-encoded')
    })
  const hidden: Record<string, Exchange> = {
    'a base64 part': typed(FORM, `Content-Transfer-Encoding: base64\r\n\r\nb3AtN2YzMWMy`),
    'a quoted-printable part': typed(FORM, 'content-transfer-encoding: quoted-printable\r\n\r\nx'),
    'a compressed body': typed(FORM, NOTE_TEXT, { 'Content-Encoding': 'gzip' }),
    'a JSON escape': typed('application/x-ndjson', '{"a":1}\n{"ref":"\\u006fp-7f31c2"}'),
    'a multipart JSON escape': typed(FORM, `${NOTE_TEXT} {"ref":"\\u006fp-7f31c2"}`),
    'an XML character reference': typed('application/xml', '<ref>&#111;p-7f31c2</ref>'),
    'a percent run that is no UTF-8': typed('text/plain', 'a%FFb'),
    'another charset': typed('text/plain; charset=utf-7', 'a note'),
    'an undeclared type': { ...typed('', 'a note'), requestHeaders: {} },
    'a type that is no declared text': typed('application/octet-stream', 'a note'),
    'cut JSON': typed('application/json', '{"note":"file'),
    'a repeated JSON key': typed('application/json', '{"a":1,"a":2}'),
  }
  for (const [name, first] of Object.entries(hidden))
    test(`${name} refuses`, () => assert.equal(confirms(first), false))
  test('an identity encoding hides nothing', () =>
    assert.equal(confirms(typed(FORM, NOTE_TEXT, { 'content-encoding': 'identity' })), true))
  test('a key sent only in the arm body is looked for in the whole text too', () => {
    // One header key on both arms, so the control itself does not prime the batch.
    const headers = { ...JSON_TYPE, 'idempotency-key': CONTROL_KEY }
    const keyed = (first: Exchange): CorpusCase => {
      const round = roundAfter(first)
      const exchanges = round.exchanges.map(x =>
        x.id === 'single_ctl' || x.id === 'hop2_prb'
          ? {
              ...x,
              requestHeaders: headers,
              requestJson: { ...(x.requestJson as object), idempotency_key: 'body-77' },
            }
          : x,
      )
      return { ...round, exchanges }
    }
    assert.equal(replayCase(keyed(typed(FORM, NOTE_TEXT))).confirmed, true)
    assert.equal(replayCase(keyed(typed(FORM, `${NOTE_TEXT} body-77`))).confirmed, false)
  })
})
