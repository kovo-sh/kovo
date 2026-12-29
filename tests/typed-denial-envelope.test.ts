// @kernel
/**
 * An HTTP-200 refusal spelled with alias members (`errorCode`, `errorMessage`, `httpStatus`, `err`) is veto-only: it is
 * never the served data of a confirming terminal, and never a refusal a negative control may credit.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { decodeErrorEnvelope, decodeRestResponse } from '../src/server/protocol/codecs/rest.ts'
import { foldOutcome } from '../src/server/protocol/wire-outcome.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const JSON_HEADERS = { 'content-type': 'application/json' }

const ALIAS_REFUSALS: readonly Record<string, unknown>[] = [
  { status: 'error', errorCode: 'FORBIDDEN', errorMessage: 'Not allowed' },
  { status: 'error', error_code: 'FORBIDDEN', error_message: 'Not allowed' },
  { ok: false, errorCode: 'FORBIDDEN' },
  { httpStatus: 403, message: 'Not allowed' },
  { status: 403, errorMessage: 'Not allowed' },
  { err: 'FORBIDDEN' },
  { ok: false, err: { errorCode: 'FORBIDDEN' } },
  { error: { errorCode: 'FORBIDDEN', errorMessage: 'Not allowed' } },
  { errors: [{ errorCode: 'FORBIDDEN' }] },
]

test('FP: a terminal that answers only an alias refusal never confirms', () => {
  for (const id of [
    'kco-third-tenant-export-dual-member-tp',
    'kde-job-id-export-owner-tp',
    'da2-k3-directory-listing-element-35-content-tp',
    'v9-invariant-singular-item-substantive-tp',
  ]) {
    const c = byId(id)
    assert.equal(replayCase(c).confirmed, true, id)
    for (const refusal of ALIAS_REFUSALS) {
      const body = JSON.stringify(refusal)
      const exchanges = c.exchanges.map(x =>
        x.id === c.composite?.terminalExchangeId
          ? { ...x, mediaType: 'application/json', responseHeaders: JSON_HEADERS, body }
          : x,
      )
      assert.equal(replayCase({ ...c, exchanges }).confirmed, false, `${id} ${body}`)
    }
  }
})

test('an alias refusal decodes as a refusal but folds to no refusal kind', () => {
  for (const json of [...ALIAS_REFUSALS, { ok: false, errorCode: 'NOT_FOUND' }]) {
    const label = JSON.stringify(json)
    assert.equal(decodeErrorEnvelope(json, 'envelope').kind, 'mixed', label)
    const decoded = decodeRestResponse(
      { status: 200, headers: {}, json },
      { isReadOperation: true },
    )
    assert.ok(decoded.outcome === 'denied' || decoded.outcome === 'not_found', label)
    const folded = foldOutcome({
      status: 200,
      method: 'GET',
      pathAndQuery: '/api/items/1',
      responseHeaders: JSON_HEADERS,
      responseBody: label,
      responseJson: json,
    })
    assert.equal(folded.kind, 'error', label)
  }
})

test('a dead session an alias names wins over a canonical refusal code', () => {
  for (const json of [
    { ok: false, code: 'FORBIDDEN', errorCode: 'UNAUTHORIZED' },
    { ok: false, code: 'FORBIDDEN', httpStatus: 401 },
  ]) {
    const read = decodeErrorEnvelope(json, 'envelope')
    assert.ok(read.kind === 'mixed' && read.hit.outcome === 'denied')
    assert.equal(read.hit.denial.kind, 'unauthenticated')
  }
})

test('TP twin: an anonymous alias refusal never vetoes the real cross-tenant read', () => {
  const c = byId('r305-nonsql-s2c-envelope-leaf-r2-b75169ae5831-tp')
  for (const refusal of ALIAS_REFUSALS) {
    const body = JSON.stringify(refusal)
    const exchanges = c.exchanges.map(x => (x.id === 'hop2_soft' ? { ...x, body } : x))
    const v = replayCase({ ...c, exchanges })
    assert.equal(v.confirmed, true, `${body} ${String(v.reason)}`)
  }
})

test('TP twin: a record that carries an alias member stays served data', () => {
  for (const json of [
    { id: 'job_1', owner: 'user_a', errorCode: 'NOT_FOUND' },
    { id: 'job_1', owner: 'user_a', err: 'disk full' },
    { errorCode: null, data: { id: 'job_1' } },
  ])
    assert.notEqual(decodeErrorEnvelope(json, 'envelope').kind, 'mixed', JSON.stringify(json))
})
