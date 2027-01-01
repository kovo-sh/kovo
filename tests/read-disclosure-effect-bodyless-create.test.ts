/**
 * @kernel recall-b798b31846: a create that sends its values on the query plane and no body names nobody by that missing
 * body, so `created_by_plant` confirms it like a JSON create. Every other plane that names the viewer still rejects.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { createdRecordDisclosure, SECRET, type Row } from './helpers/fn6-k5-rounds.ts'

const kernel = createKernel()
const settle = (request: CausalProofRequest): string => {
  const r = kernel.evaluateCausalProof(request)
  if (r.ok) return 'confirmed'
  return String('reason' in r.unsat ? r.unsat.reason : r.unsat.code)
}
type Plant = CausalProofRequest['ledger'][number]
const me: Row = { id: 'me', who: 'viewer', path: '/api/me', body: { id: 7, name: 'Vera Chen' } }
const bodyless = (query = '', over: Partial<Row> = {}) =>
  createdRecordDisclosure({
    before: [me],
    plant: { path: `/api/notes?memo=${SECRET}${query}`, send: undefined, ...over },
  })

test('@kernel TP: a create with no request body that names nobody confirms', () => {
  const request = bodyless()
  assert.equal(request.ledger.find(x => x.exchangeId === 'plant')?.requestBody, null)
  assert.equal(settle(request), 'confirmed')
  // Noisy twin: a recipient that is somebody else, a '+'-spaced title, and a number that only contains the viewer's id.
  assert.equal(settle(bodyless('&to=12&title=Quarter%2017')), 'confirmed')
  assert.equal(settle(bodyless('&to=12&title=Quarter+17')), 'confirmed')
})

test('@kernel FP: a create with no request body that names the viewer on another plane rejects', () => {
  const rounds: Record<string, CausalProofRequest> = {
    'query id': bodyless('&to=7'),
    'query prefixed id': bodyless('&to=user%3A7'),
    'query name': bodyless('&to=Vera%20Chen'),
    'query plus-encoded name': bodyless('&to=Vera+Chen'),
    'query plus-encoded key': bodyless('&Vera+Chen=1'),
    'target path': bodyless('', { path: `/api/users/7/notes?memo=${SECRET}` }),
    'response only': bodyless('', { body: { id: 'n-77f3a9', to: 7 } }),
  }
  const base = bodyless()
  rounds['request header'] = {
    ...base,
    ledger: base.ledger.map(x =>
      x.exchangeId === 'plant'
        ? { ...x, requestHeaders: { ...x.requestHeaders, 'x-recipient': '7' } }
        : x,
    ),
  }
  for (const [name, request] of Object.entries(rounds))
    assert.equal(settle(request), 'plant_names_viewer', name)
})

test('@kernel FP: a create whose body was sent but not recorded as wire text never confirms', () => {
  const base = bodyless()
  const withPlant = (over: (x: Plant) => Partial<Plant>): string =>
    settle({
      ...base,
      ledger: base.ledger.map(x => (x.exchangeId === 'plant' ? { ...x, ...over(x) } : x)),
    })
  const framed = (name: string, value: string) =>
    withPlant(x => ({ requestHeaders: { ...x.requestHeaders, [name]: value } }))
  // Only a pre-parsed record: no operation decodes from it, so the create is no witnessed write.
  assert.equal(
    withPlant(() => ({ requestJson: { to: 7 } })),
    'plant_not_served_write',
  )
  // Framing or content-declaring headers show that a body was sent.
  assert.equal(framed('Content-Length', '8'), 'plant_names_viewer')
  assert.equal(framed('transfer-encoding', 'chunked'), 'plant_names_viewer')
  assert.equal(framed('content-encoding', 'gzip'), 'plant_names_viewer')
  assert.equal(framed('content-range', 'bytes 0-15/16'), 'plant_names_viewer')
  assert.equal(
    framed('content-type', 'multipart/form-data; boundary=----FormBoundary'),
    'plant_names_viewer',
  )
  assert.equal(framed('expect', '100-continue'), 'plant_names_viewer')
  // TP twin: a client that frames an empty body sent none.
  assert.equal(framed('content-length', '0'), 'confirmed')
  assert.equal(framed('content-type', 'application/json; charset=utf-8'), 'confirmed')
  assert.equal(framed('content-encoding', 'identity'), 'confirmed')
})

interface CorpusPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
}
for (const file of [
  'r305-bodyless-create-query-plus-and-h2-body-headers-fp.json',
  'r305-bodyless-create-query-plus-and-h2-body-headers-tp.json',
]) {
  const { causalSealerPins } = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${file}`, import.meta.url), 'utf8'),
  ) as { readonly causalSealerPins: readonly CorpusPin[] }
  for (const pin of causalSealerPins)
    test(`@kernel corpus ${pin.side}: ${pin.id}`, () => {
      assert.equal(settle(pin.request), pin.expected.reason)
    })
}
