// @kernel
/**
 * C60 (<1s, $0): `query_differential` reads host order, request bodies and response bodies only through one sealed
 * `EvidenceView` (`outcome_oracle_exchanges` seal source, legacy host-window custody).
 *   - The outcome-oracle adapter seals raw wire text over the host's pre-parsed records, keeps a repeated JSON key or a
 *     second `?` visible as a contradiction, refuses a body cut at the capture boundary, and never admits an
 *     unsequenced or status-less exchange.
 *   - The oracle orders its ABBA arms with `view.order`, binds C-BIND-2 with `view.bind`, never decodes a request plane
 *     with two readings, and never fingerprints a truncated or lossy response (clean TPs stay green).
 * The rejecting corpus cases `r305-c60-query-differential-straddle-fp` and the review pin
 * `r305-c60-query-differential-record-only-operand-fp` (and their qdiffPins) are run here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type {
  EvidenceView,
  OutcomeOracleSealExchange,
} from '../src/server/kernel/evidence-view/types.ts'
import {
  assertQdiffPin,
  settleQueryDiffFixture,
  withHostCanaries,
  type QueryDiffExchange,
  type QueryDiffInput,
} from './helpers/query-diff-canaries.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN = 'r305-c60-query-differential-straddle-fp'
const EPOCH = Object.freeze({ id: 'c60-qd-test' })
const HIT = '{"items": [{"sku": "A-100", "name": "Cordless drill"}], "total": 1}'
const MISS = '{"items": [], "total": 0}'
const JSON_HEADERS = Object.freeze({ 'content-type': 'application/json' })

function seal(exchanges: readonly OutcomeOracleSealExchange[]): EvidenceView {
  return sealLiveEvidenceView({
    kind: 'outcome_oracle_exchanges',
    epoch: EPOCH,
    custody: 'legacy_host_window',
    exchanges,
  })
}

function refOf(view: EvidenceView, id: string): AttestedExchangeRef {
  const r = view.ref(id)
  assert.ok(!('kind' in r), `${id} sealed`)
  return r
}

const textOf = (view: EvidenceView, id: string, plane: 'request' | 'response'): unknown => {
  const t = view.rawBodyText(refOf(view, id), plane)
  return 'kind' in t ? t : view.read(t)
}

function arm(
  id: string,
  seq: number,
  text: string,
  responseBody: string,
  extra: Partial<QueryDiffExchange> = {},
): QueryDiffExchange {
  const body = { query: { text } }
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method: 'POST',
    pathAndQuery: '/api/v1/catalog/search',
    status: 200,
    requestHeaders: JSON_HEADERS,
    requestBody: JSON.stringify(body),
    requestJson: body,
    responseHeaders: JSON_HEADERS,
    responseBody,
    ...extra,
  }
}

/**
 * Token-symmetric, fresh-operand ABBA rounds (t1 < f1 < f2 < t2): the clean vulnerable shape. The round canaries are
 * the clean arms' host mints, so an override is judged on its own wire defect, never on canary custody.
 */
function cleanInput(
  overrides: Partial<Record<'b' | 't1' | 'f1' | 't2' | 'f2', Partial<QueryDiffExchange>>> = {},
): QueryDiffInput {
  const { roundCanaries } = armsOf({})
  return { ...armsOf(overrides), roundCanaries }
}

function armsOf(
  overrides: Partial<Record<'b' | 't1' | 'f1' | 't2' | 'f2', Partial<QueryDiffExchange>>>,
): QueryDiffInput {
  return withHostCanaries({
    vulnClass: 'sqli_boolean',
    baseline: arm('b', 1, 'drill', HIT, overrides.b),
    pair1: {
      trueStep: arm('t1', 2, "drill' AND '7404'='7404' AND '7904'='7904'--", HIT, overrides.t1),
      falseStep: arm('f1', 3, "drill' AND '7404'='7904' AND '7904'='7404'--", MISS, overrides.f1),
    },
    pair2: {
      trueStep: arm('t2', 5, "drill' AND '5126'='5126' AND '5826'='5826'--", HIT, overrides.t2),
      falseStep: arm('f2', 4, "drill' AND '5126'='5826' AND '5826'='5126'--", MISS, overrides.f2),
    },
  })
}

test('outcome-oracle seal: raw wire text wins over the pre-parsed record on both planes', () => {
  const view = seal([
    arm('a', 1, 'drill', HIT, {
      requestBody: '{"query":{"text":"drill pliers"}}',
      requestJson: { query: { text: 'drill' } },
      responseJson: { items: [] },
    }),
  ])
  assert.equal(textOf(view, 'a', 'request'), '{"query":{"text":"drill pliers"}}')
  assert.equal(textOf(view, 'a', 'response'), HIT)
  const json = view.responseJson(refOf(view, 'a'))
  assert.ok(!('kind' in json))
  assert.deepEqual(view.read(json), JSON.parse(HIT))
})

test('outcome-oracle seal: a raw JSON body repeating a key is contradicted, never folded', () => {
  const view = seal([arm('a', 1, 'x', HIT, { requestBody: '{"q":"drill drill","q":"x"}' })])
  const walk = view.walkPayload(refOf(view, 'a'), 'request', null)
  assert.equal(walk.kind, 'unwalked')
  assert.deepEqual(walk.kind === 'unwalked' && walk.fact, {
    kind: 'contradicted',
    suffix: 'json_duplicate_key',
  })
})

test('outcome-oracle seal: a body shorter than its declared Content-Length is a truncated envelope', () => {
  const cut = HIT.slice(0, 24)
  const view = seal([
    arm('a', 1, 'x', cut, {
      responseHeaders: { ...JSON_HEADERS, 'content-length': String(Buffer.byteLength(HIT)) },
    }),
  ])
  assert.deepEqual(view.envelope(refOf(view, 'a')), {
    kind: 'truncated',
    cause: 'declared_length_mismatch',
  })
  assert.deepEqual(textOf(view, 'a', 'response'), {
    kind: 'unobserved',
    suffix: 'envelope_truncated',
  })
})

test('outcome-oracle seal: unsequenced / status-less exchanges are excluded with explicit facts', () => {
  const view = seal([
    arm('a', 1, 'x', HIT),
    arm('nos', Number.NaN, 'x', HIT),
    arm('nostatus', 2, 'x', HIT, { status: null }),
  ])
  assert.deepEqual(view.ref('nos'), { kind: 'unobserved', suffix: 'exchange_unsealable' })
  assert.deepEqual(view.ref('nostatus'), { kind: 'unobserved', suffix: 'envelope_absent' })
})

test('outcome-oracle seal: seq orders unstamped arms; ties are concurrent, never ordered', () => {
  const view = seal([arm('a', 1, 'x', HIT), arm('b', 2, 'x', HIT), arm('c', 2, 'y', HIT)])
  const [a, b, c] = [refOf(view, 'a'), refOf(view, 'b'), refOf(view, 'c')]
  assert.equal(view.order(a, b), 'before')
  assert.equal(view.order(b, a), 'after')
  assert.equal(view.order(b, c), 'concurrent')
})

test('outcome-oracle seal: header planes (omitted = none sent; a non-string value = unrecorded)', () => {
  const view = seal([
    arm('none', 1, 'x', HIT, { requestHeaders: undefined }),
    arm('bad', 2, 'x', HIT, {
      requestHeaders: { 'content-type': 7 } as unknown as Readonly<Record<string, string>>,
    }),
  ])
  assert.equal(view.decodedOperation(refOf(view, 'none')).ok, true)
  assert.deepEqual(view.decodedOperation(refOf(view, 'bad')), {
    ok: false,
    source: 'raw_wire',
    reason: 'headers_unrecorded',
  })
})

test('outcome-oracle seal: a pre-parsed-only record decodes to exactly its value; an unencodable one is lossy', () => {
  const cyclic: Record<string, unknown> = {}
  cyclic.self = cyclic
  const view = seal([
    arm('rec', 1, 'x', HIT, { requestBody: undefined, requestJson: { q: 'drill' } }),
    arm('cyc', 2, 'x', HIT, { requestBody: undefined, requestJson: cyclic }),
  ])
  assert.equal(textOf(view, 'rec', 'request'), '{"q":"drill"}')
  assert.deepEqual(textOf(view, 'cyc', 'request'), {
    kind: 'unobserved',
    suffix: 'pre_parsed_lossy',
  })
})

test('query_differential on the view: the clean raw-text vulnerable shape confirms', () => {
  const v = settleQueryDiffFixture(cleanInput())
  assert.equal(v.reasonCode, 'confirmed')
  // The proof is the 16-pair randomized schedule: its probe is the last pair's false arm.
  assert.equal(v.witnessExchangeId, 'f2#15')
  assert.equal(v.entropyBits, 16)
})

test('query_differential on the view: ABBA nesting is read from host order (a seq tie never nests)', () => {
  assert.equal(
    settleQueryDiffFixture(cleanInput({ f2: { seq: 3 } })).reasonCode,
    'arms_not_ordered',
  )
  assert.equal(
    settleQueryDiffFixture(cleanInput({ t2: { seq: Number.NaN } })).reasonCode,
    'arm_stamp_malformed',
  )
  assert.equal(
    settleQueryDiffFixture(cleanInput({ b: { seq: Number.NaN } })).reasonCode,
    'arm_stamp_malformed',
  )
})

test('query_differential on the view: a request plane with two readings is never decoded', () => {
  const dup = cleanInput({
    t1: { requestBody: '{"query":{"text":"drill drill"},"query":{"text":"z"}}' },
  })
  const dv = settleQueryDiffFixture(dup)
  assert.equal(dv.reasonCode, 'request_contradicted')
  // A second `?` (every arm alike, so the route check passes) is two query readings.
  const route = '/api/v1/catalog/search?page=1?page=2'
  const all = cleanInput({
    b: { pathAndQuery: route },
    t1: { pathAndQuery: route },
    f1: { pathAndQuery: route },
    t2: { pathAndQuery: route },
    f2: { pathAndQuery: route },
  })
  assert.equal(settleQueryDiffFixture(all).reasonCode, 'request_contradicted')
})

test('query_differential on the view: a lossy request or a cut / absent response never confirms', () => {
  const cyclic: Record<string, unknown> = {}
  cyclic.self = cyclic
  const lossy = settleQueryDiffFixture(
    cleanInput({ f1: { requestBody: undefined, requestJson: cyclic } }),
  )
  assert.equal(lossy.confirmed, false)
  assert.equal(lossy.reasonCode, 'request_truncated')
  const declared = String(Buffer.byteLength(HIT))
  const cut = {
    responseBody: HIT.slice(0, 24),
    responseHeaders: { ...JSON_HEADERS, 'content-length': declared },
  }
  const truncated = settleQueryDiffFixture(cleanInput({ f1: cut, f2: cut }))
  assert.equal(truncated.reasonCode, 'response_truncated')
  const absent = settleQueryDiffFixture(
    cleanInput({ f1: { responseBody: undefined }, f2: { responseBody: undefined } }),
  )
  assert.equal(absent.reasonCode, 'response_truncated')
})

// Independent R3-05 review pin: a false operand carried only by the pre-parsed request record is the same request.
const REVIEW_PIN = 'r305-c60-query-differential-record-only-operand-fp'

for (const id of [PIN, REVIEW_PIN])
  test(`${id}: corpus case and its qdiffPins keep their verdicts`, () => {
    assertCorpusPins(id)
  })

function assertCorpusPins(id: string): void {
  const file = join(ROOT, 'tests/parity/corpus', `${id}.json`)
  const doc = JSON.parse(readFileSync(file, 'utf8')) as {
    id: string
    side: string
    expected: { confirmed: boolean }
    qdiffPins: {
      id: string
      side: 'fp' | 'tp'
      input: QueryDiffInput
      expected: { confirmed: boolean; reasonCode: string }
    }[]
  }
  assert.equal(doc.id, id)
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.qdiffPins.some(p => p.side === 'fp') && doc.qdiffPins.some(p => p.side === 'tp'))
  for (const p of doc.qdiffPins) assertQdiffPin(p)
}
