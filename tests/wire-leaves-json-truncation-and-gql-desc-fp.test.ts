// @kernel
/**
 * Fail-closed wire readings for two representation gaps:
 *   - `extractWireLeafSet`: a JSON-shaped body `JSON.parse` refuses (declared JSON / `+json`, or an untyped object /
 *     array opener) is unreadable, not leaf-less, so it marks the set `truncated`; `privateWireLeaves` then rejects a
 *     cut / broken anonymous control (`anonymous_control_leaves_truncated`) instead of reading it as a whole public
 *     response with no leaves.
 *   - GraphQL executable descriptions (a string before an operation, fragment, or variable definition) parse in the
 *     shared lexer, so a description-prefixed operation keeps its GraphQL operation identity instead of collapsing into
 *     one REST `POST /graphql` key shared by every operation on the endpoint.
 * The rejecting corpus cases `r305-h3-p16-json-trunc-gql-desc-fp` (author) and
 * `r305-h3-p16-review-mislabelled-cut-json-control-fp` (independent review: mislabelled / padded / trailing-value cut JSON
 * controls) carry the broken-JSON control variants and confirming clean twins; this file is their `c23Pins` runner.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parseGraphqlExecutableDocument } from '../src/server/core/graphql/lexer.ts'
import {
  evaluateHeaderContract,
  type HeaderContractInput,
} from '../src/server/kernel/oracles/header-contract.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  extractWireLeafSet,
  privateWireLeaves,
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_IDS = [
  'r305-h3-p16-json-trunc-gql-desc-fp',
  'r305-h3-p16-review-mislabelled-cut-json-control-fp',
] as const

interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface PinCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c23Pins: readonly C23Pin[]
}

/** Replace every JSON `witness` handle with a host-sealed witnessed exchange (the c23 corpus convention). */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

for (const caseId of CASE_IDS) {
  const corpus = join(ROOT, 'tests', 'parity', 'corpus', `${caseId}.json`)
  const pinCase = JSON.parse(readFileSync(corpus, 'utf8')) as PinCase
  describe(`broken-JSON anonymous control fails closed: ${caseId} (@kernel)`, () => {
    it('the corpus case is a rejecting FP case over wire-leaves with FP variants and confirming clean twins', () => {
      assert.equal(pinCase.id, caseId)
      assert.equal(pinCase.side, 'fp')
      assert.equal(pinCase.expected.confirmed, false)
      for (const f of ['src/server/kernel/wire-leaves.ts', 'src/server/core/graphql/lexer.ts'])
        assert.ok(pinCase.covers.files.includes(f), f)
      assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 4)
      assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 2)
    })
    for (const p of pinCase.c23Pins) runC23Pin(p)
  })
}

function runC23Pin(p: C23Pin): void {
  {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const req = brand(p.request)
      const v = evaluateUniversalImpact(req)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
      const direct = evaluateHeaderContract(req.input as HeaderContractInput)
      assert.equal(direct.confirmed, v.confirmed, `${p.id}: direct oracle parity`)
      assert.equal(direct.rejectedBy, v.rejectedBy, `${p.id}: direct oracle parity`)
    })
  }
}

const JSON_CT = { 'content-type': 'application/json' }

describe('extractWireLeafSet JSON-shaped bodies (@kernel)', () => {
  it('a JSON-shaped body JSON.parse refuses marks the set truncated, declared or sniffed', () => {
    for (const [headers, body] of [
      [JSON_CT, '{"user":{"email":"alice.vi'],
      [JSON_CT, '"alice.vic'],
      [JSON_CT, '[1, 2'],
      [{ 'content-type': 'application/vnd.api+json' }, '{"data":'],
      [{}, '{"user":{"email":"alice.vi'],
      [{ 'content-type': 'text/plain' }, '[{"a":1}'],
      [{}, '{"a":1}}'],
    ] as const) {
      const set = extractWireLeafSet({ body, headers })
      assert.equal(set.truncated, true, `${JSON.stringify(headers)} ${body}`)
      assert.equal(set.bodyFormat, 'opaque', body)
    }
  })
  it('well-formed JSON and non-JSON-shaped text keep their untruncated reading', () => {
    const whole = extractWireLeafSet({ body: '{"user":{"email":"alice"}}', headers: JSON_CT })
    assert.equal(whole.truncated, false)
    assert.equal(whole.bodyFormat, 'json')
    for (const [headers, body] of [
      [{ 'content-type': 'text/plain' }, 'Welcome, please sign in'],
      [JSON_CT, 'Unauthorized'],
      [{}, 'a=1&b=two'],
    ] as const)
      assert.equal(extractWireLeafSet({ body, headers }).truncated, false, body)
  })
  it('privateWireLeaves rejects a broken-JSON control and keeps a complete denial control confirming', () => {
    const xch = (id: string, o: Partial<WitnessedWireExchange>): WitnessedWireExchange =>
      sealWitnessedWireExchange({
        hostWitness: createHostVerifiedExchangeWitness(`p16-${id}`),
        seq: 1,
        origin: 'https://app.target.test',
        method: 'GET',
        path: '/api/me',
        status: 200,
        principal: 'anonymous',
        credentialFingerprint: '',
        ...o,
      })
    const victim = xch('victim', {
      seq: 2,
      principal: 'victim',
      credentialFingerprint: 'fp-v',
      responseHeaders: JSON_CT,
      responseBody: '{"email":"alice.victim@corp.test"}',
    })
    const cut = xch('cut', { responseHeaders: JSON_CT, responseBody: '{"email":"alice.victim@co' })
    assert.equal(privateWireLeaves(victim, cut).reason, 'anonymous_control_leaves_truncated')
    const denied = xch('401', { status: 401, responseHeaders: JSON_CT, responseBody: '{}' })
    assert.deepEqual(
      privateWireLeaves(victim, denied).leaves.map(l => l.value),
      ['alice.victim@corp.test'],
    )
  })
})

const gqlRequest = (query: string) =>
  decodeProtocolRequest({
    origin: 'https://app.target.test',
    method: 'POST',
    path: '/graphql',
    headers: JSON_CT,
    body: { query },
  })

describe('GraphQL executable descriptions keep operation identity (@kernel)', () => {
  it('descriptions on operations, fragments and variable definitions parse; misplaced ones fail', () => {
    for (const doc of [
      '"Read one invoice" query Inv { invoice(id: 7) { total } }',
      '"""\n  Block description\n"""\nmutation Del("the id" $id: ID!) { deleteInvoice(id: $id) { ok } }',
      '"frag" fragment F on Invoice { total } "op" query Q { invoice(id: 7) { ...F } }',
    ]) {
      const parsed = parseGraphqlExecutableDocument(doc, null)
      assert.equal(parsed.ok, true, doc)
    }
    for (const doc of [
      '"shorthand" { invoice(id: 7) { total } }',
      '"one" "two" query Q { invoice(id: 7) { total } }',
      '"dangling"',
      'query Q { "field" invoice(id: 7) { total } }',
      'query "between" Q { invoice(id: 7) { total } }',
      'query Q("one" "two" $id: ID!) { invoice(id: $id) { total } }',
      'query Q($id: ID! "dangling") { invoice(id: $id) { total } }',
      'query Q("dangling") { invoice(id: 7) { total } }',
      '"frag" fragment "inner" F on Invoice { total }',
    ])
      assert.equal(parseGraphqlExecutableDocument(doc, null).ok, false, doc)
  })
  it('a description-prefixed operation decodes as the same GraphQL operation as its undescribed form', () => {
    const plain = gqlRequest('query Inv { invoice(id: 7) { total } }')
    const described = gqlRequest('"Read one invoice" query Inv { invoice(id: 7) { total } }')
    assert.equal(described.transport, 'graphql')
    assert.equal(described.operationKey, plain.operationKey)
    assert.equal(described.isReadOperation, true)
  })
  it('two description-prefixed operations never share one REST POST /graphql key', () => {
    const read = gqlRequest('"r" query Inv { invoice(id: 7) { total } }')
    const write = gqlRequest('"w" mutation Del($id: ID!) { deleteInvoice(id: $id) { ok } }')
    assert.equal(write.transport, 'graphql')
    assert.equal(write.isReadOperation, false)
    assert.notEqual(read.operationKey, write.operationKey)
  })
})
