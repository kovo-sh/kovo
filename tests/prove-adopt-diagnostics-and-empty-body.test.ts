/**
 * `adoptRecordedValue` content-miss facts (Rung 1, pure): a JSON pointer miss states the response's root keys only (never
 * values); an empty body or a non-JSON body is refused with its bare recorded facts and a masked preview; a mid-script
 * `adopt_unusable_response` leaves only the failing line as an open gap.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { maskedPreviewFacts } from '../src/server/verify/coding-prove/prove-adopt-miss-facts.ts'
import {
  adoptRecordedValue,
  newProveRoundBindings,
  ProveAdoptUnusableResponseError,
  type ProveAdoptPorts,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import {
  rejectedProofOutcome,
  type RecordedProveExchange,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const MINTED = 'kovo_tc_7f3a9e1b2c4d'
const HANDLE = '<mint:victimCanary>'
const mask = (t: string): string => t.split(MINTED).join(HANDLE)

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'hx-src',
  seq: 1,
  origin: 'http://127.0.0.1:9',
  method: 'GET',
  path: '/api/items',
  pathAndQuery: '/api/items',
  query: {},
  rawRequestUrl: '/api/items',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: { 'Content-Type': 'application/json' },
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'alice',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-alice',
  usedHandles: [],
  ...over,
})

const jsonEx = (json: unknown): RecordedProveExchange =>
  ex({ responseBody: JSON.stringify(json), responseJson: json })

const ports: ProveAdoptPorts = {
  maskMinted: mask,
  carriesMint: t => t.includes(MINTED),
  onCounter: () => {},
}

/** The `adopt_unusable_response` message a read raises (fails the test when it adopts instead). */
function missOf(source: RecordedProveExchange, pointer: string, options?: unknown): string {
  try {
    adoptRecordedValue(
      newProveRoundBindings(),
      [source],
      source.exchangeId,
      pointer,
      options,
      ports,
    )
  } catch (e) {
    assert.ok(e instanceof ProveAdoptUnusableResponseError, String(e))
    return e.message
  }
  assert.fail('expected an adopt_unusable_response miss')
}

describe('JSON-pointer miss states the root keys only', () => {
  it('names the top-level keys, no candidate pointers and no value', () => {
    const msg = missOf(jsonEx({ data: { id: 'a1b2c3-secret-id', note: MINTED }, ok: true }), '/id')
    assert.ok(msg.includes('top-level keys: [data, ok]'), msg)
    assert.doesNotMatch(msg, /adoptable scalar pointers|keys at|\/data\/id/)
    assert.ok(!msg.includes('a1b2c3-secret-id') && !msg.includes(MINTED), msg)
  })
})

describe('an empty body never suggests a text read', () => {
  it('204 No Content states the empty body as a bare fact', () => {
    const msg = missOf(ex({ status: 204, responseHeaders: {} }), '/id')
    assert.match(msg, /empty body \(status=204 .*body=0 chars location=none\)/)
    assert.doesNotMatch(msg, /readback|omit the bind/)
    assert.ok(!msg.includes("from: 'text'"), msg)
  })

  it('an empty 201 naming a created Location points at { from: location }', () => {
    const msg = missOf(
      ex({
        method: 'POST',
        status: 201,
        responseHeaders: { Location: '/api/items/9f8e7d6c5b4a' },
        headerCustody: { locationCount: 1, headerTruncated: false },
      }),
      '/id',
      { from: 'body' },
    )
    assert.match(msg, /empty body \(status=201 .*body=0 chars location=adoptable/)
    assert.ok(msg.includes("from: 'location' }"), msg)
    assert.ok(!msg.includes("from: 'text'"), msg)
  })
})

describe('the masked preview of an unusable response', () => {
  const head = `<!DOCTYPE html><head>${'<meta name="x" content="y">'.repeat(20)}</head><body>`
  const page = `${head}<table><tr><td>Row A</td><td class="ident">41</td></tr></table></body>`

  it('a mint-free body keeps the head-of-body preview; a minted body centres on the mint', () => {
    assert.ok(maskedPreviewFacts(page, mask).includes('<!DOCTYPE html>'))
    const minted = `${head}<p>${MINTED}</p>${'<i></i>'.repeat(40)}`
    const out = maskedPreviewFacts(minted, mask)
    assert.ok(out.includes(HANDLE) && !out.includes(MINTED), out)
    assert.ok(!out.includes('<!DOCTYPE html>'), out)
  })
})

describe('mid-script adopt_unusable_response fixes only the failing line', () => {
  it('omits unreached probe / mint / afterRead gaps', () => {
    const setup = ex({ exchangeId: 'hx-setup', method: 'POST', roleTag: 'victimSetup' })
    const out = rejectedProofOutcome({
      round: 1,
      round1: {
        exchanges: [setup],
        mintKinds: [],
        browserRoleTags: [],
        boundParams: [],
        console: [],
        scrub: mask,
      },
      input: {
        oracle: 'tenancy_canary',
        script:
          "const r = await kovo.http('alice', '/x', { method: 'POST' })\nconst id = (await r.json()).id.trim()\n",
      },
      result: { reasonCode: 'adopt_unusable_response', errorLine: 2 },
      notes: new Map(),
      onCounter: undefined,
      detail: [],
    })
    // A mid-script throw left later steps unreached: only the thrown line is an open slot, never a probe / mint gap.
    assert.deepEqual(out.rejectionFacts?.contractGaps, [{ slot: 'script_error', line: 2 }])
    assert.deepEqual(out.unsatDiagnostic?.span, { line: 2, col: null })
  })
})
