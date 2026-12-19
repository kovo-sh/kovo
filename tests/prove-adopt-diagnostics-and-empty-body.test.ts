/**
 * `adoptRecordedValue` miss diagnostics (Rung 1, pure): a JSON-pointer miss names the deepest resolved prefix's keys and the
 * adoptable scalar pointers of a wrapped envelope (paths only — never values, minted leaves skipped); an empty-body
 * `204` never suggests `{ from: 'text' }`; a `{ from: 'text' }` miss centres its preview on the failing anchor; and a
 * mid-script `adopt_unusable_response` fixes only the failing line instead of listing unreached contract gaps.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { maskedPreviewFacts } from '../src/server/verify/coding-prove/prove-adopt-text-span.ts'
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

const ports: ProveAdoptPorts = { maskMinted: mask, resolveHandles: t => t, onCounter: () => {} }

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

describe('JSON-pointer miss names adoptable scalar pointers of a wrapped envelope', () => {
  it('a /id miss on { data: { id } } names /data/id and never echoes the value', () => {
    const msg = missOf(jsonEx({ data: { id: 'a1b2c3-secret-id', title: 'x' }, ok: true }), '/id')
    assert.ok(msg.includes('top-level keys: [data, ok]'), msg)
    assert.ok(msg.includes('adoptable scalar pointers: [/data/id, /data/title]'), msg)
    assert.ok(!msg.includes('a1b2c3-secret-id'), 'pointer hints carry paths only, never values')
  })

  it('a list envelope is walked through element 0 (/list/0/Id), never every row', () => {
    const rows = Array.from({ length: 50 }, (_, i) => ({ Id: 1000 + i }))
    const msg = missOf(jsonEx({ list: rows, total: 50 }), '/Id')
    assert.ok(msg.includes('adoptable scalar pointers: [/total, /list/0/Id]'), msg)
    assert.ok(!msg.includes('/list/1/'), msg)
    assert.ok(!msg.includes('1000'), 'no value echoed')
  })

  it('a multi-segment miss also names the keys at the deepest resolved prefix', () => {
    const msg = missOf(jsonEx({ data: { item: { uuid: 'u-1' }, meta: 1 } }), '/data/item/id')
    assert.ok(msg.includes('top-level keys: [data]'), msg)
    assert.ok(msg.includes('keys at /data/item: [uuid]'), msg)
  })

  it('a leaf carrying a host-minted plaintext is skipped (value and path never leak)', () => {
    const msg = missOf(jsonEx({ data: { note: `pre-${MINTED}`, id: 7 } }), '/id')
    assert.ok(msg.includes('adoptable scalar pointers: [/data/id]'), msg)
    assert.ok(!msg.includes('/data/note'), msg)
    assert.ok(!msg.includes(MINTED), 'minted plaintext never reaches the message')
  })
})

describe('an empty body never suggests a text read', () => {
  it('204 No Content states the empty body and points at a readback, not { from: text }', () => {
    const msg = missOf(ex({ status: 204, responseHeaders: {} }), '/id')
    assert.ok(msg.includes('empty body (HTTP 204, 0 chars)'), msg)
    assert.ok(msg.includes('owner readback GET'), msg)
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
    assert.ok(msg.includes('empty body (HTTP 201, 0 chars)'), msg)
    assert.ok(msg.includes("from: 'location' }"), msg)
    assert.ok(!msg.includes("from: 'text'"), msg)
  })
})

describe('a { from: text } miss centres the preview on the failing anchor', () => {
  const head = `<!DOCTYPE html><head>${'<meta name="x" content="y">'.repeat(20)}</head><body>`
  const page = `${head}<table><tr><td>Row A</td><td class="ident">41</td></tr></table></body>`
  const html = ex({ responseHeaders: { 'Content-Type': 'text/html' }, responseBody: page })

  it('near located but until missing: preview shows the near row, not <head>', () => {
    const msg = missOf(html, '<td class="ident">', {
      from: 'text',
      until: '</span>',
      near: 'Row A',
    })
    assert.ok(msg.includes('Row A'), msg)
    assert.ok(!msg.includes('<!DOCTYPE html>'), msg)
  })

  it('without near: preview centres on the first before hit', () => {
    const msg = missOf(html, '<td class="ident">', { from: 'text', until: '</span>' })
    assert.ok(msg.includes('ident'), msg)
    assert.ok(!msg.includes('<!DOCTYPE html>'), msg)
  })

  it('no focus keeps the head-of-body preview; a minted body still centres on the mint', () => {
    assert.ok(maskedPreviewFacts(page, mask, null).includes('<!DOCTYPE html>'))
    const minted = `${head}<p>${MINTED}</p>${'<i></i>'.repeat(40)}`
    const out = maskedPreviewFacts(minted, mask, 0)
    assert.ok(out.includes(HANDLE) && !out.includes(MINTED), out)
  })
})

describe('mid-script adopt_unusable_response fixes only the failing line', () => {
  it('omits unreached probe / mint / afterRead gaps', () => {
    const setup = ex({ exchangeId: 'hx-setup', method: 'POST', roleTag: 'victimSetup' })
    const out = rejectedProofOutcome({
      round: 1,
      round1: { exchanges: [setup], mintKinds: [], browserRoleTags: [], console: [], scrub: mask },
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
