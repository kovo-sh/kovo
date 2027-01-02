/**
 * `requestPayloadOf` contract and its two readers: the kernel's sealed request body (a repeated key is unobserved, a
 * noisy single-reading body still decodes) and prove-host's CSRF carrier view (every repeated member is kept).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { orderedJsonReading, parseWireJsonText } from '../src/server/core/json/wire-json.ts'
import {
  sealedRequestPayload,
  type SealedRequestBody,
} from '../src/server/kernel/evidence-view/custody-view.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  sealFactTranscript,
  sealedRequestBody,
} from '../src/server/kernel/support/tenancy-wire-primitives.ts'
import { MAX_WIRE_BODY_CHARS } from '../src/server/kernel/wire-leaves.ts'
import { requestPayloadOf } from '../src/server/protocol/wire-payload.ts'
import { requestBodyViewOf } from '../src/server/verify/coding-prove/prove-csrf-request-view.ts'

/** The first and last copies agree, so neither the first-wins nor the last-wins reading shows the middle one. */
const MIDDLE_COPY = '{"k":"a","k":"b","\\u006b":"a"}'
const MIDDLE_MEMBERS = {
  members: [
    ['k', 'a'],
    ['k', 'b'],
    ['k', 'a'],
  ],
}

function orderedOf(text: string): unknown {
  const wj = parseWireJsonText(text)
  assert.ok(wj.kind !== 'invalid_or_truncated', text)
  return orderedJsonReading(wj)
}

describe('requestPayloadOf', () => {
  it('tags one reading, two readings and no JSON reading apart', () => {
    const unique = requestPayloadOf('{"a":{"b":[1]},"n":9007199254740993}')
    assert.ok(unique.kind === 'json_unique')
    assert.equal(unique.wire.exactNumerals.get('/n'), '9007199254740993')
    const { a } = unique.wire.value as { a: { b: number[] } }
    assert.ok(Object.isFrozen(unique.wire.value) && Object.isFrozen(a) && Object.isFrozen(a.b))
    assert.equal(requestPayloadOf(MIDDLE_COPY).kind, 'json_duplicate_key')
    for (const text of ['', 'a=1&b=2', '{"a":1', '{"a":1}{"a":2}'])
      assert.equal(requestPayloadOf(text).kind, 'not_json', text)
  })
})

describe('orderedJsonReading', () => {
  it('keeps every copy of a repeated member, nested ones included', () => {
    assert.deepEqual(orderedOf(MIDDLE_COPY), MIDDLE_MEMBERS)
    assert.deepEqual(orderedOf(`[{"o":${MIDDLE_COPY},"e":{}},[],null]`), [
      {
        members: [
          ['o', MIDDLE_MEMBERS],
          ['e', { members: [] }],
        ],
      },
      [],
      null,
    ])
  })
  it('keeps `__proto__` and `members` as plain data members', () => {
    assert.deepEqual(orderedOf('{"__proto__":1,"members":[2]}'), {
      members: [
        ['__proto__', 1],
        ['members', [2]],
      ],
    })
  })
})

describe('kernel sealed request body', () => {
  const read = (sent: { requestBody?: string; requestJson?: unknown }) => {
    const graph = buildEvidenceFactGraph({
      exchanges: [
        {
          exchangeId: 'x',
          seq: 1,
          origin: 'http://127.0.0.1:4530',
          method: 'POST',
          pathAndQuery: '/api/items',
          actorPersona: 'owner',
          tenant: 'org-a',
          status: 200,
          requestHeaders: { 'content-type': 'application/json' },
          attestedAuthHeaders: [],
          responseHeaders: {},
          responseBody: '{}',
          ...sent,
        },
      ],
    })
    const f = graph.exchanges[0]!
    const view = sealFactTranscript([f])
    assert.ok(view)
    return { custody: sealedRequestPayload(view, f), tenancy: sealedRequestBody(view, f) }
  }
  const wire = (text: string, json: unknown): { custody: SealedRequestBody; tenancy: unknown } => ({
    custody: { kind: 'wire', text, json },
    tenancy: { text, json },
  })

  it('FP side: a body with two readings is unobserved, a middle or escaped copy included', () => {
    for (const requestBody of ['{"id":1,"id":2}', MIDDLE_COPY, '{"o":{"id":1,"id":1}}'])
      assert.deepEqual(read({ requestBody }), { custody: { kind: 'unobserved' }, tenancy: null })
  })
  it('noisy TP side: one key under sibling objects, odd spacing and escapes still decode', () => {
    const text = ' {"a":{"id":1},\n"b":[{"id":1},{"id":2}],"\\u0063":"x"} '
    assert.deepEqual(read({ requestBody: text }), wire(text, JSON.parse(text)))
  })
  it('a form body, no body and a pre-parsed-only body stay distinct', () => {
    assert.deepEqual(read({ requestBody: 'a=1&a=2' }), wire('a=1&a=2', undefined))
    assert.deepEqual(read({}), {
      custody: { kind: 'none' },
      tenancy: { text: '', json: undefined },
    })
    assert.deepEqual(read({ requestJson: { a: 1 } }), { custody: { kind: 'lossy' }, tenancy: null })
  })
  it('decodes up to the wire-leaf ceiling and leaves longer text undecoded', () => {
    const at = JSON.stringify('x'.repeat(MAX_WIRE_BODY_CHARS - 2))
    assert.deepEqual(read({ requestBody: at }), wire(at, JSON.parse(at)))
    assert.deepEqual(read({ requestBody: `${at} ` }), wire(`${at} `, undefined))
  })
})

describe('prove-host request body view', () => {
  it('keeps every repeated member and the last-wins record', () => {
    assert.deepEqual(
      requestBodyViewOf({ requestBody: MIDDLE_COPY, requestJson: undefined, requestHeaders: {} }),
      { kind: 'decoded', body: { format: 'json', node: MIDDLE_MEMBERS, folded: { k: 'a' } } },
    )
  })
  it('a bare scalar document is not JSON to the host', () => {
    const view = (requestBody: string) =>
      requestBodyViewOf({ requestBody, requestJson: undefined, requestHeaders: {} })
    for (const text of ['1', 'true', 'null'])
      assert.deepEqual(view(text), { kind: 'opaque_binary' }, text)
    assert.deepEqual(view(''), { kind: 'empty' })
    assert.deepEqual(view('"s"'), {
      kind: 'decoded',
      body: { format: 'json', node: 's', folded: 's' },
    })
  })
})
