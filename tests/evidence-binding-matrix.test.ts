// @kernel
/**
 * C-BIND-1 evidence-binding matrix: one bound and one unbound case per dimension through `bindEvidence`, including
 * anonymous 401 vs principal, route-template vs exact id, a different GraphQL operation on the same path, and a missing
 * baseline. Unobserved facts and an empty requirement list fail closed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ControlTargetBindingContext } from '../src/server/composite-terminal.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { targetsExactObject } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
  type EvidenceBinding,
  type EvidenceBindingRequirement,
  type RecordedRequest,
} from '../src/server/kernel/support/evidence-binding.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const ORIGIN = 'https://app.example.test'
const OBJECT_ID = 'item-4821'

const unbound = (b: EvidenceBinding) => (b.bound ? 'bound' : b.reason)
const one = (r: EvidenceBindingRequirement) => unbound(bindEvidence([r]))

/** Only the request fields the binding helpers read; the rest of `FactExchange` is irrelevant to binding. */
const fact = (
  requestHeaders: Record<string, string>,
  attestedAuthHeaders: string[] = [],
): FactExchange =>
  ({
    exchangeId: `f-${Object.keys(requestHeaders).join('-')}`,
    requestHeaders,
    attestedAuthHeaders,
  }) as unknown as FactExchange

const canaryEx = (path: string): TenancyCanaryExchange => ({
  exchangeId: `t-${path}`,
  origin: ORIGIN,
  method: 'GET',
  path,
  status: 200,
  actorPersona: 'attacker',
  actorTenant: 'tenant-b',
})

const transcript = (
  exchangeId: string,
  method: string,
  pathAndQuery: string,
  status: number,
  timestampMs: number,
  json: unknown,
  entityId?: string,
): HydratableEntry & HostTranscriptEntry =>
  ({
    exchangeId,
    origin: ORIGIN,
    seq: timestampMs,
    timestampMs,
    actorPersona: 'owner',
    ...(entityId ? { entityId } : {}),
    step: {
      arm: 'probe',
      method,
      pathAndQuery,
      status,
      actor: { handle: 'owner', role: 'member', tenant: 'tenant-a' },
      json,
      body: JSON.stringify(json),
      requestHeaders: { 'content-type': 'application/json' },
    },
  }) as unknown as HydratableEntry & HostTranscriptEntry

const gql = (query: string): RecordedRequest => ({
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/graphql',
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: { query, variables: { id: OBJECT_ID } },
})

describe('bindEvidence dimension matrix (@kernel)', () => {
  it('object: exact concrete id binds; a route template or sibling id does not', () => {
    const req = (path: string, claimObjectId: string | null): EvidenceBindingRequirement => ({
      dimension: 'object',
      via: 'exact_id',
      claimObjectId,
      citation: canaryEx(path),
      targetsObject: (ex, id) => targetsExactObject(ex, id, undefined, true),
    })
    assert.equal(one(req(`/api/items/${OBJECT_ID}`, OBJECT_ID)), 'bound')
    assert.equal(one(req('/api/items/:id', OBJECT_ID)), 'object_not_exact')
    assert.equal(one(req('/api/items/:id', ':id')), 'object_not_exact')
    assert.equal(one(req('/api/items/{id}', '{id}')), 'object_not_exact')
    assert.equal(one(req('/api/items/item-9999', OBJECT_ID)), 'object_not_exact')
    assert.equal(one(req(`/api/items/${OBJECT_ID}`, null)), 'unobserved_fact')
    assert.equal(one(req(`/api/items/${OBJECT_ID}`, '  ')), 'unobserved_fact')
  })

  it('object (terminal control): the control binds only to the same concrete entity', () => {
    const ref = transcript(
      'ref',
      'GET',
      `/api/items/${OBJECT_ID}`,
      200,
      3000,
      { id: OBJECT_ID },
      OBJECT_ID,
    )
    const ctx = (entries: HostTranscriptEntry[]): ControlTargetBindingContext => ({
      hasExplicitVerifiedTermEdge: false,
      entriesById: new Map(entries.map(e => [e.exchangeId, e])),
      attackerTenants: new Set(['tenant-b']),
    })
    const req = (control: HostTranscriptEntry): EvidenceBindingRequirement => ({
      dimension: 'object',
      via: 'terminal_control',
      claim: ref,
      citation: control,
      context: ctx([ref, control]),
    })
    const same = transcript(
      'ctl',
      'GET',
      `/api/items/${OBJECT_ID}`,
      403,
      2000,
      { error: 'forbidden' },
      OBJECT_ID,
    )
    const sibling = transcript(
      'sib',
      'GET',
      '/api/items/item-9999',
      403,
      2000,
      { error: 'forbidden' },
      'item-9999',
    )
    assert.equal(one(req(same)), 'bound')
    assert.equal(one(req(sibling)), 'object_not_exact')
  })

  it('principal: same credential fingerprint binds; an anonymous 401 or another principal does not', () => {
    const alice = fact({ authorization: 'Bearer token-alice', accept: 'application/json' })
    const req = (citation: FactExchange | null): EvidenceBindingRequirement => ({
      dimension: 'principal',
      claim: alice,
      citation,
    })
    assert.equal(one(req(fact({ authorization: 'Bearer token-alice' }))), 'bound')
    assert.equal(one(req(fact({ accept: 'application/json' }))), 'anonymous_principal')
    assert.equal(one(req(fact({ authorization: 'Bearer token-bob' }))), 'principal_mismatch')
    assert.equal(one(req(null)), 'unobserved_fact')
    const custody = (v: string) => fact({ 'x-session': v }, ['x-session'])
    assert.equal(
      one({ dimension: 'principal', claim: custody('s1'), citation: custody('s1') }),
      'bound',
    )
    assert.equal(
      one({ dimension: 'principal', claim: custody('s1'), citation: custody('s2') }),
      'principal_mismatch',
    )
  })

  it('operation: the same decoded GraphQL opId binds; a different operation on the same path does not', () => {
    const read = gql('query { item(id: "x") { name } }')
    assert.equal(one(operationRequirement(read, gql('query { item(id: "y") { name } }'))), 'bound')
    assert.equal(
      one(operationRequirement(read, gql('mutation { deleteItem(id: "x") { ok } }'))),
      'operation_mismatch',
    )
    const rest = (pathAndQuery: string): RecordedRequest => ({
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery,
    })
    assert.equal(one(operationRequirement(rest('/api/items/1'), rest('/api/items/2'))), 'bound')
    assert.equal(
      one(operationRequirement(rest('/api/items/1'), rest('/api/orders/1'))),
      'operation_mismatch',
    )
    assert.equal(
      one(
        operationRequirement(rest('/api/items/1'), {
          ...rest('/api/items/1'),
          origin: 'https://other.example.test',
        }),
      ),
      'operation_mismatch',
    )
    assert.equal(one({ dimension: 'operation', claim: null, citation: null }), 'unobserved_fact')
  })

  it('operation: a raw body repeating a decoded key names no single operation (parser differential)', () => {
    const raw = (requestBody: string): RecordedRequest => ({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody,
    })
    const login = raw('{"jsonrpc":"2.0","method":"auth.login","params":{"a":"x"},"id":1}')
    assert.equal(one(operationRequirement(login, login)), 'bound')
    // A key-like value text and an escaped quote inside a value are not repeated keys.
    const valueText = raw(
      '{"jsonrpc":"2.0","method":"auth.login","params":{"a":"\\"method\\":1"},"id":1}',
    )
    assert.equal(one(operationRequirement(login, valueText)), 'bound')
    for (const [label, body] of [
      [
        'top-level',
        '{"method":"auth.reset","jsonrpc":"2.0","method":"auth.login","params":{"a":"x"},"id":1}',
      ],
      [
        'escaped',
        '{"m\\u0065thod":"auth.reset","jsonrpc":"2.0","method":"auth.login","params":{"a":"x"},"id":1}',
      ],
      ['nested', '{"jsonrpc":"2.0","method":"auth.login","params":{"a":"x","a":"y"},"id":1}'],
      ['bad key escape', '{"jsonrpc":"2.0","method":"auth.login","params":{"\\q":"x"},"id":1}'],
    ] as const) {
      assert.equal(
        one(operationRequirement(login, raw(body))),
        'unobserved_fact',
        `citation ${label}`,
      )
      assert.equal(one(operationRequirement(raw(body), login)), 'unobserved_fact', `claim ${label}`)
    }
  })

  it('operation: a repeated key inside a multipart part or a JSON query value is unobserved too', () => {
    const b = 'r305b'
    const multipart = (ops: string): RecordedRequest => ({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/graphql',
      requestHeaders: { 'content-type': `multipart/form-data; boundary=${b}` },
      requestBody: `--${b}\r\nContent-Disposition: form-data; name="operations"\r\n\r\n${ops}\r\n--${b}--\r\n`,
    })
    const loginDoc = '"mutation { login { ok } }"'
    const mpLogin = multipart(`{"query":${loginDoc}}`)
    assert.equal(one(operationRequirement(mpLogin, mpLogin)), 'bound')
    const mpRepeat = multipart(`{"query":"mutation { guest { ok } }","query":${loginDoc}}`)
    assert.equal(one(operationRequirement(mpLogin, mpRepeat)), 'unobserved_fact')
    assert.equal(one(operationRequirement(mpRepeat, mpLogin)), 'unobserved_fact')
    const h = (c: string) => c.repeat(64)
    const get = (ext: string): RecordedRequest => ({
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: `/graphql?extensions=${encodeURIComponent(ext)}`,
    })
    const pq = get(`{"persistedQuery":{"version":1,"sha256Hash":"${h('a')}"}}`)
    assert.equal(one(operationRequirement(pq, pq)), 'bound')
    const pqRepeat = get(
      `{"persistedQuery":{"version":1,"sha256Hash":"${h('b')}","sha256Hash":"${h('a')}"}}`,
    )
    assert.equal(one(operationRequirement(pq, pqRepeat)), 'unobserved_fact')
  })

  it('operation: a codec sentinel opId (no observed operation) never binds, even when both sides share it', () => {
    // Real decoder, so a renamed codec sentinel fails here instead of silently binding two operations.
    const body = (requestBody: unknown): RecordedRequest => ({ ...gql(''), requestBody })
    const pad = `#${'p'.repeat(70 * 1024)}\n`
    const doc = (q: string) => ({ query: q, variables: { id: OBJECT_ID } })
    const login = 'mutation { login(password: "w") { ok } }'
    const other = 'mutation { guestSession { ok } }'
    const head = Array.from({ length: 32 }, () => doc('query { viewer { id } }'))
    const rpc = (method: string) => ({ jsonrpc: '2.0', method, params: {}, id: 1 })
    const rpcHead = Array.from({ length: 32 }, () => rpc('items.list'))
    const sentinelPairs: Array<[string, unknown, unknown]> = [
      ['over-budget GraphQL document', doc(pad + login), doc(pad + other)],
      [
        'ambiguous multi-operation document',
        doc(`mutation A ${login.slice(9)} query B { me { id } }`),
        doc(`mutation A ${other.slice(9)} query B { me { id } }`),
      ],
      [
        'oversized body',
        JSON.stringify({ ...doc(login), pad: 'p'.repeat(270_000) }),
        JSON.stringify({ ...doc(other), pad: 'p'.repeat(270_000) }),
      ],
      ['GraphQL batch overflow tail', [...head, doc(login)], [...head, doc(other)]],
      [
        'JSON-RPC batch overflow tail',
        [...rpcHead, rpc('auth.login')],
        [...rpcHead, rpc('auth.guest')],
      ],
      [
        'persisted query without a hash',
        { extensions: { persistedQuery: { version: 1 } } },
        { extensions: { persistedQuery: { version: 1 } } },
      ],
    ]
    for (const [label, claim, citation] of sentinelPairs)
      assert.equal(one(operationRequirement(body(claim), body(citation))), 'unobserved_fact', label)
    // Engine.IO polling payloads the codec cannot frame (over-long ack id, oversized payload).
    const polling = (requestBody: string): RecordedRequest => ({
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/socket.io/?EIO=4&transport=polling',
      requestHeaders: { 'content-type': 'text/plain;charset=UTF-8' },
      requestBody,
    })
    const event = (name: string, ack = '') => `42${ack}["${name}",{"v":"x"}]`
    const engineIoPairs: Array<[string, string, string]> = [
      ['unframeable ack id', event('login', '9'.repeat(17)), event('otp.verify', '9'.repeat(17))],
      [
        'oversized payload',
        `42["login",{"pad":"${'p'.repeat(270_000)}"}]`,
        `42["otp.verify",{"pad":"${'p'.repeat(270_000)}"}]`,
      ],
    ]
    for (const [label, claim, citation] of engineIoPairs)
      assert.equal(
        one(operationRequirement(polling(claim), polling(citation))),
        'unobserved_fact',
        label,
      )
    // Binary-only Engine.IO payload (inner event never decoded) and an opaque WebSocket frame.
    const b64 = (text: string) =>
      Buffer.from(text.padEnd(Math.ceil(text.length / 3) * 3)).toString('base64')
    assert.equal(
      one(
        operationRequirement(
          polling(`b${b64('["login",{}]')}`),
          polling(`b${b64('["otp.verify",{}]')}`),
        ),
      ),
      'unobserved_fact',
      'binary-only payload',
    )
    const wsFrame = (requestBody: string): RecordedRequest => ({
      ...polling(requestBody),
      pathAndQuery: '/api/session',
      requestHeaders: { 'content-type': 'text/plain', upgrade: 'websocket' },
    })
    assert.equal(
      one(operationRequirement(wsFrame('login alice'), wsFrame('verify alice'))),
      'unobserved_fact',
      'opaque WebSocket frame',
    )
    assert.equal(
      one(operationRequirement(polling(event('login')), polling(event('login')))),
      'bound',
    )
    assert.equal(
      one(operationRequirement(polling(event('login')), polling(event('otp.verify')))),
      'operation_mismatch',
    )
  })

  it('requestPlane: header parity modulo credentials binds; a one-sided shaping header does not', () => {
    const claim = fact({ authorization: 'Bearer token-alice', 'content-type': 'application/json' })
    const req = (citation: FactExchange): EvidenceBindingRequirement => ({
      dimension: 'requestPlane',
      claim,
      citation,
    })
    assert.equal(
      one(req(fact({ authorization: 'Bearer token-bob', 'content-type': 'application/json' }))),
      'bound',
    )
    assert.equal(
      one(
        req(
          fact({
            authorization: 'Bearer token-alice',
            'content-type': 'application/json',
            'x-tenant-id': 't2',
          }),
        ),
      ),
      'request_plane_mismatch',
    )
  })

  it('origin: the same normalized http(s) origin binds; another origin contradicts; an unparseable one is unobserved', () => {
    const req = (claim: string | null, citation: string | null): EvidenceBindingRequirement => ({
      dimension: 'origin',
      claim,
      citation,
    })
    assert.equal(one(req('https://api.example.test', 'HTTPS://API.example.test/')), 'bound')
    assert.equal(
      one(req('https://api.example.test', 'https://app.example.test')),
      'origin_mismatch',
    )
    assert.equal(
      one(req('https://api.example.test', 'https://api.example.test:8443')),
      'origin_mismatch',
    )
    for (const missing of [
      null,
      '',
      'api.example.test',
      'https://api.example.test/path',
      'ftp://api.example.test',
    ])
      assert.equal(one(req('https://api.example.test', missing)), 'unobserved_fact')
    const b = bindEvidence([req('https://api.example.test', 'https://app.example.test')])
    assert.ok(!b.bound && b.kind === 'contradicted')
    assert.equal(evidenceBindingRejectSuffix(b), 'origin_unbound')
    const gap = bindEvidence([req('', '')])
    assert.ok(
      !gap.bound && gap.kind === 'missing' && gap.missingEvidence === 'observed_origin_fact',
    )
    assert.equal(evidenceBindingRejectSuffix(gap), 'origin_unobserved')
  })

  it('delta: a bound readback bracketing a pre-probe baseline binds; a missing baseline or unrelated readback does not', () => {
    const path = `/api/items/${OBJECT_ID}`
    const baseline = transcript('pre', 'GET', path, 200, 1000, { id: OBJECT_ID, name: 'before' })
    const probe = transcript('probe', 'PATCH', path, 200, 2000, { ok: true })
    const readback = transcript('rb', 'GET', path, 200, 3000, { id: OBJECT_ID, name: 'after' })
    const unchanged = transcript('rb-same', 'GET', path, 200, 3000, {
      id: OBJECT_ID,
      name: 'before',
    })
    const unrelated = transcript('rb-other', 'GET', '/api/orders/item-9999', 200, 3000, {
      id: 'item-9999',
    })
    const req = (
      citation: HydratableEntry,
      entries: HydratableEntry[],
    ): EvidenceBindingRequirement => ({
      dimension: 'delta',
      claim: probe,
      citation,
      entriesById: new Map(entries.map(e => [e.exchangeId, e])),
    })
    assert.equal(one(req(readback, [baseline, probe, readback])), 'bound')
    assert.equal(one(req(readback, [probe, readback])), 'absent_baseline_delta')
    assert.equal(one(req(unchanged, [baseline, probe, unchanged])), 'absent_baseline_delta')
    assert.equal(one(req(unrelated, [baseline, probe, unrelated])), 'readback_unbound')
    assert.equal(
      one({ ...req(readback, [baseline, probe, readback]), citation: null }),
      'unobserved_fact',
    )
  })

  it('fails closed on an empty requirement list and reports the first unbound dimension', () => {
    assert.deepEqual(bindEvidence([]), {
      bound: false,
      kind: 'missing',
      reason: 'no_requirement',
      missingEvidence: 'evidence_binding_requirement',
    })
    const read = gql('query { item(id: "x") { name } }')
    const b = bindEvidence([
      operationRequirement(read, read),
      { dimension: 'principal', claim: fact({ authorization: 'Bearer a' }), citation: fact({}) },
    ])
    assert.deepEqual(b, {
      bound: false,
      kind: 'missing',
      reason: 'anonymous_principal',
      dimension: 'principal',
      index: 1,
      missingEvidence: 'bound_principal',
    })
    // An unobserved fact is missing evidence; only a contradicting observation is a mismatch.
    // The split is typed (`kind`) and mapped to reject-code suffixes by the one shared helper.
    const unobserved = bindEvidence([{ dimension: 'operation', claim: null, citation: null }])
    assert.ok(!unobserved.bound && unobserved.missingEvidence === 'observed_operation_fact')
    assert.equal(unobserved.kind, 'missing')
    assert.equal(evidenceBindingRejectSuffix(unobserved), 'operation_unobserved')
    const del = gql('mutation { deleteItem(id: "x") { ok } }')
    const differs = bindEvidence([operationRequirement(read, del)])
    assert.ok(!differs.bound && differs.missingEvidence === 'bound_operation')
    assert.equal(differs.kind, 'contradicted')
    assert.equal(evidenceBindingRejectSuffix(differs), 'operation_unbound')
    assert.equal(evidenceBindingRejectSuffix(b), 'principal_unobserved')
    // Order-free: an unobserved fact anywhere outranks an earlier contradiction (missing evidence never refutes).
    const mixed = bindEvidence([
      operationRequirement(read, del),
      { dimension: 'operation', claim: null, citation: null },
    ])
    assert.ok(!mixed.bound && mixed.kind === 'missing' && 'index' in mixed && mixed.index === 1)
    const plane = bindEvidence([
      {
        dimension: 'requestPlane',
        claim: fact({ 'x-mode': 'a' }),
        citation: fact({ 'x-mode': 'b' }),
      },
    ])
    assert.ok(!plane.bound && plane.kind === 'contradicted')
    // Lower snake_case suffix: the reject lattice lowercases codes before lookup.
    assert.equal(evidenceBindingRejectSuffix(plane), 'request_plane_unbound')
    const none = bindEvidence([])
    assert.ok(!none.bound)
    assert.equal(evidenceBindingRejectSuffix(none), 'requirement_unobserved')
    const ok = bindEvidence([operationRequirement(read, read), operationRequirement(read, read)])
    assert.deepEqual(ok, { bound: true, dimensions: ['operation'] })
    assert.ok(Object.isFrozen(ok) && Object.isFrozen(b))
  })
})
