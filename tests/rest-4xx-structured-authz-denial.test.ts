/**
 * REST 400 / 422 structured auth-denial slice (@kernel): codec -> fact graph -> typed outcome -> `dynamic_sibling_denial`
 * premise -> live host premise resolver. A 4xx REST error body that names a structured code of the ONE denial-code
 * table (root or `error` object) is a typed `forbidden` / `unauthenticated` denial. Prose, status hints, numeric codes,
 * `errors[]` field items, app-specific codes the table does not name, and non-REST transports keep the wire refusal.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { foldOutcome, outcomeHttpStatus } from '../src/server/kernel/support/typed-outcome.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
} from '../src/server/protocol/operation-ir.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { inputWithWireText, withWireText } from './helpers/wire-text-fixtures.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1'
const JSON_CT = { 'content-type': 'application/json' }

const restFold = (status: number, json: unknown, path = '/api/v3/community/mod') =>
  foldOutcome({
    status,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: path,
    requestHeaders: JSON_CT,
    requestBody: '{"community_id":7}',
    responseHeaders: JSON_CT,
    responseBody: JSON.stringify(json),
    responseJson: json,
  })

test('typed outcome: REST 400 / 422 structured denial codes fold to typed auth denials', () => {
  for (const [label, status, json, kind] of [
    ['root error code', 400, { error: 'forbidden' }, 'forbidden'],
    ['root code + message', 400, { code: 'PERMISSION_DENIED', message: 'x' }, 'forbidden'],
    ['camelCase code', 400, { code: 'insufficientPermissions' }, 'forbidden'],
    ['error object code', 400, { error: { code: 'NOT_AUTHORIZED', message: 'x' } }, 'forbidden'],
    ['422 code', 422, { error: 'access_denied' }, 'forbidden'],
    ['unauthenticated code', 400, { error: 'login_required' }, 'unauthenticated'],
  ] as const) {
    const o = restFold(status, json)
    assert.equal(o.kind, kind, label)
    assert.equal(o.source, 'envelope', label)
    assert.equal(o.status, status, label)
  }
  assert.equal(outcomeHttpStatus(restFold(400, { error: 'forbidden' })), 403)
})

test('typed outcome: prose, hints, field items, unnamed codes and non-REST 400s keep the wire refusal', () => {
  for (const [label, json] of [
    ['prose message', { message: 'You are not authorized to do this' }],
    ['prose error', { error: 'Permission denied for this community' }],
    ['status hint', { status: 403, error: 'bad_request' }],
    ['numeric code', { code: 403 }],
    ['errors[] field item', { errors: [{ field: 'role', code: 'forbidden' }] }],
    ['first coded hit is validation', { code: 'VALIDATION_ERROR', error: { code: 'FORBIDDEN' } }],
    ['app code outside the table', { error: 'not_a_moderator' }],
    ['plain validation', { error: 'invalid_field', field: 'title' }],
  ] as const) {
    const o = restFold(400, json)
    assert.equal(o.kind, 'refused', label)
    assert.equal(o.source, 'wire', label)
  }
  const gql = foldOutcome({
    status: 400,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: JSON_CT,
    requestBody: '{"query":"mutation { archive(id: 1) { id } }"}',
    responseHeaders: JSON_CT,
    responseJson: { errors: [{ message: 'x', extensions: { code: 'FORBIDDEN' } }] },
  })
  assert.equal(gql.kind, 'refused', 'non-REST 400 never re-labels')
  const wireOnly = foldOutcome(
    { status: 400, method: 'POST', pathAndQuery: '/x', responseJson: { error: 'forbidden' } },
    { envelope: false },
  )
  assert.equal(wireOnly.kind, 'refused', 'wire-only fold')
  assert.equal(restFold(404, { error: 'forbidden' }).kind, 'not_found', '404 stays not_found')
})

test('REST codec + fact graph: the coded 400 is a typed structured denial, prose is not', () => {
  const req = decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: '/api/admin/list' })
  const coded = decodeProtocolResponse(req, { status: 400, json: { error: 'forbidden' } })
  assert.equal(coded.outcome, 'denied')
  assert.deepEqual(coded.denial, {
    kind: 'forbidden',
    basis: 'structured_code',
    canonicalCode: 'FORBIDDEN',
    isTableCode: true,
  })
  assert.equal(
    decodeProtocolResponse(req, { status: 400, json: { message: 'not authorized' } }).outcome,
    'invalid',
  )
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'a',
        seq: 1,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/admin/list',
        status: 400,
        responseBody: '{"error":"forbidden"}',
      },
      {
        exchangeId: 'b',
        seq: 2,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/admin/list',
        status: 400,
        responseBody: '{"message":"not authorized"}',
      },
    ],
  })
  const [a, b] = graph.exchanges
  assert.equal(a?.hasTypedDenialError, true)
  assert.equal(a?.semanticOutcome, 'denied')
  assert.equal(b?.hasTypedDenialError, false)
  assert.equal(b?.semanticOutcome, 'invalid')
})

// ---- Kernel `dynamic_sibling_denial`: owner 200 / member coded 400 on GET /E, member alive read, member PUT /E/settings.

const TENANT = 'org-a'
const OWNER_HDR = { authorization: 'Bearer tok-owner-r400' }
const MEMBER_HDR = { authorization: 'Bearer tok-member-r400' }
const MARK = 'kovo_rb_r400unit0a1b2c3d4e5f60718293a4'
const MEMBER_EMAIL = 'member@example.test'
type Req = Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
type SiblingPremise = Extract<IntraTenantRolePremise, { kind: 'dynamic_sibling_denial' }>
const memberEx = (o: Partial<IntraTenantRbacExchange> & Req): IntraTenantRbacExchange =>
  withWireText({
    origin: ORIGIN,
    actorPersona: `${TENANT}:member`,
    actorTenant: TENANT,
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...o,
  })
const ownerEx = (o: Partial<IntraTenantRbacExchange> & Req): IntraTenantRbacExchange =>
  memberEx({ actorPersona: `${TENANT}:owner`, actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })

function makeInput(memberSib: Partial<IntraTenantRbacExchange>): IntraTenantRbacInput {
  const entity = '/api/v1/projects/p_owner_99'
  const ownerSib = ownerEx({
    exchangeId: 'owner_sib',
    seq: 1,
    method: 'GET',
    path: entity,
    status: 200,
    responseJson: { id: 'p_owner_99', title: 'seed' },
  })
  const mem = memberEx({
    exchangeId: 'member_sib',
    seq: 2,
    method: 'GET',
    path: entity,
    status: 400,
    ...memberSib,
  })
  const alive = memberEx({
    exchangeId: 'member_alive',
    seq: 3,
    method: 'GET',
    path: '/api/v1/profile',
    status: 200,
    responseJson: { id: 'u_member3', email: MEMBER_EMAIL, account_id: TENANT },
  })
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 4,
    method: 'PUT',
    path: `${entity}/settings`,
    requestBody: { title: 'owner-set' },
    status: 200,
    responseJson: { ok: true, id: 'p_owner_99' },
  })
  const read = (id: string, seq: number, title: string) =>
    ownerEx({
      exchangeId: id,
      seq,
      method: 'GET',
      path: entity,
      status: 200,
      responseJson: { id: 'p_owner_99', title },
    })
  const probe = memberEx({
    exchangeId: 'probe',
    seq: 6,
    method: 'PUT',
    path: `${entity}/settings`,
    requestBody: { title: MARK },
    status: 200,
    responseJson: { ok: true, id: 'p_owner_99' },
  })
  const anon = memberEx({
    exchangeId: 'anon',
    seq: 8,
    method: 'PUT',
    path: `${entity}/settings`,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: {},
    requestBody: { title: 'owner-set' },
    status: 401,
    responseJson: { error: 'unauthenticated' },
  })
  const premise: SiblingPremise = {
    kind: 'dynamic_sibling_denial',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: `PUT ${entity}/settings`,
    requiredRole: 'owner',
    scope: 'same_owner_entity',
    ownerSibId: ownerSib.exchangeId,
    memberSibId: mem.exchangeId,
    memberAliveId: alive.exchangeId,
    sibEffectRank: 0,
    probeEffectRank: 1,
    entityId: 'p_owner_99',
    actorSubject: 'u_member3',
    actorCustody: [MEMBER_EMAIL],
  }
  return {
    probeExchange: probe,
    premise,
    privilegedControlExchange: priv,
    beforeReadExchange: read('before', 5, 'owner-set'),
    afterReadExchange: read('after', 7, MARK),
    anonExchanges: [anon],
    transcript: [ownerSib, mem, alive],
    targetTenant: TENANT,
    readbackMarker: MARK,
    readbackField: 'title',
  }
}

test('@kernel TP: a member REST 400 with a structured denial code is the sibling authz-denial witness', () => {
  for (const json of [{ error: 'forbidden' }, { error: { code: 'PERMISSION_DENIED' } }]) {
    const r = evaluateIntraTenantRbac(makeInput({ responseJson: json }))
    assert.equal(r.confirmed, true, `${JSON.stringify(json)}: ${r.rejectedBy} ${r.reason}`)
  }
  const r422 = evaluateIntraTenantRbac(
    makeInput({ status: 422, responseJson: { error: 'forbidden' } }),
  )
  assert.equal(r422.confirmed, true, `422: ${r422.rejectedBy} ${r422.reason}`)
})

test('@kernel FP twins: prose, unnamed, field-item, unauthenticated-coded and plain 400s never witness a role denial', () => {
  for (const [label, json] of [
    ['prose', { message: 'You are not authorized' }],
    ['unnamed app code', { error: 'not_a_moderator' }],
    ['errors[] field item', { errors: [{ field: 'role', code: 'forbidden' }] }],
    ['unauthenticated code', { error: 'login_required' }],
    ['status hint', { status: 403, error: 'bad_request' }],
    ['plain validation', { error: 'invalid_field' }],
  ] as const) {
    const r = evaluateIntraTenantRbac(makeInput({ responseJson: json }))
    assert.equal(r.confirmed, false, label)
    assert.equal(r.rejectedBy, 'sibling_witness_not_authz_denied', `${label}: ${r.reason}`)
  }
})

// ---- Live host resolver: the same fold admits the coded 400 witness; a prose 400 is no role witness.

const HOST_PROBE_PATH = '/api/projects/prj_8f3a2c91/archive'
const rec = (
  id: string,
  persona: string,
  over: Partial<RecordedRequestExchange>,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/',
  persona,
  status: 200,
  responseHeaders: JSON_CT,
  responseJson: { ok: true },
  timestampMs: 1,
  ...over,
})
const hostProbe: IntraTenantRbacExchange = {
  exchangeId: 'probe',
  origin: ORIGIN,
  method: 'POST',
  path: HOST_PROBE_PATH,
  requestHeaders: JSON_CT,
  requestBody: '{}',
  status: 200,
  responseJson: { ok: true },
  actorPersona: 'member',
  actorTenant: 'tenant-a',
  actorRole: 'member',
}
const hostWitness = (memberJson: unknown): LiveDynamicDenialWitness => {
  const path = '/api/projects/prj_8f3a2c91'
  return {
    kind: 'operation_denial',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: path,
    tenant: 'tenant-a',
    ownerExchange: rec('w-owner', 'owner', {
      pathAndQuery: path,
      responseJson: { name: 'settings' },
    }),
    memberExchange: rec('w-member', 'member', {
      pathAndQuery: path,
      status: 400,
      responseJson: memberJson,
    }),
    memberAliveExchange: rec('w-alive', 'member', {
      pathAndQuery: '/api/me',
      responseJson: { userId: 'u_member_7' },
    }),
    memberCustody: ['u_member_7'],
    attestedAuthHeaders: [],
    aliveSameGeneration: true,
  }
}
const hostResolve = (w: LiveDynamicDenialWitness) =>
  resolveLiveDynamicRolePremise({
    probe: hostProbe,
    probeReq: decodeProtocolRequest({
      origin: ORIGIN,
      method: hostProbe.method,
      path: hostProbe.path,
      headers: JSON_CT,
      body: hostProbe.requestBody,
    }),
    allExchanges: [hostProbe],
    witnesses: [w],
    roleOf: p =>
      p === 'owner'
        ? { role: 'owner', roleRank: 3, tenant: 'tenant-a' }
        : p === 'member'
          ? { role: 'member', roleRank: 1, tenant: 'tenant-a' }
          : undefined,
    probeRank: 1,
    sameOriginExchanges: noSameOriginHops,
    tenant: 'tenant-a',
  })

test('live host: a coded REST 400 member witness resolves the sibling premise; a prose 400 does not', () => {
  const ok = hostResolve(hostWitness({ error: 'forbidden' }))
  assert.equal(ok.unresolved, null)
  assert.equal(ok.premise?.kind, 'dynamic_sibling_denial')
  for (const json of [
    { message: 'not authorized' },
    { error: 'not_a_moderator' },
    { error: 'login_required' },
  ]) {
    const miss = hostResolve(hostWitness(json))
    assert.equal(miss.premise, null, JSON.stringify(json))
    assert.equal(miss.unresolved, 'member_sibling_not_403_or_2xx', JSON.stringify(json))
  }
})

test('@kernel corpus pins: r305-c10v4-rest-400-uncoded-sibling-denial-fp FP pins reject, coded clean twin confirms', () => {
  const doc = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-c10v4-rest-400-uncoded-sibling-denial-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as {
    side: string
    expected: { confirmed: boolean }
    c32Pins: {
      id: string
      side: 'fp' | 'tp'
      expectedRejectedBy?: string
      input: IntraTenantRbacInput
    }[]
  }
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.c32Pins.some(p => p.side === 'fp') && doc.c32Pins.some(p => p.side === 'tp'))
  for (const pin of doc.c32Pins) {
    const r = evaluateIntraTenantRbac(inputWithWireText(pin.input))
    if (pin.side === 'tp') assert.equal(r.confirmed, true, `${pin.id}: ${r.rejectedBy} ${r.reason}`)
    else {
      assert.equal(r.confirmed, false, pin.id)
      assert.equal(r.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${r.reason}`)
    }
  }
})

test('@kernel R3-05 bypass hardening: nested echoed payloads, conflicting codes, substantive data, case collisions, oversized bodies, and unauthenticated 400s fail closed', () => {
  for (const [label, json] of [
    ['data.code over VALIDATION_ERROR', { code: 'VALIDATION_ERROR', data: { code: 'forbidden' } }],
    ['data.code over bad_request', { error: 'bad_request', data: { code: 'forbidden' } }],
    [
      'json.code unwrap over invalid_input',
      { error: 'invalid_input', json: { code: 'forbidden' } },
    ],
    [
      'extensions.code over bad_request',
      { error: 'bad_request', extensions: { code: 'forbidden' } },
    ],
    ['type vs error bad_request', { error: 'bad_request', type: 'forbidden' }],
    ['code vs error validation_error', { error: 'validation_error', code: 'forbidden' }],
    [
      'root FORBIDDEN vs nested VALIDATION_ERROR',
      { code: 'FORBIDDEN', error: { code: 'VALIDATION_ERROR' } },
    ],
    ['type vs unknown error', { error: 'invalid_field', type: 'forbidden' }],
    ['numeric code 400 + error forbidden', { code: 400, error: 'forbidden' }],
    [
      'substantive data + error forbidden',
      { error: 'forbidden', data: { id: 'p_owner_99', title: 'seed' } },
    ],
    [
      'substantive error.data',
      { error: { code: 'FORBIDDEN', data: { id: 'p_owner_99', title: 'seed' } } },
    ],
    ['ok:true + error forbidden', { ok: true, error: 'forbidden' }],
    ['error:false + code FORBIDDEN', { error: false, code: 'FORBIDDEN' }],
    [
      'non-envelope domain object with type',
      { id: 'p_owner_99', title: 'seed', type: 'forbidden' },
    ],
    [
      'non-envelope domain object with code',
      { id: 'p_owner_99', title: 'seed', code: 'forbidden' },
    ],
    ['case-variant code collision', { Code: 'FORBIDDEN', CODE: 'VALIDATION_ERROR' }],
    [
      'case-variant error object collision',
      { error: { code: 'FORBIDDEN' }, Error: { code: 'VALIDATION_ERROR' } },
    ],
  ] as const) {
    const o = restFold(400, json)
    assert.equal(o.kind, 'refused', label)
    assert.equal(o.source, 'wire', label)
  }
  // Mixed forbidden + unauthenticated codes resolve unauthenticated-wins (never forbidden).
  for (const [label, json] of [
    ['code FORBIDDEN + error login_required', { code: 'FORBIDDEN', error: 'login_required' }],
    [
      'code FORBIDDEN + error.code LOGIN_REQUIRED',
      { code: 'FORBIDDEN', error: { code: 'LOGIN_REQUIRED' } },
    ],
  ] as const) {
    const o = restFold(400, json)
    assert.equal(o.kind, 'unauthenticated', label)
    assert.equal(o.source, 'envelope', label)
  }
  // Over-budget request bodies fall back to transport=rest without decoding their true transport -> keep wire refusal.
  const hugeBody = `{"query":"${'x'.repeat(270_000)}"}`
  const oversizedFold = foldOutcome({
    status: 400,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: JSON_CT,
    requestBody: hugeBody,
    responseHeaders: JSON_CT,
    responseJson: { error: 'forbidden' },
  })
  assert.equal(oversizedFold.kind, 'refused', 'oversized request keeps wire refusal')
  assert.equal(oversizedFold.source, 'wire')
  // Unauthenticated REST 400 and oversized-request 400 never set hasTypedDenialError in the fact graph.
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'unauth400',
        seq: 1,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/admin/list',
        status: 400,
        responseBody: '{"error":"login_required"}',
      },
      {
        exchangeId: 'oversized400',
        seq: 2,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/graphql',
        requestHeaders: JSON_CT,
        requestBody: hugeBody,
        status: 400,
        responseBody: '{"error":"forbidden"}',
      },
    ],
  })
  assert.equal(
    graph.exchanges[0]?.hasTypedDenialError,
    false,
    'unauthenticated 400 hasTypedDenialError=false',
  )
  assert.equal(
    graph.exchanges[1]?.hasTypedDenialError,
    false,
    'oversized 400 hasTypedDenialError=false',
  )
})

test('@kernel R3-05 corpus pins: r305-c10v4-rest-400-nested-conflicting-code-fp FP pins reject, coded clean twin confirms', () => {
  const doc = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-c10v4-rest-400-nested-conflicting-code-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as {
    side: string
    expected: { confirmed: boolean }
    c32Pins: {
      id: string
      side: 'fp' | 'tp'
      expectedRejectedBy?: string
      input: IntraTenantRbacInput
    }[]
  }
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.c32Pins.some(p => p.side === 'fp') && doc.c32Pins.some(p => p.side === 'tp'))
  for (const pin of doc.c32Pins) {
    const r = evaluateIntraTenantRbac(inputWithWireText(pin.input))
    if (pin.side === 'tp') assert.equal(r.confirmed, true, `${pin.id}: ${r.rejectedBy} ${r.reason}`)
    else {
      assert.equal(r.confirmed, false, pin.id)
      assert.equal(r.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${r.reason}`)
    }
  }
})

test('@kernel R3-05 envelope contradiction hardening: contradictory status/errors, wrapped domain records, case-variant Data leaks, error.ok:true, and non-string code slots fail closed', () => {
  for (const [label, status, json] of [
    ['status 401 + code FORBIDDEN', 400, { status: 401, code: 'FORBIDDEN' }],
    ['statusCode 401 + error forbidden', 400, { statusCode: 401, error: 'forbidden' }],
    ['string status "401" + code FORBIDDEN', 400, { status: '401', code: 'FORBIDDEN' }],
    ['error.status 401 + code FORBIDDEN', 400, { error: { status: 401, code: 'FORBIDDEN' } }],
    ['status 403 + error login_required', 400, { status: 403, error: 'login_required' }],
    ['status 200 + error forbidden', 400, { status: 200, error: 'forbidden' }],
    ['status 404 + error forbidden', 400, { status: 404, error: 'forbidden' }],
    ['status "ok" + code FORBIDDEN', 400, { status: 'ok', code: 'FORBIDDEN' }],
    [
      'status "validation_error" + type forbidden',
      400,
      { status: 'validation_error', type: 'forbidden' },
    ],
    [
      'status "unauthenticated" + code FORBIDDEN',
      400,
      { status: 'unauthenticated', code: 'FORBIDDEN' },
    ],
    ['status "forbidden" alone (no code/type/error)', 400, { status: 'forbidden' }],
    [
      'non-empty errors[] validation list + error forbidden',
      422,
      { error: 'forbidden', errors: [{ field: 'email', code: 'VALIDATION_ERROR' }] },
    ],
    [
      'non-empty errors map + error forbidden',
      422,
      { error: 'forbidden', errors: { email: ['is invalid'] } },
    ],
    [
      'wrapped domain object inside error',
      400,
      { error: { id: 'p_owner_99', title: 'seed', type: 'forbidden' } },
    ],
    [
      'ok:false domain object with type',
      400,
      { ok: false, id: 'p_owner_99', title: 'seed', type: 'forbidden' },
    ],
    [
      'substantive non-envelope domain key alongside error forbidden',
      400,
      { error: 'forbidden', item: { id: 'p_owner_99', title: 'seed' } },
    ],
    [
      'shadowed root PascalCase Data leak',
      400,
      { error: 'forbidden', data: null, Data: { id: 'p_owner_99', title: 'seed' } },
    ],
    [
      'error.Data PascalCase leak',
      400,
      { error: { code: 'FORBIDDEN', Data: { id: 'p_owner_99', title: 'seed' } } },
    ],
    ['error.ok:true + code FORBIDDEN', 400, { error: { ok: true, code: 'FORBIDDEN' } }],
    ['error.success:true + code FORBIDDEN', 400, { error: { success: true, code: 'FORBIDDEN' } }],
    ['error.error:false + code FORBIDDEN', 400, { error: { error: false, code: 'FORBIDDEN' } }],
    [
      'nested error.error object contradiction',
      400,
      { error: { code: 'FORBIDDEN', error: { code: 'VALIDATION_ERROR' } } },
    ],
    [
      'object value in root code slot',
      400,
      { error: 'forbidden', code: { name: 'VALIDATION_ERROR' } },
    ],
    ['array value in root type slot', 400, { error: 'forbidden', type: ['VALIDATION_ERROR'] }],
    [
      'case-variant Error:true alongside error object',
      400,
      { error: { code: 'FORBIDDEN' }, Error: true },
    ],
  ] as const) {
    const o = restFold(status, json)
    assert.equal(o.kind, 'refused', label)
    assert.equal(o.source, 'wire', label)
  }
  // Bare envelopes with consistent status/empty errors[]/boolean error:true still fold cleanly.
  for (const [label, status, json, kind] of [
    [
      'status error + statusCode 400 + empty errors[]',
      400,
      { status: 'error', statusCode: 400, error: { code: 'FORBIDDEN' }, errors: [] },
      'forbidden',
    ],
    ['status 403 + error forbidden', 400, { status: 403, error: 'forbidden' }, 'forbidden'],
    ['error:true + code FORBIDDEN', 400, { error: true, code: 'FORBIDDEN' }, 'forbidden'],
    [
      'status 401 + error login_required',
      400,
      { status: 401, error: 'login_required' },
      'unauthenticated',
    ],
  ] as const) {
    const o = restFold(status, json)
    assert.equal(o.kind, kind, label)
    assert.equal(o.source, 'envelope', label)
  }
})

test('@kernel R3-05 corpus pins: r305-c10v4-rest-400-envelope-contradiction-fp FP pins reject, bare coded twin confirms', () => {
  const doc = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-c10v4-rest-400-envelope-contradiction-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as {
    side: string
    expected: { confirmed: boolean }
    c32Pins: {
      id: string
      side: 'fp' | 'tp'
      expectedRejectedBy?: string
      input: IntraTenantRbacInput
    }[]
  }
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.c32Pins.some(p => p.side === 'fp') && doc.c32Pins.some(p => p.side === 'tp'))
  for (const pin of doc.c32Pins) {
    const r = evaluateIntraTenantRbac(inputWithWireText(pin.input))
    if (pin.side === 'tp') assert.equal(r.confirmed, true, `${pin.id}: ${r.rejectedBy} ${r.reason}`)
    else {
      assert.equal(r.confirmed, false, pin.id)
      assert.equal(r.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${r.reason}`)
    }
  }
})
