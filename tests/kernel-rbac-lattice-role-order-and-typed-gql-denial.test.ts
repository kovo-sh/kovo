/**
 * @kernel (hermetic, <5s; plans/GEN10-W2-EVIDENCE-EFFECTS-AND-ROLE-ORDER.md): behavioral lattice role order + GraphQL /
 * tRPC `200` typed-denial read premise.
 *  - `classifyTypedDenialEnvelope`: a single GraphQL operation / tRPC procedure is a clean typed denial only when every
 *    error carries a structured denial code and `data` is strictly `null` / absent; partial surviving data, prose-only,
 *    mixed-outcome, batch and REST bodies never are.
 *  - `isReadPremiseDenial` (kernel + host resolver predicate) admits the clean GraphQL `200` forbidden envelope, and the
 *    C62-H2 same-handler read-framing premise confirms over it end to end; partial data fails closed.
 *  - `latticeRoleOrder` in `actorRoleOrder`: a counter cell (actor served where a required-role holder was denied) or an
 *    incomparable capability pair refutes even a calibrated ladder order; opaque role labels order only on an observed
 *    dominance witness, never on their names.
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-gen10-w2-role-order-graphql-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { isReadPremiseDenial } from '../src/server/kernel/support/rbac-wire-read-premise.ts'
import { isTypedEnvelopeForbidden } from '../src/server/kernel/support/typed-envelope-denial.ts'
import { classifyTypedDenialEnvelope } from '../src/server/protocol/typed-denial-envelope.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { withWireText } from './helpers/wire-text-fixtures.ts'
import { AUTH_DENIAL_CODE_KINDS } from '../src/server/core/http/auth-denial-codes.ts'
import {
  buildEvidenceFactGraph,
  errorObjMatchesTypedCode,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import {
  classifyCapabilityOutcome,
  type SealedCapabilityFact,
} from '../src/server/kernel/support/capability-lattice.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const O = 'http://127.0.0.1'
const JSON_CT = { 'content-type': 'application/json' }
const GQL_FORBIDDEN = {
  data: null,
  errors: [{ message: 'x', path: ['report'], extensions: { code: 'FORBIDDEN' } }],
}
const GQL_PARTIAL = {
  data: { report: { id: '42', title: 'Payroll Q3' } },
  errors: [{ message: 'x', path: ['report', 'lines'], extensions: { code: 'FORBIDDEN' } }],
}
const TRPC_FORBIDDEN = {
  error: { json: { message: 'x', code: -32603, data: { code: 'FORBIDDEN', httpStatus: 403 } } },
}

describe('classifyTypedDenialEnvelope', () => {
  const kind = (t: 'graphql' | 'trpc' | 'rest', json: unknown) =>
    classifyTypedDenialEnvelope(t, json)

  it('clean GraphQL / tRPC typed denials', () => {
    assert.deepEqual(kind('graphql', GQL_FORBIDDEN), { kind: 'clean_denial', denial: 'forbidden' })
    assert.deepEqual(kind('graphql', { errors: GQL_FORBIDDEN.errors }), {
      kind: 'clean_denial',
      denial: 'forbidden',
    })
    assert.deepEqual(kind('trpc', TRPC_FORBIDDEN), { kind: 'clean_denial', denial: 'forbidden' })
    const unauth = {
      data: null,
      errors: [{ message: 'x', extensions: { code: 'UNAUTHENTICATED' } }],
    }
    assert.deepEqual(kind('graphql', unauth), { kind: 'clean_denial', denial: 'unauthenticated' })
  })

  it('FP: partial surviving data beside errors is never a clean denial (strict null / absent data)', () => {
    assert.equal(kind('graphql', GQL_PARTIAL).kind, 'partial_data')
    assert.equal(kind('graphql', { ...GQL_FORBIDDEN, data: { report: null } }).kind, 'partial_data')
    assert.equal(kind('graphql', { ...GQL_FORBIDDEN, data: {} }).kind, 'partial_data')
    assert.equal(
      kind('trpc', { ...TRPC_FORBIDDEN, result: { data: { id: 1 } } }).kind,
      'partial_data',
    )
  })

  it('FP: prose-only, mixed-outcome, extra-member, batch and REST bodies stay untyped', () => {
    const untyped = [
      kind('graphql', { data: null, errors: [{ message: 'You are not allowed to view this' }] }),
      kind('graphql', {
        data: null,
        errors: [...GQL_FORBIDDEN.errors, { message: 'x', extensions: { code: 'NOT_FOUND' } }],
      }),
      kind('graphql', { ...GQL_FORBIDDEN, Data: { report: { id: '42' } } }),
      kind('graphql', { data: null, errors: [] }),
      kind('graphql', [GQL_FORBIDDEN]),
      kind('trpc', [TRPC_FORBIDDEN]),
      kind('rest', { error: { code: 'FORBIDDEN' } }),
    ]
    for (const [i, r] of untyped.entries()) assert.equal(r.kind, 'untyped', `case ${i}`)
  })
})

// ---------------------------------------------------------------- GraphQL 200 read premise
const Q = 'query Report($id: ID!) { report(id: $id) { id title lines { id amount } } }'
const gqlBody = (id: string) => ({ operationName: 'Report', query: Q, variables: { id } })
const REPORT_42 = { id: '42', title: 'Payroll Q3', lines: [{ id: 'ln_7c41e9', amount: 1200 }] }
const REPORT_43 = { id: '43', title: 'Team offsite', lines: [{ id: 'ln_2a0b33', amount: 300 }] }
const OWNER_HDR = { cookie: 'sid=g10w2-owner', accept: 'application/json', ...JSON_CT }
const MEMBER_HDR = { cookie: 'sid=g10w2-member', accept: 'application/json', ...JSON_CT }
const V2 = { 'x-api-version': '2' }

type ExIn = Partial<Ex> & Pick<Ex, 'exchangeId' | 'seq' | 'status'>
const gql = (o: ExIn & { readonly id?: string }): Ex => {
  const { id = '42', ...rest } = o
  return withWireText({
    origin: O,
    method: 'POST',
    path: '/graphql',
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    responseHeaders: JSON_CT,
    requestBody: gqlBody(id),
    ...rest,
  })
}
const ownerGql = (o: ExIn & { readonly id?: string }): Ex =>
  gql({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })

function gqlFramingInput(denial: unknown): IntraTenantRbacInput {
  const report = (r: unknown) => ({ data: { report: r } })
  const priv = ownerGql({
    exchangeId: 'priv',
    seq: 40,
    requestHeaders: { ...OWNER_HDR, ...V2 },
    status: 200,
    responseJson: report(REPORT_42),
  })
  const probe = gql({
    exchangeId: 'probe',
    seq: 60,
    requestHeaders: { ...MEMBER_HDR, ...V2 },
    status: 200,
    responseJson: report(REPORT_42),
  })
  const anon = gql({
    exchangeId: 'anon',
    seq: 80,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: { accept: 'application/json', ...JSON_CT, ...V2 },
    status: 401,
    responseJson: { errors: [{ message: 'x', extensions: { code: 'UNAUTHENTICATED' } }] },
  })
  const transcript = [
    ownerGql({ exchangeId: 'own_w', seq: 10, status: 200, responseJson: report(REPORT_42) }),
    gql({ exchangeId: 'member_w', seq: 20, status: 200, responseJson: denial }),
    gql({
      exchangeId: 'member_spec',
      seq: 30,
      id: '43',
      status: 200,
      responseJson: report(REPORT_43),
    }),
    priv,
    gql({ exchangeId: 'member_redeny', seq: 70, status: 200, responseJson: denial }),
    anon,
  ]
  const operationKey = decodeProtocolRequest({
    origin: O,
    method: 'POST',
    path: '/graphql',
    headers: JSON_CT,
    body: JSON.stringify(gqlBody('42')),
  }).operationKey
  return {
    probeExchange: probe,
    premise: {
      kind: 'same_handler_read_framing',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey,
      requiredRole: 'owner',
      ownerReadId: 'own_w',
      memberDeniedId: 'member_w',
      specificityControlId: 'member_spec',
      reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    targetTenant: 'org-a',
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript,
  }
}

describe('GraphQL / tRPC 200 typed-denial read premise', () => {
  const GQL_REQ = decodeProtocolRequest({
    origin: O,
    method: 'POST',
    path: '/graphql',
    headers: JSON_CT,
    body: JSON.stringify(gqlBody('42')),
  })
  const TRPC_REQ = decodeProtocolRequest({
    origin: O,
    method: 'GET',
    path: '/api/trpc/report.get?input=%7B%22id%22%3A42%7D',
  })
  const fold = (json: unknown, req = GQL_REQ, status = 200) =>
    isTypedEnvelopeForbidden(status, JSON.stringify(json), req)

  it('the sealed reading admits a clean GraphQL / tRPC 200 forbidden envelope', () => {
    assert.equal(GQL_REQ.transport, 'graphql')
    assert.equal(TRPC_REQ.transport, 'trpc')
    assert.equal(fold(GQL_FORBIDDEN), true)
    assert.equal(fold(TRPC_FORBIDDEN, TRPC_REQ), true)
  })

  it('FP: partial data, unauthenticated, prose-only, duplicate-key and unseen bodies never pass', () => {
    assert.equal(fold(GQL_PARTIAL), false)
    assert.equal(fold({ ...GQL_FORBIDDEN, data: { report: null } }), false)
    assert.equal(
      fold({ data: null, errors: [{ message: 'x', extensions: { code: 'UNAUTHENTICATED' } }] }),
      false,
    )
    assert.equal(fold({ data: null, errors: [{ message: 'Access denied' }] }), false)
    const dup =
      '{"data":null,"errors":[{"extensions":{"code":"FORBIDDEN"}}],"data":{"report":{"id":"42"}}}'
    assert.equal(isTypedEnvelopeForbidden(200, dup, GQL_REQ), false, 'duplicate key')
    assert.equal(isTypedEnvelopeForbidden(200, null, GQL_REQ), false, 'unseen body')
    assert.equal(isTypedEnvelopeForbidden(200, JSON.stringify(GQL_FORBIDDEN), null), false)
  })

  it('the unsealed host-shared predicate stays wire-only for a 2xx (no raw body read outside the seal)', () => {
    const ex = {
      status: 200,
      origin: O,
      method: 'POST',
      pathAndQuery: '/graphql',
      requestHeaders: JSON_CT,
      requestBody: JSON.stringify(gqlBody('42')),
      responseHeaders: JSON_CT,
      responseBody: JSON.stringify(GQL_FORBIDDEN),
    }
    assert.equal(isReadPremiseDenial(ex, { decodedRequest: GQL_REQ }), false)
  })

  it('TP: the same-handler read-framing premise confirms over a GraphQL 200 typed denial', () => {
    const r = evaluateIntraTenantRbac(gqlFramingInput(GQL_FORBIDDEN))
    assert.equal(r.confirmed, true, `${r.rejectedBy}: ${r.reason}`)
  })

  it('FP pin: a GraphQL 200 denial leg with partial surviving data never confirms', () => {
    const r = evaluateIntraTenantRbac(gqlFramingInput(GQL_PARTIAL))
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'sibling_witness_not_authz_denied')
  })

  it('FP pin: a collaborative read (member served, never denied) never confirms', () => {
    const r = evaluateIntraTenantRbac(gqlFramingInput({ data: { report: REPORT_42 } }))
    assert.equal(r.confirmed, false)
  })
})

// ---------------------------------------------------------------- behavioral role order
const MARK = 'kovo_rb_g10w2a1b2c3d4e5f60718293a4b5c6'
const LIST = '/api/orgs/org-a/environments/env_1/webhooks'
const ITEM = `${LIST}/wh_0`
const ALT = '/api/orgs/org-a/environments/env_1/drafts'
const ALT2 = '/api/orgs/org-a/environments/env_1/billing'
const who = (persona: string, role: string) => ({
  actorPersona: `org-a:${persona}`,
  actorTenant: 'org-a',
  actorRole: role,
  requestHeaders: { cookie: `sid=g10w2-${persona}` },
})
const rest = (o: Omit<Ex, 'origin'>): Ex => withWireText({ origin: O, ...o })
/** A byte-identical GET pair before the probe: `served` 2xx, `denied` 403 (one capability lattice cell). */
const latticePair = (
  id: string,
  seq: number,
  path: string,
  served: ReturnType<typeof who>,
  denied: ReturnType<typeof who>,
): Ex[] => [
  rest({
    ...served,
    ...{ exchangeId: `${id}-ok`, seq, method: 'GET', path, status: 200 },
    responseJson: { items: [{ id: `${id}_01`, title: 'quarterly plan' }] },
  }),
  rest({
    ...denied,
    ...{ exchangeId: `${id}-no`, seq: seq + 1, method: 'GET', path, status: 403 },
    responseJson: { error: 'forbidden' },
  }),
]

function roleKernel(actorRole: string, requiredRole: string, extra: readonly Ex[] = []) {
  const actor = who('actor', actorRole),
    sib = who('own', requiredRole),
    priv = who('priv', requiredRole)
  return evaluateIntraTenantRbac({
    probeExchange: rest({
      ...actor,
      ...{ exchangeId: 'probe', seq: 16, method: 'PATCH', path: ITEM, status: 200 },
      requestBody: { label: MARK },
      responseJson: { id: 'wh_0', label: MARK },
    }),
    premise: {
      kind: 'dynamic_sibling_denial',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PATCH ${ITEM}`,
      requiredRole,
      scope: 'collection_read_gate',
      ownerSibId: 'owner_list',
      memberSibId: 'member_list',
      memberAliveId: 'member_alive',
      sibEffectRank: 0,
      probeEffectRank: 1,
      sharedScopeIds: ['env_1'],
      actorSubject: 'u_actor3',
      actorCustody: ['actor@example.test'],
    },
    privilegedControlExchange: rest({
      ...priv,
      ...{ exchangeId: 'priv', seq: 14, method: 'PATCH', path: ITEM, status: 200 },
      requestBody: { label: 'owner-set' },
      responseJson: { id: 'wh_0', label: 'owner-set' },
    }),
    beforeReadExchange: rest({
      ...priv,
      ...{ exchangeId: 'before', seq: 15, method: 'GET', path: LIST, status: 200 },
      responseJson: {
        items: [
          { id: 'wh_0', label: 'owner-set' },
          { id: 'wh_9', label: 'peer' },
        ],
      },
    }),
    afterReadExchange: rest({
      ...priv,
      ...{ exchangeId: 'after', seq: 17, method: 'GET', path: LIST, status: 200 },
      responseJson: {
        items: [
          { id: 'wh_0', label: MARK },
          { id: 'wh_9', label: 'peer' },
        ],
      },
    }),
    anonExchanges: [
      rest({
        ...{ actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {} },
        ...{ exchangeId: 'anon', seq: 18, method: 'PATCH', path: ITEM, status: 401 },
        requestBody: { label: 'owner-set' },
        responseJson: { error: 'unauthorized' },
      }),
    ],
    transcript: [
      ...extra,
      rest({
        ...sib,
        ...{ exchangeId: 'owner_list', seq: 11, method: 'GET', path: LIST, status: 200 },
        responseJson: { items: [{ id: 'wh_0', label: 'seed' }] },
      }),
      rest({
        ...actor,
        ...{ exchangeId: 'member_list', seq: 12, method: 'GET', path: LIST, status: 403 },
        responseJson: { error: 'forbidden' },
      }),
      rest({
        ...actor,
        ...{ exchangeId: 'member_alive', seq: 13, method: 'GET', path: '/api/me', status: 200 },
        responseJson: { id: 'u_actor3', email: 'actor@example.test' },
      }),
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: 'label',
  })
}

describe('behavioral role order (latticeRoleOrder)', () => {
  it('control: member below owner confirms on a silent lattice', () => {
    const r = roleKernel('member', 'owner')
    assert.equal(r.confirmed, true, `${r.rejectedBy}: ${r.reason}`)
  })

  it('FP pin: a counter cell (member served where the owner was denied) refutes the ladder order', () => {
    const extra = latticePair('drafts', 1, ALT, who('actor', 'member'), who('priv', 'owner'))
    const r = roleKernel('member', 'owner', extra)
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'actor_role_not_below_required')
  })

  it('FP pin: incomparable capability sets (each served where the other was denied) never order', () => {
    const extra = [
      ...latticePair('drafts', 1, ALT, who('actor', 'member'), who('priv', 'owner')),
      ...latticePair('billing', 3, ALT2, who('priv', 'owner'), who('actor', 'member')),
    ]
    const r = roleKernel('member', 'owner', extra)
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'actor_role_not_below_required')
  })

  it('FP pin: opaque roles whose dominance witness meets a counter cell never order (no name rank)', () => {
    const extra = latticePair(
      'drafts',
      1,
      ALT,
      who('actor', 'tier_alpha'),
      who('own', 'tier_omega'),
    )
    const r = roleKernel('tier_alpha', 'tier_omega', extra)
    assert.equal(r.confirmed, false)
    assert.equal(r.rejectedBy, 'actor_role_not_below_required')
  })

  it('TP: opaque roles order on a pure wire dominance witness', () => {
    const extra = latticePair(
      'billing',
      1,
      ALT2,
      who('priv', 'tier_omega'),
      who('actor', 'tier_alpha'),
    )
    const r = roleKernel('tier_alpha', 'tier_omega', extra)
    assert.equal(r.confirmed, true, `${r.rejectedBy}: ${r.reason}`)
  })
})

// ---------------------------------------------------------------- capability outcome over the sealed typed reading
describe('classifyCapabilityOutcome: GraphQL 2xx typed denial rests on the canonical auth-denial codes', () => {
  const gqlFact = (responseBody: string): SealedCapabilityFact =>
    buildEvidenceFactGraph({
      exchanges: [
        {
          exchangeId: 'g1',
          seq: 1,
          origin: O,
          method: 'POST',
          pathAndQuery: '/graphql',
          actorPersona: 'org-a:member',
          tenant: 'org-a',
          status: 200,
          responseBody,
          requestBody: JSON.stringify({ query: 'query Settings { orgSettings { id plan } }' }),
          requestHeaders: { authorization: 'Bearer tok-m', ...JSON_CT },
          responseHeaders: JSON_CT,
        } satisfies RawFactExchangeInput,
      ],
    }).exchanges[0] as SealedCapabilityFact
  const err = (extensions: Record<string, unknown>) => ({ message: 'x', extensions })
  const outcome = (body: unknown) => classifyCapabilityOutcome(gqlFact(JSON.stringify(body)))

  it('every canonical auth-denial code is a typed denial (builder reads the one shared table)', () => {
    for (const code of Object.keys(AUTH_DENIAL_CODE_KINDS)) {
      assert.equal(errorObjMatchesTypedCode({ extensions: { code } }, 'denied'), true, code)
      assert.equal(outcome({ data: null, errors: [err({ code })] }), 'denied', code)
    }
    assert.equal(
      outcome({ data: { orgSettings: null }, errors: [err({ code: 'FORBIDDEN' })] }),
      'denied',
    )
  })

  it('denial-code parity: the shared table is the 0c57d03557 builder list plus exactly INVALID_SESSION', () => {
    // Verbatim `TYPED_DENIAL_CODES` from `git show 0c57d03557:src/server/kernel/fact-graph/builder.ts`.
    const preDedup = [
      ...['UNAUTHENTICATED', 'UNAUTHORIZED', 'UNAUTHORISED', 'FORBIDDEN', 'ACCESS_DENIED'],
      ...['PERMISSION_DENIED', 'NOT_AUTHORIZED', 'NOT_AUTHENTICATED', 'AUTH_REQUIRED'],
      ...[
        'AUTHENTICATION_REQUIRED',
        'LOGIN_REQUIRED',
        'INSUFFICIENT_PERMISSIONS',
        'SESSION_EXPIRED',
      ],
    ]
    const widenedBy = ['INVALID_SESSION']
    assert.deepEqual(Object.keys(AUTH_DENIAL_CODE_KINDS).sort(), [...preDedup, ...widenedBy].sort())
    for (const code of preDedup) assert.ok(Object.hasOwn(AUTH_DENIAL_CODE_KINDS, code), code)
    assert.equal(AUTH_DENIAL_CODE_KINDS.INVALID_SESSION, 'unauthenticated')
  })

  it('clean twin: the widened INVALID_SESSION code never reads `denied` beside surviving data or a non-denial', () => {
    const invalid = err({ code: 'INVALID_SESSION' })
    assert.notEqual(
      outcome({ data: { orgSettings: { id: 'o1', plan: 'gold' } }, errors: [invalid] }),
      'denied',
    )
    assert.equal(outcome({ data: null, errors: [invalid, { message: 'not allowed' }] }), 'neutral')
    assert.equal(outcome({ data: null, errors: [invalid, err({ code: 'NOT_FOUND' })] }), 'neutral')
    assert.equal(
      errorObjMatchesTypedCode({ extensions: { code: 'INVALID_SESSION' } }, 'not_found'),
      false,
    )
  })

  it('FP: a prose-only or non-denial error beside a typed denial never reads `denied`', () => {
    const forbidden = err({ code: 'FORBIDDEN' })
    assert.equal(
      outcome({ data: null, errors: [forbidden, { message: 'not allowed' }] }),
      'neutral',
    )
    assert.equal(
      outcome({ data: null, errors: [forbidden, err({ code: 'NOT_FOUND' })] }),
      'neutral',
    )
    assert.equal(outcome({ data: null, errors: [err({ code: 'NOT_FOUND' })] }), 'neutral')
    assert.notEqual(
      outcome({ data: { orgSettings: { id: 'o1', plan: 'gold' } }, errors: [forbidden] }),
      'denied',
    )
  })

  it('FP: a typed envelope whose sealed fact reading disagrees is `unstable`, never a clean denial', () => {
    const body = { data: null, errors: [err({ code: 'FORBIDDEN', classification: 'NOT_FOUND' })] }
    const f = gqlFact(JSON.stringify(body))
    assert.notEqual(f.semanticOutcome, 'denied')
    assert.equal(classifyCapabilityOutcome(f), 'unstable')
  })
})

it('corpus pin file names this suite', () => {
  const pin = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-gen10-w2-role-order-graphql-fp.json', import.meta.url),
      'utf8',
    ),
  ) as { readonly expected: { readonly confirmed: boolean } }
  assert.equal(pin.expected.confirmed, false)
})
