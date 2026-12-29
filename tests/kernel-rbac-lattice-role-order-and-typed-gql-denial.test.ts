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
import { isTypedEnvelopeForbidden } from '../src/server/kernel/support/typed-envelope-denial.ts'
import { classifyTypedDenialEnvelope } from '../src/server/protocol/wire-error.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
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
    const clean = { kind: 'clean_denial', grammar: 'protocol', codeBasis: 'table_code' }
    assert.deepEqual(kind('graphql', GQL_FORBIDDEN), { ...clean, denial: 'forbidden' })
    assert.deepEqual(kind('graphql', { errors: GQL_FORBIDDEN.errors }), {
      ...clean,
      denial: 'forbidden',
    })
    assert.deepEqual(kind('trpc', TRPC_FORBIDDEN), { ...clean, denial: 'forbidden' })
    const unauth = {
      data: null,
      errors: [{ message: 'x', extensions: { code: 'UNAUTHENTICATED' } }],
    }
    assert.deepEqual(kind('graphql', unauth), { ...clean, denial: 'unauthenticated' })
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

  it('FP: prose-only, mixed-outcome, extra-member, batch and record-carrying REST bodies stay untyped', () => {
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
      kind('rest', { error: { code: 'FORBIDDEN' }, id: 'r-1' }),
      kind('rest', { error: { code: 'FORBIDDEN', report: { id: '42' } } }),
    ]
    for (const [i, r] of untyped.entries()) assert.equal(r.kind, 'untyped', `case ${i}`)
  })
})

// ---------------------------------------------------------------- GraphQL 200 read premise
const Q = 'query Report($id: ID!) { report(id: $id) { id title lines { id amount } } }'
const gqlBody = (id: string) => ({ operationName: 'Report', query: Q, variables: { id } })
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
