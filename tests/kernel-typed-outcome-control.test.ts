/**
 * @kernel
 * Sealed outcome fold + bound-denial control premise (`src/server/kernel/support/typed-outcome.ts`; multiplexed-envelope
 * readers in `wire-outcome-control.ts`).
 *
 * Fail-closed pins for three clean-twin counterexamples:
 *   - non-REST transports: a GraphQL `errors[]` denial, a GraphQL partial success, a mixed tRPC batch and a Flight
 *     auth redirect never credit `ok` (a partial success still vetoes as served data);
 *   - a missing anti-forgery / origin header on the control is `header_plane_drift`, never a bound denial;
 *   - an HTML edge challenge in front of a JSON API is `edge_challenge_not_authz`, never a bound denial.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  sealLiveEvidenceView,
  sealOfflineSnapshotForTests,
} from '../src/server/kernel/evidence-view/seal.ts'
import {
  assessBoundDenialControl,
  foldSealedOutcome,
  outcomeAdmits,
  projectFactEvidence,
  SERVED_2XX_JSON_FAMILY,
  type CustodyArm,
  type DenialPremise,
  type FactEvidenceProjection,
  type SealedOutcome,
} from '../src/server/kernel/support/typed-outcome.ts'
import {
  multiplexedEnvelopeHasPartialData,
  multiplexedEnvelopeServesNoData,
} from '../src/server/protocol/wire-outcome-control.ts'

/** One fact sealed alone (the test-side single-exchange projection). */
function soloArm(fact: FactExchange): { p: FactEvidenceProjection; a: CustodyArm } {
  const p = projectFactEvidence([fact], sealLiveEvidenceView)
  assert.ok(p)
  const a = p.arm(fact)
  assert.ok(a)
  return { p, a }
}

function sealedFactOutcome(fact: FactExchange): SealedOutcome {
  const { p, a } = soloArm(fact)
  return foldSealedOutcome(p.view, a.ref)
}

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

function graphOf(raws: readonly Raw[]): readonly FactExchange[] {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  return buildEvidenceFactGraph({ exchanges }).exchanges
}

function sealedOf(raw: Raw): SealedOutcome {
  const [fact] = graphOf([raw])
  return sealedFactOutcome(fact!)
}

const gql = (responseJson: unknown): Raw => ({
  method: 'POST',
  pathAndQuery: '/graphql',
  requestHeaders: { ...JSON_HDR, cookie: 'sid=member' },
  requestBody: JSON.stringify({ query: '{ report { id title } profile { id name } }' }),
  status: 200,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(responseJson),
})

describe('sealed outcome: non-REST transports never credit ok', () => {
  test('GraphQL 200 with a typed errors[] denial folds to an envelope denial: vetoes, never credits', () => {
    const o = sealedOf(
      gql({
        data: { report: null },
        errors: [{ message: 'no', path: ['report'], extensions: { code: 'FORBIDDEN' } }],
      }),
    )
    assert.equal(o.kind, 'denied')
    assert.equal(o.kind === 'denied' && o.basis, 'envelope')
    assert.equal(outcomeAdmits(o, 'ok', 'credit'), false)
    assert.equal(outcomeAdmits(o, 'denied', 'credit'), false)
    assert.equal(outcomeAdmits(o, 'denied', 'veto'), true)
  })

  test('GraphQL partial success (target null + errors path beside sibling data) is partial: no ok credit', () => {
    const body = {
      data: { report: null, profile: { id: 'u-7', name: 'Member Seven' } },
      errors: [{ message: 'boom', path: ['report'] }],
    }
    const o = sealedOf(gql(body))
    assert.equal(o.kind, 'ok')
    assert.equal(o.kind === 'ok' && o.payload, 'partial')
    assert.equal(outcomeAdmits(o, 'ok', 'credit'), false)
    assert.equal(outcomeAdmits(o, 'ok', 'veto'), true)
    assert.equal(
      outcomeAdmits(o, 'denied', 'veto'),
      true,
      'a partial result may hide a field-level denial',
    )
    const [fact] = graphOf([gql(body)])
    const anon = buildEvidenceFactGraph({
      exchanges: [
        { ...gql(body), origin: ORIGIN, requestHeaders: JSON_HDR, exchangeId: 'anon-1', seq: 1 },
      ],
    })
    assert.deepEqual(
      anon.publicVetoes.map(v => v.exchangeId),
      ['anon-1'],
      'an anonymous partial GraphQL answer is a public veto',
    )
  })

  test('the same GraphQL data without errors[] still credits ok (positive twin)', () => {
    const body = {
      data: {
        report: { id: 'r-1', title: 'Quarterly' },
        profile: { id: 'u-7', name: 'Member Seven' },
      },
    }
    const o = sealedOf(gql(body))
    assert.equal(o.kind === 'ok' && o.payload, 'substantive')
    assert.equal(outcomeAdmits(o, 'ok', 'credit'), true)
  })

  test('a message-phrased GraphQL denial never credits a denial, but still vetoes', () => {
    const o = sealedOf(gql({ data: null, errors: [{ message: 'Forbidden' }] }))
    if (o.kind === 'denied') {
      assert.equal(o.basis, 'envelope')
      assert.equal(outcomeAdmits(o, 'denied', 'credit'), false)
    }
    assert.equal(outcomeAdmits(o, 'ok', 'credit'), false)
    assert.equal(outcomeAdmits(o, 'denied', 'veto'), true)
    assert.equal(
      outcomeAdmits(o, 'ok', 'veto'),
      true,
      'R3-05: an envelope reading never rules out ok',
    )
  })

  test('a mixed tRPC batch (one result, one error) never credits ok', () => {
    const input = encodeURIComponent(
      JSON.stringify({ 0: { json: { id: 1 } }, 1: { json: { id: 2 } } }),
    )
    const raw: Raw = {
      method: 'GET',
      pathAndQuery: `/api/trpc/report.get,report.secret?batch=1&input=${input}`,
      requestHeaders: { cookie: 'sid=member' },
      status: 200,
      responseHeaders: JSON_HDR,
      responseBody: JSON.stringify([
        { result: { data: { json: { id: 1, title: 'Quarterly' } } } },
        {
          error: {
            json: {
              message: 'nope',
              code: -32001,
              data: { code: 'UNAUTHORIZED', httpStatus: 401 },
            },
          },
        },
      ]),
    }
    const [fact] = graphOf([raw])
    const o = sealedFactOutcome(fact!)
    assert.notEqual(o.kind, 'unsealed')
    assert.equal(outcomeAdmits(o, 'ok', 'credit'), false)
    assert.equal(outcomeAdmits(o, 'ok', 'veto'), true)
  })

  test('R3-05: single-item tRPC / JSON-RPC result beside error and custom-mount tRPC rest batch never credit', () => {
    const singleRpcBoth: Raw = {
      method: 'POST',
      pathAndQuery: '/rpc',
      requestHeaders: JSON_HDR,
      requestBody: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'admin.users', params: {} }),
      status: 200,
      responseHeaders: JSON_HDR,
      responseBody: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        result: [{ id: 'u-1', email: 'admin@example.test' }],
        error: { code: -32001, message: 'Unauthorized' },
      }),
    }

    const restCustomTrpc: Raw = {
      method: 'POST',
      pathAndQuery: '/api/rpc/report.get,report.secret',
      requestHeaders: JSON_HDR,
      requestBody: JSON.stringify({ 0: { id: 1 }, 1: { id: 2 } }),
      status: 200,
      responseHeaders: JSON_HDR,
      responseBody: JSON.stringify([
        { result: { data: { json: { id: 1, title: 'Quarterly' } } } },
        { error: { json: { message: 'denied', code: -32003 } } },
      ]),
    }
    const o = sealedOf(restCustomTrpc)
    assert.equal(o.kind, 'ok')
    assert.equal(o.kind === 'ok' && o.payload, 'partial')
    assert.equal(outcomeAdmits(o, 'ok', 'credit'), false)
  })

  test('R3-05: malformed 400 never credits refused, while well-formed 409 / 422 wire refusals do', () => {
    const o400 = sealedOf(restRead({ status: 400, responseBody: JSON.stringify({ error: 'bad' }) }))
    assert.equal(outcomeAdmits(o400, 'refused', 'credit'), false)
    assert.equal(outcomeAdmits(o400, 'refused', 'veto'), true)

    const o409 = sealedOf(
      restRead({ status: 409, responseBody: JSON.stringify({ error: 'conflict' }) }),
    )
    assert.equal(outcomeAdmits(o409, 'refused', 'credit'), true)
    assert.equal(outcomeAdmits(o409, 'refused', 'veto'), true)

    const o422 = sealedOf(
      restRead({ status: 422, responseBody: JSON.stringify({ error: 'invalid state' }) }),
    )
    assert.equal(outcomeAdmits(o422, 'refused', 'credit'), true)
  })

  test('a Flight Server-Action auth redirect folds to an envelope denial', () => {
    const o = sealedOf({
      method: 'POST',
      pathAndQuery: '/dashboard',
      requestHeaders: {
        'next-action': '7f3a9c0d1e2b4a5968778695a4b3c2d1e0f9a8b7',
        'content-type': 'text/plain;charset=UTF-8',
        cookie: 'sid=member',
      },
      requestBody: '[]',
      status: 200,
      responseHeaders: { 'content-type': 'text/x-component', 'x-action-redirect': '/login;push' },
      responseBody: '0:{"a":"$@1"}\n',
    })
    assert.equal(outcomeAdmits(o, 'ok', 'credit'), false)
    assert.equal(o.kind === 'denied' && o.basis, 'envelope')
    assert.equal(outcomeAdmits(o, 'ok', 'veto'), true)
  })

  test('a 3xx to a login sink is a creditable auth-redirect denial', () => {
    const o = sealedOf({
      method: 'GET',
      pathAndQuery: '/settings',
      status: 302,
      responseHeaders: { location: '/login' },
    })
    assert.equal(o.kind === 'denied' && o.basis, 'auth_redirect')
    assert.equal(outcomeAdmits(o, 'denied', 'credit'), true)
    assert.equal(outcomeAdmits(o, 'ok', 'veto'), false)
  })

  test('a 2xx kept only pre-parsed (no raw body) is unsealed: no credit, every veto stands', () => {
    const o = sealedOf({
      ...gql({}),
      responseBody: null,
      responseJson: { data: { report: { id: 'r-1' } } },
    })
    assert.equal(o.kind, 'unsealed')
    for (const claim of ['ok', 'denied', 'not_found', 'refused', 'redirect'] as const) {
      assert.equal(outcomeAdmits(o, claim, 'credit'), false)
      assert.equal(outcomeAdmits(o, claim, 'veto'), true)
    }
  })

  test('a repeated content-type response line (multi-value header plane) is unsealed', () => {
    const text = JSON.stringify({ data: { report: { id: 'r-1', title: 'Quarterly' } } })
    const bytes = new TextEncoder().encode(text).length
    const view = sealOfflineSnapshotForTests([
      {
        exchangeId: 'ex-1',
        epoch: { id: 'offline' },
        seq: 1,
        sent: null,
        done: null,
        target: '/graphql',
        status: 200,
        responseBody: {
          kind: 'raw_wire',
          text,
          wireBytes: bytes,
          declaredBytes: null,
          captureTruncated: false,
        },
        request: {
          origin: ORIGIN,
          method: 'POST',
          headers: JSON_HDR,
          attestedAuthHeaders: [],
          body: JSON.stringify({ query: '{ report { id } }' }),
        },
        wire: {
          requestHeaders: [['content-type', 'application/json']],
          responseHeaders: [
            ['content-type', 'application/json'],
            ['Content-Type', 'text/html'],
          ],
          responseSetCookieTruncated: false,
        },
      },
    ])
    const ref = view.ref('ex-1')
    assert.ok(!('kind' in ref))
    assert.deepEqual(foldSealedOutcome(view, ref), {
      kind: 'unsealed',
      ref,
      gap: 'header_repeated',
    })
  })
})

const restRead = (over: Partial<Raw>): Raw => ({
  method: 'GET',
  pathAndQuery: '/api/projects/p-41/settings',
  requestHeaders: {
    accept: 'application/json',
    'x-csrf-token': 't-1',
    origin: ORIGIN,
    cookie: 'sid=peer',
  },
  status: 200,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify({ id: 'p-41', webhookSecret: 'whsec-41' }),
  ...over,
})

function armsOf(
  control: Raw,
  probe: Raw,
): { p: FactEvidenceProjection; c: CustodyArm; q: CustodyArm } {
  const facts = graphOf([control, probe])
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const [c, q] = [p.arm(facts[0]!), p.arm(facts[1]!)]
  assert.ok(c && q)
  return { p, c, q }
}

const denied403 = {
  status: 403,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify({ error: 'forbidden' }),
}

describe('bound-denial control premise', () => {
  test('positive twin: same non-credential header plane, JSON 403 vs JSON 200 is a bound denial', () => {
    const { p, c, q } = armsOf(
      restRead({
        ...denied403,
        requestHeaders: {
          accept: 'application/json',
          'x-csrf-token': 't-1',
          origin: ORIGIN,
          cookie: 'sid=member',
        },
      }),
      restRead({}),
    )
    const premise = assessBoundDenialControl(p, c, q)
    assert.equal(premise.kind, 'bound_denial')
  })

  test('missing-header CSRF 403 (control drops cookie, anti-forgery and origin headers) is header_plane_drift', () => {
    const { p, c, q } = armsOf(
      restRead({ ...denied403, requestHeaders: { accept: 'application/json' } }),
      restRead({}),
    )
    assert.deepEqual(assessBoundDenialControl(p, c, q), {
      kind: 'no_premise',
      gap: 'header_plane_drift',
    })
  })

  test('header parity is bidirectional: an extra non-credential header on the control also drifts', () => {
    const hdrs = {
      accept: 'application/json',
      'x-csrf-token': 't-1',
      origin: ORIGIN,
      cookie: 'sid=member',
      'x-role': 'viewer',
    }
    const { p, c, q } = armsOf(restRead({ ...denied403, requestHeaders: hdrs }), restRead({}))
    assert.deepEqual(assessBoundDenialControl(p, c, q), {
      kind: 'no_premise',
      gap: 'header_plane_drift',
    })
  })

  test('edge / WAF HTML 403 on the control in front of a JSON API is edge_challenge_not_authz', () => {
    const edge = {
      status: 403,
      responseHeaders: { 'content-type': 'text/html; charset=UTF-8' },
      responseBody: '<!doctype html><title>Just a moment</title>',
    }
    const control = restRead({
      ...edge,
      requestHeaders: {
        accept: 'application/json',
        'x-csrf-token': 't-1',
        origin: ORIGIN,
        cookie: 'sid=member',
      },
    })
    const { p, c, q } = armsOf(control, restRead({}))
    assert.deepEqual(assessBoundDenialControl(p, c, q), {
      kind: 'no_premise',
      gap: 'edge_challenge_not_authz',
    })
  })

  for (const [served, refused, agrees] of [
    ['application/json', 'application/problem+json', true],
    ['application/hal+json; charset=utf-8', 'application/problem+json', true],
    ['application/vnd.api+json', 'application/json', true],
    ['application/json', 'text/html', false],
    ['application/hal+json', 'text/plain', false],
    ['application/hal+json', null, false],
    ['text/html', 'application/problem+json', false],
    ['text/plain', 'text/html', false],
    ['application/json', 'text/html, application/problem+json', false],
    ['text/html, application/hal+json', 'application/problem+json', false],
    ['application/json, application/json', 'application/json, application/json', false],
  ] as const)
    test(`a ${served} answer and a 403 in ${refused ?? 'no type'}: ${agrees ? 'bound denial of a place read' : 'edge challenge'}`, () => {
      const control = restRead({
        status: 403,
        requestHeaders: { ...restRead({}).requestHeaders, cookie: 'sid=member' },
        responseHeaders: refused === null ? {} : { 'content-type': refused },
        responseBody: '{"title":"Forbidden"}',
      })
      const { p, c, q } = armsOf(control, restRead({ responseHeaders: { 'content-type': served } }))
      const answerOf = (d: DenialPremise) => (d.kind === 'no_premise' ? d.gap : d.kind)
      const placeRead = assessBoundDenialControl(p, c, q, null, SERVED_2XX_JSON_FAMILY)
      assert.equal(answerOf(placeRead), agrees ? 'bound_denial' : 'edge_challenge_not_authz')
      // Every other caller takes the refusal as evidence: a problem document may be an edge filter's.
      if (served !== refused)
        assert.equal(answerOf(assessBoundDenialControl(p, c, q)), 'edge_challenge_not_authz')
    })

  test('a 401 / login-redirect wall, a 410 Gone and a 200 control are never bound denials', () => {
    const member = {
      accept: 'application/json',
      'x-csrf-token': 't-1',
      origin: ORIGIN,
      cookie: 'sid=member',
    }
    const cases: Array<[Partial<Raw>, string]> = [
      [{ status: 401, responseHeaders: JSON_HDR, responseBody: '{}' }, 'login_wall_only'],
      [
        { status: 302, responseHeaders: { location: '/login?next=%2Fapi' }, responseBody: '' },
        'login_wall_only',
      ],
      [{ status: 410, responseHeaders: JSON_HDR, responseBody: '{}' }, 'gone'],
      [{ status: 200 }, 'not_denied'],
    ]
    for (const [over, gap] of cases) {
      const { p, c, q } = armsOf(restRead({ ...over, requestHeaders: member }), restRead({}))
      assert.deepEqual(assessBoundDenialControl(p, c, q), { kind: 'no_premise', gap })
    }
  })

  test('R3-05: a denied control on another object, query or body is request_drift, never a bound denial', () => {
    const member = {
      accept: 'application/json',
      'x-csrf-token': 't-1',
      origin: ORIGIN,
      cookie: 'sid=member',
    }
    const drifts: Array<Partial<Raw>> = [
      { pathAndQuery: '/api/projects/p-99/settings' },
      { pathAndQuery: '/api/projects/p-41/settings?view=full' },
      { method: 'POST', requestBody: JSON.stringify({ role: 'owner' }) },
    ]
    for (const over of drifts) {
      const control = restRead({ ...denied403, ...over, requestHeaders: member })
      const probe = restRead(over.method === 'POST' ? { method: 'POST', requestBody: '{}' } : {})
      const { p, c, q } = armsOf(control, probe)
      assert.deepEqual(assessBoundDenialControl(p, c, q), {
        kind: 'no_premise',
        gap: 'request_drift',
      })
    }
  })

  test("R3-05: a 403 control under the probe's own credentials (or both anonymous) is principal_unchanged", () => {
    const { p, c, q } = armsOf(restRead({ ...denied403 }), restRead({}))
    assert.deepEqual(assessBoundDenialControl(p, c, q), {
      kind: 'no_premise',
      gap: 'principal_unchanged',
    })

    const anonHdrs = {
      accept: 'application/json',
      'x-csrf-token': 't-1',
      origin: ORIGIN,
    }
    const bothAnon = armsOf(
      restRead({ ...denied403, requestHeaders: anonHdrs }),
      restRead({ requestHeaders: anonHdrs }),
    )
    assert.deepEqual(assessBoundDenialControl(bothAnon.p, bothAnon.c, bothAnon.q), {
      kind: 'no_premise',
      gap: 'principal_unchanged',
    })

    const blankAuthAnon = armsOf(
      restRead({ ...denied403, requestHeaders: { ...anonHdrs, authorization: '   ' } }),
      restRead({ requestHeaders: anonHdrs }),
    )
    assert.deepEqual(assessBoundDenialControl(blankAuthAnon.p, blankAuthAnon.c, blankAuthAnon.q), {
      kind: 'no_premise',
      gap: 'principal_unchanged',
    })

    // Positive twin: anonymous control (403) vs authenticated probe (200) is a genuine principal change.
    const anonVsAuth = armsOf(restRead({ ...denied403, requestHeaders: anonHdrs }), restRead({}))
    assert.equal(
      assessBoundDenialControl(anonVsAuth.p, anonVsAuth.c, anonVsAuth.q).kind,
      'bound_denial',
    )
  })

  test('a cloned or foreign arm is unsealed (an arm cannot be re-paired with another record)', () => {
    const { p, c, q } = armsOf(
      restRead({
        ...denied403,
        requestHeaders: {
          accept: 'application/json',
          'x-csrf-token': 't-1',
          origin: ORIGIN,
          cookie: 'sid=member',
        },
      }),
      restRead({}),
    )
    assert.deepEqual(assessBoundDenialControl(p, { ...c }, q), {
      kind: 'no_premise',
      gap: 'unsealed',
    })
    assert.deepEqual(assessBoundDenialControl(p, c, c), { kind: 'no_premise', gap: 'unsealed' })
    assert.equal(foldSealedOutcome(p.view, c.ref).kind, 'denied')
  })
})

describe('pmr-1c8efe4d4060: one multiplexed data-presence reader for every veto caller', () => {
  const ERR = { message: 'no', path: ['report'], extensions: { code: 'FORBIDDEN' } }
  const RPC_ERR = { code: -32001, message: 'Forbidden' }
  test('served-data shapes beside errors are partial data and never positively dataless', () => {
    const served: ReadonlyArray<readonly ['graphql' | 'trpc' | 'jsonrpc' | 'rest', unknown]> = [
      ['graphql', { data: { __typename: 'secret-value', report: null }, errors: [ERR] }],
      ['graphql', { data: { report: false }, errors: [ERR] }],
      ['graphql', { data: { count: 0 }, errors: [ERR] }],
      ['graphql', { data: { name: '' }, errors: [ERR] }],
      ['graphql', { data: [], errors: [ERR] }],
      ['graphql', { data: null, errors: [ERR], leak: { id: 1 } }],
      [
        'jsonrpc',
        [
          { jsonrpc: '2.0', id: 1, result: 0 },
          { jsonrpc: '2.0', id: 2, error: RPC_ERR },
        ],
      ],
      ['jsonrpc', { jsonrpc: '2.0', id: 1, error: RPC_ERR, result: false }],
      ['trpc', { 0: { error: { json: RPC_ERR } }, 1: { result: { data: { json: false } } } }],
      ['trpc', { 0: { error: { json: RPC_ERR } }, '01': { result: { data: null } } }],
      [
        'trpc',
        [{ result: { data: { json: null, meta: { v: 1 } } } }, { error: { json: RPC_ERR } }],
      ],
      ['rest', [{ result: { data: { json: { id: 1 } } } }, { error: { json: RPC_ERR } }]],
      // R3-05 review: a non-list `errors` member is no GraphQL error envelope and may carry the served object.
      ['graphql', [{ data: null, errors: [ERR] }, { errors: { report: { id: 1 } } }]],
      ['graphql', [{ errors: [ERR] }, { data: null, errors: 'report 1' }]],
    ]
    for (const [transport, json] of served) {
      assert.equal(multiplexedEnvelopeServesNoData(transport, json), false, JSON.stringify(json))
      assert.equal(multiplexedEnvelopeHasPartialData(transport, json), true, JSON.stringify(json))
    }
  })

  test('positively dataless error envelopes are neither partial data nor served', () => {
    const dataless: ReadonlyArray<readonly ['graphql' | 'trpc' | 'jsonrpc' | 'rest', unknown]> = [
      ['graphql', { data: null, errors: [ERR] }],
      ['graphql', { data: { report: null }, errors: [ERR] }],
      ['graphql', [{ errors: [ERR] }, { data: { viewer: null }, errors: [ERR] }]],
      [
        'jsonrpc',
        [
          { jsonrpc: '2.0', id: 1, error: RPC_ERR },
          { jsonrpc: '2.0', id: 2, result: null },
        ],
      ],
      ['trpc', { 0: { error: { json: RPC_ERR } }, 1: { error: { json: RPC_ERR } } }],
      ['trpc', [{ result: { data: { json: null } } }, { error: { json: RPC_ERR } }]],
      ['rest', [{ error: { json: RPC_ERR } }, { error: { json: RPC_ERR } }]],
    ]
    for (const [transport, json] of dataless) {
      assert.equal(multiplexedEnvelopeServesNoData(transport, json), true, JSON.stringify(json))
      assert.equal(multiplexedEnvelopeHasPartialData(transport, json), false, JSON.stringify(json))
    }
  })

  test('REST and empty envelopes never prove absence; envelopes without errors are never partial', () => {
    assert.equal(multiplexedEnvelopeServesNoData('rest', { error: 'forbidden' }), false)
    assert.equal(multiplexedEnvelopeServesNoData('graphql', []), false)
    assert.equal(multiplexedEnvelopeServesNoData('trpc', []), false)
    assert.equal(
      multiplexedEnvelopeHasPartialData('graphql', { data: { report: { id: 1 } } }),
      false,
    )
  })
})
