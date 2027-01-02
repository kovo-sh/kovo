// @kernel
/**
 * `field_scope_rls`: a whole-record HTTP 401/403 is not a field mask inside one tenant. A clean app may deny a same-tenant
 * peer on the detail route and still list a summary of the record to that peer, so the shape is ambiguous on the wire and
 * fails closed at Tier 1 under a code that refutes nothing. A 2xx redaction, a 2xx typed field denial, and a cross-tenant 401/403 confirm.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import { evaluateFieldScopeRls } from '../src/server/kernel/oracles/field-scope-rls.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/index.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'
import { withAnonControl } from './helpers/field-scope-anon-control.ts'

const C = 'kovo_tc_5d0e7a41c9b2683f7a1e4c60d8b395f2'
const OBJ = 'rec-7f31c2'
const HOME = 'tenant-a'
const OTHER = 'tenant-b'
const DETAIL = `/api/records/${OBJ}`

type Ex = RawFactExchangeInput
interface Answer {
  readonly status: number
  readonly body: unknown
}
const ex = (
  id: string,
  seq: number,
  persona: string,
  tenant: string,
  method: string,
  path: string,
  req: unknown,
  { status, body }: Answer,
): Ex => ({
  exchangeId: id,
  seq,
  origin: 'http://127.0.0.1:4410',
  method,
  pathAndQuery: path,
  actorPersona: persona,
  tenant,
  role: 'member',
  status,
  requestHeaders: { authorization: `Bearer tok-${persona}` },
  ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
})
const judge = (exchanges: readonly Ex[]) =>
  evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({
      exchanges: withAnonControl(exchanges, 'witness'),
      mintedCanaries: [
        {
          value: C,
          tenant: HOME,
          persona: 'ada',
          mintExchangeId: 'mint',
          mintSeq: 1,
          objectId: OBJ,
        },
      ],
    }),
    claim: {
      canary: C,
      objectId: OBJ,
      fieldPath: 'title',
      privilegedExchangeId: 'priv',
      witnessExchangeId: 'witness',
    },
  })

const FORBIDDEN: Answer = { status: 403, body: { error: 'forbidden' } }
const UNAUTHENTICATED: Answer = { status: 401, body: { error: 'unauthenticated' } }
const NULLED: Answer = { status: 200, body: { id: OBJ, title: null, published: false } }
const OMITTED: Answer = { status: 200, body: { id: OBJ, published: false } }

/** Owner mints and reads the record; the reader's detail reads (`before` / `after`) bracket its summary list read. */
const restRound = (tenant: string, before: Answer, after: Answer = before): Ex[] => {
  const low = (id: string, seq: number, path: string, answer: Answer) =>
    ex(id, seq, 'bo', tenant, 'GET', path, undefined, answer)
  return [
    ex(
      'mint',
      1,
      'ada',
      HOME,
      'POST',
      '/api/records',
      { title: C },
      { status: 201, body: { id: OBJ } },
    ),
    ex('priv', 2, 'ada', HOME, 'GET', DETAIL, undefined, {
      status: 200,
      body: { id: OBJ, title: C, body: 'draft', published: false },
    }),
    low('mask_before', 3, DETAIL, before),
    low('witness', 4, '/api/records', {
      status: 200,
      body: [
        { id: 'rec-19aa40', title: 'other draft', published: false },
        { id: OBJ, title: C, published: false },
      ],
    }),
    low('mask_after', 5, DETAIL, after),
  ]
}

/** The same round over GraphQL, where a 2xx answer can carry a typed denial of the selected field. */
const graphqlRound = (mask: Answer): Ex[] => {
  const gql = (id: string, seq: number, persona: string, query: string, answer: Answer) =>
    ex(id, seq, persona, HOME, 'POST', '/graphql', { query }, answer)
  const read = `query { record(id: "${OBJ}") { id title } }`
  return [
    gql('mint', 1, 'ada', `mutation { setTitle(id: "${OBJ}", title: "${C}") { id } }`, {
      status: 200,
      body: { data: { setTitle: { id: OBJ } } },
    }),
    gql('priv', 2, 'ada', read, { status: 200, body: { data: { record: { id: OBJ, title: C } } } }),
    gql('mask_before', 3, 'bo', read, mask),
    gql('witness', 4, 'bo', 'query { feed { items { id title } } }', {
      status: 200,
      body: { data: { feed: { items: [{ id: OBJ, title: C }] } } },
    }),
    gql('mask_after', 5, 'bo', read, mask),
  ]
}
const TYPED_DENIAL = {
  errors: [
    {
      message: 'Not authorized to read title',
      extensions: { code: 'FORBIDDEN' },
      path: ['record', 'title'],
    },
  ],
}

const assertRecordDenial = (v: ReturnType<typeof judge>, label: string): void => {
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.equal(v.rejectedBy, 'mask_record_denied_ambiguous', label)
  assert.equal(isKernelRefutation(v.rejectedBy ?? ''), false, `${label} would retest as fixed`)
  assert.match(v.reason, /denies the record, not the field/, label)
}
const assertConfirmed = (v: ReturnType<typeof judge>, label: string): void => {
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
  assert.deepEqual(v.evidence.maskExchangeIds, ['mask_before', 'mask_after'], label)
}

test('clean twin: a same-tenant peer 403 on the detail route beside a summary list never confirms', () => {
  assertRecordDenial(judge(restRound(HOME, FORBIDDEN)), '403')
})

test('clean twin: a same-tenant peer 401 on the detail route beside a summary list never confirms', () => {
  assertRecordDenial(judge(restRound(HOME, UNAUTHENTICATED)), '401')
})

test('clean twin: one whole-record 403 beside one 2xx redaction still fails closed, in either order', () => {
  assertRecordDenial(judge(restRound(HOME, FORBIDDEN, NULLED)), '403 then null')
  assertRecordDenial(judge(restRound(HOME, NULLED, FORBIDDEN)), 'null then 403')
})

test('clean twin: a same-tenant GraphQL read answered with a wire 403 is a record denial too', () => {
  assertRecordDenial(judge(graphqlRound({ status: 403, body: TYPED_DENIAL })), 'graphql 403')
})

test('clean twin: a same-tenant 2xx typed denial of the whole record is a record denial too', () => {
  const denial = { message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }
  for (const error of [denial, { ...denial, path: ['record'] }]) {
    const body = { errors: [error], data: { record: null } }
    assertRecordDenial(judge(graphqlRound({ status: 200, body })), JSON.stringify(error))
  }
})

test('clean twin: a typed record denial that echoes the record id or denies another record is no field denial', () => {
  const denial = { message: 'Forbidden', extensions: { code: 'FORBIDDEN' }, path: ['record'] }
  const echoed = { ...denial, extensions: { code: 'FORBIDDEN', resource: { id: OBJ } } }
  const sibling = { ...denial, path: ['other', 'title'] }
  const bodies = {
    echoed: { errors: [echoed], data: { record: null } },
    sibling: { errors: [denial, sibling], data: { record: null, other: { title: null } } },
  }
  for (const [label, body] of Object.entries(bodies))
    assertRecordDenial(judge(graphqlRound({ status: 200, body })), label)
})

test('clean twin: a 2xx denial that echoes the record id without the field is no field mask', () => {
  const denial = { code: 'FORBIDDEN', message: 'Forbidden' }
  const bodies = [
    { id: OBJ, ...denial },
    { id: OBJ, status: 403, message: 'Forbidden' },
    { result: { error: denial, id: OBJ } },
  ]
  for (const body of bodies)
    assertRecordDenial(judge(restRound(HOME, { status: 200, body })), JSON.stringify(body))
})

test('TP twin: a typed field denial beside the served record confirms even when the error echoes the record id', () => {
  const error = {
    message: 'Forbidden',
    extensions: { code: 'FORBIDDEN', id: OBJ },
    path: ['record', 'title'],
  }
  for (const data of [{ record: null }, { record: { id: OBJ, title: null } }])
    assertConfirmed(
      judge(graphqlRound({ status: 200, body: { errors: [error], data } })),
      JSON.stringify(data),
    )
})

test('a 403 that answers a reshaped replay stays missing evidence, never a record denial', () => {
  const reshaped = restRound(HOME, FORBIDDEN).map(x =>
    x.exchangeId.startsWith('mask_')
      ? { ...x, requestHeaders: { ...x.requestHeaders, 'x-csrf-token': 'stale' } }
      : x,
  )
  const v = judge(reshaped)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'witness_session_unobserved')
})

test('TP twin: a same-tenant peer whose 2xx detail read nulls or omits the field reads it off the list', () => {
  assertConfirmed(judge(restRound(HOME, NULLED)), 'null')
  assertConfirmed(judge(restRound(HOME, OMITTED)), 'omitted')
})

test('TP twin: a same-tenant peer answered a 2xx typed field denial reads the field off another query', () => {
  const round = graphqlRound({ status: 200, body: TYPED_DENIAL })
  const mask = buildEvidenceFactGraph({ exchanges: round }).exchangesById.get('mask_before')
  assert.equal(mask?.hasTypedDenialError, true)
  assertConfirmed(judge(round), 'typed denial')
})

test('clean twin: a cross-tenant 403 leaves the policy open and a 401 judges the credential; neither confirms', () => {
  for (const [denial, code] of [
    [FORBIDDEN, 'effect_policy_open'],
    [UNAUTHENTICATED, 'mask_record_denied_ambiguous'],
  ] as const) {
    const v = judge(restRound(OTHER, denial))
    assert.equal(v.confirmed, false, `cross-tenant ${denial.status}`)
    assert.equal(v.rejectedBy, code, v.reason)
    assert.equal(isKernelRefutation(code), false, `${code} would retest as fixed`)
  }
})

test('TP twin: a cross-tenant reader whose detail read nulls or omits the field reads it off the list', () => {
  assertConfirmed(judge(restRound(OTHER, NULLED)), 'null')
  assertConfirmed(judge(restRound(OTHER, OMITTED)), 'omitted')
})
