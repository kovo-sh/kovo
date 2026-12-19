/**
 * C10V11-P1 (@kernel, hermetic, <5s): read premises admit a structured REST 400 / 422 authz denial on the denial leg.
 * The kernel (`same_handler_read_framing`, `parent_entity_read_gate`) and the host resolvers share ONE predicate,
 * `isReadPremiseDenial`: a wire 403, or a 400 / 422 the typed fold re-labels `forbidden` (structured denial code).
 *  - TP: the C62-H2 shape with the member denial (and re-denial) carried as a coded 400 / 422 resolves on the host AND
 *    confirms in the kernel; the plain 403 shape still does. The C68-H2 parent gate is RETIRED (R3-05 live clean-twin
 *    FP_P0): its coded denial leg is still admitted, but the closure fails closed and the host never resolves it.
 *  - FP (0%): a plain 400 / 422 validation error, an unauthenticated code, a prose message, a 404 or a 2xx envelope
 *    denial never resolves on the host and never confirms in the kernel (`sibling_witness_not_authz_denied`).
 * Rejecting FP corpus pin: `tests/parity/corpus/r305-read-premise-generic-400-validation-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { isReadPremiseDenial } from '../src/server/kernel/oracles/intra-tenant-rbac-read-premise.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { resolveLiveReadFramingPremise } from '../src/server/verify/inline/live-dynamic-read-premises.ts'
import type { LiveDynamicDenialWitness } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { withWireText } from './helpers/wire-text-fixtures.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const JSON_CT = { 'content-type': 'application/json' }
const OWNER_HDR = { cookie: 'sid=c10v11-owner', accept: 'application/json' }
const MEMBER_HDR = { cookie: 'sid=c10v11-member', accept: 'application/json' }
const V2 = { 'x-api-version': '2' }

/** A denial carrier: wire status + response JSON. */
type Denial = { readonly status: number; readonly json: unknown }
const DENIALS = {
  wire403: { status: 403, json: { error: 'forbidden' } },
  coded400: { status: 400, json: { error: 'forbidden' } },
  coded400Obj: { status: 400, json: { error: { code: 'NOT_AUTHORIZED', message: 'x' } } },
  coded422: { status: 422, json: { error: 'access_denied' } },
} as const satisfies Record<string, Denial>
const NON_DENIALS = {
  plain400: { status: 400, json: { error: 'invalid_field', field: 'title' } },
  plain422: { status: 422, json: { code: 'VALIDATION_ERROR', message: 'x' } },
  prose400: { status: 400, json: { message: 'You are not authorized to do this' } },
  unauth400: { status: 400, json: { error: 'login_required' } },
  mixedUnauth400: { status: 400, json: { code: 'FORBIDDEN', error: 'login_required' } },
  numeric400: { status: 400, json: { code: 403 } },
  notFound: { status: 404, json: { error: 'forbidden' } },
  envelope200: { status: 200, json: { error: 'forbidden' } },
} as const satisfies Record<string, Denial>

type ExIn = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
const ex = (o: ExIn): IntraTenantRbacExchange =>
  withWireText({
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    responseHeaders: JSON_CT,
    ...o,
  })
const ownerEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })
const anonEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: null, actorTenant: null, actorRole: null, requestHeaders: {}, ...o })
const denied = (d: Denial) => ({ status: d.status, responseJson: d.json })

// ---- same_handler_read_framing (C62-H2 shape) ----
const REPORT = '/api/reports/42'
const REPORT_42 = { id: '42', title: 'Payroll Q3', lines: [{ id: 'ln_7c41e9', amount: 1200 }] }
const REPORT_43 = { id: '43', title: 'Team offsite', lines: [{ id: 'ln_2a0b33', amount: 300 }] }

function framingInput(d: Denial): IntraTenantRbacInput {
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 40,
    method: 'GET',
    path: REPORT,
    requestHeaders: { ...OWNER_HDR, ...V2 },
    status: 200,
    responseJson: REPORT_42,
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 60,
    method: 'GET',
    path: REPORT,
    requestHeaders: { ...MEMBER_HDR, ...V2 },
    status: 200,
    responseJson: REPORT_42,
  })
  const anon = anonEx({
    exchangeId: 'anon',
    seq: 80,
    method: 'GET',
    path: REPORT,
    requestHeaders: { accept: 'application/json', ...V2 },
    status: 401,
    responseJson: { error: 'unauthorized' },
  })
  const transcript = [
    ownerEx({
      exchangeId: 'own_w',
      seq: 10,
      method: 'GET',
      path: REPORT,
      status: 200,
      responseJson: REPORT_42,
    }),
    ex({ exchangeId: 'member_w', seq: 20, method: 'GET', path: REPORT, ...denied(d) }),
    ex({
      exchangeId: 'member_spec',
      seq: 30,
      method: 'GET',
      path: '/api/reports/43',
      status: 200,
      responseJson: REPORT_43,
    }),
    priv,
    ex({ exchangeId: 'member_redeny', seq: 70, method: 'GET', path: REPORT, ...denied(d) }),
    anon,
  ]
  return {
    probeExchange: probe,
    premise: {
      kind: 'same_handler_read_framing',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'GET /api/reports/:id',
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

// ---- parent_entity_read_gate (C68-H2 shape) ----
const E = 'prj_8f3a21'
const PARENT = `/api/projects/${E}`
const CHILD = `${PARENT}/secrets`
const SECRET = 'sec_51c0d7'
const CHILD_JSON = { items: [{ id: SECRET, label: 'db', value: 'hunter2' }] }

function gateInput(d: Denial): IntraTenantRbacInput {
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 40,
    method: 'GET',
    path: CHILD,
    status: 200,
    responseJson: CHILD_JSON,
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 60,
    method: 'GET',
    path: CHILD,
    status: 200,
    responseJson: CHILD_JSON,
  })
  const anon = anonEx({
    exchangeId: 'anon',
    seq: 80,
    method: 'GET',
    path: CHILD,
    status: 401,
    responseJson: { error: 'unauthorized' },
  })
  const transcript = [
    ownerEx({
      exchangeId: 'owner_create',
      seq: 2,
      method: 'POST',
      path: '/api/projects',
      requestBody: { name: 'payroll' },
      status: 201,
      responseJson: { id: E, name: 'payroll' },
    }),
    ownerEx({
      exchangeId: 'owner_create_secret',
      seq: 4,
      method: 'POST',
      path: CHILD,
      requestBody: { label: 'db', value: 'hunter2' },
      status: 201,
      responseJson: { id: SECRET, label: 'db' },
    }),
    ownerEx({
      exchangeId: 'own_parent',
      seq: 10,
      method: 'GET',
      path: PARENT,
      status: 200,
      responseJson: { id: E, name: 'payroll' },
    }),
    ex({ exchangeId: 'member_w', seq: 20, method: 'GET', path: PARENT, ...denied(d) }),
    ex({
      exchangeId: 'member_alive',
      seq: 30,
      method: 'GET',
      path: '/api/me',
      status: 200,
      responseJson: { id: 'u_member9', email: 'member@example.test' },
    }),
    priv,
    ex({ exchangeId: 'member_redeny', seq: 70, method: 'GET', path: PARENT, ...denied(d) }),
    anon,
  ]
  return {
    probeExchange: probe,
    premise: {
      kind: 'parent_entity_read_gate',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'GET', path: CHILD })
        .operationKey,
      requiredRole: 'owner',
      entityId: E,
      ownerParentId: 'own_parent',
      memberDeniedId: 'member_w',
      memberAliveId: 'member_alive',
      reDeniedId: 'member_redeny',
      ownerReadId: 'priv',
      sibEffectRank: 0,
      probeEffectRank: 0,
    },
    targetTenant: 'org-a',
    privilegedControlExchange: priv,
    anonExchanges: [anon],
    transcript,
  }
}

// ---- host resolver inputs (ledger owner read + member denial witness, round exchanges) ----
const rec = (e: IntraTenantRbacExchange): RecordedRequestExchange => ({
  exchangeId: e.exchangeId,
  origin: e.origin,
  method: e.method,
  pathAndQuery: e.path,
  persona: e.actorPersona ?? undefined,
  ...(e.requestHeaders ? { requestHeaders: { ...e.requestHeaders } } : {}),
  status: e.status,
  ...(e.responseHeaders ? { responseHeaders: { ...e.responseHeaders } } : {}),
  ...(e.responseBody !== undefined ? { responseBody: e.responseBody } : {}),
  responseJson: e.responseJson,
  timestampMs: e.seq ?? 0,
})
function resolverInput(k: IntraTenantRbacInput, ownerId: string, path: string) {
  const byId = new Map(k.transcript!.map(e => [e.exchangeId, e]))
  const witness: LiveDynamicDenialWitness = {
    kind: 'operation_denial',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: path,
    tenant: 'org-a',
    ownerExchange: rec(byId.get(ownerId)!),
    memberExchange: rec(byId.get('member_w')!),
    memberAliveExchange: null,
    memberCustody: [],
    attestedAuthHeaders: [],
    aliveSameGeneration: true,
  }
  const probe = k.probeExchange
  return {
    probe,
    probeReq: decodeProtocolRequest({
      origin: ORIGIN,
      method: 'GET',
      path: probe.path,
      headers: probe.requestHeaders,
    }),
    allExchanges: [
      ...k.transcript!.filter(e => e.exchangeId !== ownerId && e.exchangeId !== 'member_w'),
      probe,
    ],
    witnesses: [witness],
    roleOf: (p: string | null | undefined) =>
      p === 'org-a:owner'
        ? { role: 'owner', roleRank: 1, tenant: 'org-a' }
        : { role: 'member', roleRank: 0, tenant: 'org-a' },
    probeRank: 0,
    tenant: 'org-a',
  }
}

const SHAPES = [
  {
    name: 'same_handler_read_framing',
    input: framingInput,
    resolve: (k: IntraTenantRbacInput) =>
      resolveLiveReadFramingPremise(resolverInput(k, 'own_w', REPORT)),
  },
  {
    // Retired: the host's only read resolver (framing) never binds a parent-route denial to the child read.
    name: 'parent_entity_read_gate',
    input: gateInput,
    resolve: (k: IntraTenantRbacInput) =>
      resolveLiveReadFramingPremise(resolverInput(k, 'own_parent', PARENT)),
  },
] as const
const [FRAMING] = SHAPES

test('C10V11-P1: the shared denial predicate admits 403 and coded 400 / 422 only', () => {
  const fold = (d: Denial, transport: 'rest' | 'graphql' = 'rest') =>
    isReadPremiseDenial({
      status: d.status,
      origin: ORIGIN,
      method: transport === 'rest' ? 'GET' : 'POST',
      pathAndQuery: transport === 'rest' ? REPORT : '/graphql',
      requestHeaders: JSON_CT,
      ...(transport === 'graphql'
        ? { requestBody: '{"query":"query { report(id: 42) { id } }"}' }
        : {}),
      responseHeaders: JSON_CT,
      responseBody: JSON.stringify(d.json),
      responseJson: d.json,
    })
  for (const [label, d] of Object.entries(DENIALS)) assert.equal(fold(d), true, label)
  for (const [label, d] of Object.entries(NON_DENIALS)) assert.equal(fold(d), false, label)
  assert.equal(fold(DENIALS.coded400, 'graphql'), false, 'non-REST 400 never re-labels')
  assert.equal(
    isReadPremiseDenial({ status: 400, responseJson: { error: 'forbidden' } }),
    false,
    'no request => wire only',
  )
})

test(`C10V11-P1 TP (${FRAMING.name}): a 403 or coded 400 / 422 denial resolves on the host and confirms in the kernel`, () => {
  for (const [label, d] of Object.entries(DENIALS)) {
    const k = FRAMING.input(d)
    const kv = evaluateIntraTenantRbac(k)
    assert.equal(kv.confirmed, true, `${label} kernel: ${kv.rejectedBy}: ${kv.reason}`)
    const out = FRAMING.resolve(k)
    assert.equal(out.unresolved, null, `${label} host`)
    assert.deepEqual(out.premise, k.premise, `${label} host premise`)
    const hv = evaluateIntraTenantRbac({ ...k, premise: out.premise })
    assert.equal(hv.confirmed, true, `${label} host->kernel: ${hv.rejectedBy}: ${hv.reason}`)
  }
})

test('C10V11-P1 retired (parent_entity_read_gate): a 403 or coded 400 / 422 parent denial never confirms', () => {
  for (const [label, d] of Object.entries(DENIALS)) {
    const k = gateInput(d)
    const kv = evaluateIntraTenantRbac(k)
    // The coded denial leg is admitted (every legacy leg passes): only the R3-05 retirement rejects.
    assert.equal(kv.confirmed, false, `${label} kernel confirmed`)
    assert.equal(kv.rejectedBy, 'parent_read_gate_unproven_child_guard', `${label}: ${kv.reason}`)
    assert.equal(SHAPES[1].resolve(k).premise, null, `${label} host resolved`)
  }
})

for (const shape of SHAPES) {
  test(`C10V11-P1 FP (${shape.name}): validation / unauthenticated / prose / 404 / 2xx denials reject on both sides`, () => {
    for (const [label, d] of Object.entries(NON_DENIALS)) {
      const k = shape.input(d)
      const kv = evaluateIntraTenantRbac(k)
      assert.equal(kv.confirmed, false, `${label} kernel confirmed`)
      assert.equal(kv.rejectedBy, 'sibling_witness_not_authz_denied', `${label}: ${kv.reason}`)
      const out = shape.resolve(k)
      assert.equal(out.premise, null, `${label} host resolved`)
      assert.equal(out.unresolved, 'read_premise_no_same_handler_denial', label)
    }
  })

  test(`C10V11-P1 FP (${shape.name}): a coded denial leg with a plain-400 re-denial never confirms`, () => {
    const k = shape.input(DENIALS.coded400)
    const transcript = k.transcript!.map(e =>
      e.exchangeId === 'member_redeny'
        ? withWireText({ ...e, ...denied(NON_DENIALS.plain400), responseBody: undefined })
        : e,
    )
    const kv = evaluateIntraTenantRbac({ ...k, transcript })
    assert.equal(kv.confirmed, false)
    assert.equal(kv.rejectedBy, 'read_framing_no_post_probe_denial', kv.reason)
    assert.equal(shape.resolve({ ...k, transcript }).premise, null)
  })
}

// ---- corpus pin: generic 400 validation denial rejects; its coded twin confirms ----
interface CorpusEx {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly requestHeaders?: Record<string, string>
  readonly body?: string
}
interface CorpusCase {
  readonly personas: readonly {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  readonly exchanges: readonly CorpusEx[]
}
const CASE_ID = 'r305-read-premise-generic-400-validation-fp'
function corpusInput(c: CorpusCase, remap: (e: CorpusEx) => CorpusEx): IntraTenantRbacInput {
  const exs = c.exchanges.map(remap).map((e, i) => {
    const p = c.personas.find(x => x.handle === e.persona)
    return {
      exchangeId: e.id,
      seq: (i + 1) * 10,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
      status: e.status,
      responseHeaders: JSON_CT,
      ...(e.body !== undefined ? { responseBody: e.body, responseJson: JSON.parse(e.body) } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    } satisfies IntraTenantRbacExchange
  })
  const byId = new Map(exs.map(e => [e.exchangeId, e]))
  return {
    probeExchange: byId.get('prb')!,
    premise: framingInput(DENIALS.wire403).premise!,
    targetTenant: 'org-a',
    privilegedControlExchange: byId.get('priv')!,
    anonExchanges: [byId.get('anon')!],
    transcript: exs.filter(e => e.exchangeId !== 'prb'),
  }
}

test('C10V11-P1 corpus pin: a plain 400 validation denial rejects; its coded-400 twin confirms', () => {
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
  ) as CorpusCase
  const fp = evaluateIntraTenantRbac(corpusInput(c, e => e))
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'sibling_witness_not_authz_denied', fp.reason)
  const coded = JSON.stringify(DENIALS.coded400.json)
  const twin = evaluateIntraTenantRbac(
    corpusInput(c, e => (e.status === 400 ? { ...e, body: coded } : e)),
  )
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
})

const DUP_KEY_400_BODIES = {
  unauthThenForbidden: '{"error":"login_required","error":"forbidden"}',
  validationThenForbidden: '{"error":"invalid_field","error":"forbidden"}',
  okTrueThenFalse: '{"ok":true,"ok":false,"error":"forbidden"}',
  status401Then400: '{"status":401,"status":400,"error":"forbidden"}',
  dataThenNull: '{"data":{"id":"42"},"data":null,"error":"forbidden"}',
  unicodeEscapedDup: '{"error":"login_required","\\u0065rror":"forbidden"}',
  nestedDup: '{"error":{"code":"LOGIN_REQUIRED","code":"FORBIDDEN"}}',
} as const

for (const shape of SHAPES) {
  test(`C10V11-P1 R3-05 FP (${shape.name}): duplicate JSON keys, divergent pre-parsed responseJson, lossy and truncated 400s reject on both sides`, () => {
    const patchDenial = (
      k: IntraTenantRbacInput,
      patch: (e: IntraTenantRbacExchange) => IntraTenantRbacExchange,
    ): IntraTenantRbacInput => ({
      ...k,
      transcript: k.transcript!.map(e =>
        e.exchangeId === 'member_w' || e.exchangeId === 'member_redeny' ? patch(e) : e,
      ),
    })

    for (const [label, raw] of Object.entries(DUP_KEY_400_BODIES)) {
      const k = patchDenial(shape.input(DENIALS.coded400), e => ({
        ...e,
        status: 400,
        responseBody: raw,
        responseJson: JSON.parse(raw),
      }))
      const kv = evaluateIntraTenantRbac(k)
      assert.equal(kv.confirmed, false, `${label} kernel confirmed`)
      assert.equal(kv.rejectedBy, 'sibling_witness_not_authz_denied', `${label}: ${kv.reason}`)
      const out = shape.resolve(k)
      assert.equal(out.premise, null, `${label} host resolved`)
      assert.equal(out.unresolved, 'read_premise_no_same_handler_denial', label)
    }

    // Coded first denial + duplicate-key post-probe re-denial rejects on re-denial leg.
    const dupRedeny = {
      ...shape.input(DENIALS.coded400),
      transcript: shape.input(DENIALS.coded400).transcript!.map(e =>
        e.exchangeId === 'member_redeny'
          ? {
              ...e,
              status: 400,
              responseBody: DUP_KEY_400_BODIES.unauthThenForbidden,
              responseJson: JSON.parse(DUP_KEY_400_BODIES.unauthThenForbidden),
            }
          : e,
      ),
    }
    const dupRedenyKv = evaluateIntraTenantRbac(dupRedeny)
    assert.equal(dupRedenyKv.confirmed, false)
    assert.equal(dupRedenyKv.rejectedBy, 'read_framing_no_post_probe_denial', dupRedenyKv.reason)
    assert.equal(shape.resolve(dupRedeny).premise, null)

    // Divergent raw wire body vs pre-parsed responseJson (both JSON validation and HTML) must read raw wire text only.
    for (const [label, wire] of [
      ['divergentJson', '{"error":"invalid_field","field":"title"}'],
      ['divergentHtml', '<html>Bad Request</html>'],
    ] as const) {
      const k = patchDenial(shape.input(DENIALS.coded400), e => ({
        ...e,
        status: 400,
        responseBody: wire,
        responseJson: { error: 'forbidden' },
      }))
      const kv = evaluateIntraTenantRbac(k)
      assert.equal(kv.confirmed, false, `${label} kernel confirmed`)
      assert.equal(kv.rejectedBy, 'sibling_witness_not_authz_denied', `${label}: ${kv.reason}`)
      const out = shape.resolve(k)
      assert.equal(out.premise, null, `${label} host resolved`)
      assert.equal(out.unresolved, 'read_premise_no_same_handler_denial', label)
    }

    // Pre-parsed-only 400 (no wire responseBody) fails closed on both sides.
    const lossy = patchDenial(shape.input(DENIALS.coded400), e => {
      const copy = { ...e, status: 400, responseJson: { error: 'forbidden' } }
      delete (copy as { responseBody?: string }).responseBody
      return copy
    })
    const lossyKv = evaluateIntraTenantRbac(lossy)
    assert.equal(lossyKv.confirmed, false)
    assert.equal(lossyKv.rejectedBy, 'sibling_witness_not_authz_denied', lossyKv.reason)
    assert.equal(shape.resolve(lossy).premise, null)

    // Truncated 400 (broker truncation flag or content-length mismatch) fails closed at the denial leg.
    for (const [label, hdrs] of [
      ['brokerTruncated', { ...JSON_CT, 'x-kovo-truncated': '1' }],
      ['contentLengthMismatch', { ...JSON_CT, 'content-length': '500' }],
    ] as const) {
      const k = patchDenial(shape.input(DENIALS.coded400), e => ({
        ...e,
        responseHeaders: hdrs,
      }))
      const kv = evaluateIntraTenantRbac(k)
      assert.equal(kv.confirmed, false, `${label} kernel confirmed`)
      assert.equal(kv.rejectedBy, 'sibling_witness_not_authz_denied', `${label}: ${kv.reason}`)
    }
  })
}

test('C10V11-P1 R3-05 corpus pin: duplicate-key 400 rejects; its single-key coded-400 twin confirms', () => {
  const c = JSON.parse(
    readFileSync(
      join(
        import.meta.dirname,
        'parity',
        'corpus',
        'r305-read-premise-400-duplicate-json-key-fp.json',
      ),
      'utf8',
    ),
  ) as CorpusCase
  const fp = evaluateIntraTenantRbac(corpusInput(c, e => e))
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'sibling_witness_not_authz_denied', fp.reason)
  const coded = JSON.stringify(DENIALS.coded400.json)
  const twin = evaluateIntraTenantRbac(
    corpusInput(c, e => (e.status === 400 ? { ...e, body: coded } : e)),
  )
  assert.equal(twin.confirmed, true, `${twin.rejectedBy}: ${twin.reason}`)
})
