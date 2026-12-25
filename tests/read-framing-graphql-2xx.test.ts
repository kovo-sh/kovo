/**
 * Gen10 P0-6 (hermetic, <5s): `same_handler_read_framing` over a GraphQL POST read, host resolver -> untouched kernel.
 * Every GraphQL operation shares one endpoint (`POST /graphql`), so the object a read addresses is its decoded
 * variables, never the URL path: the specificity control is the same operation on OTHER variables, the denial and the
 * post-probe re-denial are the same operation on the SAME variables.
 *  - TP: a member denied `report(id: 42)` (403) is served it under an added representation header, with a same-framing
 *    2xx on `report(id: 43)` and a post-probe re-denial: the resolver emits the premise and the kernel confirms.
 *  - FP / clean twins: a GraphQL mutation probe, a 2xx `{ data: null, errors }` control, a 2xx errors-only probe, a
 *    denial on other variables, a probe identical to the denial, and a re-denial sent as GET / HEAD (another operation
 *    key: the re-denial must repeat the exact denied request) never confirm.
 *  - Host re-deny replay (P0-6 host half): `ensureMemberAlive` plans the member's prior GraphQL `query` POST denial
 *    (a wire 403 or a `200 { errors: FORBIDDEN }` structured denial) as a replay carrying its verbatim body and
 *    non-credential framing, names the ledger holder served the exact request as the separating superior, and
 *    `planRoleOrderMirrors` mints that superior's `RoleOrderWitness` arms; a mutation, a served 2xx, an
 *    unauthenticated envelope, a lossy (JSON-only) body or a batch is never replayed.
 */
import { newRoleWitnessAttempts } from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import { framingHeadersOf, NO_FRAMING_HEADERS } from '../src/server/core/http/framing-headers.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { resolveLiveReadFramingPremise } from '../src/server/verify/inline/live-dynamic-read-premises.ts'
import type { LiveDynamicDenialWitness } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import type { ProveRoleWitnessPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { ensureMemberAlive } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import {
  planRoleOrderMirrors,
  type AliveProbeRequest,
  type DenialReplay,
} from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1'
const GQL = '/graphql'
const CT = { 'content-type': 'application/json', accept: 'application/json' }
const OWNER_HDR = { cookie: 'sid=p06-owner', ...CT }
const MEMBER_HDR = { cookie: 'sid=p06-member', ...CT }
const MEMBER_V2 = { ...MEMBER_HDR, 'x-api-version': '2' }
const OWNER_V2 = { ...OWNER_HDR, 'x-api-version': '2' }
const QUERY = 'query R($id: ID!) { report(id: $id) { id title lines { id amount } } }'
const MUTATION = 'mutation R($id: ID!) { report(id: $id) { id title lines { id amount } } }'
const gql = (id: string, query = QUERY) => ({ query, variables: { id } })
const REPORT_42 = {
  data: { report: { id: '42', title: 'Payroll Q3', lines: [{ id: 'ln_7c41e9', amount: 1200 }] } },
}
const REPORT_43 = {
  data: { report: { id: '43', title: 'Team offsite', lines: [{ id: 'ln_2a0b33', amount: 300 }] } },
}
const FORBIDDEN = { errors: [{ message: 'forbidden' }] }
const ERRORS_ONLY = { data: null, errors: [{ message: 'internal' }] }

type ExIn = Partial<IntraTenantRbacExchange> &
  Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'status'>
/** A GraphQL POST exchange with the raw wire body beside every pre-parsed JSON body. */
const ex = (o: ExIn): IntraTenantRbacExchange => ({
  origin: ORIGIN,
  actorPersona: 'org-a:member',
  actorTenant: 'org-a',
  actorRole: 'member',
  method: 'POST',
  path: GQL,
  requestHeaders: MEMBER_HDR,
  ...o,
  ...(o.responseJson !== undefined && o.responseBody === undefined
    ? { responseBody: JSON.stringify(o.responseJson) }
    : {}),
})
const ownerEx = (o: ExIn): IntraTenantRbacExchange =>
  ex({ actorPersona: 'org-a:owner', actorRole: 'owner', requestHeaders: OWNER_HDR, ...o })

interface Opts {
  readonly w?: Partial<IntraTenantRbacExchange>
  readonly ownW?: Partial<IntraTenantRbacExchange>
  readonly spec?: Partial<IntraTenantRbacExchange>
  readonly probe?: Partial<IntraTenantRbacExchange>
  readonly reDenied?: Partial<IntraTenantRbacExchange>
}

function transcriptOf(o: Opts = {}) {
  const ownW = ownerEx({
    exchangeId: 'own_w',
    seq: 10,
    requestBody: gql('42'),
    status: 200,
    responseJson: REPORT_42,
    ...o.ownW,
  })
  const w = ex({
    exchangeId: 'member_w',
    seq: 20,
    requestBody: gql('42'),
    status: 403,
    responseJson: FORBIDDEN,
    ...o.w,
  })
  const spec = ex({
    exchangeId: 'member_spec',
    seq: 30,
    requestBody: gql('43'),
    status: 200,
    responseJson: REPORT_43,
    ...o.spec,
  })
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 40,
    requestBody: gql('42'),
    requestHeaders: OWNER_V2,
    status: 200,
    responseJson: REPORT_42,
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 60,
    requestBody: gql('42'),
    requestHeaders: MEMBER_V2,
    status: 200,
    responseJson: REPORT_42,
    ...o.probe,
  })
  const reDenied = ex({
    exchangeId: 'member_redeny',
    seq: 70,
    requestBody: gql('42'),
    status: 403,
    responseJson: FORBIDDEN,
    ...o.reDenied,
  })
  const anon = ex({
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    exchangeId: 'anon',
    seq: 80,
    requestBody: gql('42'),
    requestHeaders: { ...CT, 'x-api-version': '2' },
    status: 401,
    responseJson: { errors: [{ message: 'unauthorized' }] },
  })
  return {
    ownW,
    w,
    spec,
    priv,
    probe,
    reDenied,
    anon,
    transcript: [ownW, w, spec, priv, reDenied, anon],
  }
}

const rec = (e: IntraTenantRbacExchange): RecordedRequestExchange => ({
  exchangeId: e.exchangeId,
  origin: e.origin,
  method: e.method,
  pathAndQuery: e.path,
  persona: e.actorPersona ?? undefined,
  ...(e.requestHeaders ? { requestHeaders: { ...e.requestHeaders } } : {}),
  requestJson: e.requestBody,
  status: e.status,
  responseJson: e.responseJson,
  ...(e.responseBody !== undefined ? { responseBody: e.responseBody } : {}),
  timestampMs: e.seq ?? 0,
})

const decode = (e: IntraTenantRbacExchange) =>
  decodeProtocolRequest({
    origin: ORIGIN,
    method: e.method,
    path: e.path,
    headers: e.requestHeaders,
    body: e.requestBody,
  })

/** Host resolver over the round (the ledger witness pair rides outside the round, as live). */
function resolve(o: Opts = {}) {
  const t = transcriptOf(o)
  const witness: LiveDynamicDenialWitness = {
    kind: 'operation_denial',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: GQL,
    tenant: 'org-a',
    ownerExchange: rec(t.ownW),
    memberExchange: rec(t.w),
    memberAliveExchange: null,
    memberCustody: [],
    attestedAuthHeaders: [],
    aliveSameGeneration: true,
  }
  const out = resolveLiveReadFramingPremise({
    probe: t.probe,
    probeReq: decode(t.probe),
    allExchanges: t.transcript.filter(e => e !== t.ownW && e !== t.w),
    witnesses: [witness],
    roleOf: (p: string | null | undefined) =>
      p === 'org-a:owner'
        ? { role: 'owner', roleRank: 1, tenant: 'org-a' }
        : { role: 'member', roleRank: 0, tenant: 'org-a' },
    probeRank: 0,
    sameOriginExchanges: noSameOriginHops,
    tenant: 'org-a',
  })
  return { t, out }
}

/** The kernel input with the resolver's premise (or a hand-pinned one, to reach the kernel past the resolver). */
function kernelInput(o: Opts = {}): IntraTenantRbacInput {
  const { t, out } = resolve(o)
  return {
    probeExchange: t.probe,
    premise: out.premise ?? {
      kind: 'same_handler_read_framing',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decode(t.probe).operationKey,
      requiredRole: 'owner',
      ownerReadId: 'own_w',
      memberDeniedId: 'member_w',
      specificityControlId: 'member_spec',
      reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    targetTenant: 'org-a',
    privilegedControlExchange: t.priv,
    anonExchanges: [t.anon],
    transcript: t.transcript,
  }
}

const getRedeny = {
  method: 'GET',
  requestBody: undefined,
  path: `${GQL}?query=${encodeURIComponent(QUERY)}&variables=${encodeURIComponent('{"id":"42"}')}`,
}
const headRedeny = {
  method: 'HEAD',
  requestBody: undefined,
  responseJson: undefined,
  responseBody: '',
}

describe('same_handler_read_framing over GraphQL POST (2xx data)', () => {
  test('TP: the resolver binds the variables-addressed legs and the kernel confirms', () => {
    const { out } = resolve()
    assert.equal(out.unresolved, null)
    assert.ok(out.premise)
    assert.equal(out.premise.operationKey, decode(transcriptOf().probe).operationKey)
    assert.match(out.premise.operationKey, /^POST \/graphql#gql:query:/)
    assert.deepEqual(
      [out.premise.memberDeniedId, out.premise.specificityControlId, out.premise.reDeniedId],
      ['member_w', 'member_spec', 'member_redeny'],
    )
    const v = evaluateIntraTenantRbac(kernelInput())
    assert.equal(v.confirmed, true, v.reason)
  })

  test('FP: a GraphQL mutation probe is never a read premise', () => {
    const { out } = resolve({ probe: { requestBody: gql('42', MUTATION) } })
    assert.equal(out.unresolved, 'read_premise_probe_not_read')
  })

  test('FP: a 2xx errors envelope is never the specificity control (resolver and kernel)', () => {
    const o: Opts = {
      spec: { responseJson: ERRORS_ONLY, responseBody: JSON.stringify(ERRORS_ONLY) },
    }
    assert.equal(resolve(o).out.unresolved, 'read_premise_no_specificity_control')
    const v = evaluateIntraTenantRbac(kernelInput(o))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'read_framing_no_specificity_control', v.reason)
  })

  test('FP: a 2xx errors-only probe carries no custody residue', () => {
    const o: Opts = {
      probe: { responseJson: ERRORS_ONLY, responseBody: JSON.stringify(ERRORS_ONLY) },
    }
    assert.equal(evaluateIntraTenantRbac(kernelInput(o)).confirmed, false)
  })

  test('FP: a denial on other variables never binds as the same-handler denial', () => {
    const o: Opts = { w: { requestBody: gql('44') }, reDenied: { requestBody: gql('44') } }
    assert.equal(resolve(o).out.unresolved, 'read_premise_no_same_handler_denial')
    const v = evaluateIntraTenantRbac(kernelInput(o))
    assert.equal(v.confirmed, false)
  })

  test('FP: a probe identical to the denied request (no added framing) never resolves', () => {
    const o: Opts = { probe: { requestHeaders: MEMBER_HDR } }
    assert.equal(resolve(o).out.unresolved, 'read_premise_no_same_handler_denial')
  })

  test('re-deny parity: a GET or HEAD 403 never re-denies the POST read (host and kernel fail closed)', () => {
    for (const reDenied of [getRedeny, headRedeny]) {
      assert.equal(resolve({ reDenied }).out.unresolved, 'read_premise_no_post_probe_denial')
      const v = evaluateIntraTenantRbac(kernelInput({ reDenied }))
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'read_framing_no_post_probe_denial', v.reason)
    }
  })
})

const GQL_FORBIDDEN_200 = {
  data: { report: null },
  errors: [{ message: 'not allowed', path: ['report'], extensions: { code: 'FORBIDDEN' } }],
}
const GQL_UNAUTHENTICATED_200 = {
  data: { report: null },
  errors: [{ message: 'login', path: ['report'], extensions: { code: 'UNAUTHENTICATED' } }],
}

/** A ledger hop with its verbatim wire body (as the live recorder keeps it). */
const wireRec = (
  id: string,
  persona: string,
  over: Partial<RecordedRequestExchange> = {},
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: GQL,
  persona,
  requestHeaders: { ...CT, cookie: `sid=${persona}` },
  requestBody: JSON.stringify(gql('42')),
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(REPORT_42),
  timestampMs: 1,
  ...over,
})

const ledgerWitness = (
  id: string,
  member: Partial<RecordedRequestExchange>,
  owner: Partial<RecordedRequestExchange> = {},
): LiveDynamicDenialWitness => ({
  kind: 'operation_denial',
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: GQL,
  tenant: 'org-a',
  ownerExchange: wireRec(`${id}-own`, 'org-a:owner', owner),
  memberExchange: wireRec(`${id}-mem`, 'org-a:member', member),
  memberAliveExchange: null,
  memberCustody: [],
  attestedAuthHeaders: ['cookie'],
  aliveSameGeneration: true,
})

const ledger = (all: readonly LiveDynamicDenialWitness[]): ProveRoleWitnessPort => ({
  kind: 'bound',
  witnesses: () => all,
  aliveProbeTarget: () => '/api/me',
  dispatchOrderOf: () => null,
  attempts: newRoleWitnessAttempts(),
  sameOriginExchanges: () => ({ kind: 'truncated' }),
})

async function planned(all: readonly LiveDynamicDenialWitness[]): Promise<readonly DenialReplay[]> {
  const seen: AliveProbeRequest[] = []
  await ensureMemberAlive({
    roleWitnessPort: ledger(all),
    credKey: 'org-a:member',
    origin: ORIGIN,
    budget: { timeoutMs: 1000 },
    send: async req => {
      seen.push(req)
      return wireRec('alive', 'org-a:member', { method: 'GET', pathAndQuery: req.pathAndQuery })
    },
  })
  assert.equal(seen.length, 1)
  return seen[0]!.completion
}

const forbidden200 = (body: unknown = gql('42')) => ({
  requestBody: JSON.stringify(body),
  responseJson: GQL_FORBIDDEN_200,
  responseBody: JSON.stringify(GQL_FORBIDDEN_200),
})

describe('host re-deny replay of a GraphQL POST read: 200 structured denial + RoleOrderWitness arms', () => {
  test('a 200 FORBIDDEN envelope on a query POST is planned with its verbatim body and the served superior', async () => {
    const [replay, ...rest] = await planned([ledgerWitness('gql200', forbidden200())])
    assert.equal(rest.length, 0)
    assert.deepEqual(replay, {
      deniedExchangeId: 'gql200-mem',
      method: 'POST',
      pathAndQuery: GQL,
      framingHeaders: [
        ['accept', 'application/json'],
        ['content-type', 'application/json'],
      ],
      body: JSON.stringify(gql('42')),
      denial: 'structured_2xx',
      separatingSuperior: 'org-a:owner',
    })
  })

  test('a wire 403 on a query POST is planned too (no GET/HEAD-only restriction)', async () => {
    const replays = await planned([
      ledgerWitness('gql403', {
        status: 403,
        responseJson: FORBIDDEN,
        responseBody: JSON.stringify(FORBIDDEN),
      }),
    ])
    assert.deepEqual(
      replays.map(r => [r.method, r.denial, r.body]),
      [['POST', 'wire_403', JSON.stringify(gql('42'))]],
    )
  })

  test('fail closed: a mutation, a served 2xx, an unauthenticated envelope, a JSON-only body or a batch never replays', async () => {
    const replays = await planned([
      ledgerWitness('mut', forbidden200(gql('42', MUTATION))),
      ledgerWitness('served', { requestBody: JSON.stringify(gql('43')) }),
      ledgerWitness('unauth', {
        requestBody: JSON.stringify(gql('44')),
        responseJson: GQL_UNAUTHENTICATED_200,
        responseBody: JSON.stringify(GQL_UNAUTHENTICATED_200),
      }),
      ledgerWitness('lossy', {
        ...forbidden200(gql('45')),
        requestBody: undefined,
        requestJson: gql('45'),
      }),
      ledgerWitness('batch', forbidden200([gql('46'), gql('47')])),
    ])
    assert.deepEqual(replays, [])
  })

  test('an owner hop that was itself denied, or sent another body, names no separating superior', async () => {
    const replays = await planned([
      ledgerWitness('ownDenied', forbidden200(), forbidden200()),
      ledgerWitness('ownOther', forbidden200(gql('48')), {
        requestBody: JSON.stringify(gql('49')),
      }),
    ])
    assert.deepEqual(
      replays.map(r => r.separatingSuperior),
      [null, null],
    )
    assert.deepEqual(planRoleOrderMirrors('org-a:member', replays, [aliveArm]), [])
  })

  test('RoleOrderWitness arms: each distinct separating superior mirrors every actor arm, never the actor itself', async () => {
    const replays = await planned([
      ledgerWitness('a', forbidden200()),
      ledgerWitness('b', forbidden200(gql('50')), { requestBody: JSON.stringify(gql('50')) }),
    ])
    assert.equal(replays.length, 2)
    const probeArm = {
      exchangeId: 'probe',
      hop: {
        method: 'POST',
        pathAndQuery: GQL,
        framingHeaders: framingHeadersOf({ 'content-type': 'application/json' }, () => false),
        body: JSON.stringify(gql('42')),
      },
    }
    const self: DenialReplay = { ...replays[0]!, separatingSuperior: 'ORG-A:MEMBER' }
    const mirrors = planRoleOrderMirrors('org-a:member', [...replays, self], [aliveArm, probeArm])
    assert.deepEqual(
      mirrors.map(m => [m.superiorCredKey, m.mirrorOf, m.hop.method, m.hop.body]),
      [
        ['org-a:owner', 'alive', 'GET', null],
        ['org-a:owner', 'probe', 'POST', JSON.stringify(gql('42'))],
      ],
    )
  })
})

const aliveArm = {
  exchangeId: 'alive',
  hop: { method: 'GET', pathAndQuery: '/api/me', framingHeaders: NO_FRAMING_HEADERS, body: null },
}
