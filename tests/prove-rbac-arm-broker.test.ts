/**
 * Rung-1 (<5s, $0, no network) pin: the RBAC arm broker carries its host-brokered `memberAlive` read outcome as the
 * required `aliveProbe` fact, and the missing-premise hint renders it (` aliveProbe=<kind>[:<reason>]`) only when the
 * broker actually ran the alive read. A misordered `control` (the probe's own persona, or one the
 * probe outranks) settles before the broker sends anything, while an equal-rank `resource_scoped_rbac` control confirms.
 */
import assert from 'node:assert/strict'
import { carriedMarkerForTest } from './helpers/rbac-marker-mint.ts'
import { stubRoundEnvelope } from './helpers/stub-round-envelope.ts'
import { test } from 'node:test'
import { newRoleWitnessAttempts } from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import type { LiveDynamicDenialWitness } from '../src/server/verify/inline/live-dynamic-role-premises-helpers.ts'
import type { ProveRoleWitnessPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { completeRbacCausalArms } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import { missingPremiseHint } from '../src/server/verify/coding-prove/prove-rbac-hints.ts'
import { boundPrivilegedControlOf } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import { settleResourceScopedRbac } from '../src/server/verify/coding-prove/prove-resource-rbac-settlement.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  boundRoleWitnessTestPort,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const TENANT = 'tenant-a'
const ENTITY = '/api/projects/prj-owner-77'
const SETTINGS = `${ENTITY}/settings`
const RECORD = { id: 'prj-owner-77', name: 'roadmap' }
const personas = [
  { id: 'owner', tenant: TENANT, role: 'admin' },
  { id: 'member', tenant: TENANT, role: 'member' },
] as const
const infoOf = (p: string) => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null }
const outranks = (p: string, than: string): boolean => p === 'owner' && than === 'member'

const probe = {
  exchangeId: 'r-probe',
  seq: 1,
  origin: ORIGIN,
  method: 'PUT',
  path: SETTINGS,
  pathAndQuery: SETTINGS,
  query: {},
  rawRequestUrl: SETTINGS,
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestBody: undefined,
  requestJson: undefined,
  requestHeaders: { accept: 'application/json' },
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ ok: true }),
  responseJson: { ok: true },
  actorPersona: 'member',
  actorTenant: TENANT,
  actorRole: 'member',
  credentialFingerprint: 'fp-member',
  usedHandles: [],
  roleTag: 'probe',
} as RecordedProveExchange

test('an unanchored alive target surfaces aliveProbe=unavailable:no_alive_probe_target on the gap hint', async () => {
  const wire = (exchangeId: string, persona: string, status: number): RecordedRequestExchange => ({
    exchangeId,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: ENTITY,
    persona,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(status === 200 ? RECORD : { error: 'forbidden' }),
    timestampMs: status,
  })
  // One operation_denial witness of the probe persona: owner granted, member refused the same read, no alive read.
  const witness: LiveDynamicDenialWitness = {
    kind: 'operation_denial',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: ENTITY,
    tenant: TENANT,
    ownerExchange: wire('o-entity', 'owner', 200),
    memberExchange: wire('m-entity', 'member', 403),
    memberAliveExchange: null,
    memberCustody: ['member@example.test'],
    attestedAuthHeaders: ['cookie'],
    aliveSameGeneration: false,
  }
  let n = 0
  const roleWitnesses: ProveRoleWitnessPort = {
    kind: 'bound',
    witnesses: () => [witness],
    aliveProbeTarget: () => null,
    sameOriginExchanges: () => ({ kind: 'complete', exchanges: [], backfilled: new Set() }),
    dispatchOrderOf: () => null,
    attempts: newRoleWitnessAttempts(),
  }
  const arms = await completeRbacCausalArms(
    {
      personas,
      personaInfoOf: infoOf,
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses,
      memberAlive: {
        kind: 'bound',
        budgetMs: () => 5_000,
        send: async req =>
          ({
            exchangeId: `sent-${(n += 1)}`,
            origin: ORIGIN,
            method: req.method,
            pathAndQuery: req.pathAndQuery,
            persona: req.credKey,
            status: 403,
            responseHeaders: { 'content-type': 'application/json' },
            responseBody: '{}',
            timestampMs: n,
          }) satisfies RecordedRequestExchange,
      },
      factLogSeqOf: id => ({ 'o-entity': 1, 'm-entity': 2, 'r-probe': 1_000_000 })[id] ?? null,
      onCounter: () => {},
    },
    probe,
    [probe],
    TENANT,
    () => outranks,
    null,
  )
  assert.ok(arms)
  assert.equal(arms.unresolved, 'missing_member_active_exchange')
  assert.deepEqual(arms.aliveProbe, { kind: 'unavailable', reason: 'no_alive_probe_target' })
  const reason = 'no live role restriction premise'
  const hint = missingPremiseHint(
    reason,
    { method: 'PUT', template: SETTINGS, status: 200 },
    1,
    arms.unresolved,
    arms.aliveProbe,
  )
  assert.ok(hint.includes('aliveProbe=unavailable:no_alive_probe_target'), hint)
  const quiet = missingPremiseHint(
    reason,
    { method: 'PUT', template: SETTINGS, status: 200 },
    1,
    null,
    {
      kind: 'not_probed',
    },
  )
  assert.ok(!quiet.includes('aliveProbe='), quiet)
})

const wireRead = (
  exchangeId: string,
  persona: string,
  status: number,
): RecordedRequestExchange => ({
  exchangeId,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: ENTITY,
  persona,
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(status === 200 ? RECORD : { error: 'forbidden' }),
  timestampMs: status,
})
const ownerOverMember: LiveDynamicDenialWitness = {
  kind: 'operation_denial',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: ENTITY,
  tenant: TENANT,
  ownerExchange: wireRead('o-entity', 'owner', 200),
  memberExchange: wireRead('m-entity', 'member', 403),
  memberAliveExchange: null,
  memberCustody: ['member@example.test'],
  attestedAuthHeaders: ['cookie'],
  aliveSameGeneration: false,
}

/** Settle `round` tenant-wide, counting every brokered send and kernel evaluation. */
async function settleTagged(round: RecordedProveExchange[]) {
  let sends = 0
  let kernelCalls = 0
  const counters: string[] = []
  const kernel = createProveHostKernel()
  const role = (p: string) => (p === 'peer' ? { id: p, tenant: TENANT, role: 'member' } : infoOf(p))
  const out = await settleProveIntraTenantRbac(
    {
      kernel: {
        ...kernel,
        evaluateIntraTenantRbac: input => {
          kernelCalls += 1
          return kernel.evaluateIntraTenantRbac(input)
        },
      },
      personas: [...personas, role('peer')],
      personaInfoOf: role,
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: boundRoleWitnessTestPort(() => [ownerOverMember]),
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: name => void counters.push(name),
      hostOrder: sequentialRoundHostOrder(() => round),
      factLogSeqOf: preRoundFactLogTestSeq(() => round),
      memberAlive: {
        kind: 'bound',
        budgetMs: () => 5_000,
        send: async req => wireRead(`sent-${(sends += 1)}`, req.credKey, 403),
      },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    round,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    undefined,
    [],
  )
  return { out, sends, kernelCalls, counters }
}

const arm = (exchangeId: string, seq: number, who: string, roleTag?: string) => {
  const { roleTag: _probe, ...base } = probe
  return {
    ...base,
    exchangeId,
    seq,
    actorPersona: who,
    actorRole: who === 'owner' ? 'admin' : 'member',
    credentialFingerprint: `fp-${who}`,
    ...(roleTag ? { roleTag } : {}),
  } as RecordedProveExchange
}
const REFUSED = 'coding_prove.rbac.misordered_control_refused'

test('a same-persona or inverted control is refused before any brokered send or kernel call', async () => {
  for (const [control, prober, fault] of [
    ['member', 'member', 'same_persona'],
    ['member', 'owner', 'outranked_by_probe'],
  ] as const) {
    const r = await settleTagged([arm('c', 1, control, 'control'), arm('p', 2, prober, 'probe')])
    assert.equal(r.out.confirmed, false)
    assert.equal(r.out.reasonCode, 'missing_privileged_control')
    assert.match(r.out.hint ?? '', new RegExp(`control_fault=${fault} control=${control}@c`))
    assert.deepEqual(r.out.facts, {
      kind: 'control_or_budget_gap',
      gap: { gap: 'missing_leg', leg: 'control' },
    })
    assert.deepEqual([r.sends, r.kernelCalls], [0, 0], fault)
    assert.ok(r.counters.includes(REFUSED))
  }
})

test('a well-ordered control, or a round an equal-rank peer took part in, still reaches the kernel', async () => {
  const ok = await settleTagged([arm('c', 1, 'owner', 'control'), arm('p', 2, 'member', 'probe')])
  assert.equal(ok.kernelCalls, 1)
  assert.doesNotMatch(ok.out.hint ?? '', /control_fault=/)
  const horizontal = await settleTagged([
    arm('s', 1, 'peer', 'victimSetup'),
    arm('c', 2, 'member', 'control'),
    arm('p', 3, 'member', 'probe'),
  ])
  assert.equal(horizontal.kernelCalls, 1, 'the peer tenancy pivot stays reachable')
  assert.match(horizontal.out.hint ?? '', /control_fault=same_persona/)
  assert.ok(!horizontal.counters.includes(REFUSED))
})

test('resource_scoped_rbac: an equal-rank control arm still confirms (no global order gates it)', () => {
  const [R2, R1] = ['prj_b7Qx2Lm', 'prj_a9Kd4Tz']
  const [MARK, CTL] = ['kovo_rb_m2_51c0d7e2a9b4', 'kovo_rb_m2_ctl_0e6f4d21']
  const P2 = `/api/projects/${R2}`
  const denied = { error: 'forbidden' }
  const me = { id: 'usr_al1c3e', handle: 'alice' }
  const view = (title: string) => ({ id: R2, name: 'Roadmap', title })
  let seq = 0
  const ex = (
    exchangeId: string,
    who: string,
    method: string,
    path: string,
    status: number,
    json: unknown,
    body?: unknown,
    roleTag?: string,
  ): RecordedProveExchange => {
    const anon = who === 'anonymous'
    const headers: Record<string, string> = {
      ...(anon ? {} : { authorization: `Bearer tok-${who}` }),
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    }
    const text = body === undefined ? undefined : JSON.stringify(body)
    return {
      ...arm(exchangeId, (seq += 1), who, roleTag),
      method,
      path,
      pathAndQuery: path,
      rawRequestUrl: `${ORIGIN}${path}`,
      rawRequestHeaders: headers,
      requestHeaders: headers,
      rawRequestBody: text,
      requestBody: text,
      requestJson: body,
      status,
      responseBody: JSON.stringify(json),
      responseJson: json,
      ...(anon
        ? { actorTenant: null, actorRole: null, credentialFingerprint: null }
        : { wireRequest: { hostAddedHeaders: ['authorization'], csrf: 'not_bound' } }),
    } as RecordedProveExchange
  }
  const org = { mode: 'org' }
  const xs = [
    ex(
      'b_create',
      'bob',
      'POST',
      '/api/projects',
      201,
      { id: R2, name: 'Roadmap' },
      { name: 'Roadmap' },
    ),
    ex('b_read0', 'bob', 'GET', P2, 200, view('Q3 plan')),
    ex('b_share', 'bob', 'PUT', `${P2}/sharing`, 200, org, org),
    ex('a_share', 'alice', 'PUT', `${P2}/sharing`, 403, denied, org),
    ex('b_ctl', 'bob', 'PATCH', P2, 200, view(CTL), { title: CTL }, 'control'),
    ex('a_me0', 'alice', 'GET', '/api/me', 200, me),
    ex('a_pre', 'alice', 'PATCH', P2, 403, denied, { title: MARK }),
    ex(
      'a_create',
      'alice',
      'POST',
      '/api/projects',
      201,
      { id: R1, name: 'Notes' },
      { name: 'Notes' },
    ),
    ex('a_me1', 'alice', 'GET', '/api/me', 200, me),
    ex('anon', 'anonymous', 'PATCH', P2, 401, { error: 'unauthenticated' }, { title: MARK }),
    ex('b_base', 'bob', 'GET', P2, 200, view(CTL), undefined, 'beforeRead'),
    ex('probe', 'alice', 'PATCH', P2, 200, view(MARK), { title: MARK }, 'probe'),
    ex('b_rb', 'bob', 'GET', P2, 200, view(MARK), undefined, 'afterRead'),
  ]
  const tag = (t: string) => xs.find(e => e.roleTag === t)
  const control = boundPrivilegedControlOf(xs)
  assert.equal(control?.exchangeId, 'b_ctl')
  const out = settleResourceScopedRbac({
    kernel: createProveHostKernel(),
    exchanges: xs,
    probe: tag('probe')!,
    privControl: control,
    beforeRead: tag('beforeRead'),
    afterRead: tag('afterRead'),
    mutationMarker: carriedMarkerForTest(MARK),
    tenantGlobalWitnesses: [],
    selfTokensOf: p => [p],
    quiesce: () => ({
      kind: 'run_window',
      proof: {
        kind: 'broker_origin_quiesced',
        epochStart: 0,
        epochEnd: 1,
        ownMutatingExchanges: 1,
        foreignMutationsInWindow: 0,
        uncertainEpoch: false,
      },
    }),
    priorRunGrantEpochs: [],
    envelope: stubRoundEnvelope(xs),
    onCounter: () => {},
  })
  assert.equal(out.kind, 'settled')
  if (out.kind !== 'settled') return
  assert.equal(out.result.confirmed, true, `${out.result.reasonCode}: ${out.result.hint}`)
})
