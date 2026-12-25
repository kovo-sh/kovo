/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for the prove host's RBAC premise cascade (the host-verified premise reaching
 * the UNTOUCHED `intra_tenant_rbac` kernel is the live wire denial witness; the static AST guard verifier is retired):
 *   - a named anchor never binds nor aborts the round: with no wire witness the kernel's
 *     `missing_role_restriction_premise` carries the `guard_anchor_unavailable` stage and the coverage classifier keeps
 *     the obligation `open` (plain absence stays `not_applicable`); a bound live wire witness supersedes the anchor.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { describe, it } from 'node:test'
import { classifyProveOutcome } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import type { IntraTenantRbacInput } from '../src/server/kernel/index.ts'
import type { ProveRoleWitnessPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const MARK = 'kovo_rb_3f1c9a7e5d2b4c6a8e0f1d3b5a7c9e2f'
const SETTINGS = '/api/admin/settings'
const ENTITY = '/api/projects/prj-owner-77'
const STALE = { anchor: 'src/routes/admin.ts:1', scope: 'target' } as const
const personas = [
  { id: 'owner', tenant: 'tenant-a', role: 'admin' },
  { id: 'member', tenant: 'tenant-a', role: 'member' },
]

const ex = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  extra: { roleTag?: string; body?: unknown } = {},
): RecordedProveExchange => {
  const anon = actorPersona === 'anonymous'
  const requestBody = extra.body === undefined ? undefined : JSON.stringify(extra.body)
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: requestBody,
    requestHeaders: { accept: 'application/json' },
    requestBody,
    requestJson: extra.body,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(responseJson),
    responseJson,
    actorPersona,
    actorTenant: anon ? null : 'tenant-a',
    actorRole: anon ? null : (personas.find(p => p.id === actorPersona)?.role ?? null),
    credentialFingerprint: anon ? null : `fp-${actorPersona}`,
    usedHandles: [],
    ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
  } as RecordedProveExchange
}

/** Wire role-order pair, admin control write, before read, member probe write carrying the host marker (lands), anon control, after read. */
function round(path = SETTINGS): RecordedProveExchange[] {
  const write = (id: string, seq: number, who: string, status: number, v: string, tag?: string) =>
    ex(id, seq, who, 'POST', path, status, status === 200 ? { motd: v } : { error: 'no' }, {
      body: { motd: v },
      ...(tag ? { roleTag: tag } : {}),
    })
  // WRU-K4c: a substantive admin read the member is forbidden is the wire owner > member order (no role ladder).
  const users = [{ id: 'u-1001', email: 'admin@example.test' }]
  return [
    ex('sib-own', 1, 'owner', 'GET', '/api/admin/users', 200, users),
    ex('sib-mem', 2, 'member', 'GET', '/api/admin/users', 403, { error: 'forbidden' }),
    write('priv', 3, 'owner', 200, 'owner-set', 'privilegedControl'),
    ex('before', 4, 'owner', 'GET', path, 200, { motd: 'owner-set' }, { roleTag: 'beforeRead' }),
    write('probe', 5, 'member', 200, MARK, 'probe'),
    write('anon', 6, 'anonymous', 401, 'anon'),
    ex('after', 7, 'owner', 'GET', path, 200, { motd: MARK }, { roleTag: 'afterRead' }),
  ]
}

async function settle(opts: {
  readonly exchanges: RecordedProveExchange[]
  readonly roleWitnesses?: ProveRoleWitnessPort
}) {
  const counters = new Map<string, number>()
  const inputs: IntraTenantRbacInput[] = []
  let premise: IntraTenantRbacInput['premise'] | null = null
  let kernelCalls = 0
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas,
      personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: opts.roleWitnesses ?? { kind: 'unavailable', reason: 'test_no_ledger' },
      ensureAnonControl: async () => undefined,
      scriptGuardAnchor: null,
      kernelSnapshots: {
        kind: 'bound',
        onRbacKernel: input => {
          kernelCalls += 1
          premise = input.premise ?? null
          inputs.push(input)
        },
        onTenancyCanaryEvaluated: () => undefined,
        onProjectorSettled: () => undefined,
        onCausalProofEvaluated: () => undefined,
        onScenarioOracleEvaluated: () => undefined,
        onDirectKernelEvaluated: () => undefined,
      },
      onCounter: n => void counters.set(n, (counters.get(n) ?? 0) + 1),
      hostOrder: sequentialRoundHostOrder(() => opts.exchanges),
      factLogSeqOf: preRoundFactLogTestSeq(() => opts.exchanges),
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    opts.exchanges,
    { oracle: 'intra_tenant_rbac', script: '', guardAnchor: STALE },
    undefined,
    markerMintForTest(MARK),
    [],
  )
  return {
    out,
    premise: premise as IntraTenantRbacInput['premise'] | null,
    counters,
    kernelCalls,
    inputs,
  }
}

describe('RBAC premise cascade: a failing named guard anchor is advisory, never an early abort', () => {
  it('no wire premise: missing_role_restriction_premise keeps the guard_anchor_* stage -> obligation open', async () => {
    const res = await settle({ exchanges: round() })
    assert.equal(res.out.confirmed, false)
    assert.equal(res.kernelCalls, 1, 'the round reaches the kernel instead of aborting')
    assert.equal(res.premise, null)
    assert.equal(res.out.reasonCode, 'missing_role_restriction_premise')
    const stage = 'guard_anchor_unavailable'
    assert.equal(res.out.failedStage, stage)
    assert.equal(res.counters.get(`coding_prove.rbac.guard_anchor_fallthrough.${stage}`), 1)
    assert.match(res.out.hint ?? '', new RegExp(`guard_anchor_fallthrough=${stage}`))
    assert.equal(classifyProveOutcome(res.out), 'open')
    assert.equal('premise' in res.inputs[0]!, false)
    assert.equal('targetTenant' in res.inputs[0]!, false, 'no premise, so no tenant claim')
  })

  it('the kernel transcript holds each recorded exchange once, by id', async () => {
    const exchanges = round()
    const ids = exchanges.map(e => e.exchangeId)
    const { inputs } = await settle({ exchanges: [...exchanges, { ...exchanges.at(-1)! }] })
    const [input] = inputs
    assert.deepEqual(
      input?.transcript?.map(e => e.exchangeId),
      ids,
    )
    assert.ok(input?.transcript?.includes(input.probeExchange), 'a slot reads the transcript copy')
    assert.deepEqual(input?.priorRunGrants, [])
  })

  it('the bound live wire denial witness settles first (anchor superseded)', async () => {
    const ledger = new LiveRoleDenialLedger({
      custodyOf: k => (k === 'member' ? ['member@example.test'] : ['owner@example.test']),
    })
    const live = (id: string, who: string, o: Partial<LiveRoleDenialExchange>) =>
      ledger.recordExchange({
        dispatchedAfter: ledger.dispatchOrder(),
        exchangeId: id,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: ENTITY,
        status: 200,
        credKey: who,
        tenant: 'tenant-a',
        requestHeaders: { accept: 'application/json' },
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ id: 'prj-owner-77', name: 'roadmap' }),
        attestedAuthHeaders: ['cookie'],
        sessionGeneration: `gen-${who}`,
        ...o,
      })
    live('w-own', 'owner', {})
    live('w-mem', 'member', { status: 403, responseBody: JSON.stringify({ error: 'forbidden' }) })
    live('w-alive', 'member', {
      pathAndQuery: '/api/me',
      responseBody: JSON.stringify({ id: 'usr-member-3', email: 'member@example.test' }),
    })
    const res = await settle({
      roleWitnesses: createRoleWitnessPort(ledger),
      exchanges: round(`${ENTITY}/settings`),
    })
    assert.equal(res.out.confirmed, true, `${res.out.reasonCode}: ${res.out.hint}`)
    assert.equal(
      (res.out.receipt?.evidence as { premiseKind?: string }).premiseKind,
      'dynamic_sibling_denial',
    )
    const [input] = res.inputs
    assert.equal(input?.targetTenant, 'tenant-a', 'the premise is claimed over the probe tenant')
    const ids = input?.transcript?.map(e => e.exchangeId) ?? []
    assert.ok(ids.includes('w-mem'), 'the injected ledger witness joins the transcript')
    assert.equal(new Set(ids).size, ids.length)
    assert.equal(res.counters.get('coding_prove.rbac.guard_anchor_superseded'), 1)
    assert.equal(
      res.counters.get('coding_prove.rbac.guard_anchor_fallthrough.guard_anchor_unavailable'),
      undefined,
    )
  })
})

describe('coverage classifier: missing role premise is open only when an anchor candidate was rejected', () => {
  const code = 'missing_role_restriction_premise'
  it('missing premise + guard_anchor_* stage -> open', () => {
    assert.equal(
      classifyProveOutcome({
        confirmed: false,
        reasonCode: code,
        failedStage: 'guard_anchor_vacuous_guard',
      }),
      'open',
    )
  })
  it('plain absence on a genuinely unguarded route -> not_applicable', () => {
    assert.equal(
      classifyProveOutcome({ confirmed: false, reasonCode: code, failedStage: code }),
      'not_applicable',
    )
    assert.equal(classifyProveOutcome({ confirmed: false, reasonCode: code }), 'not_applicable')
  })
  it('a guard_anchor_* stage never demotes a settled non-premise verdict', () => {
    assert.equal(
      classifyProveOutcome({
        confirmed: false,
        reasonCode: 'probe_not_ok',
        failedStage: 'guard_anchor_vacuous_guard',
      }),
      'enforced_control',
    )
  })
})
