/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for the prove host's tenant-wide RBAC settlement of a served lower-role write:
 *   - with no recorded denial the round settles `effect_policy_open`, and the coverage classifier keeps the obligation
 *     `open`;
 *   - a recorded denial of ANOTHER operation is raw advice in the hint, never the boundary of the probed one.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { describe, it } from 'node:test'
import { classifyProveOutcome } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import type { ProveRoleWitnessPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://127.0.0.1:9'
const MARK = 'kovo_rb_3f1c9a7e5d2b4c6a8e0f1d3b5a7c9e2f'
const SETTINGS = '/api/admin/settings'
const ENTITY = '/api/projects/prj-owner-77'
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

function settle(opts: {
  readonly exchanges: RecordedProveExchange[]
  readonly roleWitnesses?: ProveRoleWitnessPort
}) {
  return settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas,
      personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      roleWitnesses: opts.roleWitnesses ?? { kind: 'unavailable', reason: 'test_no_ledger' },
      ensureAnonControl: async () => undefined,
      kernelSnapshots: {
        kind: 'bound',
        onTenancyCanaryEvaluated: () => undefined,
        onProjectorSettled: () => undefined,
        onCausalProofEvaluated: () => undefined,
        onScenarioOracleEvaluated: () => undefined,
        onDirectKernelEvaluated: () => undefined,
      },
      onCounter: () => undefined,
      hostOrder: sequentialRoundHostOrder(() => opts.exchanges),
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    opts.exchanges,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    markerMintForTest(MARK),
    [],
  )
}

describe('tenant-wide RBAC settlement: a served lower-role write', () => {
  it('no recorded denial: the open policy keeps the obligation open', async () => {
    const out = await settle({ exchanges: round() })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'effect_policy_open')
    assert.doesNotMatch(out.hint ?? '', /guard_anchor/)
    assert.match(out.hint ?? '', /^the target served the lower-role probe and never refused it: /)
    assert.match(out.hint ?? '', /denialWitnessCount=0 /)
    // The prove host relays the settlement's typed gap facts as the rejection witness the classifier reads.
    const witness = { kind: 'typed_fact', fact: out.facts }
    assert.equal(classifyProveOutcome({ ...out, rejectionFacts: { witness } }), 'open')
  })

  it("a recorded denial of another operation never confirms: it is the open policy's raw fact", async () => {
    const ledger = new LiveRoleDenialLedger({})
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
        requestHeaders: sentHeadersOf({ accept: 'application/json' }),
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ id: 'prj-owner-77', name: 'roadmap' }),
        attestedAuthHeaders: ['cookie'],
        ...custodyStamps({ sessionGeneration: `gen-${who}` }),
        ...o,
      })
    live('w-own', 'owner', {})
    live('w-mem', 'member', { status: 403, responseBody: JSON.stringify({ error: 'forbidden' }) })
    const out = await settle({
      roleWitnesses: createRoleWitnessPort(ledger),
      exchanges: round(`${ENTITY}/settings`),
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'effect_policy_open')
    assert.match(out.hint ?? '', /denialWitnessCount=1 writeDenialWitnesses=0/)
    assert.match(
      out.hint ?? '',
      /^the target served the lower-role probe; the host also recorded role denials on this origin and tenant: /,
    )
    assert.doesNotMatch(out.hint ?? '', /never refused/)
  })
})

describe('coverage classifier: a recorded guard_anchor_* stage keeps a missing role premise open', () => {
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
  it('absence over checked evidence -> not_applicable; with no attached premise facts -> open', () => {
    const fact = { kind: 'role_premise_gap', probeServed: true, denialWitnessCount: 1 }
    const rejectionFacts = { witness: { kind: 'typed_fact', fact } }
    const miss = { confirmed: false, reasonCode: code }
    assert.equal(classifyProveOutcome({ ...miss, rejectionFacts }), 'not_applicable')
    assert.equal(classifyProveOutcome({ ...miss, failedStage: code }), 'open')
    assert.equal(classifyProveOutcome(miss), 'open')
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
