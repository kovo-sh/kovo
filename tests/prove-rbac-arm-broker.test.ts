/**
 * Rung-1 (<5s, $0, no network) pin: the RBAC arm broker carries its host-brokered `memberAlive` read outcome as the
 * required `aliveProbe` fact, and the missing-premise hint renders it (` aliveProbe=<kind>[:<reason>]`) only when the
 * broker actually ran the alive read.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import type { LiveDynamicDenialWitness } from '../src/server/verify/inline/live-dynamic-role-premises-helpers.ts'
import type { ProveRoleWitnessPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { completeRbacCausalArms } from '../src/server/verify/coding-prove/prove-rbac-arm-broker.ts'
import { missingPremiseHint } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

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
