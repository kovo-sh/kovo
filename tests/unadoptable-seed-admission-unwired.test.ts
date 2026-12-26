/**
 * pmr-890bfb919ff5 (R1 hollow wiring): no production rejection path emits an "unadoptable pre-seeded custody" code
 * (`unattested_read_seed`, `unattested_seed_lacks_non_entitlement`, `no_declared_fk_graph`, `owner_fk_unproven`) as a
 * `reasonCode`, so the dead `W5_unadoptable_seed_wire` admission gate and its `unseedable_custody` registrations were
 * removed. Pins that these producer-less codes are never classified as an admittable custody gap and never admit a
 * lead through the pre-close wire selector, so a gate keyed on them cannot silently return without a live producer.
 *
 * pmr-e839690f7a2a (duplicate R1 finding on the same arm): the removed arm only admitted candidates carrying a sealed
 * KIS capsule, so the null-snapshot case alone would pass on the pre-fix tree. The sealed case below pins that a fully
 * sealed W5-shaped candidate (owner read 2xx, member probe 2xx, anon 401) on those codes never admits a lead either.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/index.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { captureIntraTenantRbacSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const PRODUCERLESS = [
  'unattested_read_seed',
  'unattested_seed_lacks_non_entitlement',
  'no_declared_fk_graph',
  'owner_fk_unproven',
] as const

test('producer-less unadoptable-seed codes are not registered as an admittable custody gap', () => {
  for (const code of PRODUCERLESS)
    assert.notEqual(classifyKernelRejectCode(code), 'unseedable_custody', code)
})

function kx(
  id: string,
  seq: number,
  persona: string | null,
  status: number,
): IntraTenantRbacExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/items/seed-7',
    query: {},
    status,
    actorPersona: persona,
    actorTenant: persona ? 'tenant-a' : null,
    actorRole: persona === 'owner_a' ? 'owner' : persona ? 'member' : null,
    requestHeaders: persona ? { 'x-persona': persona } : {},
    responseBody: '{"id":"seed-7"}',
    responseJson: { id: 'seed-7' },
  }
}

test('a fully sealed cross-principal 2xx + anon 401 capsule on a producer-less seed code never admits a lead', () => {
  const owner = kx('owner_read', 1, 'owner_a', 200)
  const probe = kx('prb', 2, 'member_a', 200)
  const anon = kx('anon', 3, null, 401)
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    premise: null,
    privilegedControlExchange: owner,
    targetTenant: 'tenant-a',
    anonExchanges: [anon],
    transcript: [owner, anon],
  }
  const personas = [
    { handle: 'owner_a', tenantRef: 'tenant-a', role: 'owner' },
    { handle: 'member_a', tenantRef: 'tenant-a', role: 'member' },
  ]
  const snap = captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input), { personas })
  for (const reasonCode of PRODUCERLESS) {
    const verdict = { confirmed: false, reasonCode, rejectedBy: 'tenancy', reason: 'seed custody' }
    const row = {
      id: 'kis-row-1',
      snapshot: { ...snap, outcome: 'rejected' as const, reasonCode, verdict },
    }
    const { leads, drops } = selectWireLeads({ rows: [row], confirmed: [] })
    assert.equal(leads.length, 0, reasonCode)
    // The one code a registry still names (as `inconclusive`) drops by its class; the others are unregistered.
    const registered = reasonCode === 'unattested_seed_lacks_non_entitlement'
    const drop = registered ? 'reject_class_not_admissible' : 'reject_code_unregistered'
    assert.deepEqual(Object.fromEntries(drops), { [drop]: 1 }, reasonCode)
  }
})
