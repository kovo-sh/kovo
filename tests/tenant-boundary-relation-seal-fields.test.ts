/**
 * pmr-971f05dc5887 / pmr-a69747892221: the tenancy kernel's platform-scope seal reads only actor members the host's
 * exchange producers actually set (`actorPersona` / `actorTenant` / `actorRole` / `credentialFingerprint`, stamped by
 * the prove-host exchange commit). An optional kernel-only member no producer writes (the removed
 * `actorPlatformScope?: boolean`) is a hollow seam whose absence silently falls back, so it must never be read.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  assessTenantBoundaryRelation,
  proberScopeReject,
  UNATTESTED_TENANT_HIERARCHY,
  type BoundaryActor,
} from '../src/server/kernel/support/tenant-boundary-relation.ts'

// Compile-time: every BoundaryActor member is a member of the kernel exchange the real callers pass.
type UnproducedActorMember = Exclude<keyof BoundaryActor, keyof TenancyCanaryExchange>
const everyMemberProduced: [UnproducedActorMember] extends [never] ? true : false = true

/** The actor members the host stamps on every committed exchange. */
const PRODUCED = new Set(['actorPersona', 'actorTenant', 'actorRole', 'credentialFingerprint'])

function spy<T extends object>(target: T, reads: Set<string>): T {
  return new Proxy(target, {
    get(t, k, r) {
      if (typeof k === 'string') reads.add(k)
      return Reflect.get(t, k, r) as unknown
    },
    has(t, k) {
      if (typeof k === 'string') reads.add(k)
      return Reflect.has(t, k)
    },
  })
}

const actor = (persona: string, tenant: string, role: string): BoundaryActor => ({
  actorPersona: persona,
  actorTenant: tenant,
  actorRole: role,
  credentialFingerprint: `fp-${persona}`,
})

test('platform-scope seal reads only host-produced actor members (no hollow optional fallback)', () => {
  assert.equal(everyMemberProduced, true)
  const reads = new Set<string>()
  const owner = spy(actor('a', 't1', 'owner'), reads)
  const prober = spy(actor('b', 't2', 'member'), reads)
  const hop = spy(actor('b', 't2', 'member'), reads)
  const rel = assessTenantBoundaryRelation(
    owner,
    prober,
    { sameTenantPeer: 'not_claimed' },
    UNATTESTED_TENANT_HIERARCHY,
  )
  assert.equal(rel.kind, 'cross_tenant')
  assert.equal(proberScopeReject(prober, [hop]), null)
  const unproduced = [...reads].filter(k => !PRODUCED.has(k))
  assert.deepEqual(
    unproduced,
    [],
    `seal read members no exchange producer sets: ${unproduced.join(', ')}`,
  )
  // The one seal path still rejects a produced platform-scope role on the prober or a same-principal hop.
  assert.equal(proberScopeReject(actor('b', 't2', 'Super Admin'), []), 'prober_platform_scope')
  assert.equal(
    proberScopeReject(actor('b', 't2', 'member'), [actor('b', 't2', 'super-admin@t2')]),
    'prober_platform_scope',
  )
})
