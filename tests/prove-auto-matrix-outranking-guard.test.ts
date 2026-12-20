/**
 * P0-4a: the auto-matrix sweep never probes a row with a persona that outranks the owner by authority the declared
 * persona model establishes: a same-tenant higher-tier admin (`same_tenant_non_peer`) or a global-authority persona
 * (declared rank above every tenant role, e.g. `superadmin`). Every genuine cross-tenant peer (equal rank, unranked /
 * opaque role, or another tenant's tenant-scoped admin: no parent-tenant link is attested) and every lower-privilege
 * prober stays a probe.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  holdsGlobalAuthorityOver,
  sweepProbesOf,
} from '../src/server/verify/coding-prove/prove-auto-matrix.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

const persona = (id: string, tenant: string, role: string | null): CodingProvePersonaInfo => ({
  id,
  tenant,
  role,
  authenticated: true,
  routingHeaders: {},
})

const PERSONAS = [
  persona('alice', 'tenant-a', 'member'),
  persona('alice_admin', 'tenant-a', 'admin'),
  persona('global', 'tenant-platform', 'superadmin'),
  persona('bob', 'tenant-b', 'member'),
  persona('vera', 'tenant-c', 'viewer'),
  persona('opaque', 'tenant-d', 'Billing Manager'),
  persona('admin_b', 'tenant-b2', 'admin'),
  persona('owner_e', 'tenant-e', 'owner'),
  persona('root_e', 'tenant-e2', 'superadmin'),
]

/** The round's persona view: no host-held sessions, no disposable pool users (every configured persona visible). */
const core = {
  personaMap: new Map(PERSONAS.map(p => [p.id, p])),
  hostPersonaSessions: new Map(),
  disposablePool: { vaultUsers: new Map() },
} as unknown as ProveHostCore
const round = {} as RoundState
const of = (id: string) => PERSONAS.find(p => p.id === id)!
const sorted = (xs: readonly string[]) => [...xs].sort()

describe('sweepProbesOf: outranking authority is never an auto-matrix prober', () => {
  it('excludes a global superadmin and a same-tenant admin probing a lower-rank member owner', () => {
    const probes = sweepProbesOf(core, round, of('alice'))
    assert.ok(!probes.includes('global') && !probes.includes('root_e'), probes.join(','))
    assert.ok(!probes.includes('alice_admin'), probes.join(','))
    assert.equal(holdsGlobalAuthorityOver(of('alice'), of('global')), true)
    assert.equal(holdsGlobalAuthorityOver(of('owner_e'), of('global')), true)
  })

  it('keeps equal-rank peers, lower-privilege, unranked and other-tenant tenant-scoped admin probers', () => {
    assert.deepEqual(sorted(sweepProbesOf(core, round, of('alice'))), [
      'admin_b',
      'bob',
      'opaque',
      'owner_e',
      'vera',
    ])
    assert.equal(holdsGlobalAuthorityOver(of('alice'), of('admin_b')), false)
    assert.equal(holdsGlobalAuthorityOver(of('alice'), of('owner_e')), false)
    // A lower-privilege prober (member / viewer) of an admin owner, and an equal-rank superadmin peer, stay probes.
    const adminProbes = sweepProbesOf(core, round, of('admin_b'))
    for (const id of ['alice', 'bob', 'vera', 'opaque', 'owner_e'])
      assert.ok(adminProbes.includes(id), `${id} missing from ${adminProbes.join(',')}`)
    assert.ok(!adminProbes.includes('global'), adminProbes.join(','))
    assert.ok(sweepProbesOf(core, round, of('root_e')).includes('global'))
  })

  it('an undeclared owner rank never orders the pair (fail safe: the global admin stays a probe)', () => {
    const probes = sweepProbesOf(core, round, of('opaque'))
    assert.ok(probes.includes('global') && probes.includes('root_e'), probes.join(','))
    assert.equal(holdsGlobalAuthorityOver(of('opaque'), of('global')), false)
  })
})
