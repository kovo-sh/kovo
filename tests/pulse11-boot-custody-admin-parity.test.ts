/**
 * PULSE11-P0 boot custody admin parity (`<5s`, `$0`, zero LLM): the pre-Root boot (`swarmFloorPersonasOf`) sends as
 * exactly the personas an interactive explore round does (`exploreReconPersonasOf`), so a `shared_any` admin-tier
 * account never crawls pre-Root while two non-elevated recon actors exist, and is re-admitted in roster order only up
 * to the two-account differential floor.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { PersonaCustodyPolicy } from '../src/domain/persona.ts'
import {
  type SwarmFloorPersona,
  swarmFloorPersonasOf,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { exploreReconPersonasOf } from '../src/server/verify/coding-prove/support/boot-persona-custody.ts'

const persona = (id: string, role: string, custody: PersonaCustodyPolicy): SwarmFloorPersona => ({
  id,
  authenticated: true,
  tenant: `tenant-${id}`,
  role,
  custody,
})
const ANON: SwarmFloorPersona = { id: 'anonymous', authenticated: false, tenant: null, role: null }

const bootIds = (roster: readonly SwarmFloorPersona[]): readonly string[] => {
  const floor = swarmFloorPersonasOf(roster)
  return floor.kind === 'roster' ? floor.personas.map(p => p.id) : []
}
const exploreIds = (roster: readonly SwarmFloorPersona[]): readonly string[] =>
  exploreReconPersonasOf(roster).map(p => p.id)

describe('PULSE11: pre-Root boot shares the explore recon-lane custody rule', () => {
  it('>= 2 non-elevated accounts: the boot excludes the shared_any admin, like explore', () => {
    const roster = [
      persona('admin', 'admin', 'shared_any'),
      persona('member_a', 'member', 'shared_any'),
      persona('member_b', 'member', 'shared_any'),
      ANON,
    ]
    assert.deepEqual(bootIds(roster), ['member_a', 'member_b', 'anonymous'])
    assert.deepEqual(bootIds(roster), exploreIds(roster))
  })

  it('< 2 non-elevated accounts: the differential floor re-admits the admin in roster order', () => {
    const roster = [
      persona('member_a', 'member', 'shared_any'),
      persona('admin', 'admin', 'shared_any'),
      persona('owner', 'owner', 'shared_any'),
    ]
    assert.deepEqual(bootIds(roster), ['member_a', 'admin'])
    assert.deepEqual(bootIds(roster), exploreIds(roster))
  })

  it('>= 2 recon_only seats: the boot sends only as the seats', () => {
    const roster = [
      persona('admin', 'admin', 'shared_any'),
      persona('member_a', 'member', 'shared_any'),
      persona('recon_r1', 'member', 'recon_only'),
      persona('recon_r2', 'admin', 'recon_only'),
      persona('prove_p1', 'member', 'prove_lane'),
      ANON,
    ]
    assert.deepEqual(bootIds(roster), ['recon_r1', 'recon_r2', 'anonymous'])
    assert.deepEqual(bootIds(roster), exploreIds(roster))
  })
})
