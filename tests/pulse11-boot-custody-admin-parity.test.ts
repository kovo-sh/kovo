/**
 * PULSE11-P0 recon-lane admin custody (`<5s`, `$0`, zero LLM): a `shared_any` admin-tier account never explores while
 * two non-elevated recon actors exist, and is re-admitted in roster order only up to the two-account differential floor
 * (`exploreReconPersonasOf`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { PersonaCustodyPolicy } from '../src/domain/persona.ts'
import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { exploreReconPersonasOf } from '../src/server/verify/coding-prove/support/boot-persona-custody.ts'

const persona = (id: string, role: string, custody: PersonaCustodyPolicy): SwarmFloorPersona => ({
  id,
  authenticated: true,
  tenant: `tenant-${id}`,
  role,
  custody,
})
const ANON: SwarmFloorPersona = { id: 'anonymous', authenticated: false, tenant: null, role: null }

const exploreIds = (roster: readonly SwarmFloorPersona[]): readonly string[] =>
  exploreReconPersonasOf(roster).map(p => p.id)

describe('PULSE11: the explore recon-lane custody rule', () => {
  it('>= 2 non-elevated accounts: the shared_any admin is excluded', () => {
    const roster = [
      persona('admin', 'admin', 'shared_any'),
      persona('member_a', 'member', 'shared_any'),
      persona('member_b', 'member', 'shared_any'),
      ANON,
    ]
    assert.deepEqual(exploreIds(roster), ['member_a', 'member_b', 'anonymous'])
  })

  it('< 2 non-elevated accounts: the differential floor re-admits the admin in roster order', () => {
    const roster = [
      persona('member_a', 'member', 'shared_any'),
      persona('admin', 'admin', 'shared_any'),
      persona('owner', 'owner', 'shared_any'),
    ]
    assert.deepEqual(exploreIds(roster), ['member_a', 'admin'])
  })

  it('>= 2 recon_only seats: only the seats explore', () => {
    const roster = [
      persona('admin', 'admin', 'shared_any'),
      persona('member_a', 'member', 'shared_any'),
      persona('recon_r1', 'member', 'recon_only'),
      persona('recon_r2', 'admin', 'recon_only'),
      persona('prove_p1', 'member', 'prove_lane'),
      ANON,
    ]
    assert.deepEqual(exploreIds(roster), ['recon_r1', 'recon_r2', 'anonymous'])
  })
})
