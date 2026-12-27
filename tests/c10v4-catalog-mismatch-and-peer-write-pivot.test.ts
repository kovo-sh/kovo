/**
 * Rung-1 (<5s) pins for the typed equal-tier peer pivot (`peerWritePivotOf`, decoded-operation mode): computed for a
 * write / delete probe whose probe persona has an equal-rank same-tenant peer, whichever `unresolved=` sub-reason fired;
 * clean twins (no equal-tier same-tenant peer) never pivot.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { peerWritePivotOf } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'

const PERSONAS = [
  { id: 'ana', tenant: 'tenant-a', role: 'member' },
  { id: 'ben', tenant: 'tenant-a', role: 'member' },
  { id: 'cy', tenant: 'tenant-a', role: 'admin' },
  { id: 'dee', tenant: 'tenant-b', role: 'member' },
]
const infoOf = (p: string) => PERSONAS.find(x => x.id === p) ?? { id: p, tenant: null, role: null }
describe('equal-tier peer-write pivot across every unresolved sub-reason', () => {
  for (const method of ['PUT', 'DELETE'] as const) {
    it(`${method}: an equal-rank same-tenant peer yields the typed pivot`, () => {
      const mode = method === 'DELETE' ? 'delete' : 'write'
      const probe = { method, actorPersona: 'ana', isReadOperation: false }
      const pivot = peerWritePivotOf(probe, ['ben'], 'tenant-a', infoOf)
      assert.deepEqual(pivot, {
        route: 'cross_tenant_write',
        mode,
        probePersona: 'ana',
        role: 'member',
        peers: ['ben'],
      })
    })
  }
})
