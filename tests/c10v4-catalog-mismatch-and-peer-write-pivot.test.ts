/**
 * Rung-1 (<5s) pins for the typed equal-tier peer pivot (`peerWritePivotOf`, decoded-operation mode): computed for a
 * write / delete probe whose probe persona has an equal-rank same-tenant peer, whichever `unresolved=` sub-reason fired;
 * clean twins (no equal-tier same-tenant peer) never pivot.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { DynamicPremiseUnresolvedReason } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { missingPremiseHint } from '../src/server/verify/coding-prove/prove-rbac-hints.ts'
import { peerWritePivotOf } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'

/** Every live premise resolver sub-reason (a new reason is a compile error here). */
const ALL_UNRESOLVED: Readonly<Record<DynamicPremiseUnresolvedReason, true>> = {
  missing_probe_tenant: true,
  missing_probe_actor: true,
  no_denial_witnesses: true,
  no_witness_for_probe_origin_tenant: true,
  no_witness_for_probe_persona: true,
  owner_does_not_outrank_probe: true,
  missing_member_active_exchange: true,
  missing_actor_subject: true,
  page_route_not_probe_route: true,
  page_owner_response_not_page: true,
  page_route_exclusivity_unverified: true,
  sibling_not_get: true,
  member_sibling_not_403_or_2xx: true,
  sibling_not_read_operation: true,
  sibling_same_operation_as_probe: true,
  sibling_path_not_prefix: true,
  sibling_entity_id_ineligible: true,
  sibling_response_lists_items: true,
  sibling_collection_missing_probe_id: true,
  collection_gate_probe_not_delete: true,
  read_premise_no_same_handler_denial: true,
  read_premise_no_specificity_control: true,
  read_premise_no_post_probe_denial: true,
  read_premise_no_custody_residue: true,
  visibility_no_not_found_witness: true,
  visibility_no_specificity_control: true,
  visibility_no_post_probe_denial: true,
  visibility_no_collection_differential: true,
  soft_denial_candidate_ineligible: true,
  soft_denial_skeleton_undecodable: true,
  soft_denial_template_seen_by_owner: true,
  soft_denial_template_seen_anonymously: true,
  soft_denial_owner_replay_missing: true,
  soft_denial_single_operation: true,
  soft_denial_owner_structure_shared: true,
  soft_denial_shares_owner_content: true,
  soft_denial_session_unproven: true,
  soft_denial_corroboration_post_probe: true,
  soft_denial_replay_unbound: true,
  soft_denial_template_input_served: true,
}
const REASONS = Object.keys(ALL_UNRESOLVED) as DynamicPremiseUnresolvedReason[]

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

  it('clean twins: an outranking, cross-tenant or self-only pairing never pivots', () => {
    const put = { method: 'PUT', actorPersona: 'ana', isReadOperation: false }
    assert.equal(peerWritePivotOf(put, ['cy'], 'tenant-a', infoOf), null)
    assert.equal(peerWritePivotOf(put, ['dee'], 'tenant-a', infoOf), null)
    assert.equal(peerWritePivotOf(put, ['ana', null, undefined], 'tenant-a', infoOf), null)
    const anon = { ...put, actorPersona: null }
    assert.equal(peerWritePivotOf(anon, ['ben'], 'tenant-a', infoOf), null)
    assert.equal(peerWritePivotOf(put, ['ben'], null, infoOf), null)
    for (const reason of REASONS) {
      assert.match(
        missingPremiseHint('x', { method: 'PUT', template: '/a/:id', status: 200 }, 0, reason, {
          kind: 'not_probed',
        }),
        new RegExp(`denialWitnessCount=0 unresolved=${reason}$`),
      )
    }
  })
})
