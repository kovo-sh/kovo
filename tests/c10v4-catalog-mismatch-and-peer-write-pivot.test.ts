/**
 * Rung-1 (<5s) pins for two settlement-hint pivots (advisory text only; every verdict stays the kernel's):
 *   - `probe_target_object_mismatch` on a probe that addressed an id no recorded app response issued (an external
 *     catalog / reference id) carries one terminal `probe_target_external_id_pivot` naming the server-minted instance
 *     id (or how to mint one) and the write-mode pivot, so the agent stops re-running the same unissued id;
 *   - the typed equal-tier peer pivot (`peerWritePivotOf`, decoded-operation mode) is computed for a write / delete probe
 *     whose probe persona has an equal-rank same-tenant peer, whichever `unresolved=` sub-reason fired; clean twins (no
 *     equal-tier same-tenant peer) never pivot.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { DynamicPremiseUnresolvedReason } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { tenancyAnchorFactsNote } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { missingPremiseHint } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import { peerWritePivotOf } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'

const CANARY = 'kovo_tc_DDDDDDDDDDDDDDDDDDDDDDDDDDDD'
const CODE = 'probe_target_object_mismatch'
const OWNER = { actorPersona: 'org_a', actorTenant: 'tenant-a', credentialFingerprint: 'fp-a' }
const PROBER = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }

function exchange(over: Partial<RecordedProveExchange> & { seq: number }): RecordedProveExchange {
  const path = over.path ?? '/'
  return {
    exchangeId: `x${over.seq}`,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorRole: 'admin',
    usedHandles: [],
    ...OWNER,
    ...over,
  }
}

const json = (v: unknown) => ({
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(v),
  responseJson: v,
})

describe('probe_target_object_mismatch: terminal external-catalog id pivot', () => {
  const create = exchange({
    seq: 1,
    method: 'POST',
    path: '/api/tracked',
    status: 201,
    roleTag: 'victimSetup',
    ...json({ id: 'trk_5e1a90', title: CANARY }),
  })
  const external = exchange({
    seq: 2,
    path: '/api/details/catalog/603',
    roleTag: 'probe',
    ...PROBER,
    ...json({ title: 'x' }),
  })

  it('names the unissued id, the server-minted instance id and the write-mode pivot', () => {
    const note = tenancyAnchorFactsNote([create, external], create, external, CANARY, null, CODE)
    assert.match(
      note,
      /\nprobe_target_external_id_pivot: probe #2 \[probe\] HTTP 200 addressed \["603"\]/,
    )
    assert.match(
      note,
      /an unchanged re-run with this id repeats this veto every round: stop retrying it/,
    )
    assert.match(note, /address the server-minted instance id "trk_5e1a90" \(from #1/)
    assert.match(note, /or pivot to write mode/)
    assert.equal(note.match(/probe_target_external_id_pivot:/g)?.length, 1)
  })

  it('without a recorded instance id, it says how to mint one', () => {
    const bare = { ...create, ...json({ ok: true }), requestBody: `{"title":"${CANARY}"}` }
    const note = tenancyAnchorFactsNote([bare, external], bare, external, CANARY, null, CODE)
    assert.match(note, /probe_target_external_id_pivot:/)
    assert.match(note, /create the instance first when none is recorded/)
  })

  it('clean twins: an app-issued probe id, or another code, carries no pivot', () => {
    const issued = exchange({
      seq: 2,
      path: '/api/tracked/trk_77ab30',
      roleTag: 'probe',
      ...PROBER,
      ...json({ title: 'x' }),
    })
    const list = exchange({ seq: 1, path: '/api/tracked', ...json([{ id: 'trk_77ab30' }]) })
    const reseq = { ...create, seq: 0, exchangeId: 'x0' }
    const note = tenancyAnchorFactsNote([reseq, list, issued], reseq, issued, CANARY, null, CODE)
    assert.doesNotMatch(note, /probe_target_external_id_pivot/)
    const other = tenancyAnchorFactsNote(
      [create, external],
      create,
      external,
      CANARY,
      null,
      'victim_anchor_unverified',
    )
    assert.doesNotMatch(other, /probe_target_external_id_pivot/)
  })
})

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
