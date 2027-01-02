/**
 * The functions over `RoundRejectFacts` (`layer: verify`): scrub every target-derived string leaf, and attach the facts to a
 * rejecting settlement result.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { MintFreeMissSubreason } from './prove-reject-facts-causal.ts'
import type { TwinRequestFingerprint } from './prove-reject-facts-differential.ts'
import type { ResolvedProtocolCustodySubGap } from './prove-reject-facts-protocol.ts'
import type { RoundRejectFacts } from './prove-reject-facts-union.ts'

function subGapLeaves(
  g: ResolvedProtocolCustodySubGap,
  leaf: (s: string) => string,
): ResolvedProtocolCustodySubGap {
  switch (g.gap) {
    case 'arm_target_mismatch':
      return { ...g, expected: leaf(g.expected), observed: leaf(g.observed) }
    case 'restricted_premise_missing':
      return { ...g, operation: leaf(g.operation), fieldPath: g.fieldPath.map(leaf) }
    case 'role_arm_missing':
    case 'mint_missing':
    case 'param_missing':
    case 'param_malformed':
    case 'token_custody':
    case 'arm_order':
    case 'credential_unbound':
    case 'ambiguous_csrf_control':
      return g
    default:
      return assertNever(g, 'protocol custody sub-gap')
  }
}

function mintFreeMissLeaves(
  miss: MintFreeMissSubreason,
  leaf: (s: string) => string,
): MintFreeMissSubreason {
  switch (miss.kind) {
    case 'kernel_primitive':
      return { ...miss, reason: leaf(miss.reason) }
    case 'kernel_obligation':
      return { ...miss, code: leaf(miss.code) }
    case 'unarmed':
    case 'unjudged':
      return miss
    default:
      return assertNever(miss, 'mint-free miss sub-reason')
  }
}

const fingerprintLeaves = (
  f: TwinRequestFingerprint,
  leaf: (s: string) => string,
): TwinRequestFingerprint => ({
  persona: f.persona,
  page:
    f.page === null
      ? null
      : { origin: leaf(f.page.origin), pathTemplate: leaf(f.page.pathTemplate) },
  queryKeys: f.queryKeys === null ? null : f.queryKeys.map(leaf),
})

/**
 * `facts` with every target-derived string leaf passed through `leaf` (the rejection boundary's mint scrub, redact and
 * line ceiling). Host-minted ids, declared persona / role names and registered ceilings pass through unchanged.
 */
export function rejectFactsWithLeaves(
  facts: RoundRejectFacts,
  leaf: (s: string) => string,
): RoundRejectFacts {
  switch (facts.kind) {
    case 'role_premise_gap':
      return {
        ...facts,
        probePath: leaf(facts.probePath),
        writeDenialRoutes: facts.writeDenialRoutes.map(leaf),
        peerPivot: facts.peerPivot
          ? { ...facts.peerPivot, route: leaf(facts.peerPivot.route) }
          : null,
      }
    case 'object_binding_gap':
      return {
        ...facts,
        anchorRootIds: facts.anchorRootIds.map(leaf),
        locationStaticTail:
          facts.locationStaticTail === null ? null : leaf(facts.locationStaticTail),
        candidateIds: facts.candidateIds.map(leaf),
        observedIds: facts.observedIds.map(leaf),
      }
    case 'protocol_custody_gap':
      return { ...facts, subGap: subGapLeaves(facts.subGap, leaf) }
    case 'readback_shape_diff':
      return {
        ...facts,
        expectedKeys: facts.expectedKeys.map(leaf),
        observedKeys: facts.observedKeys.map(leaf),
      }
    case 'stored_twin_parity_drift':
      return {
        ...facts,
        probe: fingerprintLeaves(facts.probe, leaf),
        twin: fingerprintLeaves(facts.twin, leaf),
      }
    case 'false_arm_response':
      return { ...facts, arms: facts.arms.map(a => ({ ...a, body: leaf(a.body) })) }
    case 'field_scope_claim_gap':
      return { ...facts, contentType: facts.contentType === null ? null : leaf(facts.contentType) }
    case 'slot_variance_gap':
      return {
        ...facts,
        field: leaf(facts.field),
        controlValue: facts.controlValue === null ? null : leaf(facts.controlValue),
        probeValue: facts.probeValue === null ? null : leaf(facts.probeValue),
        fields: facts.fields.map(leaf),
      }
    case 'clean_twin_fired_gap':
      return { ...facts, controlUrl: leaf(facts.controlUrl) }
    case 'conservation_gap':
      return { ...facts, detail: leaf(facts.detail) }
    case 'mint_free_write_miss':
      return {
        ...facts,
        reason: leaf(facts.reason),
        detail: leaf(facts.detail),
        mintFreeMiss: mintFreeMissLeaves(facts.mintFreeMiss, leaf),
      }
    case 'owner_object_mismatch':
      return {
        ...facts,
        probedPath: leaf(facts.probedPath),
        ownerReadPath: leaf(facts.ownerReadPath),
      }
    case 'unborn_address_gap':
      return { ...facts, probePath: leaf(facts.probePath) }
    case 'unlisted_hop_reject':
      return { ...facts, hops: facts.hops.map(h => ({ ...h, path: leaf(h.path) })) }
    case 'grant_window_intruder':
      return { ...facts, intruders: facts.intruders.map(i => ({ ...i, path: leaf(i.path) })) }
    case 'canary_echo_exchanges':
      return { ...facts, echoes: facts.echoes.map(e => ({ ...e, path: leaf(e.path) })) }
    case 'phase_attribution_gap':
      return facts.refusal.kind === 'mixed_jar_lineage'
        ? { ...facts, refusal: { ...facts.refusal, jars: facts.refusal.jars.map(leaf) } }
        : facts
    case 'mutation_canary_unstored':
    case 'session_cookie_custody_gap':
    case 'policy_effect_sealed':
    case 'math_challenge_gap':
    case 'probe_silence':
    case 'twin_hydration_unsettled':
    case 'tenancy_topology_gap':
    case 'grant_veto':
    case 'role_slot_gap':
    case 'baseline_readback_unbound':
    case 'control_or_budget_gap':
    case 'causal_transition_gap':
    case 'causal_read_unarmed':
    case 'private_read_custody_gap':
    case 'public_veto':
    case 'seed_custody_fact':
    case 'stored_render_gap':
    case 'unwitnessed':
      return facts
    default:
      return assertNever(facts, 'round reject facts')
  }
}

/**
 * A settlement result with its typed witness family attached beside the hint (never inside it). A confirmation carries
 * no reject witness: `facts` attach only to a rejection, and `null` facts leave the result unchanged.
 */
export const withRejectFacts = <R extends { readonly confirmed: boolean }>(
  result: R,
  facts: RoundRejectFacts | null,
): R | (R & { readonly facts: RoundRejectFacts }) =>
  facts === null || result.confirmed ? result : { ...result, facts }
