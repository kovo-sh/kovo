/**
 * Canary-less custody R2 (Item 1): the canary-less cross-tenant READ settlement (`layer: verify`), the read sibling of
 * `prove-canaryless-write-settlement.ts`. A `tenancy_canary` read round that binds no victim canary (no seed mint, no
 * adopted baseline) cannot reach the legacy tenancy kernel, but a prober read that serves a secret another tenant's
 * principal planted is still a causal disclosure claim. This module cites it as a `secret_mint` disclosure across the
 * `cross_tenant` boundary and settles it on `kernel.evaluateCausalProof` (`settleSensitiveDisclosureCausal`, the one
 * disclosure producer), BEFORE the settlement's missing-canary exit. The host only cites recorded exchanges:
 *  - the probe is the script's ONE `role: 'probe'` exchange (the exposure);
 *  - the plant is the UNIQUE pre-probe non-read exchange of another persona whose request carries a host-drawn string
 *    delta mint (`RoundState.deltaMints`, never a model-supplied value). None: `not_applicable` (the legacy diagnostic
 *    stands); several: `unarmed`;
 *  - the viewer baseline is the prober's latest send of the probe's exact request before the plant;
 *  - the field path is the ONE JSON leaf of the probe response spelling the mint verbatim (a host codec walk over a host
 *    value, never a key name); none or several: `unarmed`;
 *  - the anonymous control is the exposure's anonymous replay after the plant (`armPlannedAnonReplay`, a safe read), and the
 *    third-tenant `peer_denied` control is the producer's own broker arm (`armThirdTenantDenialControl`).
 * The kernel alone decides: a discharge relays as confirmed, a miss relays verbatim (`causalMissRejection`), and a host
 * producer miss is `causal_disclosure_unarmed` (the disclosure producer's own code) naming the missing leg.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import type { CanarylessWriteSettlement } from './prove-canaryless-write-settlement.ts'
import {
  latestRecorded,
  type DisclosureCodecPath,
  type SensitiveDisclosureCausalSpec,
} from './prove-causal-disclosure-producer.ts'
import { causalMissRejection } from './prove-causal-veto.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  citedArmsOf,
  settleSensitiveDisclosureCausal,
  unarmedControlGapOf,
} from './prove-sensitive-disclosure-route.ts'
import { confirmedSettlement, rejectedSettlement } from './prove-terminal-evidence.ts'
import { armPlannedAnonReplay } from './prove-neg-control-planner.ts'
import type { AnonControlCall } from './auto-armer/plan.ts'

/** The canary-less settlement of one read round (the write settlement's own two-state result). */
export type CanarylessReadSettlement = CanarylessWriteSettlement

const NOT_APPLICABLE: CanarylessReadSettlement = { kind: 'not_applicable' }

/** A host producer miss of the read claim (no kernel request was built). */
type ReadProducerMiss =
  | 'plant_ambiguous'
  | 'viewer_baseline_missing'
  | 'secret_leaf_unserved'
  | 'secret_leaf_ambiguous'

const sameRequest = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.origin === b.origin &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.pathAndQuery === b.pathAndQuery

/** Every JSON path whose string leaf spells `value` verbatim (object keys as strings, array positions as numbers). */
function leafPathsOf(doc: unknown, value: string): DisclosureCodecPath[] {
  const out: DisclosureCodecPath[] = []
  const stack: (readonly [unknown, DisclosureCodecPath])[] = [[doc, []]]
  for (let top = stack.pop(); top !== undefined; top = stack.pop()) {
    const [node, path] = top
    if (node === value) out.push(path)
    else if (Array.isArray(node)) node.forEach((child, i) => stack.push([child, [...path, i]]))
    else if (node !== null && typeof node === 'object')
      for (const [key, child] of Object.entries(node)) stack.push([child, [...path, key]])
  }
  return out
}

/** Settles a canary-less read round's disclosure claim (module doc). */
export async function settleCanarylessCausalRead(
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  probe: RecordedProveExchange,
  pathTemplate: string | undefined,
): Promise<CanarylessReadSettlement> {
  const mints = [...state.deltaMints.values()].flatMap(m => (m.kind === 'string' ? [m.value] : []))
  const plants = state.exchanges.filter(
    e =>
      e.seq < probe.seq &&
      e.actorPersona !== probe.actorPersona &&
      !isBodilessReadMethod(e.method.toUpperCase()) &&
      mints.some(v => (e.requestBody ?? '').includes(v)),
  )
  const unarmed = (reason: ReadProducerMiss): CanarylessReadSettlement => {
    core.onCounter?.(`coding_prove.causal_read.unarmed.${reason}`)
    const hint = `Host custody could not arm the canary-less causal read: ${reason}.`
    return {
      kind: 'settled',
      result: rejectedSettlement(pathTemplate, 'causal_disclosure_unarmed', hint),
    }
  }
  const [plant] = plants
  if (plant === undefined) return NOT_APPLICABLE
  if (plants.length > 1) return unarmed('plant_ambiguous')
  const lowBefore = latestRecorded(
    state.exchanges,
    e => e.actorPersona === probe.actorPersona && e.seq < plant.seq && sameRequest(e, probe),
  )
  if (lowBefore === undefined) return unarmed('viewer_baseline_missing')
  const secret = mints.filter(v => (plant.requestBody ?? '').includes(v))
  const paths = secret.flatMap(v => leafPathsOf(probe.responseJson, v))
  const [fieldPath] = paths
  if (fieldPath === undefined) return unarmed('secret_leaf_unserved')
  if (paths.length > 1) return unarmed('secret_leaf_ambiguous')
  // The producer cites the exposure's latest anonymous replay after the plant (a safe read: replayed after the probe).
  await armPlannedAnonReplay(core, state, call, probe)
  const spec: SensitiveDisclosureCausalSpec = {
    mode: 'secret_mint',
    plant: plant.exchangeId,
    lowBefore: lowBefore.exchangeId,
    exposure: probe.exchangeId,
    fieldPath,
    withheldPair: { kind: 'untagged' },
  }
  const settled = await settleSensitiveDisclosureCausal(core, state, spec)
  if (settled.kind === 'unarmed') {
    const rejected = rejectedSettlement(
      pathTemplate,
      'causal_disclosure_unarmed',
      `Host custody could not arm the canary-less causal read: ${settled.reason.kind}.`,
    )
    return {
      kind: 'settled',
      result: withRejectFacts(rejected, unarmedControlGapOf(settled.reason)),
    }
  }
  const { request, result } = settled
  if (!result.ok) {
    core.onCounter?.(`coding_prove.causal_read.vetoed.${result.rejectCode}`)
    return { kind: 'settled', result: causalMissRejection(pathTemplate, result) }
  }
  core.onCounter?.('coding_prove.causal_read.confirmed')
  const receipt = {
    oracle: 'tenancy_canary',
    mode: 'read',
    causalFamily: result.family,
    exchangeIds: citedArmsOf(request),
  }
  const confirmed = confirmedSettlement(
    result.verdict.confirmed,
    pathTemplate,
    result.verdict.reason,
    receipt,
  )
  return { kind: 'settled', result: confirmed }
}
