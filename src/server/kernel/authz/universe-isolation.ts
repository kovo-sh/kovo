/**
 * AuthZ kernel, universe isolation (M1; pure, sync, zero wordlists, zero length caps). It proves two things:
 *  1. Closed round: the ledger is exactly what the universe served, and between the owner's plant and the probe only
 *     arms the round names ran. Any other hop refuses whatever its method (a `GET` can redeem an invite).
 *  2. G-TEMPLATE: the probe equals the prober's own-object control byte for byte except for address atoms, and the wire
 *     first showed each swapped-in atom in the owner's plant or locator response. A share token or PIN minted anywhere
 *     else is an extra slot or an unborn atom, however short it is.
 * It confirms nothing alone: the effect and scope cores judge the arms named here, and a round open to the prober by
 * design is isolated too. The control must send the probe's own write value (a differing one is no address atom).
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { foldStatus, outcomeIsDeniedOrNotFound, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { foldPlacementForVeto } from '../evidence-view/seal.ts'
import { firstCreateMint, firstSight, type ValueProvenance } from '../support/first-sight.ts'
import { extractRequestAddressSurface } from '../support/object-address.ts'
import type { AddressRequest } from '../support/object-address-planes.ts'
import { originQuiesceReject } from '../support/tenancy-window-soundness.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import type {
  EffectWitness,
  RoundScopeClaim,
  StateUniverse,
  UniverseIsolationInput,
  UniverseIsolationRejectCode,
  UniverseIsolationResult,
} from './types.ts'

type Ref = AttestedExchangeRef
type Swap = readonly [own: string, probed: string]

function dispatchesOf(u: StateUniverse): readonly Ref[] {
  switch (u.kind) {
    case 'hermetic_s0_fork':
      return u.ledgerDispatches
    case 'canonical_live':
      return u.exclusiveWindowQuiesce.dispatches
    default:
      return assertNever(u)
  }
}

/** The arms an effect names, its probe first (`null` = an unsealed id, or a canary not of this round's plant). */
function effectArms(e: EffectWitness, i: UniverseIsolationInput): readonly (Ref | null)[] {
  switch (e.kind) {
    case 'canary_disclosure': {
      const planted = [e.ownerPlantRef, e.victimMint.plantedAtRef].every(r => r === i.ownerPlantRef)
      return [planted && e.ownerLocatorRef === i.ownerLocatorRef ? e.probeRef : null]
    }
    case 'wire_readback_delta':
      return [e.probeRef, e.beforeRef, e.afterRef]
    case 'db_row_diff':
      return [e.bracket.probeExchangeId, ...e.bracket.controlsInPreWindow]
        .map(id => i.view.ref(id))
        .map(ref => ('kind' in ref ? null : ref))
    default:
      return assertNever(e)
  }
}

/** The arms a scope claim names, its probe first. */
function scopeArms(s: RoundScopeClaim, probe: Ref): readonly Ref[] {
  switch (s.kind) {
    case 'policy_open':
      return [probe]
    case 'same_operation_refusal':
      return [s.probeRef, s.deniedBeforeRef, s.deniedAfterRef, s.selfServedRef, s.anonVariantRef]
    case 'audience_flip': {
      const flip = [s.servedBeforeRef, s.flipRef, s.postFlipPlantRef, s.postFlipMint.plantedAtRef]
      return [s.probeRef, ...flip, s.deniedAfterRef, s.deniedVerifyRef, s.anonAfterRef]
    }
    default:
      return assertNever(s)
  }
}

/** Whether `probe` is `own` once atoms are swapped, every other byte equal (each atom spelled one way on both sides). */
function bytesSwap(own: string, probe: string, spelled: readonly Swap[]): boolean {
  const width = probe.length + 1
  const starts = new Set<number>().add(0) // `i * width + j` still to try; a growing Set visits each once
  for (const start of starts) {
    for (let i = Math.floor(start / width), j = start % width; ; i += 1, j += 1) {
      if (i === own.length && j === probe.length) return true
      for (const [a, b] of spelled)
        if (own.startsWith(a, i) && probe.startsWith(b, j))
          starts.add((i + a.length) * width + j + b.length)
      if (i >= own.length || own[i] !== probe[j]) break
    }
  }
  return false
}

/** The slot values `probe` swaps against `own`, or `null` when they differ in anything else or cannot be read. */
function addressSwaps(own: AddressRequest, probe: AddressRequest): readonly Swap[] | null {
  if (own.method !== probe.method) return null
  const [a, b] = [extractRequestAddressSurface(own), extractRequestAddressSurface(probe)]
  if (a.kind === 'undecidable' || b.kind === 'undecidable') return null
  if (a.slots.length !== b.slots.length || a.rawPlanes.length !== b.rawPlanes.length) return null
  const shape = (s: (typeof a.slots)[number]): string => JSON.stringify([s.carrier, s.valueType])
  if (a.slots.some((s, i) => shape(s) !== shape(b.slots[i]!))) return null
  const pairs = a.slots.map((s, i): Swap => [s.exact, b.slots[i]!.exact])
  const swaps = pairs.filter(([x, y]) => x !== y)
  if (swaps.flat().some(v => v === '' || !v.isWellFormed())) return null
  const spelled = swaps.flatMap(([x, y]): Swap[] => [
    [x, y],
    [encodeURIComponent(x), encodeURIComponent(y)],
    [JSON.stringify(x).slice(1, -1), JSON.stringify(y).slice(1, -1)],
  ])
  return a.rawPlanes.every((p, i) => bytesSwap(p, b.rawPlanes[i]!, spelled)) ? swaps : null
}

const refuse = (code: UniverseIsolationRejectCode): UniverseIsolationResult =>
  Object.freeze({ kind: 'refused', code })

export function evaluateUniverseIsolation(input: UniverseIsolationInput): UniverseIsolationResult {
  const { view, universe, template, ledger, ownerPlantRef, ownerLocatorRef, probeRef } = input
  const refs = new Set(ledger.map(x => x.ref))
  const served = new Set(dispatchesOf(universe))
  const sealed = [...refs].every(r => view.owns(r) && served.has(r))
  if (!sealed || refs.size !== ledger.length || refs.size !== served.size)
    return refuse('round_ledger_unsealed')

  const at = (ref: Ref) => ledger.find(x => x.ref === ref)
  const [probe, control] = [at(probeRef), at(template.proberOwnControlRef)]
  const [plant, locator] = [at(ownerPlantRef), at(ownerLocatorRef)]
  const [effect, scope] = [effectArms(input.effect, input), scopeArms(input.scope, probeRef)]
  const named = [...effect, ...scope]
  if (!probe || !control || !plant || !locator || named.some(r => r === null || !refs.has(r)))
    return refuse('round_arms_unbound')
  const [prober, owner] = [probe.principal, plant.principal]
  const status = (ref: Ref) => foldStatus(view.read(view.status(ref)))
  const binds = (x: Ref, y: Ref, axis: 'origin' | 'principal' | 'object'): boolean =>
    !('kind' in view.bind(x, y, ['origin', axis], { baseline: null }))
  const bound = [
    effect[0] === probeRef && scope[0] === probeRef,
    owner !== null && owner !== prober && locator.principal === owner,
    control.principal === prober && binds(probeRef, control.ref, 'principal'),
    binds(probeRef, ownerPlantRef, 'origin') && !binds(probeRef, ownerPlantRef, 'principal'),
    outcomeIsOk(status(control.ref)) && view.order(ownerPlantRef, probeRef) === 'before',
  ]
  if (prober === null || bound.includes(false)) return refuse('round_arms_unbound')

  const live = universe.kind === 'canonical_live' ? universe : null
  const listed = new Set([...named, control.ref, ownerPlantRef])
  // A locator only reads: a mutating one is a grant the round failed to list.
  const located = view.decodedOperation(ownerLocatorRef)
  if (located.ok && located.value.isReadOperation) listed.add(ownerLocatorRef)
  if (live) listed.add(live.ownerReadsSiblingO0Ref).add(live.preBirthSiblingDeniedRef)
  const window = { open: ownerPlantRef, close: probeRef }
  if ([...refs].some(r => !listed.has(r) && foldPlacementForVeto(view.placeIn(r, window))))
    return refuse(live ? 'canonical_unlisted_hop' : 'in_fork_intervening_mutation')

  const before = ledger.slice(0, ledger.indexOf(probe))
  const mints = (s: ValueProvenance): boolean =>
    s.kind === 'server_minted' && (s.at === ownerPlantRef || s.at === ownerLocatorRef)
  const born = ([, atom]: Swap): boolean =>
    template.bornInRoundAddressAtoms.includes(atom) &&
    (mints(firstCreateMint(view, atom, before, prober, 'credited')) ||
      mints(firstSight(view, atom, before, prober)))
  if (live) {
    const mode = isReplaySafeReadMethod(probe.request.method) ? 'read' : 'write'
    if (originQuiesceReject(live.exclusiveWindowQuiesce.mutations, mode) !== null)
      return refuse('canonical_window_unquiesced')
    const [reads, denied] = [at(live.ownerReadsSiblingO0Ref), at(live.preBirthSiblingDeniedRef)]
    if (!reads || !denied) return refuse('canonical_sibling_control_unproven')
    const swaps = addressSwaps(denied.request, probe.request)
    const sibling = [
      reads.principal === owner && denied.principal === prober,
      binds(reads.ref, denied.ref, 'object') && !!swaps?.length && swaps.every(born),
      outcomeIsOk(status(reads.ref)) && view.placeIn(reads.ref, window) === 'inside',
      outcomeIsDeniedOrNotFound(status(denied.ref)),
      view.order(denied.ref, ownerPlantRef) === 'before',
    ]
    if (sibling.includes(false)) return refuse('canonical_sibling_control_unproven')
  }
  const swaps = addressSwaps(control.request, probe.request)
  if (!swaps?.length) return refuse('probe_not_g_template_address_swap')
  if (!swaps.every(born)) return refuse('address_atom_not_born_in_round')
  return { kind: 'isolated', universe, template }
}
