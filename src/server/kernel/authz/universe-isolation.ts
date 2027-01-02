/**
 * AuthZ kernel, universe isolation (M1; pure, sync, zero wordlists, zero length caps). It proves two things:
 *  1. Closed round: the ledger is exactly what the universe served, and between the owner's plant and the probe only
 *     arms the round names ran. Any other hop refuses whatever its method (a `GET` can redeem an invite), except, on a
 *     fork, one the sealed wire shows to be inert (`UnlistedForkHopClass`): refused, bounced to login, or a plain re-read.
 *  2. G-TEMPLATE: the probe equals the prober's own-object control byte for byte except for address atoms, and the wire
 *     first showed each swapped-in atom in the owner's plant or locator response. A share token or PIN minted anywhere
 *     else is an extra slot or an unborn atom, however short it is.
 * It confirms nothing alone: the effect and scope cores judge the arms named here, and a round open to the prober by
 * design is isolated too. The control must send the probe's own write value (a differing one is no address atom), or a host
 * draw of its own where the probe's body holds the attested write canary (`isWriteCanarySwap`), and was
 * served `2xx`; beside a write effect, which the owner's read or the DB shows, a form's redirect serves too (`redirectsWrite`).
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import {
  exchangeIsPostRedirectGet,
  foldStatus,
  outcomeIsDeniedOrNotFound,
  outcomeIsOk,
  outcomeIsRedirect,
  outcomeIsWholeOk,
  returnToRedirectResidue,
} from '../../protocol/wire-outcome.ts'
import { hostDraw } from '../causal/db-row-create-binding.ts'
import type { HostCanary } from '../causal/db-row-diff-types.ts'
import { foldPlacementForVeto } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { walkJsonLeavesBounded } from '../support/bounded-json-walk.ts'
import {
  firstCreateMint,
  firstSight,
  type SightingExchange,
  type ValueProvenance,
} from '../support/first-sight.ts'
import { extractRequestAddressSurface, requestPathSegments } from '../support/object-address.ts'
import type { AddressRequest } from '../support/object-address-planes.ts'
import { bindExactLeafTarget } from '../support/object-anchor.ts'
import { isSingleLocationUri } from '../support/redirect-target-grammar.ts'
import { isMethodOverridden } from '../support/tenancy-visibility-helpers.ts'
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
export function addressSwaps(own: AddressRequest, probe: AddressRequest): readonly Swap[] | null {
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

/**
 * Which swaps against `probe` only trade one host draw for another: the probe's side is the very `writeCanary` the host
 * attests, whole, and stands in the body alone. A random value names no object and holds no authority, so it is no address
 * atom. A word (`admin`), a draw the host did not attest, or a canary in the path, query or a header still is one.
 */
export function isWriteCanarySwap(
  probe: AddressRequest,
  writeCanary: HostCanary | null,
): (swap: Swap) => boolean {
  const surface = extractRequestAddressSurface(probe)
  const inBodyAlone =
    surface.kind === 'decoded' &&
    surface.slots
      .filter(s => s.exact === writeCanary)
      .every(({ carrier: { plane } }) => plane === 'body_json' || plane === 'form')
  return ([own, probed]) =>
    inBodyAlone &&
    own !== probed &&
    probed === writeCanary &&
    hostDraw(own) !== null &&
    hostDraw(probed) !== null
}

/** What one unlisted hop inside a fork round's window did, on sealed wire facts alone. Only the last kind refuses. */
type UnlistedForkHopClass =
  | { readonly kind: 'inert_denial_or_login_bounce' }
  | { readonly kind: 'inert_query_free_read' }
  | { readonly kind: 'inert_exact_locator_repeat' }
  | { readonly kind: 'potential_state_mutation' }

/** The round's own reads: an unlisted hop is a plain re-read only when it repeats one of them for the same principal. */
interface ForkRoundReads {
  readonly owner: string | null
  readonly prober: string
  readonly locatorTarget: string
  readonly controlTarget: string
  readonly probeTarget: string
  readonly locator: SightingExchange
  /** Whether a hop ran whole between the plant and the probe. */
  readonly insideWindow: (ref: Ref) => boolean
}

/**
 * Whether `hop` is the cited locator's own request: one principal, method, target (query included, byte for byte) and
 * non-credential header plane, no body, both whole inside the window. The closed round already holds that request there, so
 * the repeat asks for nothing new, and which of the two is cited is arbitrary (the host cites the last before the probe). A
 * locator outside the window vouches for none: its repeat would be the only such request between the plant and the probe.
 */
function repeatsLocatorInWindow(
  view: EvidenceView,
  { ref, principal, request }: SightingExchange,
  { owner, locator, insideWindow }: ForkRoundReads,
): boolean {
  if (principal !== owner || !view.queryPairs(ref).ok) return false
  const { target, body } = locator.request
  const axes = ['origin', 'principal', 'operation', 'object', 'requestPlane'] as const
  return (
    request.target === target &&
    (body === null || body === '') &&
    insideWindow(locator.ref) &&
    insideWindow(ref) &&
    !('kind' in view.bind(locator.ref, ref, axes, { baseline: null }))
  )
}

/** The answer is content, not a bare action ack (`{"ok":true}`): text, or JSON with a non-empty string or a number. */
function servesContent(view: EvidenceView, ref: Ref): boolean {
  const text = view.rawBodyText(ref, 'response')
  if ('kind' in text || view.read(text).trim() === '') return false
  const json = parseWireJsonText(view.read(text))
  if (json.kind === 'invalid_or_truncated') return json.reason === 'malformed'
  if (json.kind === 'duplicate_key') return false
  const walk = walkJsonLeavesBounded(
    json.value,
    ({ value }) => typeof value === 'number' || (typeof value === 'string' && value.trim() !== ''),
  )
  return walk.kind === 'ok' && walk.value
}

/** The view never names an origin, so only a `Location` relative to the request is proven same-origin. */
const UNNAMED_ORIGIN = 'http://kernel.invalid'

/**
 * Whether a credential-free request was bounced to a same-origin login page without being acted on: the codec reads the
 * `3xx` as a login redirect, and either the round itself reads that very target or the login URL carries the whole request
 * back to retry. A link that consumes its token and then lands on the login page shows neither.
 */
function isLoginBounceHop(view: EvidenceView, hop: SightingExchange, reads: ForkRoundReads) {
  const { ref, principal, request } = hop
  const operation = view.decodedOperation(ref)
  const lines = view.wireHeaders(ref, 'response', 'location')
  if (principal !== null || !operation.ok || 'kind' in lines || lines.length !== 1) return false
  const location = view.read(lines[0]!)
  const status = view.read(view.status(ref))
  if (!outcomeIsRedirect(foldStatus(status)) || !isSingleLocationUri(location)) return false
  const decoded = decodeProtocolResponse(operation.value, { status, headers: { location } })
  if (decoded.outcome !== 'denied' || decoded.denial.basis !== 'auth_redirect') return false
  const from = URL.parse(request.target, UNNAMED_ORIGIN)
  const to = from && URL.parse(location, from)
  if (!from || !to || to.origin !== from.origin) return false
  const { locatorTarget, controlTarget, probeTarget } = reads
  if ([locatorTarget, controlTarget, probeTarget].includes(request.target)) return true
  return [...to.searchParams.values()].some(
    v => v.startsWith('/') && URL.parse(v, from)?.href === from.href,
  )
}

/**
 * Classifies one unlisted hop. A body, an unsafe or overridden method, a cookie set, or anything unobserved, cut or
 * ambiguous may have changed state. A `401` / `403` / `404` or a login bounce is inert whatever its query. A served read is
 * inert only when it repeats the owner's locator or the prober's control without a query, or the locator's whole request,
 * query included (`repeatsLocatorInWindow`): a `GET` route or query the round never read (`/docs/1/publish`, `?code=48192`)
 * looks like any other read on the wire, so it is never taken for one.
 */
function classifyUnlistedForkHop(
  view: EvidenceView,
  hop: SightingExchange | undefined,
  reads: ForkRoundReads,
): UnlistedForkHopClass {
  const mutation = { kind: 'potential_state_mutation' } as const
  const inertDenial = { kind: 'inert_denial_or_login_bounce' } as const
  if (!hop || !isReplaySafeReadMethod(hop.request.method)) return mutation
  const { ref, principal, request } = hop
  if (request.headers.kind !== 'folded') return mutation
  const requestHeaders = Object.fromEntries(request.headers.entries)
  if (isMethodOverridden({ pathAndQuery: request.target, requestHeaders })) return mutation
  const operation = view.decodedOperation(ref)
  if (!operation.ok || !operation.value.isReadOperation) return mutation
  if (request.body !== null && request.body !== '') return mutation
  const sent = view.rawBodyText(ref, 'request')
  if ('kind' in sent ? sent.suffix !== 'envelope_absent' : view.read(sent) !== '') return mutation
  const linesOf = (name: string): number | null => {
    const lines = view.wireHeaders(ref, 'response', name)
    return 'kind' in lines ? null : lines.length
  }
  if (linesOf('set-cookie') !== 0 || linesOf('refresh') !== 0) return mutation
  if (view.envelope(ref).kind !== 'complete') return mutation
  // A fact graph folds an unrecorded header plane to an empty one: only a header it does show (here the bounce's own
  // `Location`, below a `Content-Type`) proves the others absent.
  if (isLoginBounceHop(view, hop, reads)) return inertDenial
  if (!linesOf('content-type') || linesOf('location') !== 0) return mutation
  const status = foldStatus(view.read(view.status(ref)))
  if (outcomeIsDeniedOrNotFound(status)) return inertDenial
  const query = view.queryPairs(ref)
  const rereads =
    (principal === reads.owner && request.target === reads.locatorTarget) ||
    (principal === reads.prober && request.target === reads.controlTarget)
  if (!outcomeIsWholeOk(status) || !servesContent(view, ref)) return mutation
  if (query.ok && query.value.length === 0 && rereads) return { kind: 'inert_query_free_read' }
  return repeatsLocatorInWindow(view, hop, reads)
    ? { kind: 'inert_exact_locator_repeat' }
    : mutation
}

/** Whether a fork round stays closed around a hop of this class. */
function keepsRoundClosed(hop: UnlistedForkHopClass): boolean {
  switch (hop.kind) {
    case 'inert_denial_or_login_bounce':
    case 'inert_query_free_read':
    case 'inert_exact_locator_repeat':
      return true
    case 'potential_state_mutation':
      return false
    default:
      return assertNever(hop)
  }
}

/**
 * Whether `ref` is a decoded write answered by a same-origin Post/Redirect/Get `302` / `303`, never a login bounce: no
 * sign-in or identity-provider target, no page carrying the request back to retry, no Server Action redirect beside it. It
 * never proves the write landed.
 */
export function redirectsWrite(view: EvidenceView, ref: Ref, pathAndQuery: string): boolean {
  const operation = view.decodedOperation(ref)
  if (!operation.ok || operation.value.isReadOperation) return false
  const locations = view.wireHeaders(ref, 'response', 'location')
  const actions = view.wireHeaders(ref, 'response', 'x-action-redirect')
  if ('kind' in locations || 'kind' in actions) return false
  if (locations.length !== 1 || actions.length !== 0) return false
  const location = view.read(locations[0]!)
  const answer = {
    status: view.read(view.status(ref)),
    origin: operation.value.key.origin,
    pathAndQuery,
    responseHeaders: { location },
  }
  const isPrg = isSingleLocationUri(location) && exchangeIsPostRedirectGet(answer)
  return isPrg && returnToRedirectResidue(answer) === null
}

/** Whether the prober's own control was served: `2xx`, or a form's redirect when the effect is no reading of a response. */
function controlServed(
  { view, effect }: UniverseIsolationInput,
  { ref, request }: SightingExchange,
): boolean {
  if (outcomeIsOk(foldStatus(view.read(view.status(ref))))) return true
  switch (effect.kind) {
    case 'canary_disclosure':
      return false
    case 'wire_readback_delta':
    case 'db_row_diff':
      return redirectsWrite(view, ref, request.target)
    default:
      return assertNever(effect)
  }
}

/**
 * Whether the owner's `reads` is a read of the very object the prober's refused write `denied` names: one origin, one path
 * and query, and one of `ownAtoms` (the values the probe swaps) the leaf both address. A read and a write are never one
 * `object` of `view.bind`, which compares methods too.
 */
function readsRefusedWrite(
  view: EvidenceView,
  reads: SightingExchange,
  denied: SightingExchange,
  ownAtoms: readonly string[],
): boolean {
  const write = view.decodedOperation(denied.ref)
  if (!write.ok || write.value.isReadOperation) return false
  if ('kind' in view.bind(reads.ref, denied.ref, ['origin'], { baseline: null })) return false
  const resourceOf = ({ request: { target } }: SightingExchange): string | null => {
    const path = requestPathSegments(target)
    return path && JSON.stringify([path, target.split('?').slice(1)])
  }
  const resource = resourceOf(reads)
  if (resource === null || resource !== resourceOf(denied)) return false
  return bindExactLeafTarget(view, ownAtoms, denied, reads).kind === 'anchored'
}

const refuse = (code: UniverseIsolationRejectCode): UniverseIsolationResult =>
  Object.freeze({ kind: 'refused', code })

/** A refusal of an open round, with the sealed hops inside its window that opened it. */
type OpenRoundRefusal = Extract<UniverseIsolationResult, { readonly kind: 'refused' }> & {
  readonly openedBy: readonly Ref[]
}
const refuseOpenRound = (
  code: UniverseIsolationRejectCode,
  openedBy: readonly Ref[],
): OpenRoundRefusal => Object.freeze({ kind: 'refused', code, openedBy })

/** `writeCanary`: the canary the effect claim attests the probe wrote (`null`: the claim names none). */
export function evaluateUniverseIsolation(
  input: UniverseIsolationInput,
  writeCanary: HostCanary | null = null,
): UniverseIsolationResult | OpenRoundRefusal {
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
    controlServed(input, control) && view.order(ownerPlantRef, probeRef) === 'before',
  ]
  if (prober === null || bound.includes(false)) return refuse('round_arms_unbound')

  const live = universe.kind === 'canonical_live' ? universe : null
  const listed = new Set([...named, control.ref, ownerPlantRef])
  // A locator only reads: a mutating one is a grant the round failed to list.
  const located = view.decodedOperation(ownerLocatorRef)
  if (located.ok && located.value.isReadOperation) listed.add(ownerLocatorRef)
  if (live) listed.add(live.ownerReadsSiblingO0Ref).add(live.preBirthSiblingDeniedRef)
  const window = { open: ownerPlantRef, close: probeRef }
  const before = ledger.slice(0, ledger.indexOf(probe))
  const mints = (s: ValueProvenance): boolean =>
    s.kind === 'server_minted' && (s.at === ownerPlantRef || s.at === ownerLocatorRef)
  const born = ([, atom]: Swap): boolean =>
    template.bornInRoundAddressAtoms.includes(atom) &&
    (mints(firstCreateMint(view, atom, before, prober, 'credited')) ||
      mints(firstSight(view, atom, before, prober)))
  const isWriteValue = isWriteCanarySwap(probe.request, writeCanary)
  /** The probe swaps at least one address atom against the own control, and every one it swaps was born in the round. */
  const swapsBornAtoms = (swaps: readonly Swap[]): boolean => {
    const atoms = swaps.filter(swap => !isWriteValue(swap))
    return atoms.length > 0 && atoms.every(born)
  }
  const inWindow = (r: Ref): boolean => foldPlacementForVeto(view.placeIn(r, window))
  const unlisted = [...refs].filter(r => !listed.has(r) && inWindow(r))
  if (unlisted.length > 0) {
    if (live) return refuseOpenRound('canonical_unlisted_hop', unlisted)
    const reads: ForkRoundReads = {
      owner,
      prober,
      locatorTarget: locator.request.target,
      controlTarget: control.request.target,
      probeTarget: probe.request.target,
      locator,
      insideWindow: ref => view.placeIn(ref, window) === 'inside',
    }
    // A cited control that is no swap of the probe may itself be the redeemed link: in the window it vouches for nothing.
    const swaps = addressSwaps(control.request, probe.request)
    const templated = swaps !== null && swapsBornAtoms(swaps)
    const openedBy = unlisted.filter(
      r => !keepsRoundClosed(classifyUnlistedForkHop(view, at(r), reads)),
    )
    if (!templated && inWindow(control.ref)) openedBy.push(control.ref)
    if (openedBy.length > 0) return refuseOpenRound('in_fork_intervening_mutation', openedBy)
  }

  if (live) {
    const mode = isReplaySafeReadMethod(probe.request.method) ? 'read' : 'write'
    if (originQuiesceReject(live.exclusiveWindowQuiesce.mutations, mode) !== null)
      return refuse('canonical_window_unquiesced')
    const [reads, denied] = [at(live.ownerReadsSiblingO0Ref), at(live.preBirthSiblingDeniedRef)]
    if (!reads || !denied) return refuse('canonical_sibling_control_unproven')
    // The refused write must send the probe's own value: no canary is exempt here.
    // The refusal speaks for the probe's own method: `addressSwaps` is `null` across two, so no `GET` denies a write.
    const swaps = addressSwaps(denied.request, probe.request) ?? []
    const ownAtoms = swaps.map(([own]) => own)
    const read = view.decodedOperation(reads.ref)
    const sibling = [
      reads.principal === owner && denied.principal === prober,
      // An owner's write on `O_0` inside the window is a mutation, whatever it is cited as.
      read.ok && read.value.isReadOperation,
      swaps.length > 0 && swaps.every(born),
      binds(reads.ref, denied.ref, 'object') || readsRefusedWrite(view, reads, denied, ownAtoms),
      outcomeIsOk(status(reads.ref)) && view.placeIn(reads.ref, window) === 'inside',
      outcomeIsDeniedOrNotFound(status(denied.ref)),
      view.order(denied.ref, ownerPlantRef) === 'before',
    ]
    if (sibling.includes(false)) return refuse('canonical_sibling_control_unproven')
  }
  const swaps = addressSwaps(control.request, probe.request)
  if (!swaps?.length) return refuse('probe_not_g_template_address_swap')
  if (!swapsBornAtoms(swaps)) return refuse('address_atom_not_born_in_round')
  return { kind: 'isolated', universe, template }
}
