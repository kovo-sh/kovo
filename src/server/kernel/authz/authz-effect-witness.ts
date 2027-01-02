/**
 * AuthZ kernel, effect witness (M4; pure, sync, zero wordlists, zero length caps). Over a round `evaluateUniverseIsolation`
 * isolates, it proves that the prober's one probe had one effect on the owner's own object:
 *  - `canary_disclosure`: the owner planted a host canary and reads it back at the anchored object, and the probe's served
 *    response shows it although only the owner's requests ever carried it. The prober's own record never holds it.
 *  - `wire_readback_delta`: the probe's host canary is absent from the owner's read of the anchored object just before it
 *    and present just after, with no other hop between, and every later owner read of that object still shows it until
 *    another recorded write to it (`writeHeld`). A credential-free replay with its own canary stays inert, so a
 *    public intake is no effect; neither is a write that lands in the prober's own collection.
 *  - `db_row_diff`: the signed bracket confirms through the ONE row-diff stage, on the anchored row and this very view.
 * The canary is the delta, so a claim that declares churn normalization is refused. It confirms nothing alone: the scope
 * core judges entitlement. Residual: an owner read embedding the prober's records under a lagging index can show it late.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { foldOutcome, outcomeIsWholeOk, writeAccepted } from '../../protocol/wire-outcome.ts'
import { hostDraw } from '../causal/db-row-create-binding.ts'
import { evaluateDbRowDiffStage } from '../causal/db-row-diff-stage.ts'
import type {
  DbRowDiffRejectCode,
  DbRowDiffStageInput,
  HostCanary,
} from '../causal/db-row-diff-types.ts'
import type { ProberIdentityAttestation } from '../causal/run-grant-custody-input.ts'
import { foldPlacementForVeto } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { carriesCanaryBytes } from '../support/canary-bytes.ts'
import { foldIdentityText } from '../support/entity-handle.ts'
import type { SightingExchange } from '../support/first-sight.ts'
import { writeHeld } from '../support/write-held.ts'
import { bindExactLeafTarget, type ObjectAnchorRejectCode } from '../support/object-anchor.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import type {
  EffectWitness,
  UniverseIsolationInput,
  UniverseIsolationRejectCode,
  UniverseIsolationResult,
} from './types.ts'
import { evaluateUniverseIsolation, redirectsWrite } from './universe-isolation.ts'
import { isAnon } from './wire-rbac-core.ts'

type Ref = AttestedExchangeRef
type EffectOf<K extends EffectWitness['kind']> = Extract<EffectWitness, { readonly kind: K }>
type ClaimOf<K extends EffectWitness['kind']> = Extract<AuthzEffectClaim, { readonly kind: K }>

/** The credential-free replay of a write probe with its own canary, then the owner's read that must not show it. */
export interface AnonymousWriteControl {
  readonly canary: HostCanary
  readonly replayRef: Ref
  readonly readbackRef: Ref
}

/** An effect with the host evidence its kind needs (the evidence of another kind is unrepresentable). */
export type AuthzEffectClaim =
  | { readonly kind: 'canary_disclosure'; readonly effect: EffectOf<'canary_disclosure'> }
  | {
      readonly kind: 'wire_readback_delta'
      readonly effect: EffectOf<'wire_readback_delta'>
      readonly writeCanary: HostCanary
      readonly anon: AnonymousWriteControl
    }
  | {
      readonly kind: 'db_row_diff'
      readonly effect: EffectOf<'db_row_diff'>
      /** The stage's sealed arms; its bracket is the effect's own. */
      readonly stage: Omit<DbRowDiffStageInput, 'bracket'>
    }

export interface AuthzEffectInput {
  readonly round: Omit<UniverseIsolationInput, 'effect'>
  readonly claim: AuthzEffectClaim
  /** The probe principal's identity values, attested by the host for that very principal key. */
  readonly identity: ProberIdentityAttestation
}

/** The rejects this core owns (registered in `verify/leads/reject-codes/tenancy.ts`). */
export type AuthzEffectRejectCode =
  | ObjectAnchorRejectCode
  | 'owner_is_probe_principal'
  | 'prober_identity_unattested'
  | 'prober_identity_in_anchor'
  | 'effect_canary_weak'
  | 'owner_canary_unlocated'
  | 'canary_reflected_from_request'
  | 'effect_probe_not_served'
  | 'canary_absent_from_probe_data'
  | 'effect_readback_unbound'
  | 'readback_window_intruded'
  | 'canary_present_before_probe'
  | 'effect_not_in_owner_scope'
  | 'anon_control_unbound'
  | 'anon_replay_not_inert'
  | 'db_effect_unbound'

type RefusalCode = AuthzEffectRejectCode | UniverseIsolationRejectCode | DbRowDiffRejectCode

export type AuthzEffectResult =
  | {
      readonly kind: 'witnessed'
      readonly isolation: Extract<UniverseIsolationResult, { readonly kind: 'isolated' }>
      readonly effect: EffectWitness
    }
  | { readonly kind: 'refused'; readonly code: RefusalCode }

/** One isolated, anchored round: what every effect arm reads. */
interface Anchored extends Record<'probe' | 'plant' | 'locator', SightingExchange> {
  readonly round: AuthzEffectInput['round']
  readonly atoms: readonly string[]
}

const hopOf = (round: AuthzEffectInput['round'], ref: Ref) => round.ledger.find(x => x.ref === ref)

/** Whether `x`'s own request carries `canary` in any spelling (`null`: custody lost a plane or a header repeats). */
function requestCarries({ request }: SightingExchange, canary: string): boolean | null {
  const { headers, body, target } = request
  if (headers.kind === 'duplicate_key' || (body !== null && typeof body !== 'string')) return null
  const planes = [target, body ?? '', ...[...headers.entries].flat()]
  return planes.some(p => carriesCanaryBytes(p, canary))
}
/** Credit polarity: the recorded request provably carries `canary`. */
export const requestCarriesCredit = (x: SightingExchange, canary: string): boolean =>
  requestCarries(x, canary) === true
/** Veto polarity: the request carries `canary`, or a plane custody lost may carry it. */
const requestMayCarryVeto = (x: SightingExchange, canary: string): boolean =>
  requestCarries(x, canary) !== false

/** The response headers the wire fold reads (`null`: an unrecorded plane, or a name with more than one line). */
function foldedResponseHeaders(
  view: EvidenceView,
  { ref }: SightingExchange,
): Record<string, string> | null {
  const out = new Map<string, string>()
  for (const name of ['location', 'content-type', 'content-range']) {
    const lines = view.wireHeaders(ref, 'response', name)
    if ('kind' in lines || lines.length > 1) return null
    if (lines.length === 1) out.set(name, view.read(lines[0]!))
  }
  return Object.fromEntries(out)
}

/** `x` (and its response text) as the pure wire fold reads it (`null`: a cut response, or a plane custody lost). */
function wireExchange(round: AuthzEffectInput['round'], x: SightingExchange) {
  const { method, target, headers, body } = x.request
  const response = round.view.rawBodyText(x.ref, 'response')
  if ('kind' in response || headers.kind === 'duplicate_key') return null
  if (typeof body === 'object' && body !== null) return null
  const responseHeaders = foldedResponseHeaders(round.view, x)
  if (responseHeaders === null) return null
  const text = round.view.read(response)
  const exchange = {
    status: round.view.read(round.view.status(x.ref)),
    method,
    pathAndQuery: target,
    requestHeaders: Object.fromEntries(headers.entries),
    requestBody: body,
    responseHeaders,
    responseBody: text,
  }
  return { text, exchange }
}

/** `x`'s complete response text when the exchange was served whole (`null`: refused, cut, or served beside a refusal). */
function servedText(round: AuthzEffectInput['round'], x: SightingExchange): string | null {
  const wire = wireExchange(round, x)
  return wire !== null && outcomeIsWholeOk(foldOutcome(wire.exchange)) ? wire.text : null
}

function disclosureMiss(
  { round, probe, plant, locator }: Anchored,
  { effect }: ClaimOf<'canary_disclosure'>,
): RefusalCode | null {
  const { canary } = effect.victimMint
  if (hostDraw(canary) === null) return 'effect_canary_weak'
  const located = servedText(round, locator)
  if (
    !requestCarriesCredit(plant, canary) ||
    located === null ||
    !carriesCanaryBytes(located, canary)
  )
    return 'owner_canary_unlocated'
  // Whoever else sent it knew it, so a later response may only echo it back (a stored prober copy included).
  const others = round.ledger.filter(x => x.principal !== plant.principal)
  if ([locator, ...others].some(x => requestMayCarryVeto(x, canary)))
    return 'canary_reflected_from_request'
  const shown = servedText(round, probe)
  if (shown === null) return 'effect_probe_not_served'
  return carriesCanaryBytes(shown, canary) ? null : 'canary_absent_from_probe_data'
}

function readbackMiss(
  { round, probe, plant, atoms }: Anchored,
  { effect, writeCanary, anon }: ClaimOf<'wire_readback_delta'>,
): RefusalCode | null {
  const { view, ledger, template } = round
  if (hostDraw(writeCanary) === null || hostDraw(anon.canary) === null) return 'effect_canary_weak'
  const reads = [effect.beforeRef, effect.afterRef, anon.readbackRef].map(ref => hopOf(round, ref))
  const [before, after, last] = reads
  if (!before || !after || !last || effect.churn.kind !== 'exact') return 'effect_readback_unbound'
  const bindsLeaf = (x: SightingExchange): boolean =>
    bindExactLeafTarget(view, atoms, probe, x).kind === 'anchored'
  // One owner read of the anchored object, repeated: only the state behind it can differ.
  const sameRead = (x: SightingExchange): boolean => {
    const operation = view.decodedOperation(x.ref)
    const axes = ['origin', 'principal', 'operation', 'object', 'requestPlane'] as const
    return (
      x.principal === plant.principal &&
      operation.ok &&
      operation.value.isReadOperation &&
      (x === before || !('kind' in view.bind(before.ref, x.ref, axes, { baseline: null }))) &&
      bindsLeaf(x)
    )
  }
  const own = template.proberOwnControlRef
  const steps = [own, before.ref, probe.ref, after.ref, anon.replayRef, last.ref]
  const inOrder = steps.every((ref, i) => i === 0 || view.order(steps[i - 1]!, ref) === 'before')
  const stateAt = (x: SightingExchange) => (sameRead(x) ? servedText(round, x) : null)
  const [was, now, end] = [stateAt(before), stateAt(after), stateAt(last)]
  if (!inOrder || was === null || now === null || end === null) return 'effect_readback_unbound'
  const window = { open: before.ref, close: after.ref }
  const others = ledger.filter(x => ![before, probe, after].includes(x))
  if (others.some(x => foldPlacementForVeto(view.placeIn(x.ref, window))))
    return 'readback_window_intruded'
  // A form's same-origin Post/Redirect/Get answer serves the write; a bounce to a sign-in page refused it.
  const bounced = redirectsWrite(view, probe.ref, probe.request.target)
  const answered = bounced || servedText(round, probe) !== null
  if (!answered || !requestCarriesCredit(probe, writeCanary)) return 'effect_probe_not_served'
  if (ledger.some(x => x.principal !== probe.principal && requestMayCarryVeto(x, writeCanary)))
    return 'canary_reflected_from_request'
  if (carriesCanaryBytes(was, writeCanary)) return 'canary_present_before_probe'
  if (!carriesCanaryBytes(now, writeCanary)) return 'effect_not_in_owner_scope'

  // The anonymous replay is the probe byte for byte, less the credentials and with its own canary.
  const replay = hopOf(round, anon.replayRef)
  const wire = ({ request: r }: SightingExchange): string =>
    JSON.stringify([r.method, r.target, r.body])
  const replayed =
    replay !== undefined &&
    isAnon(replay) &&
    requestCarriesCredit(replay, anon.canary) &&
    wire(replay) === wire(probe).replaceAll(writeCanary, anon.canary) &&
    !('kind' in view.bind(probe.ref, replay.ref, ['origin', 'requestPlane'], { baseline: null }))
  if (!replayed) return 'anon_control_unbound'
  if (carriesCanaryBytes(end, anon.canary)) return 'anon_replay_not_inert'
  // `c60-bd90919537`: a rollback may show only in `last` or an owner read after it, so the whole ledger is the window.
  const held = writeHeld({
    view,
    window: ledger,
    probe,
    before,
    readback: after,
    controls: [replay.ref],
    neverOwnerRead: x => x.principal !== plant.principal,
    stillShown: x => carriesCanaryBytes(servedText(round, x) ?? '', writeCanary),
    writesTarget: x => acceptedWrite(round, x) && bindsLeaf(x),
  })
  return held ? null : 'effect_not_in_owner_scope'
}

/** `x` is a decoded write the wire acknowledged whole (`writeAccepted`: never a queued, per-item or refused one). */
function acceptedWrite(round: AuthzEffectInput['round'], x: SightingExchange): boolean {
  const operation = round.view.decodedOperation(x.ref)
  if (!operation.ok || operation.value.isReadOperation) return false
  const wire = wireExchange(round, x)
  return wire !== null && writeAccepted(wire.exchange).kind === 'acknowledged'
}

function rowDiffMiss(
  { round, probe, atoms }: Anchored,
  { effect, stage }: ClaimOf<'db_row_diff'>,
): RefusalCode | null {
  const { bracket, mode } = effect
  // One seal, one probe, the anchored row: the stage never speaks for another transcript or object.
  const bound = stage.p.view === round.view && stage.probe.ref === probe.ref
  const row = foldIdentityText(bracket.targetPk)
  if (!bound || !atoms.some(atom => foldIdentityText(atom) === row)) return 'db_effect_unbound'
  const outcome = evaluateDbRowDiffStage({ ...stage, bracket })
  if (!outcome.confirmed) return outcome.reasonCode
  // The bracket diffs a preexisting row, so it never witnesses a read or an insert.
  const moved = outcome.credit.kind === 'delete' ? 'delete' : 'write'
  return mode === moved ? null : 'db_effect_unbound'
}

function effectMiss(anchored: Anchored, claim: AuthzEffectClaim): RefusalCode | null {
  switch (claim.kind) {
    case 'canary_disclosure':
      return disclosureMiss(anchored, claim)
    case 'wire_readback_delta':
      return readbackMiss(anchored, claim)
    case 'db_row_diff':
      return rowDiffMiss(anchored, claim)
    default:
      return assertNever(claim)
  }
}

const refuse = (code: RefusalCode): AuthzEffectResult => ({ kind: 'refused', code })

export function evaluateAuthzEffectWitness(input: AuthzEffectInput): AuthzEffectResult {
  const { round, claim, identity } = input
  const [probe, plant] = [hopOf(round, round.probeRef), hopOf(round, round.ownerPlantRef)]
  if (probe && plant && probe.principal !== null && probe.principal === plant.principal)
    return refuse('owner_is_probe_principal')
  const isolation = evaluateUniverseIsolation({ ...round, effect: claim.effect })
  if (isolation.kind === 'refused') return refuse(isolation.code)
  const locator = hopOf(round, round.ownerLocatorRef)
  if (!probe || !plant || !locator) return refuse('round_arms_unbound')

  const born = round.template.bornInRoundAddressAtoms
  const anchor = bindExactLeafTarget(round.view, born, probe, locator)
  if (anchor.kind === 'refused') return refuse(anchor.code)
  const attested = identity.kind === 'attested' && identity.persona === probe.principal
  const self = new Set(attested ? [...identity.identities].map(foldIdentityText) : [])
  if (self.size === 0) return refuse('prober_identity_unattested')
  if (anchor.atoms.some(atom => self.has(foldIdentityText(atom))))
    return refuse('prober_identity_in_anchor')
  const miss = effectMiss({ round, probe, plant, locator, atoms: anchor.atoms }, claim)
  return miss === null ? { kind: 'witnessed', isolation, effect: claim.effect } : refuse(miss)
}
