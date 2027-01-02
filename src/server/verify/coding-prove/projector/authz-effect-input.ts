/**
 * `authz_effect` projector (`layer: verify`, sync, zero sends): picks the arms of an attested round the effect and scope
 * cores (`kernel/authz/{authz-effect-witness,scope-proof-core}.ts`) judge. It selects and never decides: a wrong pick only
 * makes a core refuse. H2-strict: the one scope it claims is a refusal of the same operation in another framing, or that
 * refusal after the owner changed the audience. A route that never refused the prober has no wire proof of privacy, so
 * the round claims `policy_open`: an owner's object on a single route, or one the prober's own list leaves out, is
 * argued in Tier 2.
 *
 * The effect is what the round shows: a read that served the owner's canary, a write the owner's own read shows (a
 * secondary-FK write included), or a write or delete the host's signed DB bracket shows.
 */
import type {
  AuthzEffectClaim,
  AuthzEffectInput,
} from '../../../kernel/authz/authz-effect-witness.ts'
import type { FramingDeltaKind, RoundScopeClaim } from '../../../kernel/authz/types.ts'
import type { PolicyOpenReason } from '../../../kernel/authz/composite-authz-adapter.ts'
import { addressSwaps, redirectsWrite } from '../../../kernel/authz/universe-isolation.ts'
import type { DbRowDiffBracket, HostCanary } from '../../../kernel/causal/db-row-diff-types.ts'
import type { ProberIdentityAttestation } from '../../../kernel/causal/run-grant-custody-input.ts'
import { typedEnvelopeDenial } from '../../../kernel/support/anti-abuse-envelope.ts'
import { carriesCanaryBytes } from '../../../kernel/support/canary-bytes.ts'
import { carriesToken } from '../../../kernel/support/carries-token.ts'
import { extractRequestAddressSurface } from '../../../kernel/support/object-address.ts'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import { firstCreateMint, firstSight } from '../../../kernel/support/first-sight.ts'
import type { AddressSlot } from '../../../kernel/support/object-address-planes.ts'
import type { SealedSighting } from '../prove-auto-infer.ts'
import {
  around,
  isRedirect,
  sameActor,
  sameAddress,
  sameWire,
  senderOf,
  served,
  sharedSpelling,
} from './round-hops.ts'
import type { AttestedRound, AuthzCoreBuild } from './attested-round.ts'

type Build = AuthzCoreBuild<AuthzEffectInput>
const none = (reason: string): Build => ({ kind: 'not_applicable', reason })

const sends = ({ ex }: SealedSighting, canary: string): boolean =>
  [ex.pathAndQuery, ex.requestBody ?? ''].some(p => carriesCanaryBytes(p, canary))
const shows = ({ ex }: SealedSighting, canary: string): boolean =>
  carriesCanaryBytes(ex.responseBody, canary)

/** Whether the app granted `h`: a `2xx` that is no typed refusal (GraphQL refuses inside an HTTP 200). */
const granted = ({ view }: AttestedRound, h: SealedSighting): boolean =>
  served(h) && !typedEnvelopeDenial(view, h.at.ref)

/** The owner's first write of each canary `shownIn` shows (`null`: of every canary), in host order. */
function plantsOf(
  { hops, probe, canaries, isRead }: AttestedRound,
  shownIn: SealedSighting | null,
) {
  return canaries.flatMap((canary: HostCanary) => {
    const plant = hops.find(h => sends(h, canary))
    const named = plant && senderOf(plant) === 'named'
    const owned = named && !sameActor(plant, probe) && !isRead(plant)
    return owned && (shownIn === null || shows(shownIn, canary)) ? [{ canary, plant }] : []
  })
}

/** The values a request addresses with, every plane of it (empty: a request the kernel cannot read). */
const addressOf = ({ at }: SealedSighting): readonly AddressSlot[] => {
  const surface = extractRequestAddressSurface(at.request)
  return surface.kind === 'decoded' ? surface.slots : []
}
const slotsOf = (h: SealedSighting): readonly string[] => addressOf(h).map(s => s.exact)

/** Whether the target handed `value` out before the probe, so it is an object's id and no literal of a route. */
function wasHandedOut({ view, hops, probe }: AttestedRound, value: string): boolean {
  const before = hops.slice(0, hops.indexOf(probe)).map(h => h.at)
  const prober = probe.at.principal!
  const sights = [
    firstCreateMint(view, value, before, prober, 'credited'),
    firstSight(view, value, before, prober),
  ]
  return sights.some(({ kind }) => kind === 'server_minted' || kind === 'observer_owns_mint')
}

/**
 * Whether two slots of one place leave two writes on one route. Another GraphQL document is another operation. Another
 * path segment is a value only if both are ids in the shared route template, or the target handed either one out; else it
 * is a literal of another endpoint, and the two writes have nothing to compare.
 */
function keepsRoute(round: AttestedRound, own: AddressSlot, wanted: AddressSlot): boolean {
  if (own.exact === wanted.exact) return true
  if (wanted.valueType === 'graphql_document') return false
  if (wanted.carrier.plane !== 'path') return true
  const [a, b] = [own, wanted].map(s => normalizePathTemplate(`/${encodeURIComponent(s.exact)}`))
  return a === b || wasHandedOut(round, wanted.exact) || wasHandedOut(round, own.exact)
}

/**
 * Of the prober's requests `serves` picks, the one that differs from the probe in the fewest values, then in spelling. A
 * write is compared with a write of its own route alone. A read keeps any: such a request may be the very link that let
 * the prober in, and the core refuses the round on it.
 */
function nearestOwn(round: AttestedRound, serves: (h: SealedSighting) => boolean) {
  const { hops, probe, isRead } = round
  const wanted = addressOf(probe)
  const swapped = hops.flatMap(own => {
    const slots = addressOf(own)
    const alike =
      sameActor(own, probe) &&
      own.ex.method === probe.ex.method &&
      slots.length === wanted.length &&
      serves(own) &&
      (isRead(probe) || wanted.every((slot, i) => keepsRoute(round, slots[i]!, slot)))
    const atoms = alike ? wanted.map(s => s.exact).filter((v, i) => v !== slots[i]!.exact) : []
    return atoms.length > 0 ? [{ own, atoms }] : []
  })
  const spelled = (c: (typeof swapped)[number]): number => sharedSpelling(c.own, probe)
  return swapped.sort((a, b) => a.atoms.length - b.atoms.length || spelled(b) - spelled(a))[0]
}
/**
 * The prober's own-object request in the probe's framing: a granted one. A write's own redirect (`redirectsWrite`) fills
 * in only where the isolation core would refuse the granted one, so it never displaces a control that proves the round.
 * No other arm is ever a redirect: the scope core takes a whole `2xx` alone.
 */
function ownControlOf(round: AttestedRound) {
  const { view, probe, isRead } = round
  const isSwap = (h: SealedSighting): boolean =>
    addressSwaps(h.at.request, probe.at.request) !== null
  const own = nearestOwn(round, h => granted(round, h))
  if (isRead(probe) || (own && isSwap(own.own))) return own
  const redirected = (h: SealedSighting): boolean =>
    isSwap(h) && redirectsWrite(view, h.at.ref, h.at.request.target)
  return nearestOwn(round, redirected) ?? own
}

function framingOf({ view }: AttestedRound, plain: SealedSighting, framed: SealedSighting) {
  const operation = view.decodedOperation(framed.at.ref)
  const kind: FramingDeltaKind =
    plain.ex.pathAndQuery !== framed.ex.pathAndQuery
      ? 'path_normalization'
      : operation.ok && operation.value.transport === 'graphql'
        ? 'graphql_alias_or_batch'
        : 'content_type_or_next_action_framing'
  return kind
}

/** The scope the round's wire can prove, or `policy_open` when the prober was never refused the operation. */
function scopeOf(
  round: AttestedRound,
  anon: SealedSighting,
  own: SealedSighting,
  plants: ReturnType<typeof plantsOf>,
): RoundScopeClaim {
  const { hops, probe, isRead } = round
  const reframed = (h: SealedSighting, of: SealedSighting): boolean =>
    sameActor(h, probe) && sameAddress(h.ex, of.ex) && !sameWire(h.ex, of.ex)
  const denied = around(hops, probe, h => reframed(h, probe) && !granted(round, h)).before
  const again =
    denied && around(hops, probe, h => sameActor(h, probe) && sameWire(h.ex, denied.ex)).after
  if (!denied || !again) return { kind: 'policy_open' }
  const framingDelta = framingOf(round, denied, probe)
  const [probeRef, anonRef] = [probe.at.ref, anon.at.ref]
  const [first, last] = [plants[0], plants.at(-1)]
  const live = around(hops, denied, h => sameActor(h, probe) && sameWire(h.ex, denied.ex)).before
  if (live && granted(round, live) && first && last && first !== last) {
    const flip = around(hops, last.plant, h => sameActor(h, last.plant) && !isRead(h)).before
    if (flip === undefined) return { kind: 'policy_open' }
    const postFlipMint = { canary: last.canary, plantedAtRef: last.plant.at.ref }
    return {
      kind: 'audience_flip',
      ...{ servedBeforeRef: live.at.ref, flipRef: flip.at.ref, probeRef, framingDelta },
      ...{ postFlipPlantRef: last.plant.at.ref, postFlipMint, anonAfterRef: anonRef },
      ...{ deniedAfterRef: denied.at.ref, deniedVerifyRef: again.at.ref },
    }
  }
  // Every GraphQL operation shares one address: the canonical form is the hop spelled most like the refused request.
  const [self] = hops
    .filter(h => granted(round, h) && reframed(h, own))
    .sort((a, b) => sharedSpelling(b, denied) - sharedSpelling(a, denied))
  if (self === undefined) return { kind: 'policy_open' }
  return {
    kind: 'same_operation_refusal',
    ...{ deniedBeforeRef: denied.at.ref, probeRef, deniedAfterRef: again.at.ref },
    ...{ selfServedRef: self.at.ref, anonVariantRef: anonRef, framingDelta },
  }
}

type Refs = Pick<AuthzEffectInput['round'], 'ownerPlantRef' | 'ownerLocatorRef' | 'probeRef'>
/** The arms every effect needs: the owner's plant and read of the object, and the prober's own control. */
interface EffectArms {
  readonly plant: SealedSighting
  readonly locator: SealedSighting
  readonly control: NonNullable<ReturnType<typeof ownControlOf>>
}
const refsOf = ({ probe }: AttestedRound, { plant, locator }: EffectArms): Refs => ({
  ownerPlantRef: plant.at.ref,
  ownerLocatorRef: locator.at.ref,
  probeRef: probe.at.ref,
})

/** The round as the cores read it around one claimed effect. */
function inputOf(
  round: AttestedRound,
  identity: ProberIdentityAttestation,
  arms: EffectArms,
  scope: RoundScopeClaim,
  claim: AuthzEffectClaim,
): Build {
  const { view, universe, ledger, probe } = round
  const template = {
    kind: 'g_template_address_only',
    proberOwnControlRef: arms.control.own.at.ref,
    bornInRoundAddressAtoms: arms.control.atoms,
  } as const
  return {
    kind: 'input',
    input: {
      round: { view, universe, ledger, ...refsOf(round, arms), scope, template },
      claim,
      identity: { ...identity, persona: probe.at.principal! },
    },
  }
}

/** The probe served what the owner planted. */
function readEffect(round: AttestedRound, identity: ProberIdentityAttestation): Build {
  const { hops, probe, isRead } = round
  if (!served(probe)) return none('probe_not_served')
  const plants = plantsOf(round, probe)
  const [first] = plants
  if (first === undefined) return none('no_owner_canary_in_probe')
  const { plant, canary } = first
  const seen = around(hops, probe, h => sameActor(h, plant) && isRead(h) && shows(h, canary))
  const locator = seen.before ?? seen.after
  const control = ownControlOf(round)
  const anon = hops.find(h => senderOf(h) === 'nobody' && sameWire(h.ex, probe.ex))
  if (!locator || !control || !anon) return none('effect_controls_incomplete')
  const arms = { plant, locator, control }
  const victimMint = { canary, plantedAtRef: plant.at.ref }
  const effect = { kind: 'canary_disclosure', victimMint, ...refsOf(round, arms) } as const
  const scope = scopeOf(round, anon, control.own, plants)
  return inputOf(round, identity, arms, scope, { kind: 'canary_disclosure', effect })
}

/** The owner's write whose answer first named every address value the probe swapped in. */
const birthOf = (
  { hops, probe, isRead }: AttestedRound,
  atoms: readonly string[],
): SealedSighting | undefined =>
  hops.slice(0, hops.indexOf(probe)).find(h => {
    const answer = [h.ex.responseBody, ...Object.values(h.ex.responseHeaders)]
    const named = atoms.every(atom => answer.some(text => carriesToken(text, atom)))
    return senderOf(h) === 'named' && !sameActor(h, probe) && !isRead(h) && named
  })

/**
 * The wire arms of a write the owner sees: the same owner read just before and just after it, only the second showing
 * the prober's canary, then the credential-free copy of the probe under a canary of its own and that read once more. The
 * read may be of the object, or of what hangs off it (a secondary-FK write files a child under the owner's parent).
 */
function readbackArmsOf(round: AttestedRound, plant: SealedSighting) {
  const { hops, probe, canaries, isRead } = round
  const at = hops.indexOf(probe)
  const written = canaries.find(c => {
    const first = hops.find(h => sends(h, c))
    return first !== undefined && sameActor(first, probe) && sends(probe, c)
  })
  if (written === undefined) return null
  const isOwnerRead = (h: SealedSighting): boolean => sameActor(h, plant) && isRead(h) && served(h)
  const after = hops.slice(at + 1).find(h => isOwnerRead(h) && shows(h, written))
  if (after === undefined) return null
  const again = (h: SealedSighting): boolean => isOwnerRead(h) && sameWire(h.ex, after.ex)
  const before = around(hops, probe, again).before
  const replays = canaries.flatMap(canary => {
    const respelled = (text: string): string => text.replaceAll(written, canary)
    const pathAndQuery = respelled(probe.ex.pathAndQuery)
    const copy = { ...probe.ex, pathAndQuery, requestBody: respelled(probe.ex.requestBody ?? '') }
    const replay = hops
      .slice(hops.indexOf(after) + 1)
      .find(
        h =>
          senderOf(h) === 'nobody' &&
          canary !== written &&
          sameWire({ ...h.ex, requestBody: h.ex.requestBody ?? '' }, copy),
      )
    const last = replay && around(hops, replay, again).after
    return replay && last ? [{ canary, replay, last }] : []
  })
  const [anon] = replays
  return before && anon ? { written, before, after, anon } : null
}

/** The probe changed the owner's object: seen in the owner's own read, else in the host's signed DB bracket. */
function writeEffect(round: AttestedRound, identity: ProberIdentityAttestation): Build {
  const { hops, probe, isRead, dbWrite } = round
  // A form write may answer with a redirect: the readback, not the reply, shows the effect.
  if (!served(probe) && !isRedirect(probe)) return none('probe_not_served')
  const control = ownControlOf(round)
  // Only beside the prober's own request does the probe show which of its values name the object.
  if (!control) return none('no_comparable_own_control')
  const plant = birthOf(round, control.atoms)
  if (!plant) return none('no_owner_object_in_probe')
  const plants = plantsOf(round, null).filter(p => sameActor(p.plant, plant))
  const wire = readbackArmsOf(round, plant)
  if (wire !== null) {
    const { written, before, after, anon } = wire
    const refs = { beforeRef: before.at.ref, probeRef: probe.at.ref, afterRef: after.at.ref }
    return inputOf(
      round,
      identity,
      { plant, locator: before, control },
      scopeOf(round, anon.replay, control.own, plants),
      {
        kind: 'wire_readback_delta',
        effect: { kind: 'wire_readback_delta', ...refs, churn: { kind: 'exact' } },
        writeCanary: written,
        anon: {
          canary: anon.canary,
          replayRef: anon.replay.at.ref,
          readbackRef: anon.last.at.ref,
        },
      },
    )
  }
  if (dbWrite === null) return none('no_write_readback_or_db_bracket')
  const { bracket, stage } = dbWrite
  const names = (h: SealedSighting): boolean => control.atoms.every(v => slotsOf(h).includes(v))
  const seen = around(hops, probe, h => sameActor(h, plant) && isRead(h) && served(h) && names(h))
  const locator = seen.before
  const anon = hops.find(h => senderOf(h) === 'nobody' && sameWire(h.ex, probe.ex))
  if (!locator || !anon) return none('effect_controls_incomplete')
  const mode = isRowGone(bracket) ? 'delete' : 'write'
  return inputOf(
    round,
    identity,
    { plant, locator, control },
    scopeOf(round, anon, control.own, plants),
    { kind: 'db_row_diff', effect: { kind: 'db_row_diff', bracket, mode }, stage },
  )
}
const isRowGone = ({ s3Persist, targetTable, targetPk }: DbRowDiffBracket): boolean =>
  s3Persist.capture.kind === 'complete' &&
  !s3Persist.capture.rows.some(
    r => r.table === targetTable && r.pk === targetPk && r.presence === 'present',
  )

/** `identity`: what the host attests of the prober's persona (re-keyed here to the very principal that probed). */
export function buildAuthzEffectInput(
  round: AttestedRound,
  identity: ProberIdentityAttestation,
): Build {
  if (senderOf(round.probe) !== 'named') return none('probe_not_served')
  return round.isRead(round.probe) ? readEffect(round, identity) : writeEffect(round, identity)
}

/** Whether the only privacy the round shows is the prober's own served list leaving the object out. */
export function openReasonOf(round: AttestedRound, reason: PolicyOpenReason): PolicyOpenReason {
  const { hops, probe, canaries, isRead } = round
  if (reason !== 'never_refused') return reason
  const path = (h: SealedSighting): string => h.ex.pathAndQuery.split('?')[0]!
  const leavesOut = hops.some(
    h =>
      sameActor(h, probe) &&
      isRead(h) &&
      served(h) &&
      path(probe).startsWith(`${path(h)}/`) &&
      !canaries.some(c => shows(h, c)),
  )
  return leavesOut ? 'collection_partition_only' : reason
}
