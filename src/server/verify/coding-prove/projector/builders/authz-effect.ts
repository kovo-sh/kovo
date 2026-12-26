/**
 * `authz_effect` projector (`layer: verify`, sync, zero sends): picks the arms of an attested round the effect and scope
 * cores (`kernel/authz/{authz-effect-witness,scope-proof-core}.ts`) judge. It selects and never decides: a wrong pick only
 * makes a core refuse. H2-strict: the one scope it claims is a refusal of the same operation in another framing, or that
 * refusal after the owner changed the audience. A route that never refused the prober has no wire proof of privacy, so
 * the round claims `policy_open`: an owner's object on a single route, or one the prober's own list leaves out, is
 * argued in Tier 2.
 */
import type { AuthzEffectInput } from '../../../../kernel/authz/authz-effect-witness.ts'
import type { FramingDeltaKind, RoundScopeClaim } from '../../../../kernel/authz/types.ts'
import type { PolicyOpenReason } from '../../../../kernel/authz/composite-authz-adapter.ts'
import type { HostCanary } from '../../../../kernel/causal/db-row-diff-types.ts'
import type { ProberIdentityAttestation } from '../../../../kernel/causal/run-grant-custody-input.ts'
import { carriesCanaryBytes } from '../../../../kernel/support/canary-bytes.ts'
import { extractRequestAddressSurface } from '../../../../kernel/support/object-address.ts'
import type { SealedSighting } from '../../prove-auto-infer.ts'
import {
  around,
  isAnon,
  sameActor,
  sameAddress,
  sameWire,
  served,
  type AttestedRound,
  type AuthzCoreBuild,
} from '../attested-round.ts'

type Build = AuthzCoreBuild<AuthzEffectInput>
const none = (reason: string): Build => ({ kind: 'not_applicable', reason })

const sends = ({ ex }: SealedSighting, canary: string): boolean =>
  [ex.pathAndQuery, ex.requestBody ?? ''].some(p => carriesCanaryBytes(p, canary))
const shows = ({ ex }: SealedSighting, canary: string): boolean =>
  carriesCanaryBytes(ex.responseBody, canary)

/** The owner's first write of each canary the probe was served, in host order. */
function plantsOf({ hops, probe, canaries, isRead }: AttestedRound) {
  return canaries.flatMap((canary: HostCanary) => {
    const plant = hops.find(h => sends(h, canary))
    const owned = plant && !isAnon(plant) && !sameActor(plant, probe) && !isRead(plant)
    return owned && shows(probe, canary) ? [{ canary, plant }] : []
  })
}

/** The values a request addresses with, every plane of it (empty: a request the kernel cannot read). */
const slotsOf = ({ at }: SealedSighting): readonly string[] => {
  const surface = extractRequestAddressSurface(at.request)
  return surface.kind === 'decoded' ? surface.slots.map(s => s.exact) : []
}
/** How far two requests spell alike from their first byte: a request in another framing departs before the object id. */
function sharedSpelling(a: SealedSighting, b: SealedSighting): number {
  const [x, y] = [a, b].map(({ ex }) => ex.pathAndQuery + (ex.requestBody ?? '')) as [
    string,
    string,
  ]
  const departs = [...x].findIndex((ch, i) => ch !== y[i])
  return departs === -1 ? x.length : departs
}
/**
 * The prober's own-object request in the probe's framing: the served one that differs from it in the fewest values, and
 * of those the one spelled most like it.
 */
function ownControlOf({ hops, probe }: AttestedRound) {
  const wanted = slotsOf(probe)
  const swapped = hops.flatMap(own => {
    const slots = slotsOf(own)
    const alike =
      sameActor(own, probe) &&
      served(own) &&
      own.ex.method === probe.ex.method &&
      slots.length === wanted.length
    const atoms = alike ? wanted.filter((v, i) => v !== slots[i]) : []
    return atoms.length > 0 ? [{ own, atoms }] : []
  })
  const spelled = (c: (typeof swapped)[number]): number => sharedSpelling(c.own, probe)
  return swapped.sort((a, b) => a.atoms.length - b.atoms.length || spelled(b) - spelled(a))[0]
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
  const denied = around(hops, probe, h => reframed(h, probe) && !served(h)).before
  const again =
    denied && around(hops, probe, h => sameActor(h, probe) && sameWire(h.ex, denied.ex)).after
  if (!denied || !again) return { kind: 'policy_open' }
  const framingDelta = framingOf(round, denied, probe)
  const [probeRef, anonRef] = [probe.at.ref, anon.at.ref]
  const [first, last] = [plants[0], plants.at(-1)]
  const live = around(hops, denied, h => sameActor(h, probe) && sameWire(h.ex, denied.ex)).before
  if (live && served(live) && first && last && first !== last) {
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
  const self = hops.find(h => served(h) && reframed(h, own))
  if (self === undefined) return { kind: 'policy_open' }
  return {
    kind: 'same_operation_refusal',
    ...{ deniedBeforeRef: denied.at.ref, probeRef, deniedAfterRef: again.at.ref },
    ...{ selfServedRef: self.at.ref, anonVariantRef: anonRef, framingDelta },
  }
}

/** `identity`: what the host attests of the prober's persona (re-keyed here to the very principal that probed). */
export function buildAuthzEffectInput(
  round: AttestedRound,
  identity: ProberIdentityAttestation,
): Build {
  const { view, universe, ledger, hops, probe, isRead } = round
  if (isAnon(probe) || !served(probe)) return none('probe_not_served')
  if (!isRead(probe)) return none('write_effect_unprojected')
  const plants = plantsOf(round)
  const [first] = plants
  if (first === undefined) return none('no_owner_canary_in_probe')
  const { plant, canary } = first
  const locator = around(hops, probe, h => sameActor(h, plant) && isRead(h) && shows(h, canary))
  const owner = locator.before ?? locator.after
  const control = ownControlOf(round)
  const anon = hops.find(h => isAnon(h) && sameWire(h.ex, probe.ex))
  if (!owner || !control || !anon) return none('effect_controls_incomplete')
  const [ownerPlantRef, ownerLocatorRef, probeRef] = [plant, owner, probe].map(h => h.at.ref) as [
    typeof plant.at.ref,
    typeof plant.at.ref,
    typeof plant.at.ref,
  ]
  const arms = { ownerPlantRef, ownerLocatorRef, probeRef }
  const victimMint = { canary, plantedAtRef: ownerPlantRef }
  return {
    kind: 'input',
    input: {
      round: {
        ...{ view, universe, ledger, ...arms, scope: scopeOf(round, anon, control.own, plants) },
        template: {
          kind: 'g_template_address_only',
          proberOwnControlRef: control.own.at.ref,
          bornInRoundAddressAtoms: control.atoms,
        },
      },
      claim: {
        kind: 'canary_disclosure',
        effect: { kind: 'canary_disclosure', victimMint, ...arms },
      },
      identity: { ...identity, persona: probe.at.principal! },
    },
  }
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
