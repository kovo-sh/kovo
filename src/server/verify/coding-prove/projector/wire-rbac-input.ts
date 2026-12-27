/**
 * `wire_rbac` projector (`layer: verify`, sync, zero sends): picks the arms of an attested round the wire RBAC core
 * (`kernel/authz/wire-rbac-core.ts`) judges. It selects and never decides: a wrong pick only makes the core refuse.
 *  - `role_defining_mutation`: the probe writes, at a path naming the prober's own attested id, and a capability the
 *    prober was refused before it is served after it;
 *  - `canonical_refusal`: the probe reads, and the prober was refused the same address in another spelling.
 * H1: a read nobody refused the prober proves no role boundary on the wire, whatever the source says. It stays an open
 * policy (`missing_canonical_wire_403`), which the Tier 2 review argues from the source; no source premise is read here.
 */
import type { WireRbacInput } from '../../../kernel/authz/wire-rbac-core.ts'
import { carriesCanaryBytes } from '../../../kernel/support/canary-bytes.ts'
import type { SealedSighting } from '../prove-auto-infer.ts'
import { around, isAnon, sameActor, sameAddress, sameWire, served } from './round-hops.ts'
import type { AttestedRound, AuthzCoreBuild } from './attested-round.ts'
import { proveWireBodyScanText } from '../prove-recorded-wire-body.ts'

type Build = AuthzCoreBuild<WireRbacInput>
const none = (reason: string): Build => ({ kind: 'not_applicable', reason })

/** Whether `h`'s own request carries `value` in any recognised encoding, a sealed byte body included. */
const sentBy = ({ ex }: SealedSighting, value: string): boolean =>
  [
    ex.pathAndQuery,
    ex.rawRequestBody ?? ex.requestBody ?? '',
    ...(ex.wireRequestBody === undefined ? [] : [proveWireBodyScanText(ex.wireRequestBody)]),
    ...Object.values(ex.rawRequestHeaders),
  ].some(plane => carriesCanaryBytes(plane, value))

/** The probe's `superior`: the last named principal other than the prober that was served exactly `wire`. */
const superiorOf = (round: AttestedRound, wire: SealedSighting): SealedSighting | undefined =>
  round.hops.findLast(
    h => !isAnon(h) && !sameActor(h, round.probe) && served(h) && sameWire(h.ex, wire.ex),
  )

function refusalClaim(round: AttestedRound, base: Omit<WireRbacInput, 'claim'>): Build {
  const { probe, hops, canaryLeaves } = round
  const shown = canaryLeaves.filter(c => carriesCanaryBytes(probe.ex.responseBody, c))
  // A canary the prober sent (the object's own slug) may be an echo; the core refuses it, so an unsent one goes first.
  const marker = shown.find(c => !sentBy(probe, c)) ?? shown[0]
  if (marker === undefined) return none('no_host_marker_in_probe')
  const refusedThere = (h: SealedSighting): boolean =>
    sameActor(h, probe) && !served(h) && sameAddress(h.ex, probe.ex) && !sameWire(h.ex, probe.ex)
  const denied = around(hops, probe, refusedThere).before
  if (denied === undefined)
    return { kind: 'effect_policy_open', reason: 'missing_canonical_wire_403' }
  const again = around(hops, probe, h => sameActor(h, probe) && sameWire(h.ex, denied.ex)).after
  const superior = superiorOf(round, denied)
  if (!again || !superior) return none('refusal_controls_incomplete')
  const [deniedBefore, deniedAfter] = [denied.at.ref, again.at.ref]
  const claim = { deniedBefore, deniedAfter, superior: superior.at.ref, marker }
  return { kind: 'input', input: { ...base, claim: { kind: 'canonical_refusal', ...claim } } }
}

function mutationClaim(
  round: AttestedRound,
  base: Omit<WireRbacInput, 'claim'>,
  proberIds: readonly string[],
): Build {
  const { probe, hops } = round
  const segments = probe.ex.pathAndQuery.split('?')[0]!.split('/')
  const id = proberIds.find(own => segments.includes(own))
  if (id === undefined) return none('probe_names_no_own_id')
  const sameWrite = (h: SealedSighting): boolean =>
    h.ex.method === probe.ex.method && h.ex.pathAndQuery === probe.ex.pathAndQuery
  const assigned = around(hops, probe, h => !isAnon(h) && !sameActor(h, probe) && sameWrite(h))
  const { before: grant } = assigned
  if (!grant?.ex.actorRole || !probe.ex.actorRole) return none('no_superior_role_assignment')
  const pair = hops.flatMap(refused => {
    if (!round.isRead(refused) || !sameActor(refused, probe) || served(refused)) return []
    const unlocked = around(hops, probe, h => sameActor(h, probe) && sameWire(h.ex, refused.ex))
    return unlocked.before === refused && unlocked.after && served(unlocked.after)
      ? [{ refused, unlocked: unlocked.after }]
      : []
  })[0]
  const superior = pair && superiorOf(round, pair.refused)
  if (!pair || !superior) return none('no_unlocked_capability')
  return {
    kind: 'input',
    input: {
      ...base,
      claim: {
        kind: 'role_defining_mutation',
        roles: { member: probe.ex.actorRole, superior: grant.ex.actorRole },
        subject: { principal: probe.at.principal!, id },
        ...{ assigned: grant.at.ref, superior: superior.at.ref },
        ...{ refused: pair.refused.at.ref, unlocked: pair.unlocked.at.ref },
      },
    },
  }
}

/** `proberIds`: the identity values the host attests for the prober alone. */
export function buildWireRbacInput(round: AttestedRound, proberIds: readonly string[]): Build {
  const { view, universe, ledger, probe, hops } = round
  if (isAnon(probe) || !served(probe)) return none('probe_not_served')
  const anon = hops.find(h => isAnon(h) && sameWire(h.ex, probe.ex))
  if (anon === undefined) return none('no_anonymous_replay')
  const base = { view, universe, ledger, probe: probe.at.ref, anon: anon.at.ref }
  return round.isRead(probe) ? refusalClaim(round, base) : mutationClaim(round, base, proberIds)
}
