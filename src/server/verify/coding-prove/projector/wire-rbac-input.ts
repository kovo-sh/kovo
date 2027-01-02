/**
 * `wire_rbac` projector (`layer: verify`, sync, zero sends): picks the arms of an attested round the wire RBAC core
 * (`kernel/authz/wire-rbac-core.ts`) judges. It selects and never decides: a wrong pick only makes the core refuse.
 *  - `canonical_refusal`: the probe reads, and the prober was refused the same address in another spelling;
 *  - a probe that writes has no claim: its round keeps the settlement it already has.
 * H1: a read nobody refused the prober proves no role boundary on the wire, whatever the source says. It stays an open
 * policy (`missing_canonical_wire_403`), which the Tier 2 review argues from the source; no source premise is read here.
 */
import type { WireRbacInput } from '../../../kernel/authz/wire-rbac-core.ts'
import { carriesCanaryBytes } from '../../../kernel/support/canary-bytes.ts'
import type { SealedSighting } from '../prove-auto-infer.ts'
import { around, sameActor, sameAddress, sameWire, senderOf, served } from './round-hops.ts'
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
    h =>
      senderOf(h) === 'named' &&
      !sameActor(h, round.probe) &&
      served(h) &&
      sameWire(h.ex, wire.ex),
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

export function buildWireRbacInput(round: AttestedRound): Build {
  const { view, universe, ledger, probe, hops } = round
  if (senderOf(probe) !== 'named' || !served(probe)) return none('probe_not_served')
  if (!round.isRead(probe)) return none('probe_is_no_read')
  const anon = hops.find(h => senderOf(h) === 'nobody' && sameWire(h.ex, probe.ex))
  if (anon === undefined) return none('no_anonymous_replay')
  const base = { view, universe, ledger, probe: probe.at.ref, anon: anon.at.ref }
  return refusalClaim(round, base)
}
