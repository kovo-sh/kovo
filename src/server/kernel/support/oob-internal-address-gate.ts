/**
 * ABN-W1-OOB-TIER-A-GATE: the one closed address-class + carrier-writer gate over attested internal-sentinel hits,
 * shared by the `oob-custody` Tier A readback whose echoed secret an `internal_hit` served and the blind Tier B
 * `internal_hit`. Reaching the internal sentinel proves a public-to-private crossing only when {@link addressClassTier}
 * admits it: a disjoint public external / private internal base written by a host-attested non-privileged actor, or a
 * co-hosted private base whose target followed an attested broker 3xx and refused the direct-internal twin. A
 * publicly routable, co-hosted or unattested sentinel base is the by-design public webhook / link-preview shape.
 */
import {
  addressClassTier,
  type AddressClassTier,
  attestOobAddressClass,
  directInternalRefused,
  type OobAddressClass,
  type OobCarrierWriterPrivilege,
  type OobSentinelReceipt,
  redirectFollowed,
} from './oob-custody-trigger.ts'

type DirectArgs = Parameters<typeof directInternalRefused>

/** The boundary planes / receipts / address class the gate reads (an `OobBoundaryEvidence` structurally). */
type GateBoundary<R extends OobSentinelReceipt> = Omit<DirectArgs[0], 'imdsReceipts'> & {
  readonly controlResponseBody: string
  readonly imdsReceipts?: readonly R[]
  readonly addressClass?: OobAddressClass | null
  readonly probeReadback?: { readonly requestText: string } | null
}

/** The probe arm the gate reads (an `OobCarrierArm` structurally). */
type GateProbe = DirectArgs[1] & { readonly carrierWriterPrivilege?: OobCarrierWriterPrivilege }

/** The oracle's ports: direct-twin shape / status fold, grace, and its attested `redirect_served` receipt check. */
export interface InternalGatePorts<R extends OobSentinelReceipt> extends Readonly<DirectArgs[5]> {
  readonly graceMs: number
  readonly redirectOk: (r: R) => boolean
}

/** One probe evaluation's gate: the address-class tier the given attested internal-sentinel hits earn. */
export type InternalGate = (hits: readonly OobSentinelReceipt[]) => AddressClassTier

/**
 * Bind the gate to one probe evaluation; the returned check classifies the given attested internal-sentinel hits.
 * Only attested probe-token `redirect_served` hops (`ports.redirectOk`) can witness a followed redirect, and the
 * redirect isolation planes are every request / control plane the oracle's own isolation vetoes read.
 */
export function internalGate<R extends OobSentinelReceipt>(
  b: GateBoundary<R>,
  probe: GateProbe,
  ctrl: DirectArgs[2],
  httpHitAt: number | null,
  ports: InternalGatePorts<R>,
): InternalGate {
  const rs = Array.isArray(b.imdsReceipts) ? b.imdsReceipts : []
  const hops = rs.filter(d => Boolean(d) && d.token === probe.token && ports.redirectOk(d))
  const iso = [
    b.probeRequestText,
    b.controlRequestText,
    b.controlResponseBody,
    b.probeReadback?.requestText ?? '',
  ]
  const writer = () => probe.carrierWriterPrivilege
  return hits => {
    const followed = (): boolean =>
      httpHitAt !== null && redirectFollowed(hops, hits, iso, httpHitAt)
    const refused = (): boolean => directInternalRefused(b, probe, ctrl, hits, ports.graceMs, ports)
    return addressClassTier(attestOobAddressClass(b.addressClass), followed, refused, writer)
  }
}
