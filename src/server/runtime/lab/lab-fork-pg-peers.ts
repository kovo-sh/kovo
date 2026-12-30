/**
 * What a VM snapshot (`lab-fork-snapshot-host.ts`, `lab-fork-snapshot.ts`) and a fork's ingress
 * (`lab-fork-ingress-proxy.ts`) read of a carried live peer (`layer: runtime`). Which peers those are is decided over the
 * whole closed stack (`bridgePeersOf`, `lab-fork-pg-bridge.ts`).
 */

/** A carried live peer, with every name it answers on any network of the stack. */
export interface PgForkBridgePeer {
  /** The engine's full container id. */
  readonly container: string
  readonly name: string
  /** Engine-attested names beyond its own name / id (sorted, plain host aliases). */
  readonly aliases: readonly string[]
  /** What attests it: the role the host stamped on the run's relay, or its engine id in the operator's descriptor. */
  readonly attestedBy: 'run_egress_sink' | 'run_ext_sidecar' | 'sensors_descriptor'
}

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}

/**
 * The member's endpoint on `networkName`: keyed by network name (Docker, Podman) or, when the caller holds the network's
 * id, the one endpoint whose `NetworkID` is it. None, or several, is `missing` (the member's live names are unknown).
 */
export function networkEndpoint(
  doc: Record<string, unknown>,
  networkName: string,
):
  | { readonly kind: 'endpoint'; readonly ep: Record<string, unknown> }
  | { readonly kind: 'missing' } {
  const networks = asRecord(asRecord(doc.NetworkSettings).Networks)
  const byName = networks[networkName]
  if (byName !== null && typeof byName === 'object' && !Array.isArray(byName))
    return { kind: 'endpoint', ep: asRecord(byName) }
  const byId = Object.values(networks)
    .map(asRecord)
    .filter(ep => ep.NetworkID === networkName)
  const [only] = byId
  return byId.length === 1 && only !== undefined
    ? { kind: 'endpoint', ep: only }
    : { kind: 'missing' }
}
