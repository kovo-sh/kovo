/**
 * Captured-request fork sources for the swarm tools (`http_send({ forkFrom })`, `verify_finding` Mode C
 * `reproducer` steps `{ captureId }`): ONE resolver turns a run capture handle into a concrete outbound request through
 * the universal `forkCapturedRequest` primitive (`forkCapturedFrame`), so an investigator re-sends a working captured
 * frame (REST, JSON, GraphQL, tRPC SuperJSON, Next.js Flight) as another persona with framing-safe slot edits instead
 * of re-typing it.
 *
 * Source order: the run's Plane-1 `CapturedWireVault.getById` (resolves a `captureId` OR the host exchange id it was
 * recorded under; vault frames carry classified `entityIds`, the default `swapEntityId.from` set), then the session
 * `HostFactLog` (any host-recorded exchange id). Credential / CSRF / hop-by-hop / persona credential headers never
 * survive the fork; the broker re-binds the acting persona. Pure structural logic: zero app-specific vocabulary.
 */
import { arr, map, obj, opt, str, unknown } from '@earendil-works/pi-schema'

/** Entity-id rebinding of a fork (`from` omitted = the vault frame's classified entity ids). */
export const SWAP_ENTITY_ID_SCHEMA = obj({ from: opt(str()), to: str() })
/**
 * One Mode C reproducer step: a literal request (`method` + `path`), or `captureId` (Plane-1 capture / recorded host
 * exchange id) forked as `principalId` with optional slot `patch` / `swapEntityId` (explicit `method` / `path` /
 * `headers` / `body` still win).
 */
export const REPRODUCER_STEP_SCHEMA = obj({
  principalId: str(),
  origin: str(),
  method: opt(str()),
  path: opt(str()),
  headers: opt(map(str())),
  body: opt(str()),
  captureId: opt(str()),
  patch: opt(map(unknown())),
  swapEntityId: opt(SWAP_ENTITY_ID_SCHEMA),
})
export const REPRODUCER_SCHEMA = arr(REPRODUCER_STEP_SCHEMA)
/** A concrete (capture-resolved) reproducer step the Mode C executor sends verbatim. */
export interface ReproducerStep {
  readonly principalId: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers?: Record<string, string>
  readonly body?: string
}
