/**
 * Host-isolation M2 (W0-M2b): the ONE key a proof round's quiesce lease and its proof-window mint share: the
 * {@link StatePlaneDomain} an origin's exchanges mutate. Under the only plane state the host can back today
 * (`unattested_shared_plane`, `src/server/core/ids/state-plane.ts`) every in-scope origin of the run (the prove host's
 * approved origins) may front the same backing store: a target served on two origins (a loopback alias, an API origin
 * beside its page origin) writes one database. So a round's exclusive hold covers every in-scope origin, and the window
 * counts a foreign mutation on any of them; an origin outside the approved scope (a passive asset host) is its own
 * domain. Pure: no I/O, no clock.
 */
import type { HostStatePlaneBinding } from '../../core/ids/state-plane.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveEvidenceBinding } from './prove-host-ports.ts'

/** Which origins one state plane spans (discriminated by `kind`; exhaustive switches use `assertNever`). */
export type StatePlaneDomain =
  | {
      /** Every in-scope origin, sorted (one global acquisition order across rounds). */
      readonly kind: 'shared_plane_origins'
      readonly origins: readonly string[]
    }
  | { readonly kind: 'out_of_scope_origin'; readonly origin: string }

/** An unbound evidence binding attests no plane either: the same unattested shared plane (fail closed). */
const UNBOUND_EVIDENCE_PLANE: HostStatePlaneBinding = Object.freeze({
  kind: 'unattested_shared_plane',
  reason: 'no_state_plane_attested',
})

/** URL-normalized origin, else the raw string (an unparseable origin never aliases a parseable one). */
export const planeOriginKey = (origin: string): string =>
  URL.canParse(origin) ? new URL(origin).origin : origin

/** The state plane domain `origin` belongs to under `plane`, with `inScope` the run's approved origins. */
export function statePlaneDomainOf(
  plane: HostStatePlaneBinding,
  inScope: ReadonlySet<string>,
  origin: string,
): StatePlaneDomain {
  const scope = new Set([...inScope].map(planeOriginKey))
  const key = planeOriginKey(origin)
  if (!scope.has(key)) return { kind: 'out_of_scope_origin', origin: key }
  switch (plane.kind) {
    case 'unattested_shared_plane':
      return { kind: 'shared_plane_origins', origins: [...scope].sort() }
    default:
      return assertNever(plane.kind, 'HostStatePlaneBinding')
  }
}

/** The origins a domain spans (sorted). */
export function statePlaneDomainOrigins(domain: StatePlaneDomain): readonly string[] {
  switch (domain.kind) {
    case 'shared_plane_origins':
      return domain.origins
    case 'out_of_scope_origin':
      return [domain.origin]
    default:
      return assertNever(domain, 'StatePlaneDomain')
  }
}

/** The plane the prove host's evidence binds (an unbound binding: the unattested shared plane). */
export function evidenceStatePlane(evidence: ProveEvidenceBinding): HostStatePlaneBinding {
  switch (evidence.kind) {
    case 'recorded':
      return evidence.factLog.statePlane()
    case 'unbound':
      return UNBOUND_EVIDENCE_PLANE
    default:
      return assertNever(evidence, 'ProveEvidenceBinding')
  }
}

/** The origins of `origin`'s plane domain for a prove host (`evidence` binding + approved `allowedOrigins`). */
export function roundPlaneOriginsOf(
  core: { readonly evidence: ProveEvidenceBinding; readonly allowedOrigins: ReadonlySet<string> },
  origin: string,
): readonly string[] {
  const plane = evidenceStatePlane(core.evidence)
  return statePlaneDomainOrigins(statePlaneDomainOf(plane, core.allowedOrigins, origin))
}
