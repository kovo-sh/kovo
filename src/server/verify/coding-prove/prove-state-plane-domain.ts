/**
 * Host-isolation M2 (W0-M2b): the ONE key a proof round's quiesce lease and its proof-window mint share: the
 * {@link StatePlaneDomain} an origin's exchanges mutate. Under the only plane state the host can back today
 * (`unattested_shared_plane`, `src/server/core/ids/state-plane.ts`) every in-scope origin of the run (the prove host's
 * approved origins) may front the same backing store: a target served on two origins (a loopback alias, an API origin
 * beside its page origin) writes one database. So a round's exclusive hold covers every in-scope origin, and the window
 * counts a foreign mutation on any of them; an origin outside the approved scope (a passive asset host) is its own
 * domain. A hop dialed into a host-checked-out lab fork is on that fork's own plane (`fork_isolated_plane`): its domain is
 * the fork's one lane, so rounds on separate forks never wait on each other or on the live target. Pure: no I/O, no
 * clock.
 */
import type { ForkIsolatedPlane, HostStatePlaneBinding } from '../../core/ids/state-plane.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { assertNever } from '../../run-status.ts'
import type { HopDial } from './prove-fork-round-ledger.ts'
import type { ProveEvidenceBinding } from './prove-host-ports.ts'

/** Which origins one state plane spans (discriminated by `kind`; exhaustive switches use `assertNever`). */
export type StatePlaneDomain =
  | {
      /** Every in-scope origin, sorted (one global acquisition order across rounds). */
      readonly kind: 'shared_plane_origins'
      readonly origins: readonly string[]
    }
  | { readonly kind: 'out_of_scope_origin'; readonly origin: string }
  /** One lab fork's own lane ({@link ForkIsolatedPlane.laneOrigin}). */
  | {
      readonly kind: 'fork_isolated_plane'
      readonly forkId: string
      readonly laneOrigin: string
    }

/** An unbound evidence binding attests no plane either: the same unattested shared plane (fail closed). */
const UNATTESTED_PLANE: HostStatePlaneBinding = Object.freeze({
  kind: 'unattested_shared_plane',
  reason: 'no_state_plane_attested',
})

/** URL-normalized origin, else the raw string (an unparseable origin never aliases a parseable one). */
export const planeOriginKey = (origin: string): string =>
  URL.canParse(origin) ? new URL(origin).origin : origin

/**
 * The plane of the lab fork a host dial names. Fail closed: a dial that names no fork, or whose forwarder is not an
 * origin of its own, attests no isolation.
 */
export function forkIsolatedPlaneOf(dial: RuntimeForkDial): HostStatePlaneBinding {
  const canonicalOrigin = planeOriginKey(dial.canonicalOrigin)
  const laneOrigin = planeOriginKey(dial.loopbackOrigin)
  const attested =
    dial.forkId.trim() !== '' && URL.canParse(dial.loopbackOrigin) && laneOrigin !== canonicalOrigin
  return attested
    ? { kind: 'fork_isolated_plane', forkId: dial.forkId, canonicalOrigin, laneOrigin }
    : UNATTESTED_PLANE
}

/** The state plane domain `origin` belongs to under `plane`, with `inScope` the run's approved origins. */
export function statePlaneDomainOf(
  plane: HostStatePlaneBinding,
  inScope: ReadonlySet<string>,
  origin: string,
): StatePlaneDomain {
  const scope = new Set([...inScope].map(planeOriginKey))
  const key = planeOriginKey(origin)
  if (!scope.has(key)) return { kind: 'out_of_scope_origin', origin: key }
  const shared: StatePlaneDomain = { kind: 'shared_plane_origins', origins: [...scope].sort() }
  switch (plane.kind) {
    case 'unattested_shared_plane':
      return shared
    case 'fork_isolated_plane':
      return forkServes(plane, scope, key)
        ? { kind: 'fork_isolated_plane', forkId: plane.forkId, laneOrigin: plane.laneOrigin }
        : shared
    default:
      return assertNever(plane, 'HostStatePlaneBinding')
  }
}

/** A fork serves its canonical origin alone, and a lane that is itself an approved target origin isolates nothing. */
const forkServes = (
  plane: ForkIsolatedPlane,
  scope: ReadonlySet<string>,
  origin: string,
): boolean => origin === plane.canonicalOrigin && !scope.has(plane.laneOrigin)

/** The origins a domain spans (sorted). */
export function statePlaneDomainOrigins(domain: StatePlaneDomain): readonly string[] {
  switch (domain.kind) {
    case 'shared_plane_origins':
      return domain.origins
    case 'out_of_scope_origin':
      return [domain.origin]
    case 'fork_isolated_plane':
      return [domain.laneOrigin]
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
      return UNATTESTED_PLANE
    default:
      return assertNever(evidence, 'ProveEvidenceBinding')
  }
}

type PlaneCore = {
  readonly evidence: ProveEvidenceBinding
  readonly allowedOrigins: ReadonlySet<string>
}

/** The plane a hop on `dial` mutates: its fork's own, else the one the prove host's evidence binds. */
function dialStatePlane(core: PlaneCore, dial: HopDial): HostStatePlaneBinding {
  switch (dial.kind) {
    case 'canonical':
      return evidenceStatePlane(core.evidence)
    case 'fork':
      return forkIsolatedPlaneOf(dial.fork)
    default:
      return assertNever(dial, 'HopDial')
  }
}

/** Where a round's hops to one origin quiesce: the hop's own barrier lane and every lane of its plane domain (sorted). */
export interface RoundPlaneLanes {
  /** The hop's lane: its fork's own, else its origin. */
  readonly lane: string
  readonly domain: readonly string[]
  /** The fork whose own lane it is; `null`: a target origin's lane. */
  readonly forkId: string | null
}

/** The {@link RoundPlaneLanes} of a hop to `origin` on `dial` (approved `allowedOrigins`). */
export function roundPlaneLanesOf(core: PlaneCore, origin: string, dial: HopDial): RoundPlaneLanes {
  const domain = statePlaneDomainOf(dialStatePlane(core, dial), core.allowedOrigins, origin)
  const lanes = statePlaneDomainOrigins(domain)
  return domain.kind === 'fork_isolated_plane'
    ? { lane: domain.laneOrigin, domain: lanes, forkId: domain.forkId }
    : { lane: origin, domain: lanes, forkId: null }
}
