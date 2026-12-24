/**
 * Who a served-spec probe sends as (`probeObservedMountSpecs`). A spec location that refuses the unauthenticated caller
 * (`401` / `403`) is asked again as the run's explore-lane personas, lowest declared privilege first, until one is
 * authorized: an auth-guarded OpenAPI document is then read by the least privileged persona that may read it. Reserved
 * prove-lane / pool accounts never probe (`sharedReconExplorePersonasOf`, the custody rule explore rounds send under).
 */
import { ANONYMOUS_PERSONA } from '../../core/ports/kernel-host-ports.ts'
import {
  declaredPersonaPrivilege,
  declaredPersonaRank,
  type DeclaredPersonaPrivilege,
} from '../../verify/coding-prove/prove-persona-privilege.ts'
import { sharedReconExplorePersonasOf } from '../../verify/coding-prove/support/boot-persona-custody.ts'
import type { SeamBrokerRefusalCode } from './broker-refusal.ts'
import { assertNever } from './seam-contracts.ts'
import { personaAdmitsUrl, type SwarmFloorPersona } from './swarm-floor.ts'

/** The personas a location is asked as, after `anonymous`; `anonymous_only`: the run has no authenticated explore persona. */
export type MountSpecProbeAuthPlan =
  | {
      readonly kind: 'authenticated_ladder'
      readonly personas: readonly [SwarmFloorPersona, ...SwarmFloorPersona[]]
    }
  | { readonly kind: 'anonymous_only' }

/** Climb order of a declared privilege: an undeclared persona is never read as a low one. */
function climbOrderOf(privilege: DeclaredPersonaPrivilege): number {
  switch (privilege) {
    case 'anon':
      return 0
    case 'low':
      return 1
    case 'undeclared':
      return 2
    case 'privileged':
      return 3
    default:
      return assertNever(privilege, 'DeclaredPersonaPrivilege')
  }
}

/** The run roster's probe plan: its authenticated explore-lane personas, lowest declared privilege first (roster order on ties). */
export function mountSpecProbeAuthPlanOf(
  personas: readonly SwarmFloorPersona[],
): MountSpecProbeAuthPlan {
  const [first, ...rest] = sharedReconExplorePersonasOf(personas)
    .filter(p => p.authenticated)
    .sort(
      (a, b) =>
        climbOrderOf(declaredPersonaPrivilege(a)) - climbOrderOf(declaredPersonaPrivilege(b)) ||
        (declaredPersonaRank(a) ?? 0) - (declaredPersonaRank(b) ?? 0),
    )
  return first === undefined
    ? { kind: 'anonymous_only' }
    : { kind: 'authenticated_ladder', personas: [first, ...rest] }
}

/** The persona ids a location on `origin` is asked as, in order: `anonymous`, then every persona the broker admits there. */
export function probePersonaIdsOf(plan: MountSpecProbeAuthPlan, origin: string): string[] {
  switch (plan.kind) {
    case 'anonymous_only':
      return [ANONYMOUS_PERSONA]
    case 'authenticated_ladder':
      return [
        ANONYMOUS_PERSONA,
        ...plan.personas.filter(p => personaAdmitsUrl(p, origin)).map(p => p.id),
      ]
    default:
      return assertNever(plan, 'MountSpecProbeAuthPlan')
  }
}

/** Whether a broker refusal concerns only the sending persona (the next one may still send), never the origin. */
export function refusesOnlyPersona(code: SeamBrokerRefusalCode): boolean {
  switch (code) {
    case 'PRINCIPAL_SCOPE_DENIED':
    case 'UNKNOWN_PERSONA':
      return true
    case 'BROKER_DENIED':
    case 'BROKER_CIRCUIT_OPEN':
    case 'SKIP_ORIGIN_UNSUPPORTED':
    case 'ADJUDICATOR_READ_ONLY':
      return false
    default:
      return assertNever(code, 'SeamBrokerRefusalCode')
  }
}
