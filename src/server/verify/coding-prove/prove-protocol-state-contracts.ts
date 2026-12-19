/**
 * Registry contracts of the `protocol_state` settlement, keyed by kernel sub-oracle (`layer: verify`). The
 * `protocol_state` route's own modes are its sub-oracles (sub-oracle = mode = alias); every sibling route the
 * settlement owns (C104a `forced_session_invalidation`, `credential_redemption`) is one sub-oracle named by its
 * canonical, contracted by its default mode row. Derived from `ORACLE_SPEC_REGISTRY` only (no hand-kept table).
 */
import type { OracleModeSpec } from './oracle-spec-registry.ts'
import { describeOracles, resolveOracleRoute } from './prove-oracle-routing.ts'

const HUB = 'protocol_state'
const ROUTES = describeOracles().filter(r => r.settlement === HUB)
const SIBLINGS = ROUTES.filter(r => r.canonical !== HUB)

/** Sub-oracle -> its registry mode contract. */
export const PROTOCOL_STATE_CONTRACTS: ReadonlyMap<string, OracleModeSpec> = new Map(
  ROUTES.flatMap(r =>
    r.canonical === HUB
      ? r.spec.modes.map(m => [m.mode, m] as const)
      : r.spec.modes.filter(m => m.mode === r.defaultMode).map(m => [r.canonical, m] as const),
  ),
)

/** Every sub-oracle name the settlement shapes. */
export const PROTOCOL_STATE_SUB_ORACLES: ReadonlySet<string> = new Set([
  ...(resolveOracleRoute(HUB)?.aliases ?? []),
  ...SIBLINGS.map(r => r.canonical),
])

/** The sub-oracle a (normalized) name selects: a hub alias, a sibling route or alias, or a sibling route's mode. */
export function protocolStateSubOracleNamed(name: string): string | null {
  if (PROTOCOL_STATE_SUB_ORACLES.has(name)) return name
  const route = resolveOracleRoute(name)
  if (route && route.settlement === HUB && PROTOCOL_STATE_SUB_ORACLES.has(route.canonical))
    return route.canonical
  return SIBLINGS.find(r => r.spec.modes.some(m => m.mode === name))?.canonical ?? null
}

/**
 * C104a SU1 cross-op step-up role: a same-session factorless call on a DIFFERENT operation than the probe, refused.
 * Its refusal never ties that operation to the probe's effect (any op that refuses the request qualifies, so a clean
 * app permitting factorless in-session removal would confirm), so settlement refuses it up front instead of relaying
 * it as the kernel's host-attested same-op `wrongFactor` twin.
 */
export const CROSS_OP_GUARD_ROLE = 'guardedFactorless'

export const CROSS_OP_FACTOR_GUARD_GAP =
  "role:'guardedFactorless' (a refused factorless call on another operation) does not attest the factor gate: its " +
  "refusal is not tied to the probe's effect, so it cannot stand in for role:'wrongFactor'. Record role:'wrongFactor' " +
  "as the probe's own request plus one wrong factor field (refused) for the in-session step_up_bypass contract"
