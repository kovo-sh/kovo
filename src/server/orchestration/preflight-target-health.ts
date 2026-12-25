/**
 * `$0` pre-LLM target-health preflight of a run session, for BOTH turn sources: it is read when the session opens,
 * before the turn source drives, and it sends nothing and runs no LLM turn. The facts come from the authoritative
 * Phase-0 `Phase0OriginReachability` verdicts the planner already holds (`transport_error:<name>` codes on
 * `phase0_dead_host` quarantine records, `RunGraph.priorQuarantine`, projected by `v9TransportDeadOrigins`).
 *
 * `origin_unreachable` (`ORIGIN_UNREACHABLE_PREFLIGHT`): EVERY approved origin is Phase-0 `transport_dead` (no HTTP
 * response on any sampled path), so no send of the run can reach the target and the run fails cleanly before any
 * spend. An origin that answered at all (401 / 403 roots, edge walls, 52x origin-down) is reachable and never refused. A partially dead target is
 * `healthy`: its live origins remain, and the run's breaker fails the dead ones fast. The seeded-session half
 * (`PERSONA_AUTH_UNHEALTHY_PREFLIGHT`) needs the `$0` floor's authenticated sends, so the engine reads it after its
 * floor and before the Root's Turn 0 (`coordinator-engine.ts`, over the broker's persona custody health).
 */
import { normalizeBreakerOrigin } from '../boundary/transport/origin-budget-breaker.ts'
import type { V9PriorQuarantine } from '../engine/live-adapters.ts'
import { v9TransportDeadOrigins } from '../engine/live-seam-helpers.ts'

export const ORIGIN_UNREACHABLE_PREFLIGHT = 'ORIGIN_UNREACHABLE_PREFLIGHT'

/** One approved origin's Phase-0 `transport_dead` verdict (secret-free: origin + the minted `transport_error:<name>`). */
export interface PreflightDeadOrigin {
  readonly origin: string
  readonly detail: string
}

export type PreflightTargetHealth =
  | { readonly kind: 'healthy' }
  | {
      readonly kind: 'origin_unreachable'
      readonly code: typeof ORIGIN_UNREACHABLE_PREFLIGHT
      readonly origins: readonly PreflightDeadOrigin[]
    }

/** Classify the session's approved origins against the run's Phase-0 quarantine records (no sends). */
export function classifyPreflightTargetHealth(
  approvedOrigins: readonly string[],
  prior: readonly V9PriorQuarantine[],
): PreflightTargetHealth {
  const dead = new Map<string, string>()
  for (const d of v9TransportDeadOrigins(prior)) dead.set(d.origin, d.reason)
  const approved = [...new Set(approvedOrigins.map(normalizeBreakerOrigin))]
  if (approved.length === 0 || !approved.every(o => dead.has(o))) return { kind: 'healthy' }
  return {
    kind: 'origin_unreachable',
    code: ORIGIN_UNREACHABLE_PREFLIGHT,
    origins: approved.map(origin => ({ origin, detail: dead.get(origin) ?? '' })),
  }
}

/** The operator-facing, secret-free refusal line (`<CODE>: ...`), the run's failure message. */
export function renderPreflightRefusal(
  h: Exclude<PreflightTargetHealth, { kind: 'healthy' }>,
): string {
  const origins = h.origins.map(o => `${o.origin} (${o.detail})`).join(', ')
  return (
    `${h.code}: every approved origin was found unreachable by Phase 0 (${origins}); the run stopped before any ` +
    'LLM turn ($0.00 spend). Check the target is up and reachable from this host, then re-run.'
  )
}
