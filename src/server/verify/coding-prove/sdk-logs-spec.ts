/**
 * `kovo.targetLogs` SDK surface (`layer: verify`, documentation only): the member doc, type and supporting
 * `KovoTargetLogs*` declarations rendered into `kovo.d.ts` for the host-custodied target log read (`prove-logs.ts`).
 * Registered unconditionally (a round without a bound reader answers the typed `available: false`), so the rendered
 * surface never drifts per run.
 */
import type {
  TargetLogSource,
  TargetLogUnavailableReason,
} from '../../core/ports/kovo-scan-runtime-logs.ts'
import type { SdkMemberSpec } from './sdk-surface-types.ts'

// Exhaustive key tables: a new port source / reason is a compile error here until the d.ts renders it.
const SOURCES: Record<TargetLogSource, 1> = { server: 1, sql: 1, all: 1 }
const UNAVAILABLE: Record<TargetLogUnavailableReason, 1> = {
  proof_round: 1,
  no_lab_target: 1,
  sanitizer_unavailable: 1,
  log_driver_none: 1,
  sql_log_unavailable: 1,
  read_timeout: 1,
  read_error: 1,
}
const literalUnion = (keys: object): string =>
  Object.keys(keys)
    .map(k => JSON.stringify(k))
    .join(' | ')

export const TARGET_LOGS_MEMBER: SdkMemberSpec = {
  type: '(opts?: KovoTargetLogsOptions) => Promise<KovoTargetLogsResult>',
  doc: [
    "Redacted target server stdout/stderr (`source: 'sql'`: DB query log, literals masked). Explore rounds only:",
    "a `--prove` round answers `{ available: false, reason: 'proof_round' }`.",
  ],
  optional: false,
}

export const KOVO_TARGET_LOGS_DECLARATIONS = `
type KovoTargetLogSource = ${literalUnion(SOURCES)}
interface KovoTargetLogsOptions {
  source?: KovoTargetLogSource
  /** \`'round'\` (default): this round. A response / exchangeId: from its send. A prior result's \`cursor\`: after it. */
  since?: 'round' | KovoExchangeRef
  /** Newest lines to return. */
  tail?: number
  /** Case-insensitive literal substring (not a regex). */
  grep?: string
}
type KovoTargetLogsResult =
  | {
      readonly available: true
      readonly source: KovoTargetLogSource
      readonly lines: readonly string[]
      readonly cursor: string
      readonly truncated: boolean
      /** Every redacted line of the read (\`/kovo-scratch/logs/\`) when \`lines\` dropped some. */
      readonly path?: string
      readonly sqlStatus?: 'live' | 'armed_now' | 'unavailable'
      readonly sqlUnavailableReason?: string
    }
  | {
      readonly available: false
      readonly source: KovoTargetLogSource
      readonly reason: ${literalUnion(UNAVAILABLE)}
    }
`
