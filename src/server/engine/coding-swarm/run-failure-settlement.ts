/**
 * How a failed coding-swarm run settles (operator decision `CHAOS-QUOTA: a`): the ONE classifier of the engine's
 * collected failures, carried on the thrown `SwarmRunFailedError` and read by the seam's run finalizer.
 *
 *   - `provider_outage_no_progress`: every failure that ended the run is a provider outage the priority pool could not
 *     route around (a typed `ProviderFailureError` that is isolatable — `isolatableOutageStatus` — or hard, e.g. quota
 *     / auth) AND the agentic phase reached no verdict: zero kernel prove attempts and zero confirmations on the board.
 *     The run settles `failed` naming the outage class; its pre-verdict activity (floor / explore probes, tokens) is
 *     not progress toward a result.
 *   - `engine_failure`: anything else (a non-provider throw, a reconcile mismatch, or an outage after the first
 *     verdict); the seam keeps its partial-progress settlement.
 *
 * Typed fields only, never error prose. The error message keeps every collected failure with its unwrapped causes
 * (`AggregateError.errors[]` + `cause` chains, never an empty `AggregateError: `), headed by a `[causes: ...]` block of
 * `Name[:code]` tokens that survives the seam's message ceiling (`failureCauseCodesOf` is its one reader).
 */
import type { ProviderFailureKind } from '../../core/ports/llm-judge.ts'
import { ProviderFailureError } from '../../runtime/llm/provider-core-errors.ts'
import { assertNever } from './seam-contracts.ts'
import {
  aggregateLeaves,
  describeFailure,
  type FailureCause,
  failureCausesOf,
  isolatableOutageStatus,
} from './swarm-worker-loop.ts'

export type SwarmRunFailureSettlement =
  | {
      readonly kind: 'provider_outage_no_progress'
      /**
       * The typed kind of the first soft outage, else (every outage hard) of the first one: `quota` / `auth` names the
       * run only when every session's pool was auth / quota-dead, never a mixed pool with one dead profile.
       */
      readonly providerFailureKind: ProviderFailureKind
      /** Its upstream status; `null` for a status-less transport failure. */
      readonly status: number | null
      /** Sessions (Root / sub-workers) the outage ended. */
      readonly failedSessions: number
    }
  | { readonly kind: 'engine_failure' }

/** What the agentic phase achieved toward a verdict before it failed. */
export interface SwarmRunVerdictProgress {
  /** Non-dry-run kernel prove attempts of the Root and its sub-workers. */
  readonly provesRun: number
  /** Confirmations on the run's board (floor included). */
  readonly confirmed: number
}

/** The failed engine run: every collected failure plus its ONE settlement. */
export class SwarmRunFailedError extends AggregateError {
  readonly settlement: SwarmRunFailureSettlement

  constructor(
    failures: readonly unknown[],
    settlement: SwarmRunFailureSettlement,
    engineId: string,
  ) {
    const reasons = failures.map(describeFailure).join('; ')
    const codes = failures.flatMap(failureCausesOf).map(failureCauseCode).join(' ')
    super(
      failures,
      `${engineId}: ${settlementLabel(settlement)}${failures.length} failure(s) [causes: ${codes}]: ${reasons}`,
    )
    this.name = 'SwarmRunFailedError'
    this.settlement = settlement
  }
}

/** One cause as a code-shaped `Name[:code]` token (`[A-Za-z0-9_.:-]` only). */
function failureCauseCode(c: FailureCause): string {
  return `${c.name}${c.code !== null ? `:${c.code}` : ''}`.replace(/[^A-Za-z0-9_.:-]+/g, '_')
}

const CAUSE_CODES_RE = / \d+ failure\(s\) \[causes: ([^\]\n]*)\]/

/** The `Name[:code]` cause tokens a `SwarmRunFailedError` message heads with (`[]` for any other message). */
export function failureCauseCodesOf(message: string): readonly string[] {
  const m = CAUSE_CODES_RE.exec(message)
  return m ? m[1].split(' ').filter(t => t.length > 0) : []
}

/**
 * A typed provider outage the pool could not route around (isolatable or hard), else `null`; an `AggregateError` is
 * one only when every bundled failure is (its first soft one names it).
 */
function providerOutage(err: unknown): ProviderFailureError | null {
  const leaves = aggregateLeaves(err).map(leafOutage)
  if (leaves.some(o => o === null)) return null
  const typed = leaves.filter((o): o is ProviderFailureError => o !== null)
  return typed.find(o => !o.hard) ?? typed[0] ?? null
}

function leafOutage(err: unknown): ProviderFailureError | null {
  if (!(err instanceof ProviderFailureError)) return null
  return isolatableOutageStatus(err) !== null || err.hard ? err : null
}

/** Classify the run's failures (non-empty) against its verdict progress. */
export function classifySwarmRunFailure(
  failures: readonly unknown[],
  progress: SwarmRunVerdictProgress,
): SwarmRunFailureSettlement {
  if (failures.length === 0) throw new Error('classifySwarmRunFailure: no failure to classify')
  if (progress.provesRun > 0 || progress.confirmed > 0) return { kind: 'engine_failure' }
  const outages = failures.map(providerOutage)
  if (outages.some(o => o === null)) return { kind: 'engine_failure' }
  const typed = outages.filter((o): o is ProviderFailureError => o !== null)
  const named = typed.find(o => !o.hard) ?? typed[0]
  return {
    kind: 'provider_outage_no_progress',
    providerFailureKind: named.kind,
    status: named.status ?? null,
    failedSessions: outages.length,
  }
}

/** The settlement an engine error carries; any error the engine did not classify is an `engine_failure`. */
export function swarmRunFailureSettlement(err: unknown): SwarmRunFailureSettlement {
  return err instanceof SwarmRunFailedError ? err.settlement : { kind: 'engine_failure' }
}

/** Message prefix naming the settlement class (empty for a plain engine failure). */
function settlementLabel(s: SwarmRunFailureSettlement): string {
  switch (s.kind) {
    case 'provider_outage_no_progress':
      return `provider_outage:${s.providerFailureKind} before any verdict (status ${s.status ?? 'none'}): `
    case 'engine_failure':
      return ''
    default:
      return assertNever(s, 'SwarmRunFailureSettlement')
  }
}
