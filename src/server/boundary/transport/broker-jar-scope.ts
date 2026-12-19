/**
 * C99 M2: run-scoped session-jar purge scope. Every jar purge names the run it acts on: an admission / hop deny for
 * one run can never tear down another run's jars (the retired `purgeSessionJars(runId?, origin?)` purged EVERY run's
 * jars for the origin whenever the request carried no run id). Only a broker-wide shutdown spans runs, and it says so.
 */
import type { SecondOrderStore } from './canary-broker.ts'
import { normalizeRunKey } from './broker-types.ts'

declare const RUN_SCOPE_KEY: unique symbol
/** A normalized broker run key (`normalizeRunKey`): the only run id a jar purge accepts. */
export type RunScopeKey = string & { readonly [RUN_SCOPE_KEY]: true }

/** Brand a raw / resolved run id as the normalized broker run key. */
export function runScopeKey(runId: string | null | undefined): RunScopeKey {
  return normalizeRunKey(runId) as RunScopeKey
}

/** What one jar purge reaches. */
export type JarPurgeScope =
  /** Run disposal: every jar + ephemeral token digest of one run. */
  | { readonly kind: 'run'; readonly runId: RunScopeKey }
  /** Out-of-scope deny: the cookies / CSRF tokens of one run that ride to `origin`; other runs stay intact. */
  | { readonly kind: 'run_origin'; readonly runId: RunScopeKey; readonly origin: string }
  /** Broker-wide shutdown: every run's jars. */
  | { readonly kind: 'all_runs_shutdown' }

/** What a `run_origin` purge removed from the run's jars. */
export interface RunOriginPurgeTally {
  readonly jars: number
  readonly cookies: number
  readonly csrfTokens: number
}

/** `broker.session_jar.run_origin_purged` telemetry (best-effort: never alters the deny). */
export function emitRunOriginPurged(
  storage: SecondOrderStore | undefined,
  scope: Extract<JarPurgeScope, { kind: 'run_origin' }>,
  tally: RunOriginPurgeTally,
): void {
  try {
    storage?.event(
      scope.runId === 'default' ? null : scope.runId,
      'broker.session_jar.run_origin_purged',
      'Purged the session-jar custody of one run for a denied origin; jars of other runs stay intact.',
      { runId: scope.runId, origin: scope.origin, ...tally },
    )
  } catch {
    /* telemetry is best-effort and must never alter the deny */
  }
}
