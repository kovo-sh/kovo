/**
 * The post-worker adjudicator handle: the run's live broker kept open, READ-ONLY, past `engine.run` for the Tier 2
 * Defense-Attorney (`run-session-judged.ts`). `runCodingSwarmOnSeam` opens it once every worker settled, hands it to
 * the run session's close (`LiveRunSessionClose.adjudicator`), and `closeRunSession` disposes it in `finally` once the
 * Judged pass settled (or at once when no pass runs). Every explore round it runs is stamped with the
 * `post_worker_adjudicator` caller, so the seam send refuses any method but `GET` / `HEAD` before the wire; the round
 * never settles, never persists a finding and never feeds the scan's coverage ledger.
 */
import type { ExploreScriptOutcome } from './kovo-scan-runtime-proof.ts'

/** The only methods an adjudicator hop may put on the wire. */
export const ADJUDICATOR_READ_ONLY_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD'])

/** One attorney `kovo-run` explore round: the script, its `--args`, the lead it argues, and its own bounds. */
export interface AdjudicatorExploreRequest {
  readonly script: string
  readonly args: Readonly<Record<string, unknown>> | null
  readonly leadId: string
  /** The attorney call's cancellation (the Judged pass wall + the run signal). */
  readonly signal: AbortSignal
  /** The round's wall-clock bound (the attorney's remaining pass wall). */
  readonly timeoutMs: number
}

/** A round's end: it ran (its outcome), or the handle was already disposed (zero requests sent). */
export type AdjudicatorExploreResult =
  | { readonly kind: 'ran'; readonly outcome: ExploreScriptOutcome }
  | { readonly kind: 'disposed' }

/** The scan's live broker, read-only, past `engine.run`; or why none is bound (the attorney then runs offline). */
export type PostWorkerAdjudicator =
  | {
      readonly kind: 'live'
      readonly explore: (req: AdjudicatorExploreRequest) => Promise<AdjudicatorExploreResult>
      /** Idempotent: aborts in-flight rounds; every later `explore` resolves `disposed` without a wire write. */
      readonly dispose: () => void
    }
  | {
      readonly kind: 'unavailable'
      /** `engine_failed`: the scan never completed; `session_disposed`: no turn source settled the session. */
      readonly reason: 'engine_failed' | 'session_disposed'
    }

/** Release a handle (a no-op on an `unavailable` one). */
export function disposePostWorkerAdjudicator(adjudicator: PostWorkerAdjudicator): void {
  if (adjudicator.kind === 'live') adjudicator.dispose()
}
