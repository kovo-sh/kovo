/**
 * The post-worker adjudicator handle: the run's live broker kept open, READ-ONLY, past `engine.run` for the Tier 2
 * Defense-Attorney (`run-session-judged.ts`). `runCodingSwarmOnSeam` opens it once every worker settled, hands it to
 * the run session's close (`LiveRunSessionClose.adjudicator`), and `closeRunSession` disposes it in `finally` once the
 * Judged pass settled (or at once when no pass runs). Every explore round it runs is stamped with the
 * `post_worker_adjudicator` caller, so the seam send refuses any method but `GET` / `HEAD` (`isBodilessReadMethod`)
 * before the wire; the round never settles, never persists a finding and never feeds the scan's coverage ledger.
 */
import type { Phase2AbortSignal } from '../lifecycle/phase-signals.ts'
import type { ExploreScriptOutcome } from './kovo-scan-runtime-proof.ts'

/**
 * The run event sealing one attorney explore round (`{ phase: 'post_run', leadId, exchangeIds, sha256 }`,
 * `verify/policy-corroboration/post-run-exchanges.ts`). The run store leaves the sealed ids out of the scan's recorded
 * rows (`listRunBrokerOriginRows`): a response observed after the scan is never a probe-time fact.
 */
export const POST_RUN_SEALED_EVENT = 'policy.tier2_judged.post_run_sealed'

/** One attorney `kovo-run` explore round: the script, its `--args`, the lead it argues, and its own bounds. */
export interface AdjudicatorExploreRequest {
  readonly script: string
  readonly args: Readonly<Record<string, unknown>> | null
  readonly leadId: string
  /** The attorney call's cancellation (the Judged pass wall + the run signal). */
  readonly signal: AbortSignal
  /** The round's wall-clock bound (the attorney's remaining pass wall). */
  readonly timeoutMs: number
  /**
   * The Judged pass wall's epoch deadline (`resolveTier2JudgedWallMs`): the handle's OWN egress run limit, never
   * Phase 1's expired wall. A hop past it fails with the typed `run_duration_limit` code.
   */
  readonly passDeadlineMs: number
  /**
   * The Judged pass wall's own signal (`openReviewWall`), shared by every round of the pass: the handle's egress aborts
   * on it, never on Phase 1's run signal, which a deadline stop has already aborted.
   */
  readonly passSignal: Phase2AbortSignal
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
