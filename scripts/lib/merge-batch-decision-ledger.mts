/**
 * `<state>/merge-batch-decisions.jsonl`: one append-only row per merge-batch decision on a red batch (who smart
 * triage named, who it ejected, how the re-gate of the rest settled, and why it fell back to the blame / solo path).
 * Rows are a discriminated union on `kind`; readers switch on it with `assertNever`. Writes are synchronous single
 * `appendFileSync` lines (a row never interleaves with a sibling writer's row).
 */
import { appendFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'

export const BATCH_DECISIONS_FILE = 'merge-batch-decisions.jsonl'

export type TriageVerdictKind = 'culprit' | 'safe' | 'unsure'
export type TriageConfidence = 'high' | 'med' | 'low'

/** One decision row (without the ledger-stamped `ts`). `batch` is the gated tip of the red batch. */
export type BatchDecision =
  | {
      readonly kind: 'triage_verdict'
      readonly batch: string
      readonly branch: string
      readonly verdict: TriageVerdictKind
      readonly confidence: TriageConfidence
      readonly evidence: string
    }
  | {
      readonly kind: 'triage_eject'
      readonly batch: string
      readonly branch: string
      readonly evidence: string
    }
  | {
      readonly kind: 'triage_regate'
      readonly batch: string
      readonly branches: readonly string[]
      readonly outcome: 'pass' | 'fail'
    }
  | {
      readonly kind: 'triage_fallback'
      readonly batch: string
      readonly reason: string
    }

/** Append one decision row to `<stateDir>/merge-batch-decisions.jsonl` (creates the state dir). */
export function appendBatchDecision(
  stateDir: string,
  row: BatchDecision,
  now: () => Date = () => new Date(),
): void {
  mkdirSync(stateDir, { recursive: true })
  appendFileSync(
    join(stateDir, BATCH_DECISIONS_FILE),
    `${JSON.stringify({ ts: now().toISOString(), ...row })}\n`,
  )
}
