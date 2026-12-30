/**
 * Post-confirm shapes of a `kovo-run --prove` verdict (`core/ports`, zero imports): the FindingSink calibration the seam
 * relays on a confirmed `ProofScriptOutcome`, and the fixed-shape raw host-fact `escalation` block the seam attaches to
 * it (`engine/coding-swarm/seam-confirmed-escalation.ts`). Counts, runway and JSON-pointer paths only — never a
 * response value, never a verdict input (the confirmation kernel never reads either).
 */

/** The FindingSink's calibration of a persisted host receipt (same `confirmedCvssOf` band the finding row carries). */
export interface ProofConfirmCalibration {
  readonly severity: string
  /** CVSS v3.1 base score; `null` when the settled class has no deterministic vector. */
  readonly cvssScore: number | null
  /** The kernel-settled class the receipt persisted under. */
  readonly primitive: string
}

/** Run runway at confirm time (operator budget / deadline; `null` = the operator configured none). */
export interface ProofConfirmRunway {
  readonly spendUsd: number
  readonly budgetUsd: number | null
  /** What the main part may still spend of it (`MainPartMoney`). */
  readonly leftUsd: number | null
  readonly elapsedSec: number
  readonly remainingSec: number | null
}

/** Fixed-shape raw host facts attached to a confirmed verdict (Harness Law 3: facts, never a cage or a verdict). */
export interface ProofConfirmEscalation {
  /** `null`: the persisting sink port calibrated none. */
  readonly calibration: ProofConfirmCalibration | null
  /** Host-observed role denials whose route no confirmed receipt of this run covers. */
  readonly unconfirmedRoleDenials: number
  /** Operations something named and no request of the run has reached. */
  readonly unsentOperations: number
  /** Other confirmed receipts of this run. */
  readonly siblingReceipts: number
  readonly runway: ProofConfirmRunway
  /** JSON pointers (paths only, never values) of binding-token leaves in the confirming rounds' response bodies. */
  readonly bindingLeafPaths: readonly string[]
  /** Run-shared confirmed-findings index (`/kovo-shared/confirmed-findings.jsonl`). */
  readonly confirmedFindings: string
  /** Run-shared scrubbed receipt capsules dir (`/kovo-shared/receipts`, one `<receiptId>.json` per confirmation). */
  readonly receiptsDir: string
  /** The worker's private scratch mount. */
  readonly scratch: string
}
