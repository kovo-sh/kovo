/**
 * Post-confirm shapes of a `kovo-run --prove` verdict (`core/ports`, zero imports): the FindingSink calibration the seam
 * relays on a confirmed `ProofScriptOutcome`, and the fixed-shape raw host-fact `escalation` block the seam attaches to
 * it (`engine/coding-swarm/seam-confirmed-escalation.ts`), or to a proof it sealed for the policy review. Counts, runway and JSON-pointer paths only — never a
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
  /**
   * Proof rounds (`<worker>:p<N>`) of this run whose effect is sealed for policy review, in settling order. None is
   * confirmed: never a receipt, never a parent of one.
   */
  readonly footholdRoundIds: readonly string[]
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

/** Raw host facts attached to a proof whose live effect is sealed for policy review. It is no confirmation. */
export interface PolicySealedEscalation {
  readonly kind: 'policy_sealed'
  /** This proof: `<worker>:p<N>`, as the board names it. */
  readonly roundId: string
  /** The other rounds of this run so sealed (`ProofConfirmEscalation.footholdRoundIds`). */
  readonly footholdRoundIds: readonly string[]
  /** The declared parameters the round tested, comma-separated (`null`: the host's record names none). */
  readonly mutation: string | null
  /** `<exchange id>#<JSON pointer>` of each binding-token leaf the round was answered (paths only, never values). */
  readonly bindingLeafPaths: readonly string[]
  /** The worker's private scratch mount. */
  readonly scratch: string
}
