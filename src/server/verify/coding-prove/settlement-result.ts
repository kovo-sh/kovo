/**
 * The result shapes every coding-prove settlement returns: the one confirmation builder, the rejection type and its typed
 * UNSAT relay, and the machine reason code both carry. A confirmation needs a kernel-minted witness; the host never mints
 * one. The rejection builder (`rejectedSettlement`) stays in `prove-terminal-evidence.ts`.
 */
import {
  type MachineReasonCode,
  type RejectReasonCode,
  type KernelReasonToken,
  isRejectReasonCode,
} from '../../core/ports/reject-reason-codes.ts'
import type { ObligationUnsat } from '../../kernel/primitives/index.ts'
import type { KernelWitness } from '../inline/kernel-witness-relay.ts'
import type { NonAuthzObligationRelay } from '../inline/non-authz-dispatch.ts'

export interface TerminalSettlementResult {
  readonly confirmed: boolean
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: MachineReasonCode
  readonly hint?: string | undefined
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
}

/** Shape every `reasonCode` / `failedStage` must satisfy: a stable machine token, never a prose sentence. */
export const MACHINE_CODE_SHAPE = /^[a-z0-9_.:-]+$/

/**
 * The first candidate that is a machine-code-shaped string, else the host-minted literal `fallback` (kept as its
 * literal type, so a typed slot such as `TerminalSettlementResult.reasonCode` only admits a closed `RejectReasonCode`
 * or a `${stage}_rejected` fallback). A closed code is typed as such; any other machine-shaped kernel token is
 * forwarded verbatim as an opaque `KernelReasonToken` (wire strings are never rewritten). Prose explanations from
 * upstream verdicts never reach a code slot; callers keep them in `hint`.
 */
export function machineCode<const F extends string>(
  fallback: F,
  ...candidates: readonly unknown[]
): F | RejectReasonCode | KernelReasonToken {
  for (const c of candidates) {
    if (typeof c !== 'string' || !MACHINE_CODE_SHAPE.test(c)) continue
    return isRejectReasonCode(c) ? c : (c as KernelReasonToken)
  }
  return fallback
}

/**
 * A fail-closed settlement rejection; `failedStage` is the machine `reasonCode` itself unless a stage is named. A
 * custody reject resting on an unmet kernel obligation carries its typed UNSAT diff (`RoundExecutionResult`).
 */
export type SettlementRejection<C extends string = string> = {
  readonly confirmed: false
  readonly pathTemplate: string | undefined
  readonly failedStage: string
  readonly reasonCode: C
  readonly hint: string
} & NonAuthzObligationRelay

/** A rejection relaying any oracle's frozen typed UNSAT diff plus the diff's own arm citations. */
type ObligationRejection<C extends string> = Omit<SettlementRejection<C>, 'obligationUnsat'> & {
  readonly citations: ObligationUnsat<string>['citations']
  readonly obligationUnsat: ObligationUnsat<string>
}

/** A kernel confirmation relayed verbatim with the host receipt of the evidence the kernel re-checked. */
export interface SettlementConfirmation {
  readonly confirmed: true
  readonly pathTemplate: string | undefined
  readonly reasonCode: MachineReasonCode
  readonly receipt: Readonly<Record<string, unknown>>
}

/**
 * Relay a kernel verdict's typed obligation UNSAT diff onto its rejection verbatim: the diff itself plus its own arm
 * citations (the next move reads both by type, never the hint); a verdict without a diff keeps the rejection as is.
 */
export function withObligationUnsat<C extends string>(
  rejection: SettlementRejection<C>,
  unsat: ObligationUnsat<string> | undefined,
): SettlementRejection<C> | ObligationRejection<C> {
  return unsat === undefined
    ? rejection
    : { ...rejection, citations: unsat.citations, obligationUnsat: unsat }
}

/**
 * The single confirmation shape: relays the kernel-minted witness's own `confirmed` (the host never mints one: a raw
 * `true` or an unbranded `{ confirmed: true }` is a compile error), its machine code (else `kernel_confirmed`), plus the
 * host receipt.
 */
export const confirmedSettlement = (
  witness: KernelWitness,
  pathTemplate: string | undefined,
  kernelReasonCode: unknown,
  receipt: Readonly<Record<string, unknown>>,
): SettlementConfirmation => ({
  confirmed: witness.confirmed,
  pathTemplate,
  reasonCode: machineCode('kernel_confirmed', kernelReasonCode),
  receipt,
})
