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
import type { ProofNavigatedTarget } from '../../core/ports/kovo-scan-runtime-proof.ts'
import type { ObligationUnsat } from '../../kernel/primitives/index.ts'
import type { TerminalOracleResult } from '../../terminal-oracle-registry.ts'
import type { KernelWitness } from '../inline/kernel-witness-relay.ts'
import type { NonAuthzObligationRelay } from '../inline/non-authz-dispatch.ts'

/**
 * Which request proved a confirmed round: an exchange the receipt cites, or, where no recorded exchange is it, the page the
 * mint ran on, the socket, the request Chromium sent, the document it framed, or the composite chain. `probeExchangeId` is a probe the settlement
 * chose itself: a universal proof also tells two claims apart by it, so a claim on the round's marked probe (or a host
 * replay of it) names its request as `decidingExchangeId`, which only gives the finding its address.
 */
export type DecidingRequest =
  | { readonly probeExchangeId: string }
  | { readonly decidingExchangeId: string }
  | { readonly executingPage: Readonly<Record<'navigationId' | 'origin' | 'path', string>> }
  | {
      readonly websocketEndpoint: Readonly<
        Record<'socketHandle' | 'origin' | 'path' | 'wsUrl', string>
      >
    }
  | { readonly navigatedTarget: ProofNavigatedTarget }
  | { readonly framedDocument: ProofNavigatedTarget }
  | { readonly chainId: string }

/** The host receipt of a confirmed round. It always names its deciding request: the finding's address is read off it. */
export type ConfirmedRoundReceipt = Readonly<Record<string, unknown>> & DecidingRequest

/** What every round result is: a confirmation with its receipt, or a rejection with none. */
export type RoundOutcomeArm =
  | { readonly confirmed: true; readonly receipt: ConfirmedRoundReceipt }
  | { readonly confirmed: false; readonly receipt?: undefined }

/** `result` with `fields` laid beside it: what it settled stands. */
export const beside = <R extends object, F extends object>(result: R, fields: F): R & F => ({
  ...result,
  ...fields,
})

/** `result` with one more hint line. */
export const withHintLine = <R extends { readonly hint?: string | undefined }>(
  result: R,
  line: string,
): R & { readonly hint: string } =>
  beside(result, { hint: result.hint ? `${result.hint}\n${line}` : line })

export type TerminalSettlementResult = RoundOutcomeArm & {
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: MachineReasonCode
  readonly hint?: string | undefined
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

/** The reject code of one terminal verdict: its evidence's own, else its reason's, else its receipt failure's. */
export const terminalRejectCodeOf = (
  res: Pick<TerminalOracleResult, 'evidence' | 'reason' | 'singleHop'>,
  failedKernelStage: string | null,
) => {
  const failedStage = failedKernelStage ?? 'terminal_oracle'
  const specific = [res.evidence?.['rejectedBy']].filter(c => c !== failedStage)
  return machineCode(
    `${failedStage}_rejected` as const,
    ...specific,
    res.reason,
    res.singleHop?.failureCode,
  )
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
  readonly receipt: ConfirmedRoundReceipt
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
  receipt: ConfirmedRoundReceipt,
): SettlementConfirmation => ({
  confirmed: witness.confirmed,
  pathTemplate,
  reasonCode: machineCode('kernel_confirmed', kernelReasonCode),
  receipt,
})
