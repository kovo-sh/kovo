/**
 * The confirmed claims of one proof (`layer: verify`, pure): each distinct kernel confirmation its rounds share, as its own
 * verdict with its own receipt and its own decisive probe. The first is the proof's verdict; the rest stand beside it.
 */
import type { ConfirmedProofClaim } from '../../core/ports/kovo-scan-runtime-proof.ts'
import { attestedOwnersOf } from './prove-probe-owners.ts'
import { receiptExchangeIdsOf, receiptProbeExchangeIdOf } from './prove-receipt-probe.ts'
import type { RejectedRoundRecord } from './prove-rejection-diagnostics.ts'
import { protocolOpOf, variantIdentityOf } from './prove-request-targets.ts'
import type { ProveRoundAttempt } from './prove-round-runner.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'

/** One confirmed round of a proof, and what the host recorded of it. */
export interface ConfirmedRound {
  readonly result: RoundExecutionResult
  readonly attempt: ProveRoundAttempt
  readonly record: RejectedRoundRecord
}

/** One confirmed claim and the probe exchange its receipt decided on (`null`: it cites none). */
export interface ConfirmedClaimVerdict {
  readonly outcome: ConfirmedProofClaim
  readonly probeExchangeId: string | null
}

/** One confirmation of a round: the oracle it stands under (`null`: the declared one) and its own result. */
type Confirmation = { readonly oracle: string | null; readonly result: RoundExecutionResult }

/** Every distinct confirmation of a confirmed round, its verdict's own first. */
function confirmationsOf(result: RoundExecutionResult): readonly Confirmation[] {
  const { witness } = result
  return witness?.kind === 'settled'
    ? [{ oracle: witness.oracle, result }, ...witness.alsoConfirmed]
    : [{ oracle: null, result }]
}

/** The oracles a confirmed round stands under: the settled ones, else the declared one. */
export const confirmedOraclesOf = (
  declared: string,
  result: RoundExecutionResult,
): readonly string[] => confirmationsOf(result).map(c => c.oracle ?? declared)

/**
 * The claims of a confirmed proof: Round 2 decides them, or Round 1 alone (`second`: `null`). Both rounds hold the same
 * claims in the same order (`universalRoundTwo`), so each claim pairs with its own round 1 receipt.
 */
export function confirmedClaimsOf(
  declared: string,
  runId: string,
  first: ConfirmedRound,
  second: ConfirmedRound | null,
): readonly [ConfirmedClaimVerdict, ...ConfirmedClaimVerdict[]] {
  const { attempt, record } = second ?? first
  const in1 = confirmationsOf(first.result)
  const in2 = second === null ? null : confirmationsOf(second.result)
  const verdictOf = (at: number): ConfirmedClaimVerdict => {
    const r1 = in1[at]!
    const deciding = in2 === null ? r1 : in2[at]!
    const { result } = deciding
    const probeExchangeId = receiptProbeExchangeIdOf(record, result.receipt)
    const probe = attempt.exchanges.find(e => e.exchangeId === probeExchangeId)
    // The hop tap's identity of the same sent request: the route ledger settles the operation it sighted.
    const identity = probe === undefined ? null : variantIdentityOf(probe)
    const resolvedPath = result.pathTemplate ?? r1.result.pathTemplate
    const rounds = in2 === null ? [r1.result] : [r1.result, result]
    const cited = rounds.flatMap(r => [...receiptExchangeIdsOf(r.receipt)])
    return {
      probeExchangeId,
      outcome: {
        confirmed: rounds.every(r => r.confirmed),
        oracle: deciding.oracle ?? declared,
        round: second === null ? 1 : 2,
        ...(resolvedPath !== undefined ? { pathTemplate: resolvedPath } : {}),
        probeMethod: identity?.method ?? null,
        probeDispatch: identity?.dispatch ?? null,
        probeProtocolOp: probe === undefined ? null : protocolOpOf(probe),
        attestedOwners: attestedOwnersOf(
          attempt.exchanges,
          probe?.actorPersona,
          attempt.out.victimHandles,
        ),
        reasonCode: result.reasonCode,
        // Same id scheme as the adapter's exchange-evidence `prove` receipts: `<runId>:<exchangeIds>`.
        receiptId: `${runId}:${[...new Set(cited)].join('+')}`,
        receipt: {
          round1: r1.result.receipt ?? null,
          round2: in2 === null ? null : (result.receipt ?? null),
        },
      },
    }
  }
  return [verdictOf(0), ...in1.slice(1).map((_, i) => verdictOf(i + 1))]
}
