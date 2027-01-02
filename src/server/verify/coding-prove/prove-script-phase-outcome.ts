/**
 * How a proof round's script phase ended, and what the host settles after it (`layer: verify`). A script that fails after it
 * stored a host-minted browser nonce leaves a payload on the target, which may already have run in another user's page: the
 * round is still settled, as `xss_stored` alone. A verdict of the untouched kernel on that execution is the round's; without
 * one the script's own failure is. A round the host refused is never settled.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { XSS_STORED } from './prove-browser-exec-judged-class.ts'
import { noncePlantingHopsOf } from './prove-chain-browser-pivot.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import { postProbeMutationOf } from './prove-round-lifecycle.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import type { TappedCausalEvaluation } from './prove-settlement-tenancy-tap.ts'

/**
 * `refused`: the host ended the round or refused one of its calls (quiet window, withheld page write, no fork to hold,
 * cancellation, timeout, `kovo.*` misuse, a hop nothing answered). `script_fault`: the script itself threw.
 */
export type ScriptPhaseOutcome =
  | { readonly kind: 'completed' }
  | { readonly kind: 'script_fault'; readonly result: RoundExecutionResult }
  | { readonly kind: 'refused'; readonly result: RoundExecutionResult }

export type FailedScriptPhase = Exclude<ScriptPhaseOutcome, { readonly kind: 'completed' }>

/** What the host settles: the whole round, only the payload a faulted script had stored, or nothing. */
export type SettlementDue =
  | { readonly kind: 'whole_round'; readonly input: ProofScriptInput }
  | {
      readonly kind: 'stored_execution'
      readonly input: ProofScriptInput
      readonly fault: RoundExecutionResult
    }
  | { readonly kind: 'unsettled'; readonly result: RoundExecutionResult }

/** `input` narrowed to its `xss_stored` claim (`null`: it makes no such claim). */
function storedClaimOf(input: ProofScriptInput): ProofScriptInput | null {
  if (!isUniversalProveOracle(input.oracle))
    return resolveOracleRoute(input.oracle)?.canonical === XSS_STORED ? input : null
  const called = input.onlyClaims ?? [
    { oracle: XSS_STORED, settledAs: { kind: 'mode', mode: null } } as const,
  ]
  const onlyClaims = called.filter(c => c.oracle === XSS_STORED && c.settledAs.kind === 'mode')
  return onlyClaims.length === 0 ? null : { ...input, onlyClaims }
}

export function settlementDueOf(
  state: RoundState,
  input: ProofScriptInput,
  phase: ScriptPhaseOutcome,
): SettlementDue {
  switch (phase.kind) {
    case 'completed':
      return { kind: 'whole_round', input }
    case 'refused':
      return { kind: 'unsettled', result: phase.result }
    case 'script_fault': {
      const { raceTwins, sibling } = state.fork
      const claim = storedClaimOf(input)
      // A race twin's fork is gone with its pass, and a harmless pass stored no payload.
      return claim === null ||
        raceTwins.kind === 'replaying' ||
        sibling.kind === 'harmless_sibling' ||
        noncePlantingHopsOf(state).length === 0 ||
        postProbeMutationOf(state) !== null
        ? { kind: 'unsettled', result: phase.result }
        : { kind: 'stored_execution', input: claim, fault: phase.result }
    }
    default:
      return assertNever(phase, 'ScriptPhaseOutcome')
  }
}

/**
 * The verdict of a faulted round: `settled` when the kernel judged a stored payload that ran, and nothing else, still
 * naming what the script died of; else `fault`. A page that stayed silent refutes nothing here: the script may have failed
 * before it opened the one that shows the record.
 */
export function recoveredVerdictOf(
  fault: RoundExecutionResult,
  settled: RoundExecutionResult,
  evaluations: readonly Pick<TappedCausalEvaluation, 'request'>[],
): RoundExecutionResult {
  const stored = evaluations.flatMap(({ request }) =>
    request.family === 'browser_exec' && request.delivery === 'authorized_stored_write'
      ? [request]
      : [],
  )
  const isJudged =
    settled.errorClass === undefined &&
    stored.length === evaluations.length &&
    stored.some(r => r.sinkCustody.probe.bindingInvoked)
  if (!isJudged) return fault
  if (settled.confirmed) return settled
  const died = `the script failed after its stored write (${fault.reasonCode}): ${fault.hint ?? ''}`
  return { ...settled, hint: settled.hint ? `${settled.hint}\n${died}` : died }
}
