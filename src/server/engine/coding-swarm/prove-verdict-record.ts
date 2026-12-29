/** The surface ledger's one intake of prove verdicts: each lands on the operation its decisive exchange attests. */
import {
  classifyProveSettlement,
  reachedNoProveRound,
  proofSettlementStateOf,
} from '../../core/coverage/prove-outcome-classifier.ts'
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import { surfaceOutcomeOf } from '../../core/coverage/surface-ledger-types.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { sentSpellingOf } from '../../core/url/lead-operation-key.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { resolveOracleRoute } from '../../verify/coding-prove/index.ts'
import { ANONYMOUS_PERSONA } from '../../verify/coding-prove/persona-aliases.ts'
import { attestedOperationOf } from './prove-rejection-disposition.ts'
import type { ServedIdParamsOf } from './served-id-params.ts'

/**
 * Record one final prove verdict on the operation its decisive exchange attests, as the persona that sent it. A verdict no
 * kernel round produced (dry run, preflight refusal, origin outage) is counted apart, never an attempt; one attesting no
 * method-exact operation is counted and never keyed by the model's `--op`.
 */
export function recordProveVerdict(
  {
    ledger,
    factLog,
    servedIdParamsOf,
    bump,
  }: {
    readonly ledger: RunSurfaceLedger
    readonly factLog: Pick<HostFactLog, 'getExchange'>
    readonly servedIdParamsOf: ServedIdParamsOf
    readonly bump: (name: string) => void
  },
  outcome: ProofScriptOutcome,
  probeExchangeId: string | null,
): void {
  if (reachedNoProveRound(outcome)) return bump('surface.prove_outcomes_no_round')
  const fact = probeExchangeId === null ? undefined : factLog.getExchange(probeExchangeId)
  const operation = attestedOperationOf(outcome)
  if (fact === undefined || operation === null) return bump('surface.prove_outcomes_unkeyed')
  const verdict = proofSettlementStateOf(outcome)
  const recorded = ledger.recordProve({
    ...sentSpellingOf(operation, fact.pathAndQuery),
    origin: fact.origin,
    oracle: resolveOracleRoute(outcome.oracle)?.canonical ?? outcome.oracle,
    persona: fact.actor ?? ANONYMOUS_PERSONA,
    attestedOwners: outcome.attestedOwners ?? [],
    wireObservedServedIdParams: servedIdParamsOf(fact.exchangeId),
    verdict,
    reasonCode: classifyProveSettlement(outcome).reasonCode,
  })
  bump(
    recorded.kind === 'recorded'
      ? `surface.prove_outcome.${surfaceOutcomeOf(verdict)}`
      : 'surface.prove_outcomes_unkeyed',
  )
}
