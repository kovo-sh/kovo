/** The surface ledger's one intake of prove verdicts: each lands on the operation its decisive request attests. */
import {
  classifyProveSettlement,
  nonceReflectionOf,
  reachedNoProveRound,
  proofSettlementStateOf,
} from '../../core/coverage/prove-outcome-classifier.ts'
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import { type SurfaceProve, surfaceOutcomeOf } from '../../core/coverage/surface-ledger-types.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { declarableFormPairsOf } from '../../core/http/request-dispatch-identity.ts'
import { sentSpellingOf } from '../../core/url/lead-operation-key.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { sentFormFieldsOf } from '../../protocol/sent-form-fields.ts'
import { resolveOracleRoute } from '../../verify/coding-prove/index.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { anonymousCarriersOf, probedInputOf } from './prove-probed-input.ts'
import { attestedOperationOf } from './prove-rejection-disposition.ts'
import { navigatedTargetOf } from './seam-verdict-target-route.ts'
import type { ServedIdParamsOf } from './served-id-params.ts'

/** The request a verdict was decided on: a confirmed proof's navigated cross-site one, else its decisive exchange. */
function sentRequestOf(
  outcome: ProofScriptOutcome,
  probeExchangeId: string | null,
  factLog: Pick<HostFactLog, 'getExchange'>,
): {
  readonly origin: string
  readonly pathAndQuery: string
  readonly actor: string | null
  /** `null`: the browser's own request, stamped without a query, so it attests no served-id parameter. */
  readonly exchangeId: string | null
  /** The declarable pairs of its form body (`[]`: it sent none). */
  readonly formPairs: readonly string[]
} | null {
  const navigated = outcome.confirmed ? navigatedTargetOf(outcome) : null
  if (navigated !== null)
    return {
      origin: navigated.origin,
      pathAndQuery: navigated.path,
      actor: navigated.persona,
      exchangeId: null,
      formPairs: [],
    }
  const probe = probeExchangeId === null ? null : (factLog.getExchange(probeExchangeId) ?? null)
  return probe === null ? null : { ...probe, formPairs: formPairsOf(probe) }
}

const formPairsOf = ({ requestHeaders, rawRequestBody }: HostExchangeFact): string[] =>
  declarableFormPairsOf(
    sentFormFieldsOf({ headers: requestHeaders ?? {}, body: rawRequestBody ?? '' }),
  )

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
    readonly factLog: HostFactLog
    readonly servedIdParamsOf: ServedIdParamsOf
    readonly bump: (name: string) => void
  },
  outcome: ProofScriptOutcome,
  probeExchangeId: string | null,
): void {
  // An outage that cut the round short leaves only its relabel, and no verdict either.
  const isCutShort =
    outcome.errorClass === 'http_error' && outcome.reasonCode === 'infra_unavailable'
  if (reachedNoProveRound(outcome) || isCutShort) return bump('surface.prove_outcomes_no_round')
  const sent = sentRequestOf(outcome, probeExchangeId, factLog)
  const operation = attestedOperationOf(outcome)
  if (sent === null || operation === null) return bump('surface.prove_outcomes_unkeyed')
  const verdict = proofSettlementStateOf(outcome)
  const persona = sent.actor ?? ANONYMOUS_PERSONA
  const anonymousCarriers =
    sent.exchangeId === null || canonicalPersonaId(persona) !== ANONYMOUS_PERSONA
      ? null
      : anonymousCarriersOf(factLog.getExchange(sent.exchangeId))
  const settled = {
    ...sentSpellingOf(operation, sent.pathAndQuery),
    origin: sent.origin,
    oracle: resolveOracleRoute(outcome.oracle)?.canonical ?? outcome.oracle,
    persona,
    ...(anonymousCarriers === null ? {} : { anonymousCarriers }),
    attestedOwners: outcome.attestedOwners ?? [],
    wireObservedServedIdParams: sent.exchangeId === null ? [] : servedIdParamsOf(sent.exchangeId),
    verdict,
    reasonCode: classifyProveSettlement(outcome).reasonCode,
    nonceReflection: nonceReflectionOf(outcome),
    probedInput:
      sent.exchangeId === null
        ? { kind: 'unattributed' }
        : probedInputOf(outcome, sent.exchangeId, factLog),
  } satisfies SurfaceProve
  const recorded = ledger.recordProve(settled, sent.formPairs)
  bump(
    recorded.kind === 'recorded'
      ? `surface.prove_outcome.${surfaceOutcomeOf(verdict)}`
      : 'surface.prove_outcomes_unkeyed',
  )
}
