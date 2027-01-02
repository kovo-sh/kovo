/** The surface ledger's one intake of prove verdicts: each lands on the operation its decisive request attests. */
import {
  classifyProveSettlement,
  nonceReflectionOf,
  reachedNoProveRound,
  proofSettlementStateOf,
} from '../../core/coverage/prove-outcome-classifier.ts'
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import {
  type SurfaceProve,
  type SurfaceRejection,
  surfaceOutcomeOf,
} from '../../core/coverage/surface-ledger-types.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { declarableFormPairsOf } from '../../core/http/request-dispatch-identity.ts'
import { sentSpellingOf } from '../../core/url/lead-operation-key.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { sentFormFieldsOf } from '../../protocol/sent-form-fields.ts'
import { resolveOracleRoute } from '../../verify/coding-prove/index.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { anonymousCarriersOf, probedInputOf } from './prove-probed-input.ts'
import { attestedOperationOf } from './prove-rejection-disposition.ts'
import {
  navigatedTargetOf,
  outcomeTargetRouteOf,
  type TargetRouteGap,
} from './seam-verdict-target-route.ts'
import type { ServedIdParamsOf } from './served-id-params.ts'

/** Why a judged verdict keys no operation: its route gap, no method-exact operation, or the ledger's own refusal. */
type UnkeyedReason = TargetRouteGap | 'no_attested_operation' | SurfaceRejection

interface SentRequest {
  readonly origin: string
  readonly pathAndQuery: string
  readonly actor: string | null
  /** `null`: the browser's own request, stamped without a query, so it attests no served-id parameter. */
  readonly exchangeId: string | null
  /** The declarable pairs of its form body (`[]`: it sent none). */
  readonly formPairs: readonly string[]
}

/** The request a verdict was decided on (`outcomeTargetRouteOf`), confirmed or rejected, or the gap that names none. */
function sentRequestOf(
  outcome: ProofScriptOutcome,
  probeExchangeId: string | null,
  factLog: Pick<HostFactLog, 'getExchange'>,
): SentRequest | TargetRouteGap {
  const route = outcomeTargetRouteOf(factLog, outcome, probeExchangeId)
  if (route.kind === 'unattributed') return route.gap
  const navigated = navigatedTargetOf(outcome)
  if (navigated !== null)
    return {
      origin: navigated.origin,
      pathAndQuery: navigated.path,
      actor: navigated.persona,
      exchangeId: null,
      formPairs: [],
    }
  const probe = probeExchangeId === null ? undefined : factLog.getExchange(probeExchangeId)
  return probe === undefined
    ? 'no_recorded_exchange'
    : { ...probe, formPairs: formPairsOf(probe) }
}

const formPairsOf = ({ requestHeaders, rawRequestBody }: HostExchangeFact): string[] =>
  declarableFormPairsOf(
    sentFormFieldsOf({ headers: requestHeaders ?? {}, body: rawRequestBody ?? '' }),
  )

/**
 * Record one final prove verdict on the operation its decisive request attests, as the persona that sent it. A verdict no
 * kernel round produced (dry run, preflight refusal, origin outage) is counted apart, never an attempt; one attesting no
 * method-exact operation is counted, in total and by its reason, and never keyed by the model's `--op`.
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
  const unkeyed = (reason: UnkeyedReason): void => {
    bump('surface.prove_outcomes_unkeyed')
    bump(`surface.prove_outcomes_unkeyed.${reason}`)
  }
  // An outage that cut the round short leaves only its relabel, and no verdict either.
  const isCutShort =
    outcome.errorClass === 'http_error' && outcome.reasonCode === 'infra_unavailable'
  if (reachedNoProveRound(outcome) || isCutShort) return bump('surface.prove_outcomes_no_round')
  const sent = sentRequestOf(outcome, probeExchangeId, factLog)
  if (typeof sent === 'string') return unkeyed(sent)
  const operation = attestedOperationOf(outcome)
  if (operation === null) return unkeyed('no_attested_operation')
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
  if (recorded.kind === 'rejected') return unkeyed(recorded.reason)
  bump(`surface.prove_outcome.${surfaceOutcomeOf(verdict)}`)
}
