/**
 * Prove-host `anti_abuse_parity` settlement (`layer: verify`, CWE-307): a burst of distinct invalid guesses
 * (role:'invalidGuess') against one auth operation, then ONE valid control (role:'validControl') at the same cadence.
 *
 * The kernel input is rebuilt solely from host-recorded HostFactLog facts (wire headers / bodies, host `seq`, host
 * timing window, broker-transcript witness) plus the fact log's bound auth custody; script return values and the
 * sandbox view of an exchange are never read. The host adds one structural guard the kernel cannot see: the burst ->
 * control window holds no foreign exchange to the target origin (a counter reset slipped between the arms fails closed).
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import {
  computeHostExchangeContentDigest,
  createHostVerifiedExchangeWitness,
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
} from '../../kernel/index.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import { settleMissingAuthentication } from './prove-nonauthz-extra-settlement.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'

/** Canonical `--prove` name of the route (registry row in `oracle-spec-registry.ts`). */
const ANTI_ABUSE_PARITY_ORACLE = 'anti_abuse_parity'
const BURST_ROLE = 'invalidGuess'
const CONTROL_ROLE = 'validControl'
const STAGE = 'anti_abuse_parity'

/** The `missing_authentication` settlement kind: the `anti_abuse_parity` route, else CWE-306 missing authentication. */
export function settleAuthenticationRoute(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  canonical: string,
): RoundExecutionResult {
  return canonical === ANTI_ABUSE_PARITY_ORACLE
    ? settleAntiAbuseParity(core, state, input)
    : settleMissingAuthentication(core, state, input)
}

/** `anti_abuse_parity` -> `evaluateAntiAbuseParity` over host-recorded burst + control facts. */
function settleAntiAbuseParity(
  core: Pick<ProveHostCore, 'evidence'>,
  state: Pick<RoundState, 'exchanges'>,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state.exchanges)
  const reject = (code: string, hint: string) => rejectedSettlement(pathTemplate, code, hint, STAGE)
  switch (core.evidence.kind) {
    case 'recorded':
      break
    case 'unbound':
      return rejectedSettlement(
        pathTemplate,
        FACT_LOG_UNBOUND,
        `Oracle "${ANTI_ABUSE_PARITY_ORACLE}" requires a bound host fact log (${core.evidence.reason}).`,
        FACT_LOG_UNBOUND,
      )
    default:
      return assertNever(core.evidence, 'ProveEvidenceBinding')
  }
  const { factLog, recordedIds } = core.evidence
  const burstIds = state.exchanges.filter(e => e.roleTag === BURST_ROLE).map(e => e.exchangeId)
  const controlIds = state.exchanges.filter(e => e.roleTag === CONTROL_ROLE).map(e => e.exchangeId)
  if (burstIds.length === 0)
    return reject('missing_invalid_burst', `Tag every invalid-guess request role:'${BURST_ROLE}'.`)
  if (controlIds.length !== 1)
    return reject(
      controlIds.length === 0 ? 'missing_valid_control' : 'ambiguous_valid_control',
      `Send exactly ONE role:'${CONTROL_ROLE}' request (the valid credential) after the burst.`,
    )
  const views: AntiAbuseExchange[] = []
  for (const id of [...burstIds, ...controlIds]) {
    const fact = recordedIds.has(id) ? factLog.getExchange(id) : undefined
    if (!fact)
      return reject(
        'anti_abuse_arm_not_recorded',
        `Every ${BURST_ROLE} / ${CONTROL_ROLE} arm must be host-recorded in the run fact log.`,
      )
    const timing = factLog.getExchangeTiming(id)
    if (timing?.kind !== 'windowed')
      return reject(
        'exchange_timing_unstamped',
        `Exchange ${id} has no host timing window (${timing?.reason ?? 'unknown'}).`,
      )
    views.push({
      exchangeId: fact.exchangeId,
      seq: fact.seq,
      origin: fact.origin,
      method: fact.method,
      pathAndQuery: fact.pathAndQuery,
      status: fact.status,
      timestampMs: timing.startedAtMs,
      latencyMs: timing.durationMs,
      requestHeaders: { ...fact.requestHeaders },
      requestBody: fact.rawRequestBody,
      responseHeaders: { ...fact.responseHeaders },
      responseBody: fact.rawResponseBody,
      hostWitness: createHostVerifiedExchangeWitness(
        id,
        'broker_transcript',
        computeHostExchangeContentDigest(fact),
      ),
    })
  }
  const control = views[views.length - 1]!
  const burst = views.slice(0, -1)
  // Window guard: any foreign exchange to the target origin between the burst and the control may reset the counter.
  const armIds = new Set(views.map(v => v.exchangeId))
  const firstSeq = Math.min(...burst.map(v => v.seq))
  const foreign = factLog
    .orderedExchanges()
    .find(
      f =>
        !armIds.has(f.exchangeId) &&
        f.origin === control.origin &&
        f.seq > firstSeq &&
        f.seq < control.seq,
    )
  if (foreign)
    return reject(
      'foreign_exchange_in_burst_window',
      `Exchange ${foreign.exchangeId} hit ${control.origin} inside the burst -> control window; send the ` +
        `${BURST_ROLE} burst and the ${CONTROL_ROLE} back to back with no other request to that origin.`,
    )
  const custody = factLog.authCustody()
  const verdict = evaluateAntiAbuseParity({
    invalidBurst: burst,
    validControl: control,
    authCustody: custody.kind === 'observed' ? custody.facts : null,
  })
  const resolvedPath = normalizePathTemplate(control.pathAndQuery.split('?')[0]!)
  if (!verdict.confirmed)
    return rejectedSettlement(
      resolvedPath,
      machineCode('anti_abuse_parity_rejected', verdict.rejectedBy),
      verdict.reason,
      STAGE,
    )
  return confirmedSettlement(verdict.confirmed, resolvedPath, 'confirmed', {
    oracle: verdict.oracleId,
    vulnClass: 'auth_bypass',
    evidence: verdict.evidence,
    exchangeIds: [...armIds],
  })
}
