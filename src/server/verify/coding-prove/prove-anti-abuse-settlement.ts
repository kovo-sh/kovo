/**
 * Prove-host `anti_abuse_parity` settlement (`layer: verify`, CWE-307): a burst of distinct invalid guesses
 * (role:'invalidGuess') against one auth operation, then ONE valid control (role:'validControl') at the same cadence.
 * An optional single role:'tokenReadback' read, sent after the control lands, carries a JSON-body token the control
 * minted (C107): the kernel credits that token's liveness only from this host-recorded arm plus the host's own
 * liveness bracket of it (R3-05, `prove-anti-abuse-readback-control.ts`): the readback replayed with only its token
 * slot swapped for an unissued shape-alike one (a token-bound route must refuse it), then replayed verbatim (it must
 * still answer the same principal).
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
import { hostSpanOf, strictlyBeforeByHostOrder } from '../../kernel/support/host-order.ts'
import { assertNever } from '../../run-status.ts'
import { sendReadbackBracket, type ReadbackReplay } from './prove-anti-abuse-readback-control.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import { settleMissingAuthentication } from './prove-nonauthz-extra-settlement.ts'
import {
  APP_STATED_LIMITS_ORACLE,
  settleAppStatedLimitsRound,
} from './prove-app-stated-limits-route.ts'
import { settleXffRateLimitRound, XFF_RATELIMIT_ORACLE } from './prove-xff-ratelimit-route.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'

interface ArmPlacement {
  readonly sent: number
  readonly done: number
  readonly startedAtMs: number
  readonly endedAtMs: number
}
/** Never reached (every view is placed first); widest span, so a lookup miss overlaps everything (fail closed). */
const UNPLACED_ARM: ArmPlacement = Object.freeze({
  sent: -Infinity,
  done: Infinity,
  startedAtMs: -Infinity,
  endedAtMs: Infinity,
})

/** Canonical `--prove` name of the route (registry row in `oracle-spec-registry.ts`). */
const ANTI_ABUSE_PARITY_ORACLE = 'anti_abuse_parity'
const BURST_ROLE = 'invalidGuess'
const CONTROL_ROLE = 'validControl'
const READBACK_ROLE = 'tokenReadback'
const STAGE = 'anti_abuse_parity'

/** `missing_authentication` settlement kind: `anti_abuse_parity` / `xff_ratelimit_bypass` / `app_stated_limits`, else CWE-306. */
export function settleAuthenticationRoute(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  canonical: string,
  replay: ReadbackReplay,
): RoundExecutionResult | Promise<RoundExecutionResult> {
  if (canonical === XFF_RATELIMIT_ORACLE) return settleXffRateLimitRound(core, state, input)
  if (canonical === APP_STATED_LIMITS_ORACLE) return settleAppStatedLimitsRound(core, state, input)
  return canonical === ANTI_ABUSE_PARITY_ORACLE
    ? settleAntiAbuseParity(core, state, input, replay)
    : settleMissingAuthentication(core, state, input)
}

/** `anti_abuse_parity` -> `evaluateAntiAbuseParity` over host-recorded burst + control (+ readback pair) facts. */
async function settleAntiAbuseParity(
  core: Pick<ProveHostCore, 'evidence' | 'onCounter'>,
  state: RoundState,
  input: ProofScriptInput,
  replay: ReadbackReplay,
): Promise<RoundExecutionResult> {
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
  const readbackIds = state.exchanges
    .filter(e => e.roleTag === READBACK_ROLE)
    .map(e => e.exchangeId)
  if (readbackIds.length > 1)
    return reject(
      'ambiguous_token_readback',
      `Send at most ONE role:'${READBACK_ROLE}' read (the control-minted body token as its only credential).`,
    )
  /** Per-arm host placement: event-order stamps and the wall-clock window. */
  const placed = new Map<string, ArmPlacement>()
  /** One host-recorded, host-timed, host-ordered arm as the kernel's exchange view (else the rejection). */
  const armView = (id: string): AntiAbuseExchange | RoundExecutionResult => {
    const fact = recordedIds.has(id) ? factLog.getExchange(id) : undefined
    if (!fact)
      return reject(
        'anti_abuse_arm_not_recorded',
        `Every ${BURST_ROLE} / ${CONTROL_ROLE} / ${READBACK_ROLE} arm must be host-recorded in the run fact log.`,
      )
    const timing = factLog.getExchangeTiming(id)
    if (timing?.kind !== 'windowed')
      return reject(
        'exchange_timing_unstamped',
        `Exchange ${id} has no host timing window (${timing?.reason ?? 'unknown'}).`,
      )
    const order = roundHostOrder(state, id)
    if (order.sentOrder === null || order.doneOrder === null)
      return reject(
        'exchange_timing_unstamped',
        `Exchange ${id} carries no host event order; send every arm through this round's kovo.http / kovo.sync.`,
      )
    placed.set(id, {
      sent: order.sentOrder,
      done: order.doneOrder,
      startedAtMs: timing.startedAtMs,
      endedAtMs: timing.endedAtMs,
    })
    return {
      exchangeId: fact.exchangeId,
      seq: fact.seq,
      origin: fact.origin,
      method: fact.method,
      pathAndQuery: fact.pathAndQuery,
      status: fact.status,
      timestampMs: timing.startedAtMs,
      latencyMs: timing.durationMs,
      sentOrder: order.sentOrder,
      doneOrder: order.doneOrder,
      requestHeaders: { ...fact.requestHeaders },
      requestBody: fact.rawRequestBody,
      responseHeaders: { ...fact.responseHeaders },
      responseBody: fact.rawResponseBody,
      hostWitness: createHostVerifiedExchangeWitness(
        id,
        'broker_transcript',
        computeHostExchangeContentDigest(fact),
      ),
    }
  }
  const views: AntiAbuseExchange[] = []
  for (const id of [...burstIds, ...controlIds, ...readbackIds]) {
    const view = armView(id)
    if ('confirmed' in view) return view
    views.push(view)
  }
  const tokenReadback = readbackIds.length === 1 ? views.pop()! : null
  const control = views[views.length - 1]!
  const burst = views.slice(0, -1)
  const at = (v: AntiAbuseExchange): ArmPlacement => placed.get(v.exchangeId) ?? UNPLACED_ARM
  // Canonical host order on the round's event-order spans: every guess landed strictly before the control was sent.
  const span = (v: AntiAbuseExchange) => ({ span: hostSpanOf(at(v).sent, at(v).done) })
  const landed = (b: AntiAbuseExchange) =>
    strictlyBeforeByHostOrder(span(b), span(control), () => true)
  if (!burst.every(landed))
    return reject(
      'control_overlaps_burst',
      `Send the ${CONTROL_ROLE} only after every ${BURST_ROLE} response has landed (await the whole burst first).`,
    )
  if (tokenReadback && !strictlyBeforeByHostOrder(span(control), span(tokenReadback), () => true))
    return reject(
      'token_readback_overlaps_control',
      `Send the ${READBACK_ROLE} only after the ${CONTROL_ROLE} response has landed (it reads the minted token).`,
    )
  // Window guard: any foreign exchange to the target origin whose host clock window touches [first guess sent,
  // control landed] may reset the counter. Completion seq cannot place it (a hop sent inside the window may land after
  // the control), and an exchange with no host clock window cannot be placed at all: both fail closed.
  const armIds = new Set(
    [...views, ...(tokenReadback ? [tokenReadback] : [])].map(v => v.exchangeId),
  )
  const lo = Math.min(...views.map(v => at(v).startedAtMs))
  const hi = at(control).endedAtMs
  const foreign = factLog.orderedExchanges().find(f => {
    if (armIds.has(f.exchangeId) || f.origin !== control.origin) return false
    const w = factLog.getExchangeTiming(f.exchangeId)
    return w?.kind !== 'windowed' || (w.startedAtMs <= hi && w.endedAtMs >= lo)
  })
  if (foreign)
    return reject(
      'foreign_exchange_in_burst_window',
      `Exchange ${foreign.exchangeId} hit ${control.origin} inside the burst -> control window; send the ` +
        `${BURST_ROLE} burst and the ${CONTROL_ROLE} back to back with no other request to that origin.`,
    )
  const custody = factLog.authCustody()
  // R3-05 host liveness bracket: negative control (token slot swapped), then the verbatim liveness replay.
  const readbackSrc = state.exchanges.find(e => e.exchangeId === tokenReadback?.exchangeId)
  const bracket =
    readbackSrc && custody.kind === 'observed'
      ? await sendReadbackBracket(readbackSrc, custody.facts, replay, core.onCounter)
      : null
  /** A sent bracket arm as a placed kernel view (unsent / unplaced: `null`, so the readback never credits). */
  const bracketArm = (id: string | null | undefined): AntiAbuseExchange | null => {
    const arm = id == null ? null : armView(id)
    if (!arm || 'confirmed' in arm) return null
    armIds.add(arm.exchangeId)
    return arm
  }
  const negativeControl = bracketArm(bracket?.negativeControl)
  const livenessReplay = bracketArm(bracket?.livenessReplay)
  const verdict = evaluateAntiAbuseParity({
    invalidBurst: burst,
    validControl: control,
    authCustody: custody.kind === 'observed' ? custody.facts : null,
    tokenReadback: tokenReadback && { readback: tokenReadback, negativeControl, livenessReplay },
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
