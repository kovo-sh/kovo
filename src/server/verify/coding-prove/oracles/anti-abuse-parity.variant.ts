/**
 * `anti_abuse_parity` variant of the `missing_authentication` route settlement (`layer: verify`, CWE-307): a burst
 * of distinct invalid guesses (role:'invalidGuess') against one auth operation, then ONE valid control
 * (role:'validControl') at the same cadence. An optional single role:'tokenReadback' read, sent after the control
 * lands, carries a JSON-body token the control minted (C107): the kernel credits that token's liveness only from this host-recorded arm plus the host's own
 * liveness bracket of it (R3-05, `prove-anti-abuse-readback-control.ts`): the readback replayed with only its token
 * slot swapped for an unissued shape-alike one (a token-bound route must refuse it), then replayed verbatim (it must
 * still answer the same principal).
 *
 * DJ-AFL S3b: when the kernel rejects the script's own arms only because its burst answered `2xx` (a form login
 * re-rendering its page: `non_auth_failure_in_burst`, or a short template burst: `insufficient_invalid_burst`), the host
 * drives the form login itself (`prove-anti-abuse-form-login-drive.ts`: pre-control, session readback + cookie-ablation
 * bracket, then the burst and post-control on isolated jars) and the kernel judges THAT round with its broker wire
 * custody (`projectAntiAbuseWireParityFacts`), its post-burst session readback bracket as the kernel's `tokenReadback`.
 * A failed pre-flight readback stops before any guess; a drive transport failure stops the round (both inconclusive).
 *
 * The kernel input is rebuilt solely from host-recorded HostFactLog facts (wire headers / bodies, host `seq`, host
 * timing window, broker-transcript witness) plus the fact log's bound auth custody; script return values and the
 * sandbox view of an exchange are never read. The host adds one structural guard the kernel cannot see: the burst ->
 * control window holds no foreign exchange to the target origin (a counter reset slipped between the arms fails closed).
 */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import {
  computeHostExchangeContentDigest,
  createHostVerifiedExchangeWitness,
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
} from '../../../kernel/index.ts'
import { hostSpanOf, strictlyBeforeByHostOrder } from '../../../kernel/support/host-order.ts'
import { assertNever } from '../../../run-status.ts'
import type { RouteSettlementContext } from '../oracle-module-contract.ts'
import {
  driveFormLoginAntiAbuseRound,
  type FormLoginDriveInput,
  type FormLoginDriveResult,
} from '../prove-anti-abuse-form-login-drive.ts'
import { sendReadbackBracket, type ReadbackReplay } from '../prove-anti-abuse-readback-control.ts'
import { projectAntiAbuseWireParityFacts } from '../prove-anti-abuse-wire-custody.ts'
import { replayExchange } from '../prove-control-replay.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { roundHostOrder } from '../prove-host-order.ts'
import { FACT_LOG_UNBOUND } from '../prove-host-ports.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from '../prove-terminal-evidence.ts'

/**
 * The `anti_abuse_parity` settlement of a `missing_authentication` arm routed from its canonical name; `null` for every
 * other route. The readback bracket replays through the host's own broker (`replayExchange`), never the script.
 */
export function settleAntiAbuseParityVariant(
  ctx: RouteSettlementContext,
): Promise<RoundExecutionResult> | null {
  if (ctx.plan.route.canonical !== ANTI_ABUSE_PARITY_ORACLE) return null
  const { core, state, input } = ctx
  return settleAntiAbuseParity(
    core,
    state,
    input,
    (src, swaps) => replayExchange(core, state, src, swaps),
    drive => driveFormLoginAntiAbuseRound({ ...drive, core, state }),
  )
}

/** The host form-login drive port (`driveFormLoginAntiAbuseRound` bound to the round's core and state). */
export type FormLoginDrive = (
  input: Omit<FormLoginDriveInput, 'core' | 'state'>,
) => Promise<FormLoginDriveResult>
/** Kernel rejections of the script's `2xx` burst that the host form-login drive resolves (module doc). */
const formLoginDriveResolves = (rejectedBy: string | null): boolean =>
  rejectedBy === 'anti_abuse_non_auth_failure_in_burst' ||
  rejectedBy === 'anti_abuse_insufficient_invalid_burst'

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

/** Canonical `--prove` name of the route (route row `anti_abuse_parity.route.ts`; a `missing_authentication` variant). */
const ANTI_ABUSE_PARITY_ORACLE = 'anti_abuse_parity'
const BURST_ROLE = 'invalidGuess'
const CONTROL_ROLE = 'validControl'
const READBACK_ROLE = 'tokenReadback'
const STAGE = 'anti_abuse_parity'

/** `anti_abuse_parity` -> `evaluateAntiAbuseParity` over host-recorded burst + control (+ readback pair) facts. */
export async function settleAntiAbuseParity(
  core: Pick<ProveHostCore, 'evidence' | 'onCounter' | 'bindWireValue'>,
  state: RoundState,
  input: ProofScriptInput,
  replay: ReadbackReplay,
  drive: FormLoginDrive,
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
    return reject(
      'missing_invalid_burst',
      `Bind every invalid-guess request: kovo.bind({ ${BURST_ROLE}: res }) after each send.`,
    )
  if (controlIds.length !== 1)
    return reject(
      controlIds.length === 0 ? 'missing_valid_control' : 'ambiguous_valid_control',
      `Send exactly ONE kovo.bind({ ${CONTROL_ROLE}: res }) request (the valid credential) after the burst.`,
    )
  const readbackIds = state.exchanges
    .filter(e => e.roleTag === READBACK_ROLE)
    .map(e => e.exchangeId)
  if (readbackIds.length > 1)
    return reject(
      'ambiguous_token_readback',
      `Send at most ONE kovo.bind({ ${READBACK_ROLE}: res }) read (the control-minted body token as its only credential).`,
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
  const formBurst = burst.every(b => b.status !== null && b.status >= 200 && b.status < 300)
  if (
    !verdict.confirmed &&
    formLoginDriveResolves(verdict.rejectedBy) &&
    formBurst &&
    tokenReadback === null &&
    custody.kind === 'observed'
  ) {
    const byId = (id: string | undefined) => state.exchanges.find(e => e.exchangeId === id)
    const [guessSrc, controlSrc] = [byId(burstIds[0]), byId(controlIds[0])]
    if (!guessSrc || !controlSrc)
      return reject(
        'anti_abuse_arm_not_recorded',
        'The burst template arms are not round exchanges.',
      )
    const driven = await drive({
      factLog,
      custody: custody.facts,
      control: controlSrc,
      guess: guessSrc,
    })
    switch (driven.kind) {
      case 'driven':
        break
      case 'slot_unbound':
        return reject(
          'anti_abuse_form_login_slot_unbound',
          `Send ${BURST_ROLE} and ${CONTROL_ROLE} as the same form / JSON login differing only in the ` +
            `credential field (${driven.reason}).`,
        )
      case 'preflight_failed':
        return reject(
          'anti_abuse_preflight_readback_failed',
          `The host form-login pre-flight readback failed (${driven.reason}); no guess was sent.`,
        )
      case 'transport_failed':
        return reject(
          'anti_abuse_form_login_drive_transport_failed',
          `A host form-login drive send failed in transport (${driven.reason}); the round was never judged.`,
        )
      default:
        return assertNever(driven, 'FormLoginDriveResult')
    }
    const rb = driven.readback
    const post = driven.postReadback
    const driveIds = [driven.preControl.id, ...driven.burst.map(b => b.id), driven.postControl.id]
    const bracketIds = (b: typeof rb) => [b.readback, b.negativeControl, b.livenessReplay]
    const driveViews: AntiAbuseExchange[] = []
    for (const id of [...driveIds, ...bracketIds(rb), ...(post ? bracketIds(post) : [])]) {
      const view = armView(id)
      if ('confirmed' in view) return view
      driveViews.push(view)
    }
    const [preView, ...rest] = driveViews
    const postViews = post ? rest.splice(-3) : null
    const [readbackView, negativeView, livenessView] = rest.splice(-3)
    const postView = rest.pop()!
    const driveVerdict = evaluateAntiAbuseParity({
      invalidBurst: rest,
      validControl: postView,
      authCustody: custody.facts,
      // The post-burst session readback bracket: the kernel proves the post-control's fresh session live on it.
      tokenReadback: postViews && {
        readback: postViews[0]!,
        negativeControl: postViews[1]!,
        livenessReplay: postViews[2]!,
      },
      preControl: preView!,
      preControlReadback: {
        readback: readbackView!,
        negativeControl: negativeView!,
        livenessReplay: livenessView!,
      },
      wireParity: projectAntiAbuseWireParityFacts({
        factLog,
        primes: driven.primes,
        preControl: driven.preControl,
        burst: driven.burst,
        postControl: driven.postControl,
        preControlReadbackArmIds: driven.bracketArmIds,
        postControlReadbackArmIds: driven.postBracketArmIds,
        hmac: core.bindWireValue,
      }),
    })
    return settleVerdict(driveVerdict, postView, [
      ...driveIds,
      ...driven.bracketArmIds,
      ...driven.postBracketArmIds,
    ])
  }
  return settleVerdict(verdict, control, [...armIds])
}

/** The settled kernel verdict on its control's resolved path (confirmed evidence cites every judged arm). */
function settleVerdict(
  verdict: ReturnType<typeof evaluateAntiAbuseParity>,
  control: AntiAbuseExchange,
  exchangeIds: readonly string[],
): RoundExecutionResult {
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
    exchangeIds: [...exchangeIds],
  })
}
