/**
 * `anti_abuse_parity` variant of the `missing_authentication` host preparation (`layer: verify`, CWE-307): a burst
 * of distinct invalid guesses (role:'invalidGuess') against one auth operation, then ONE valid control
 * (role:'validControl') at the same cadence. An optional single role:'tokenReadback' read, sent after the control
 * lands, carries a JSON-body token the control minted (C107), sealed beside the host's own
 * liveness bracket of it (R3-05, `prove-anti-abuse-readback-control.ts`): the readback replayed with only its token
 * slot swapped for an unissued shape-alike one (a token-bound route must refuse it), then replayed verbatim (it must
 * still answer the same principal).
 *
 * DJ-AFL S3b: when every guess of the script's burst answered `2xx` or a redirect (a form login re-rendering its page or
 * bouncing back to it), no token readback was sent and login custody is observed, the host drives
 * the form login itself (`prove-anti-abuse-form-login-drive.ts`: pre-control, session readback + cookie-ablation
 * bracket, then the burst and post-control on isolated jars) and seals THAT round with its broker wire
 * custody (`projectAntiAbuseWireParityFacts`), its post-burst session readback bracket as the `tokenReadback`.
 * The drive's priming reads and the script's page reads ride along as `loginPageReads`: they show the login form's
 * hidden fields, since a redirect answer renders no form. A failed pre-flight readback stops before any guess; a
 * drive transport failure stops the round (both inconclusive).
 *
 * No kernel evaluator judges the sealed arms: the round is left open for the Tier-2 policy review
 * (`projector/anti-abuse-settlement.ts`).
 *
 * The sealed round is rebuilt solely from host-recorded HostFactLog facts (wire headers / bodies, host `seq`, host
 * timing window, broker-transcript witness) plus the fact log's bound auth custody; script return values and the
 * sandbox view of an exchange are never read. The host adds one structural guard: the burst ->
 * control window holds no foreign exchange to the target origin (a counter reset slipped between the arms fails closed).
 */
import type {
  AuthCustodyRoute,
  ObservedAuthCustodyFacts,
} from '../../../core/http/auth-custody-facts.ts'
import { headerCI } from '../../../core/http/header-read.ts'
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import {
  computeHostExchangeContentDigest,
  createHostVerifiedExchangeWitness,
} from '../../../kernel/index.ts'
import { redirectLocation } from '../../../kernel/support/anti-abuse-readback-control.ts'
import {
  isAuthFailureClass,
  type AntiAbuseWireParityFacts,
} from '../../../kernel/support/anti-abuse-wire-parity.ts'
import type { HostVerifiedExchangeWitness } from '../../../kernel/support/host-exchange-witness.ts'
import { hostSpanOf, strictlyBeforeByHostOrder } from '../../../kernel/support/host-order.ts'
import { foldStatus, outcomeIsOk } from '../../../kernel/support/typed-outcome.ts'
import { assertNever } from '../../../run-status.ts'
import type { RouteSettlementContext } from '../oracle-module-contract.ts'
import {
  ANTI_ABUSE_PARITY_ORACLE,
  type PreparedAntiAbuse,
} from '../projector/anti-abuse-settlement.ts'
import {
  driveFormLoginAntiAbuseRound,
  type FormLoginDriveInput,
  type FormLoginDriveResult,
} from '../prove-anti-abuse-form-login-drive.ts'
import {
  readbackArmIds,
  sendReadbackBracket,
  type ReadbackArm,
  type ReadbackReplay,
} from '../prove-anti-abuse-readback-control.ts'
import { projectAntiAbuseWireParityFacts } from '../prove-anti-abuse-wire-custody.ts'
import { sendReplay } from '../prove-control-replay.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { roundHostOrder } from '../prove-host-order.ts'
import { FACT_LOG_UNBOUND } from '../prove-host-ports.ts'
import { originDispatchLedgerOf } from '../prove-origin-dispatch-ledger.ts'
import { inferPathTemplate, type RoundState } from '../prove-round-state.ts'
import { rejectedSettlement } from '../prove-terminal-evidence.ts'

export type RateLimitHeadersLike = Readonly<Record<string, string>> | null | undefined
export interface AntiAbuseExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly timestampMs?: number | null
  readonly requestHeaders?: RateLimitHeadersLike
  readonly requestBody?: unknown
  readonly responseHeaders?: RateLimitHeadersLike
  readonly responseBody?: string | null
  readonly responseJson?: unknown
  readonly hostWitness?: HostVerifiedExchangeWitness | null
  /** Host-measured ms (<= 1 day), on all burst exchanges or none. */
  readonly latencyMs?: number | null
  /** BH83 prove-host event-order stamps (transport hand-off / response landed); `null` = unstamped. */
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
}
/** A readback + its host liveness bracket: the negative control (only the credential slot swapped), then the replay. */
export interface AntiAbuseTokenReadback {
  readonly readback: AntiAbuseExchange
  readonly negativeControl: AntiAbuseExchange | null
  readonly livenessReplay: AntiAbuseExchange | null
}
export interface AntiAbuseParityInput {
  readonly invalidBurst: readonly AntiAbuseExchange[]
  readonly validControl: AntiAbuseExchange | null | undefined
  readonly authCustody: ObservedAuthCustodyFacts | null
  /**
   * C107: a read carrying a control-minted JSON-body token + its bracket; `null`: unsent, never credits. DJ-AFL: on a
   * wire-proven `2xx` / redirect burst, the post-control's session readback + its cookie-ablation bracket (required).
   */
  readonly tokenReadback?: AntiAbuseTokenReadback | null
  /** DJ-AFL: the valid credential sent before the burst (twin of `validControl`) and its session-cookie readback. */
  readonly preControl?: AntiAbuseExchange | null
  readonly preControlReadback?: AntiAbuseTokenReadback | null
  /** DJ-AFL: broker wire custody proving a `2xx` / redirect burst arm a failed guess (`anti-abuse-wire-parity.ts`). */
  readonly wireParity?: AntiAbuseWireParityFacts | null
  /** Host-recorded `GET`s that may render the login form (the drive's priming reads): the hidden fields it declares. */
  readonly loginPageReads?: readonly AntiAbuseExchange[]
}
/**
 * One guess's answer: an auth-denial status, a `2xx` page (the form re-rendered) or a same-origin redirect. Only the first
 * is a failed guess on its own; the others need the wire-parity gate. The host drive shares this one reading.
 */
export type BurstAnswer =
  | { readonly kind: 'auth_denied' }
  | { readonly kind: 'page_2xx' }
  /** `location`: the resolved `origin + pathname + search`. */
  | { readonly kind: 'login_redirect'; readonly location: string }

/** The answer class of one guess (`null`: none of them, never a failed guess). */
export function burstAnswerOf(
  status: number | null,
  location: string | null,
  request: Pick<AuthCustodyRoute, 'origin' | 'path'>,
): BurstAnswer | null {
  const wire = foldStatus(status)
  if (isAuthFailureClass(wire)) return { kind: 'auth_denied' }
  if (outcomeIsOk(wire)) return { kind: 'page_2xx' }
  const target = redirectLocation(status, location, request)
  return target === null ? null : { kind: 'login_redirect', location: target }
}

/**
 * The host preparation of a `missing_authentication` arm routed from `anti_abuse_parity`; `null` for every other
 * route. The readback bracket replays through the host's own broker (`sendReplay`), never the script.
 */
export async function prepareAntiAbuseParityVariant(
  ctx: RouteSettlementContext,
): Promise<PreparedAntiAbuse | null> {
  if (ctx.plan.route.canonical !== ANTI_ABUSE_PARITY_ORACLE) return null
  const { core, state, input } = ctx
  return prepareAntiAbuseParity(
    core,
    state,
    input,
    (src, swaps) => sendReplay(core, state, src, swaps),
    drive => driveFormLoginAntiAbuseRound({ ...drive, core, state }),
  )
}

/** The host form-login drive port (`driveFormLoginAntiAbuseRound` bound to the round's core and state). */
export type FormLoginDrive = (
  input: Omit<FormLoginDriveInput, 'core' | 'state'>,
) => Promise<FormLoginDriveResult>

/** A host gap the round settles on before its arms are sealed. */
type HostGap = Extract<PreparedAntiAbuse, { readonly kind: 'settled' }>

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

const BURST_ROLE = 'invalidGuess'
const CONTROL_ROLE = 'validControl'
const READBACK_ROLE = 'tokenReadback'

/** The round's `AntiAbuseParityInput` over host-recorded burst + control (+ readback pair) facts, or the host gap. */
export async function prepareAntiAbuseParity(
  core: Pick<ProveHostCore, 'evidence' | 'onCounter' | 'bindWireValue'>,
  state: RoundState,
  input: ProofScriptInput,
  replay: ReadbackReplay,
  drive: FormLoginDrive,
): Promise<PreparedAntiAbuse> {
  const pathTemplate = inferPathTemplate(input, state)
  const reject = (
    code: string,
    hint: string,
    stage: string = ANTI_ABUSE_PARITY_ORACLE,
  ): HostGap => ({
    kind: 'settled',
    result: rejectedSettlement(pathTemplate, code, hint, stage),
  })
  switch (core.evidence.kind) {
    case 'recorded':
      break
    case 'unbound':
      return reject(
        FACT_LOG_UNBOUND,
        `Oracle "${ANTI_ABUSE_PARITY_ORACLE}" requires a bound host fact log (${core.evidence.reason}).`,
        FACT_LOG_UNBOUND,
      )
    default:
      return assertNever(core.evidence, 'ProveEvidenceBinding')
  }
  const { factLog, recordedIds } = core.evidence
  const burstIds = state.exchanges.filter(e => e.roleTag === BURST_ROLE).map(e => e.exchangeId)
  const taggedAs = (role: string): string[] =>
    state.exchanges.filter(e => e.roleTag === role).map(e => e.exchangeId)
  // A universal round marks the valid login as its probe; an explicit `validControl` always wins over that synonym.
  const boundControls = taggedAs(CONTROL_ROLE)
  const controlIds = boundControls.length > 0 ? boundControls : taggedAs('probe')
  if (burstIds.length === 0)
    return reject(
      'missing_invalid_burst',
      `Send every invalid guess as its own await kovo.control('${BURST_ROLE}', () => anon.fetch(url, init)) call.`,
    )
  if (controlIds.length !== 1)
    return reject(
      controlIds.length === 0 ? 'missing_valid_control' : 'ambiguous_valid_control',
      `Send exactly ONE kovo.control('${CONTROL_ROLE}', fn) request (the valid credential) after the burst.`,
    )
  const readbackIds = state.exchanges
    .filter(e => e.roleTag === READBACK_ROLE)
    .map(e => e.exchangeId)
  if (readbackIds.length > 1)
    return reject(
      'ambiguous_token_readback',
      `Send at most ONE kovo.control('${READBACK_ROLE}', fn) read (the control-minted body token as its only credential).`,
    )
  /** Per-arm host placement: event-order stamps and the wall-clock window. */
  const placed = new Map<string, ArmPlacement>()
  /** One host-recorded, host-timed, host-ordered arm as the kernel's exchange view (else the rejection). */
  const armView = (id: string): AntiAbuseExchange | HostGap => {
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
        `Exchange ${id} carries no host event order; send every arm through this round's user.fetch.`,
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
    if ('kind' in view) return view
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
  // A hop attested to another fork (or the live target) than every arm shares no counter with them.
  const dispatches = originDispatchLedgerOf(factLog)
  const universes = dispatches.universesOf([...armIds].map(exchangeId => ({ exchangeId })))
  const foreign = factLog.orderedExchanges().find(f => {
    if (
      armIds.has(f.exchangeId) ||
      f.origin !== control.origin ||
      !dispatches.mayReach(f, universes)
    )
      return false
    const w = factLog.getExchangeTiming(f.exchangeId)
    return w?.kind !== 'windowed' || (w.startedAtMs <= hi && w.endedAtMs >= lo)
  })
  if (foreign) {
    state.choreography.burstIntruder = foreign.exchangeId
    return reject(
      'foreign_exchange_in_burst_window',
      `Exchange ${foreign.exchangeId} hit ${control.origin} inside the burst -> control window; send the ` +
        `${BURST_ROLE} burst and the ${CONTROL_ROLE} back to back with no other request to that origin.`,
    )
  }
  const custody = factLog.authCustody()
  // R3-05 host liveness bracket: negative control (token slot swapped), then the verbatim liveness replay.
  const readbackSrc = state.exchanges.find(e => e.exchangeId === tokenReadback?.exchangeId)
  const bracket =
    readbackSrc && custody.kind === 'observed'
      ? await sendReadbackBracket(readbackSrc, custody.facts, replay, core.onCounter)
      : null
  /** A sent bracket arm as a placed kernel view (unsent / unplaced: `null`, so the readback never credits). */
  const bracketArm = (sent: ReadbackArm | undefined): AntiAbuseExchange | null => {
    const [id] = sent === undefined ? [] : readbackArmIds(sent)
    const arm = id === undefined ? null : armView(id)
    if (!arm || 'kind' in arm) return null
    armIds.add(arm.exchangeId)
    return arm
  }
  const negativeControl = bracketArm(bracket?.negativeControl)
  const livenessReplay = bracketArm(bracket?.livenessReplay)
  const scripted: AntiAbuseParityInput = {
    invalidBurst: burst,
    validControl: control,
    authCustody: custody.kind === 'observed' ? custody.facts : null,
    tokenReadback: tokenReadback && { readback: tokenReadback, negativeControl, livenessReplay },
  }
  // A form login answers a guess with its page or a redirect; an auth-denial status needs no drive.
  const formBurst = burst.every(b => {
    const request = { origin: b.origin, path: b.pathAndQuery }
    const answer = burstAnswerOf(b.status, headerCI(b.responseHeaders, 'location'), request)
    return answer !== null && answer.kind !== 'auth_denied'
  })
  if (formBurst && tokenReadback === null && custody.kind === 'observed') {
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
          `A host form-login drive send failed in transport (${driven.reason}); the round was never sealed.`,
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
      if ('kind' in view) return view
      driveViews.push(view)
    }
    const [preView, ...rest] = driveViews
    const postViews = post ? rest.splice(-3) : null
    const [readbackView, negativeView, livenessView] = rest.splice(-3)
    const postView = rest.pop()!
    // The rendered login form: the drive's priming reads and the script's own page reads of the
    // arms' universe (a form may live on another path than the route it submits to).
    const scriptReads = state.exchanges.filter(
      e => e.method === 'GET' && e.origin === control.origin && dispatches.mayReach(e, universes),
    )
    const readIds = new Set([
      ...driven.primes.map(p => p.id),
      ...scriptReads.map(e => e.exchangeId),
    ])
    for (const id of [...driveIds, ...driven.bracketArmIds, ...driven.postBracketArmIds])
      readIds.delete(id)
    const loginPageReads = [...readIds].flatMap(id => {
      const view = armView(id)
      return 'kind' in view ? [] : [view]
    })
    const driveInput: AntiAbuseParityInput = {
      invalidBurst: rest,
      validControl: postView,
      authCustody: custody.facts,
      // The post-burst session readback bracket: it shows whether the post-control's fresh session is live.
      tokenReadback: postViews && {
        readback: postViews[0]!,
        negativeControl: postViews[1]!,
        livenessReplay: postViews[2]!,
      },
      loginPageReads,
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
    }
    return {
      kind: 'sealed',
      input: driveInput,
      control: postView,
      exchangeIds: [
        ...driveIds,
        ...driven.bracketArmIds,
        ...driven.postBracketArmIds,
        ...loginPageReads.map(r => r.exchangeId),
      ],
    }
  }
  return { kind: 'sealed', input: scripted, control, exchangeIds: [...armIds] }
}
