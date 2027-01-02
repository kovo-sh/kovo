/**
 * Per-family differential control-replay spine (`layer: verify`, host-only; C94 W0-V1 / M5). When a differential
 * script omitted the benign control the host itself minted (`compute_expr` `m.benign`, `booleanPair` `pair.base`),
 * the host re-runs the WHOLE ordered `control -> A -> B` sequence as fresh host-sent exchanges behind every script
 * exchange: it never backfills only the missing control after the script's arms already reached (and possibly
 * mutated) the target, so the control strictly precedes both arms in host order. Every arm is the recorded source
 * request of ONE principal (same persona and credential) with a closed, per-family handle swap, and every arm rides
 * the identical anti-forgery binding fixed before the first send (the sources' broker-attested binding; the broker
 * re-binds the persona jar's live token per hop under `auto`). The kernel judges the replayed sequence unchanged.
 */
import type { HostCookieSlotSwap } from '../../boundary/transport/broker-types.ts'
import { roundReadbackJarSessionKey } from '../../broker-session-isolation.ts'
import type {
  RuntimeCsrfMode,
  RuntimeHostCookieCustody,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  err,
  flatMapResult,
  isErr,
  mapResult,
  type Result,
  unwrapOrThrow,
} from '../../core/fx/result.ts'
import { assertNever } from '../../run-status.ts'
import {
  resolveBooleanPairArms,
  swapHandleMap,
  type BooleanPairBaselineGap,
} from './prove-byte-parity.ts'
import type { HostEvalDelivery } from './prove-algebraic-eval-producer.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { MathTwinHandles } from './prove-host-mints.ts'
import { dispatchExchange, sendExchange } from './prove-host-dispatch.ts'
import type { BodyNotBuilt, ProveWireBody } from './prove-http-body.ts'
import type { ResolveQueryDiffArmsResult } from './prove-query-diff-arms.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import {
  type NoAnswer,
  noAnswer,
  noAnswerError,
  type ProveHttpTransportError,
} from './prove-transport-error.ts'
import { createdIdSwapsOf, remapCreatedIdUrl } from './prove-stored-created-id-remap.ts'
import { rehandleExecMints } from './prove-exec-mints.ts'
import { replayProveWireBody, swapWireBodyText } from './prove-recorded-wire-body.ts'
import { type SendableRequest, sendableOf } from './prove-sendable-request.ts'
import {
  replayStoredRender,
  type RecordedStoredStep,
  type ReplayedRender,
  type ReplayPatience,
} from './prove-stored-render-replay.ts'

/** One `[from, to]` mint-handle substitution of a replayed arm. */
export type HandleSwap = readonly [from: string, to: string]

/** `compute_expr` arms: the benign literal in the expression's slot, the recorded expression, a fresh expression. */
export type ComputeExprArmSwap =
  | {
      readonly family: 'compute_expr'
      readonly arm: 'control'
      readonly exprHandle: string
      readonly benignHandle: string
    }
  | { readonly family: 'compute_expr'; readonly arm: 'challenge_a' }
  | {
      readonly family: 'compute_expr'
      readonly arm: 'challenge_b'
      readonly exprHandle: string
      readonly freshExprHandle: string
    }

/** `query_differential` (`booleanPair`) arms: `pair.base` in the true arm's slot, then both recorded arms. */
export type QueryDiffArmSwap =
  | {
      readonly family: 'query_differential'
      readonly arm: 'baseline'
      readonly trueHandle: string
      readonly baseHandle: string
    }
  | { readonly family: 'query_differential'; readonly arm: 'true_arm' }
  | { readonly family: 'query_differential'; readonly arm: 'false_arm' }

/** Closed union of every same-principal arm swap the spine replays (a new family is a compile error below). */
export type SamePrincipalArmSwap = ComputeExprArmSwap | QueryDiffArmSwap

interface ArmStep<S extends SamePrincipalArmSwap> {
  readonly src: RecordedRoundExchange
  readonly swap: S
}
type ArmOf<S extends SamePrincipalArmSwap, A extends S['arm']> = ArmStep<Extract<S, { arm: A }>>

/** The ordered `control -> A -> B` sequence of one family (tuple order IS host send order). */
export type ControlReplaySequence =
  | {
      readonly family: 'compute_expr'
      readonly steps: readonly [
        ArmOf<ComputeExprArmSwap, 'control'>,
        ArmOf<ComputeExprArmSwap, 'challenge_a'>,
        ArmOf<ComputeExprArmSwap, 'challenge_b'>,
      ]
    }
  | {
      readonly family: 'query_differential'
      readonly steps: readonly [
        ArmOf<QueryDiffArmSwap, 'baseline'>,
        ArmOf<QueryDiffArmSwap, 'true_arm'>,
        ArmOf<QueryDiffArmSwap, 'false_arm'>,
      ]
    }

/**
 * Why the spine sent nothing: the sources span principals, carry no single attested anti-forgery binding, or one arm's
 * body cannot carry its swap.
 */
export type ControlReplayRefusal =
  | 'mixed_principal'
  | 'unattested_csrf_binding'
  | 'mixed_csrf_binding'
  | 'body_not_built'

export type ControlReplayOutcome =
  | {
      readonly kind: 'replayed'
      readonly arms: readonly [RecordedRoundExchange, RecordedRoundExchange, RecordedRoundExchange]
    }
  | ControlReplayRefused

interface ControlReplayRefused {
  readonly kind: 'refused'
  readonly refusal: ControlReplayRefusal
}

/** The handle swaps of one arm (exhaustive over the closed per-family unions). */
function handleSwapsOf(s: SamePrincipalArmSwap): readonly HandleSwap[] {
  switch (s.family) {
    case 'compute_expr':
      switch (s.arm) {
        case 'control':
          return [[s.exprHandle, s.benignHandle]]
        case 'challenge_a':
          return []
        case 'challenge_b':
          return [[s.exprHandle, s.freshExprHandle]]
        default:
          return assertNever(s, 'ComputeExprArmSwap')
      }
    case 'query_differential':
      switch (s.arm) {
        case 'baseline':
          return [[s.trueHandle, s.baseHandle]]
        case 'true_arm':
        case 'false_arm':
          return []
        default:
          return assertNever(s, 'QueryDiffArmSwap')
      }
    default:
      return assertNever(s, 'SamePrincipalArmSwap')
  }
}

/** The transport mode reproducing a recorded hop's broker-attested binding; `null` = unattested. */
const attestedCsrfModeOf = (src: RecordedRoundExchange): RuntimeCsrfMode | null => {
  const bound = src.wireRequest?.csrf
  switch (bound) {
    case undefined:
    case 'bind_unattested':
      return null
    case 'host_bound':
    case 'bind_no_token':
      return 'auto'
    case 'not_bound':
      // `not_bound` is a `csrf: 'omit'` hop or a non-mutation (which the broker never binds under either mode).
      return 'omit'
    default:
      return assertNever(bound, 'RuntimeWireRequestAttestation.csrf')
  }
}

/**
 * The recorded request of `src` re-sent verbatim (method, script-authored URL / headers / wire body), its attested
 * anti-forgery binding reproduced (unattested: the transport default).
 */
export const replayRequestOf = ({ exchange }: SendableRequest): ProveHttpRequest =>
  requestWith(exchange, [], replayProveWireBody(exchange))

/** {@link replayRequestOf} with each `[from, to]` handle swapped. */
export const swappedRequestOf = (
  { exchange }: SendableRequest,
  swaps: readonly HandleSwap[],
): Result<ProveHttpRequest, BodyNotBuilt> =>
  swappedWith(exchange, replayProveWireBody(exchange), swaps)

const swappedWith = (
  src: RecordedRoundExchange,
  body: ProveWireBody,
  swaps: readonly HandleSwap[],
): Result<ProveHttpRequest, BodyNotBuilt> =>
  mapResult(
    swapWireBodyText(body, t => swapHandleMap(t, swaps)!),
    wire => requestWith(src, swaps, wire),
  )

/** The one request builder of every prove-host replay. */
function requestWith(
  src: RecordedRoundExchange,
  swaps: readonly HandleSwap[],
  wire: ProveWireBody,
): ProveHttpRequest {
  const csrf = attestedCsrfModeOf(src)
  return {
    method: src.method,
    url: swapHandleMap(src.rawRequestUrl, swaps) ?? src.rawRequestUrl,
    headers: Object.fromEntries(
      Object.entries(src.rawRequestHeaders).map(([k, v]) => [k, swapHandleMap(v, swaps) ?? v]),
    ),
    body: swapHandleMap(src.rawRequestBody, swaps),
    ...wire,
    ...(csrf !== null ? { csrf } : {}),
  }
}

/** `src` swapped after the challenges in its sealed wire body are named by their handles again. */
function handledRequestOf(
  state: RoundState,
  src: SendableRequest,
  swaps: readonly HandleSwap[],
): Result<ProveHttpRequest, BodyNotBuilt> {
  const { exchange } = src
  if (exchange.wireRequestBody === undefined) return swappedRequestOf(src, swaps)
  const rehandle = rehandleExecMints(state, exchange.usedHandles)
  const named = swapWireBodyText(exchange.wireRequestBody, rehandle)
  return flatMapResult(named, body => swappedWith(exchange, body, swaps))
}

/** Why a replay holds no exchange: no answer came, or its request could not be sent again or built and nothing was sent. */
export type ReplayFailure = NoAnswer | BodyNotBuilt

/** A {@link ReplayFailure} as it ends a settlement: unjudged, under its own reason code. */
export function replayFailureError(failure: ReplayFailure): ProveHttpTransportError {
  switch (failure.kind) {
    case 'no_answer':
      return noAnswerError(failure)
    case 'body_not_built':
      return noAnswerError(noAnswer(failure.message, failure.reasonCode))
    default:
      return assertNever(failure, 'ReplayFailure')
  }
}

/** Re-send `src` verbatim (same persona, method, headers, wire body, CSRF binding) with each `[from, to]` handle swapped. */
export async function sendReplay(
  core: ProveHostCore,
  state: RoundState,
  src: RecordedRoundExchange,
  swaps: readonly HandleSwap[],
): Promise<Result<RecordedRoundExchange, ReplayFailure>> {
  const source = sendableOf(src)
  if (isErr(source)) return source
  const req = handledRequestOf(state, source.value, swaps)
  return isErr(req) ? req : sendExchange(core, state, src.actorPersona, req.value)
}

/** {@link sendReplay} as a settlement leg: a {@link ReplayFailure} rejects, and ends the settlement unjudged. */
export const replayExchange = async (
  ...args: Parameters<typeof sendReplay>
): Promise<RecordedRoundExchange> => unwrapOrThrow(await sendReplay(...args), replayFailureError)

/** Why a host cookie-swap replay holds no exchange: no answer came, or the round never recorded its source. */
export type CookieSwapFailure = NoAnswer | { readonly kind: 'source_unrecorded' }

/**
 * DJ-AFL S2.5: re-send the round's recorded exchange `sourceExchangeId` verbatim (as {@link replayExchange}) with ONE
 * jar cookie's value swapped for the host stand-in `swap` in its own `Cookie` slot. The hop rides the round's
 * `frozen_jar` readback session as a fork of the `frozenForkFromJarId` round session's jar (cloned on first use, keyed
 * by that source), so a server clearing the bad cookie never moves the source jar before a liveness replay. The swap
 * rides only the host's internal prepared hop (never the script's `ProveHttpRequest`); the broker refuses the hop
 * (sending nothing) unless the cookie is one jar-only pair of the hop.
 */
export async function replayExchangeWithHostCookieSwap(
  core: ProveHostCore,
  state: RoundState,
  sourceExchangeId: string,
  swap: HostCookieSlotSwap,
  frozenForkFromJarId: string,
): Promise<Result<RecordedRoundExchange, CookieSwapFailure>> {
  const src = state.exchanges.find(e => e.exchangeId === sourceExchangeId)
  if (src === undefined) {
    core.onCounter?.('coding_prove.control_replay.cookie_swap_refused.source_unrecorded')
    return err({ kind: 'source_unrecorded' })
  }
  const source = sendableOf(src)
  if (isErr(source)) return source
  const sent = await sendOnHostJar(core, state, src.actorPersona, replayRequestOf(source.value), {
    sessionKey: roundReadbackJarSessionKey(state.session),
    cookieCustody: { kind: 'slot_swap', swap, frozenForkFromJarId },
  })
  if (isErr(sent)) return sent
  core.onCounter?.('coding_prove.control_replay.cookie_swap_dispatched')
  return sent
}

/** The host jar a host-choreographed hop rides and its raw `Cookie` custody (`none`: the scrubbed plane only). */
export interface HostJarHop {
  readonly sessionKey: string
  readonly cookieCustody: { readonly kind: 'none' } | RuntimeHostCookieCustody
}

/**
 * Send `req` as `persona` on a host-chosen round jar session with its host cookie custody (the host's own choreography,
 * e.g. the anti-abuse form-login drive; never a script hop): prepared like any round hop, then re-pinned to `hop`.
 */
export function sendOnHostJar(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  req: ProveHttpRequest,
  hop: HostJarHop,
): ReturnType<typeof sendExchange> {
  return sendExchange(core, state, persona, req, {
    ...(hop.cookieCustody.kind === 'omit_atoms' ? { disableAutoReauth: true } : {}),
    sessionKey: hop.sessionKey,
    hostCookieCustody: hop.cookieCustody,
  })
}

/** The one binding every arm rides, fixed before any send: all sources attested and identical, else refused. */
function sequenceCsrfMode(
  srcs: readonly RecordedRoundExchange[],
): { readonly kind: 'bound'; readonly mode: RuntimeCsrfMode } | ControlReplayRefused {
  const modes = new Set(srcs.map(attestedCsrfModeOf))
  if (modes.has(null)) return { kind: 'refused', refusal: 'unattested_csrf_binding' }
  const [mode] = modes
  return modes.size === 1 && mode
    ? { kind: 'bound', mode }
    : { kind: 'refused', refusal: 'mixed_csrf_binding' }
}

const samePrincipal = (srcs: readonly RecordedRoundExchange[]): boolean =>
  srcs.every(
    e =>
      e.actorPersona === srcs[0]!.actorPersona &&
      e.credentialFingerprint === srcs[0]!.credentialFingerprint,
  )

/**
 * Re-run one family's full `control -> A -> B` differential sequence as fresh host-sent exchanges, in tuple order,
 * each awaited before the next. Refuses (sending nothing) when the sources span principals or bindings, or an
 * arm cannot be built. A source that is not sent again rejects, as a send without an answer does.
 */
export async function replayDifferentialArm(
  core: ProveHostCore,
  state: RoundState,
  sequence: ControlReplaySequence,
): Promise<ControlReplayOutcome> {
  const steps: readonly ArmStep<SamePrincipalArmSwap>[] = sequence.steps
  const srcs = steps.map(s => s.src)
  const binding: ReturnType<typeof sequenceCsrfMode> = samePrincipal(srcs)
    ? sequenceCsrfMode(srcs)
    : { kind: 'refused', refusal: 'mixed_principal' }
  const refused = (refusal: ControlReplayRefused): ControlReplayRefused => {
    core.onCounter?.('coding_prove.control_replay.refused')
    return refusal
  }
  if (binding.kind === 'refused') return refused(binding)
  const requests: { readonly persona: string; readonly req: ProveHttpRequest }[] = []
  for (const { src, swap } of steps) {
    const source = unwrapOrThrow(sendableOf(src), noAnswerError)
    const replay = handledRequestOf(state, source, handleSwapsOf(swap))
    if (isErr(replay)) return refused({ kind: 'refused', refusal: 'body_not_built' })
    requests.push({ persona: src.actorPersona, req: { ...replay.value, csrf: binding.mode } })
  }
  core.onCounter?.('coding_prove.control_replay.dispatched')
  const sent: RecordedRoundExchange[] = []
  for (const { persona, req } of requests)
    sent.push(await dispatchExchange(core, state, persona, req))
  const [control, a, b] = sent
  return { kind: 'replayed', arms: [control!, a!, b!] }
}

/**
 * `query_differential` (`booleanPair`) gap: re-run the pair's full `base -> true -> false` sequence (`pair.base` in
 * the true arm's slot, then both recorded arms) and resolve ONLY the replayed arms through the unchanged DSL-slot,
 * base-parity and byte-envelope checks. A refused replay keeps the gap's rejection, naming the refusal.
 */
export async function replayBooleanPairBaseline(
  core: ProveHostCore,
  state: RoundState,
  gap: BooleanPairBaselineGap,
): Promise<ResolveQueryDiffArmsResult> {
  const family = 'query_differential'
  const { record, trueEx, falseEx } = gap.controlReplay
  const { trueHandle, baseHandle } = record
  const replayed = await replayDifferentialArm(core, state, {
    family,
    steps: [
      { src: trueEx, swap: { family, arm: 'baseline', trueHandle, baseHandle } },
      { src: trueEx, swap: { family, arm: 'true_arm' } },
      { src: falseEx, swap: { family, arm: 'false_arm' } },
    ],
  })
  if (replayed.kind === 'refused')
    return { ...gap, hint: `${gap.hint} (host control replay refused: ${replayed.refusal})` }
  return resolveBooleanPairArms([record], replayed.arms, core.targetOrigin, core.onCounter)
}

/** A recorded challenge delivery the host re-sends; a stored one carries the recorded step its render is paced by. */
export type ChallengeReplaySource =
  | Extract<HostEvalDelivery, { readonly kind: 'same_exchange' }>
  | (Extract<HostEvalDelivery, { readonly kind: 'stored' }> & { readonly step: RecordedStoredStep })

/**
 * One challenge's host twin replay: its separator twin, its malformed-eval twin, then the challenge re-sent.
 * `separator_pending`: the separator twin's job never landed, so its silence controls for nothing.
 */
export type TwinnedChallengeReplay =
  | {
      readonly kind: 'replayed'
      readonly separatorTwin: HostEvalDelivery
      readonly malformedTwin: HostEvalDelivery
      readonly challenge: HostEvalDelivery
    }
  | { readonly kind: 'separator_pending' }

/**
 * `algebraic_eval` host twin auto-replay: re-send the recorded challenge delivery `src` (whose request carries
 * `exprHandle`) three times in host order, each awaited before the next: `exprHandle` swapped for the byte-exact
 * separator twin, then for the malformed-eval deletion twin, then the challenge itself verbatim. So both twins
 * complete in the challenge's own slot before the challenge is sent. A stored delivery re-sends its store, then reads its
 * render (the URL remapped onto the replayed store's created object, as a host-replayed challenge B's) at the recorded
 * step's pace until the deferred job lands (`prove-stored-render-replay.ts`); the last read is the render.
 */
export async function replayTwinnedChallenge(
  core: ProveHostCore,
  state: RoundState,
  src: ChallengeReplaySource,
  exprHandle: string,
  twins: MathTwinHandles,
  patience: ReplayPatience,
): Promise<TwinnedChallengeReplay> {
  const resend = async (
    swaps: readonly HandleSwap[],
  ): Promise<{
    readonly delivery: HostEvalDelivery
    readonly landing: ReplayedRender['landing']
  }> => {
    if (src.kind === 'same_exchange') {
      const arm = await replayExchange(core, state, src.arm, swaps)
      return { delivery: { kind: 'same_exchange', arm }, landing: 'landed' }
    }
    const store = await replayExchange(core, state, src.store, swaps)
    const rawRequestUrl = remapCreatedIdUrl(
      src.render.rawRequestUrl,
      createdIdSwapsOf(src.store, store, src.render),
    )
    const replayed = await replayStoredRender(state, src.step, patience, () =>
      sendReplay(core, state, { ...src.render, rawRequestUrl }, []),
    )
    const { render, landing } = unwrapOrThrow(replayed, replayFailureError)
    return { delivery: { kind: 'stored', store, render }, landing }
  }
  const separator = await resend([[exprHandle, twins.separatorHandle]])
  if (separator.landing === 'pending') {
    core.onCounter?.('coding_prove.control_replay.separator_twin_pending')
    return { kind: 'separator_pending' }
  }
  const malformed = await resend([[exprHandle, twins.malformedHandle]])
  const challenge = await resend([])
  core.onCounter?.('coding_prove.control_replay.algebraic_twins_dispatched')
  return {
    kind: 'replayed',
    separatorTwin: separator.delivery,
    malformedTwin: malformed.delivery,
    challenge: challenge.delivery,
  }
}
