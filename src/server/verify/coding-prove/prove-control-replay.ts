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
import type { HostOmitCredentialAtom } from '../../boundary/transport/broker-omit-atom.ts'
import { roundReadbackJarSessionKey } from '../../broker-session-isolation.ts'
import type {
  RuntimeCsrfMode,
  RuntimeHostCookieCustody,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'
import {
  resolveBooleanPairArms,
  swapHandleMap,
  type BooleanPairBaselineGap,
} from './prove-byte-parity.ts'
import type { HostEvalDelivery } from './prove-algebraic-eval-producer.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { MathTwinHandles } from './prove-host-mints.ts'
import {
  dispatchExchange,
  dispatchPreparedExchange,
  prepareExchange,
} from './prove-host-dispatch.ts'
import type { ResolveQueryDiffArmsResult } from './prove-query-diff-arms.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import { createdIdSwapsOf, remapCreatedIdUrl } from './prove-stored-created-id-remap.ts'
import { rehandleExecMints } from './prove-exec-mints.ts'
import { mapProveWireBodyText, replayProveWireBody } from './prove-recorded-wire-body.ts'
import { effectiveRoundSignal, HOST_SETTLE_TIMER } from './prove-round-lifecycle.ts'
import { PROVE_SETTLE_POLL_INTERVAL_MS } from '../../run-safety-budgets.ts'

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

/** Why the spine sent nothing: the sources span principals, or carry no single attested anti-forgery binding. */
export type ControlReplayRefusal =
  | 'mixed_principal'
  | 'unattested_csrf_binding'
  | 'mixed_csrf_binding'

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
 * The recorded request of `src` re-sent verbatim (method, script-authored URL / headers / wire body) with each
 * `[from, to]` handle swapped and its attested anti-forgery binding reproduced (unattested: the transport default).
 * The one request builder of every prove-host replay.
 */
export function replayRequestOf(
  src: RecordedRoundExchange,
  swaps: readonly HandleSwap[],
): ProveHttpRequest {
  const csrf = attestedCsrfModeOf(src)
  return {
    method: src.method,
    url: swapHandleMap(src.rawRequestUrl, swaps) ?? src.rawRequestUrl,
    headers: Object.fromEntries(
      Object.entries(src.rawRequestHeaders).map(([k, v]) => [k, swapHandleMap(v, swaps) ?? v]),
    ),
    body: swapHandleMap(src.rawRequestBody, swaps),
    ...replayProveWireBody(src, t => swapHandleMap(t, swaps)!),
    ...(csrf !== null ? { csrf } : {}),
  }
}

/** `src` as {@link replayRequestOf} swaps it: the challenges in its sealed wire body named by their handles again. */
function withHandledWireBody(state: RoundState, src: RecordedRoundExchange): RecordedRoundExchange {
  if (src.wireRequestBody === undefined) return src
  const named = rehandleExecMints(state, src.usedHandles)
  return { ...src, wireRequestBody: mapProveWireBodyText(src.wireRequestBody, named) }
}

/** Re-send `src` verbatim (same persona, method, headers, wire body, CSRF binding) with each `[from, to]` handle swapped. */
export function replayExchange(
  core: ProveHostCore,
  state: RoundState,
  src: RecordedRoundExchange,
  swaps: readonly HandleSwap[],
): Promise<RecordedRoundExchange> {
  const req = replayRequestOf(withHandledWireBody(state, src), swaps)
  return dispatchExchange(core, state, src.actorPersona, req)
}

/** A host replay on a frozen jar fork: the recorded replayed exchange, or why the host sent nothing. */
export type ReplayResult =
  | { readonly kind: 'replayed'; readonly exchange: RecordedRoundExchange }
  | { readonly kind: 'refused'; readonly refusal: 'source_unrecorded' }

/**
 * DJ-AFL S2.5: re-send the round's recorded exchange `sourceExchangeId` verbatim (as {@link replayExchange}) with ONE
 * jar cookie's value swapped for the host stand-in `swap` in its own `Cookie` slot. The hop rides the round's
 * `frozen_jar` readback session as a fork of the `frozenForkFromJarId` round session's jar (cloned on first use, keyed
 * by that source), so a server clearing the bad cookie never moves the source jar before a liveness replay. The swap
 * rides only the host's internal prepared hop (never the script's `ProveHttpRequest`); the broker refuses the hop
 * (sending nothing) unless the cookie is one jar-only pair of the hop. Transport failures throw, like `replayExchange`.
 */
export async function replayExchangeWithHostCookieSwap(
  core: ProveHostCore,
  state: RoundState,
  sourceExchangeId: string,
  swap: HostCookieSlotSwap,
  frozenForkFromJarId: string,
): Promise<ReplayResult> {
  const src = state.exchanges.find(e => e.exchangeId === sourceExchangeId)
  if (src === undefined) {
    core.onCounter?.('coding_prove.control_replay.cookie_swap_refused.source_unrecorded')
    return { kind: 'refused', refusal: 'source_unrecorded' }
  }
  const exchange = await dispatchOnHostJar(
    core,
    state,
    src.actorPersona,
    replayRequestOf(src, []),
    {
      sessionKey: roundReadbackJarSessionKey(state.session),
      cookieCustody: { kind: 'slot_swap', swap, frozenForkFromJarId },
    },
  )
  core.onCounter?.('coding_prove.control_replay.cookie_swap_dispatched')
  return { kind: 'replayed', exchange }
}

/**
 * Re-send the round's recorded read or write `sourceExchangeId` verbatim (as {@link replayExchange}) without the `omit`
 * credentials. The hop rides a frozen fork of the `frozenForkFromJarId` round session's jar and that session's own
 * login (the source persona's `state.personaSessionOf`), and never signs in again. The broker refuses the hop (sending
 * nothing) unless it carries every one of them. Transport failures throw, like `replayExchange`.
 */
export async function replayExchangeWithHostOmitAtoms(
  core: ProveHostCore,
  state: RoundState,
  sourceExchangeId: string,
  omit: readonly HostOmitCredentialAtom[],
  frozenForkFromJarId: string,
): Promise<ReplayResult> {
  const src = state.exchanges.find(e => e.exchangeId === sourceExchangeId)
  if (src === undefined) {
    core.onCounter?.('coding_prove.control_replay.omit_atoms_refused.source_unrecorded')
    return { kind: 'refused', refusal: 'source_unrecorded' }
  }
  const req = replayRequestOf(withHandledWireBody(state, src), [])
  const exchange = await dispatchOnHostJar(core, state, src.actorPersona, req, {
    sessionKey: roundReadbackJarSessionKey(state.session),
    cookieCustody: { kind: 'omit_atoms', omit, frozenForkFromJarId },
  })
  core.onCounter?.('coding_prove.control_replay.omit_atoms_dispatched')
  return { kind: 'replayed', exchange }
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
export async function dispatchOnHostJar(
  core: ProveHostCore,
  state: RoundState,
  persona: string,
  req: ProveHttpRequest,
  hop: HostJarHop,
): Promise<RecordedRoundExchange> {
  const prepared = await prepareExchange(core, state, persona, req, false)
  return dispatchPreparedExchange(core, state, {
    ...prepared,
    disableAutoReauth: prepared.disableAutoReauth || hop.cookieCustody.kind === 'omit_atoms',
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
 * each awaited before the next. Refuses (sending nothing) when the sources span principals or bindings.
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
  if (binding.kind === 'refused') {
    core.onCounter?.('coding_prove.control_replay.refused')
    return binding
  }
  core.onCounter?.('coding_prove.control_replay.dispatched')
  const sent: RecordedRoundExchange[] = []
  for (const { src, swap } of steps) {
    const replay = replayRequestOf(withHandledWireBody(state, src), handleSwapsOf(swap))
    const req = { ...replay, csrf: binding.mode }
    sent.push(await dispatchExchange(core, state, src.actorPersona, req))
  }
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

/** One challenge's host twin replay: its separator twin, its malformed-eval twin, then the challenge re-sent. */
export interface TwinnedChallengeReplay {
  readonly separatorTwin: HostEvalDelivery
  readonly malformedTwin: HostEvalDelivery
  readonly challenge: HostEvalDelivery
}

/**
 * `algebraic_eval` host twin auto-replay: re-send the recorded challenge delivery `src` (whose request carries
 * `exprHandle`) three times in host order, each awaited before the next: `exprHandle` swapped for the byte-exact
 * separator twin, then for the malformed-eval deletion twin, then the challenge itself verbatim. So both twins
 * complete in the challenge's own slot before the challenge is sent. A stored delivery re-sends its store, then its
 * render read (the URL remapped onto the replayed store's created object, as a host-replayed challenge B's) as many
 * times as the recorded render series read it (a `kovo.settle` poll: pending, then the render); the last is the render.
 * The replayed reads keep the poll's pacing (one {@link PROVE_SETTLE_POLL_INTERVAL_MS} wait between reads, aborted with
 * the round), so a time-deferred render settles on replay as it did when recorded (`202 -> 200 -> 200`).
 */
export async function replayTwinnedChallenge(
  core: ProveHostCore,
  state: RoundState,
  src: HostEvalDelivery,
  exprHandle: string,
  twins: MathTwinHandles,
  renderReads: number,
): Promise<TwinnedChallengeReplay> {
  const resend = async (swaps: readonly HandleSwap[]): Promise<HostEvalDelivery> => {
    if (src.kind === 'same_exchange')
      return { kind: 'same_exchange', arm: await replayExchange(core, state, src.arm, swaps) }
    const store = await replayExchange(core, state, src.store, swaps)
    const rawRequestUrl = remapCreatedIdUrl(
      src.render.rawRequestUrl,
      createdIdSwapsOf(src.store, store, src.render),
    )
    let render = await replayExchange(core, state, { ...src.render, rawRequestUrl }, [])
    for (let read = 1; read < renderReads; read++) {
      // An aborted round's wait resolves early and its next read hop throws (fail closed).
      await HOST_SETTLE_TIMER.wait(
        PROVE_SETTLE_POLL_INTERVAL_MS,
        effectiveRoundSignal(state.signal),
      )
      render = await replayExchange(core, state, { ...src.render, rawRequestUrl }, [])
    }
    return { kind: 'stored', store, render }
  }
  const separatorTwin = await resend([[exprHandle, twins.separatorHandle]])
  const malformedTwin = await resend([[exprHandle, twins.malformedHandle]])
  const challenge = await resend([])
  core.onCounter?.('coding_prove.control_replay.algebraic_twins_dispatched')
  return { separatorTwin, malformedTwin, challenge }
}
