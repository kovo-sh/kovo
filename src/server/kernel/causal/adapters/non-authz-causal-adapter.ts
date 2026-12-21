/**
 * C95 K2-W2: non-authz Wave-2 causal adapters (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist) plus the shared adapter result shape the auth-lifecycle and stream adapters reuse.
 *
 * An adapter never confirms on its own. It discharges the family's own obligations (closed attestation ADTs and
 * obligation-IR host order / binding leaves on the one sealed projection), each of which can only VETO, and then
 * composes the family evidence into one `CausalProofSpec` judged by `evaluateCausalProof`. A confirmed adapter result
 * is therefore always an `evaluateCausalProof` discharge on the same projection (the facade still mints the witness).
 *
 * Every family composes: a dimension-bounded family hands the evaluator a `CausalProofSpec` (claim, control, actor
 * custody); a self-controlled one an `effect_controlled` spec whose effect leaf judges its own control twin. Families:
 *  - `browser_exec` (bounded): the actor's stored write of the host-minted sink nonce into an entity another
 *    principal created (`typed_state_delta`), executed in an app-origin frame loaded by the effect's observer (never
 *    the actor: self-render), after the probe write, with every prior nonce settled. A CSP violation report or an
 *    opaque-origin frame never attests execution. P2-2A6 parity: the executing context's Chromium runtime origin is the
 *    frame load's own origin (`"null"`: opaque), a silent clean twin (the same page, same principal, loaded before the
 *    probe write) stayed quiet, and host persona custody puts the writer below the sink's owner
 *    (`xss_stored_privileged_writer`: a privileged writer authors markup by design). P2-2B-Pre-3k: the legacy Playwright
 *    witness model (nonce tier / channel, binding, executing contexts, writer privilege) runs as the veto-only
 *    `browserSinkGate` (`browser-exec-parity.ts`). P2-2B-Pre-3k2 reflected / DOM and P2-2B-Pre-3k3 authorized low /
 *    anon stored writes are the self-controlled `browser_sink` leaf on the viewer's sealed load and its silent twin.
 *  - `oob_custody` (`oob_callback`): the probe's sealed request carries the host canary; a `stored_trigger` store is
 *    served and fired later by another principal's trigger the leaf's span names. The leaf owns the listener window
 *    (connection hit after the trigger, no pre-trigger hit, attested address class, silent benign control twin).
 *  - `blind_exec` (`blind_exec`): the literal control is the probe principal's earlier request of the probe's
 *    operation on its origin, the leaf's control span names it and its recorded planes are the control's sealed planes
 *    (the evaluator binds the probe's); both leaf spans are their arms' sealed host stamps; the leaf owns the
 *    evaluated-value observation. P2-2A6 parity: the host fragments fill the control literal's one slot while every
 *    other plane repeats the control verbatim (operands never ride a sibling field), and the filled expression carries
 *    code syntax beyond calculator grammar at every decode depth (a by-design formula field evaluates bare arithmetic).
 *    A repeated header name (legacy `repeatsHeaderName`) fails fact-graph integrity before any adapter runs
 *    (QA-36471066E n1: the one authoritative seal; a sealed fact's header record is already case-folded).
 *  - `sensitive_disclosure` (bounded `read_disclosure`): a `secret_mint` plant or a `projection_differential` served
 *    to the probe's exposure read, under the claimed boundary.
 */
import type {
  ObligationContext,
  ObligationNode,
  ObligationUnsat,
} from '../../primitives/obligation-types.ts'
import { all, evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import {
  bareArithmetic,
  blindExecSlotExpression,
  type BlindExecEffectInput,
  type HostExchangeSpan,
  type OobCallbackEffectInput,
} from '../effects/oob-blind-exec-effect.ts'
import type { ReadDisclosureEffect } from '../effects/read-disclosure-effect.ts'
import type { BrowserSinkDelivery } from '../effects/browser-sink-effect.ts'
import { inertControlFetchFailed, oobTwinShape } from './oob-boundary-tier.ts'
import {
  evaluateCausalProof,
  type ActorEntitlement,
  type CausalEffect,
  type CausalProofEvaluation,
  type CausalRejectCode,
  type CausalUnsat,
  requestPlanesSealed,
} from '../evaluator.ts'
import type { BoundaryDimension, Claim, NegControl, SingleDimension } from '../neg-control.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import { browserSinkGate, writerOutranked, type BrowserSinkCustody } from './browser-exec-parity.ts'

// ---- shared adapter result shape (reused by the auth-lifecycle and stream adapters) ----

/** The re-witness move of a family gate miss (an obligation-IR miss carries the IR's own injective move). */
export type CausalAdapterMove =
  | 'cite_projected_arms'
  | 'attest_executing_frame'
  | 'settle_prior_nonce'
  | 'mint_listener_address'
  | 'bind_host_token'
  | 'witness_revocation_effect'
  | 'host_forge_credential'
  | 'isolate_credential_atom'
  | 'capture_lossless_body'
  | 'witness_dispatched_event'
  | 'complete_stream_eof'

/** A family gate miss no obligation leaf reports (a closed attestation arm, a sealed wire read). */
export interface CausalAdapterMiss<F extends string = string, R extends string = string> {
  readonly ok: false
  readonly kind: 'adapter'
  readonly family: F
  readonly reason: R
  readonly nextMove: CausalAdapterMove
}

/** A rejected adapter: the evaluator's typed UNSAT, a family obligation-IR UNSAT, or a family gate miss. */
export interface CausalAdapterFail {
  readonly ok: false
  readonly confirmed: false
  readonly rejectCode: CausalRejectCode
  readonly unsat: CausalUnsat | CausalAdapterMiss
}
/** An adapter result: only an `evaluateCausalProof` discharge confirms. */
export type CausalAdapterEvaluation =
  | Extract<CausalProofEvaluation, { readonly ok: true }>
  | CausalAdapterFail

/** The boundary half of a causal spec (claim, dimension-matched control, actor custody), host-built. */
export interface CausalBoundary<D extends BoundaryDimension> {
  readonly claim: Claim<D>
  readonly control: NegControl<SingleDimension<D>>
  readonly entitlement: ActorEntitlement<SingleDimension<D>>
}

const adapterFail = (
  rejectCode: CausalRejectCode,
  unsat: CausalUnsat | CausalAdapterMiss,
): CausalAdapterFail => Object.freeze({ ok: false, confirmed: false, rejectCode, unsat })

export const adapterMiss = <F extends string, R extends string>(
  rejectCode: CausalRejectCode,
  family: F,
  reason: R,
  nextMove: CausalAdapterMove,
): CausalAdapterFail =>
  adapterFail(rejectCode, Object.freeze({ ok: false, kind: 'adapter', family, reason, nextMove }))

/** Discharges one family obligation tree on the projection's view (`null`), else its typed UNSAT under `code`. */
export function obligationGate<const S extends ObligationNode>(
  p: FactEvidenceProjection,
  tree: S,
  ctx: ObligationContext<S>,
  rejectCode: CausalRejectCode,
): CausalAdapterFail | null {
  const r = evaluateObligationTree(tree, p.view, ctx)
  if (r.ok) return null
  const unsat: ObligationUnsat<string> = r
  return adapterFail(rejectCode, unsat)
}

/**
 * QA-F25EF5CEB: a caller-declared control (an OOB benign twin span, a literal control span, a control stream id) and
 * the sealed arm it must name; `probes` are the probe's own exchanges, which a control may never be (a self-echo).
 */
export interface DeclaredControl {
  readonly declaredId: string
  readonly arm: CustodyArm
  readonly probes: readonly CustodyArm[]
}

/**
 * Every family arm is minted by this projection (a spread clone or hand-built arm is foreign), and every declared
 * control names exactly its own minted arm, never a phantom id or a probe exchange: the ONE sealed-control binding
 * every adapter runs before it trusts a control.
 */
export function armsForeign(
  p: FactEvidenceProjection,
  family: string,
  arms: readonly CustodyArm[],
  controls: readonly DeclaredControl[],
): CausalAdapterFail | null {
  if (!arms.every(a => p.owns(a)) || !controls.every(c => p.owns(c.arm)))
    return adapterMiss('causal_spec_malformed', family, 'arm_foreign', 'cite_projected_arms')
  const bound = controls.every(
    c =>
      c.arm.fact.exchangeId === c.declaredId &&
      c.probes.every(x => x.fact.exchangeId !== c.declaredId),
  )
  return bound
    ? null
    : adapterMiss('causal_spec_malformed', family, 'control_span_unbound', 'cite_projected_arms')
}

/** A sealed served exchange (`ok` credited on the wire). */
export const servedOk = (p: FactEvidenceProjection, arm: CustodyArm): boolean =>
  outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'ok', 'credit')

/** The sealed arm a caller-declared exchange id names (`null`: no admitted ledger exchange carries it). */
export function sealedArmById(p: FactEvidenceProjection, id: string): CustodyArm | null {
  const f = p.facts.find(x => x.exchangeId === id)
  return f === undefined ? null : p.arm(f)
}

/** The host token appears verbatim in the arm's sealed raw-wire plane text (exact substring; absent plane: false). */
function rawPlaneCarries(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  plane: 'request' | 'response',
  token: string,
): boolean {
  if (token.length === 0) return false
  const body = p.view.rawBodyText(arm.ref, plane)
  return !('kind' in body) && p.view.read(body).includes(token)
}

/** The host token appears verbatim in the arm's sealed request target, a header value, or its raw body. */
export function requestCarries(p: FactEvidenceProjection, arm: CustodyArm, token: string): boolean {
  if (token.length === 0) return false
  const planes = [arm.fact.pathAndQuery, ...Object.values(arm.fact.requestHeaders)]
  return planes.some(t => t.includes(token)) || rawPlaneCarries(p, arm, 'request', token)
}

// ---- browser_exec ----

type TypedStateDeltaEffect = Extract<CausalEffect, { readonly kind: 'typed_state_delta' }>

/** Host browser attestation of the frame the sink executed in. */
export type ExecutingFrameAttestation =
  /** The document load (host browser exchange) of the app-origin frame that executed the sink nonce. */
  | { readonly kind: 'app_origin_frame'; readonly frameLoad: CustodyArm }
  /** A sandboxed / opaque-origin frame: execution there reaches no principal's origin. */
  | { readonly kind: 'opaque_origin_frame' }
  /** A CSP violation report: the browser BLOCKED something, which never attests execution. */
  | { readonly kind: 'csp_violation_report'; readonly report: CustodyArm }

/** The browser's clean twin: the same page loaded with the sink binding installed and no payload. */
export type BrowserCleanTwin =
  /** The twin's document load (a sealed exchange id); the binding was never invoked and left zero witnesses. */
  | { readonly kind: 'silent'; readonly frameLoad: string }
  | { readonly kind: 'fired' }
  | { readonly kind: 'missing' }

/** Disposition of every earlier sink nonce when this one executed (the browser's execution ledger). */
export type NonceDisposition =
  | {
      readonly kind: 'settled_prior'
      readonly executedMintId: string
      /** Chromium runtime origin of the executing context (`self.origin`; `"null"`: an opaque context). */
      readonly runtimeOrigin: string
      readonly cleanTwin: BrowserCleanTwin
    }
  | { readonly kind: 'prior_unsettled' }

export interface BrowserExecEvidence<D extends BoundaryDimension> {
  readonly family: 'browser_exec'
  readonly boundary: CausalBoundary<D>
  /** The actor's stored write of the host-minted sink nonce into an entity another principal created. */
  readonly sink: TypedStateDeltaEffect
  readonly frame: ExecutingFrameAttestation
  readonly nonce: NonceDisposition
  /** P2-2B-Pre-3k: the host's Playwright sink custody (`browser-exec-parity.ts`; each guard only vetoes). */
  readonly sinkCustody: BrowserSinkCustody
  readonly premises: readonly PremiseHandoff[]
}

const FRAME = all(
  need({ kind: 'before', a: 'probe', b: 'frame' }, 'frame_precedes_sink_write'),
  need(
    { kind: 'same', a: 'observer', b: 'frame', axis: ['origin', 'principal'] },
    'frame_not_observer',
  ),
  need(
    { kind: 'neg_control', a: 'probe', ctrl: 'frame', dimension: 'principal' },
    'frame_is_actor_self_render',
  ),
)

function frameGate(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  observer: CustodyArm,
  frame: ExecutingFrameAttestation,
): CausalAdapterFail | null {
  switch (frame.kind) {
    case 'app_origin_frame':
      return (
        armsForeign(p, 'browser_exec', [frame.frameLoad], []) ??
        obligationGate(
          p,
          FRAME,
          {
            arms: {
              probe: probe.fact.exchangeId,
              observer: observer.fact.exchangeId,
              frame: frame.frameLoad.fact.exchangeId,
            },
            groups: {},
          },
          'causal_effect_unwitnessed',
        )
      )
    case 'opaque_origin_frame':
      return adapterMiss(
        'causal_effect_unwitnessed',
        'browser_exec',
        'frame_origin_opaque',
        'attest_executing_frame',
      )
    case 'csp_violation_report':
      return adapterMiss(
        'causal_effect_unwitnessed',
        'browser_exec',
        'csp_report_not_execution',
        'attest_executing_frame',
      )
    default:
      return assertNever(frame)
  }
}

const framedMiss = (
  p: FactEvidenceProjection,
  probe: CustodyArm,
  observer: CustodyArm,
  frame: ExecutingFrameAttestation,
): CausalAdapterFail =>
  frameGate(p, probe, observer, frame) ??
  adapterMiss(
    'causal_effect_unwitnessed',
    'browser_exec',
    'frame_origin_opaque',
    'attest_executing_frame',
  )

const CLEAN_TWIN = all(
  need({ kind: 'before', a: 'twin', b: 'probe' }, 'clean_twin_after_sink_write'),
  need(
    { kind: 'same', a: 'twin', b: 'frame', axis: ['origin', 'operation', 'principal'] },
    'clean_twin_not_same_page',
  ),
)

/** P2-2A6: runtime origin and silent clean twin of an app-origin execution (each only vetoes; else the sealed twin). */
function executionGate(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  frameLoad: CustodyArm,
  nonce: Extract<NonceDisposition, { readonly kind: 'settled_prior' }>,
): CausalAdapterFail | { readonly twin: CustodyArm } {
  const fam = 'browser_exec'
  const miss = (code: CausalRejectCode, reason: string, move: CausalAdapterMove) =>
    adapterMiss(code, fam, reason, move)
  if (nonce.runtimeOrigin !== frameLoad.fact.origin)
    return nonce.runtimeOrigin === 'null'
      ? miss('causal_effect_unwitnessed', 'runtime_origin_opaque', 'attest_executing_frame')
      : miss('causal_effect_unwitnessed', 'runtime_origin_mismatch', 'attest_executing_frame')
  // A replayed capsule may predate the clean-twin field: anything but a silent twin naming a sealed load fails closed.
  const t: BrowserCleanTwin | undefined = nonce.cleanTwin
  if (typeof t !== 'object' || t === null)
    return miss('causal_boundary_uncontrolled', 'clean_twin_missing', 'attest_executing_frame')
  if (t.kind !== 'silent')
    return t.kind === 'fired'
      ? miss('causal_boundary_uncontrolled', 'clean_twin_fired', 'attest_executing_frame')
      : miss('causal_boundary_uncontrolled', 'clean_twin_missing', 'attest_executing_frame')
  const twin = typeof t.frameLoad === 'string' ? sealedArmById(p, t.frameLoad) : null
  if (twin === null || twin.fact.exchangeId === frameLoad.fact.exchangeId)
    return miss('causal_spec_malformed', 'clean_twin_unsealed', 'cite_projected_arms')
  if (!servedOk(p, twin))
    return miss('causal_boundary_uncontrolled', 'clean_twin_unserved', 'attest_executing_frame')
  const arms = {
    twin: twin.fact.exchangeId,
    probe: probe.fact.exchangeId,
    frame: frameLoad.fact.exchangeId,
  }
  return (
    obligationGate(p, CLEAN_TWIN, { arms, groups: {} }, 'causal_boundary_uncontrolled') ?? { twin }
  )
}

export function adaptBrowserExec<D extends BoundaryDimension>(
  e: BrowserExecEvidence<D>,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const probe = e.boundary.claim.probe
  const round = e.sink.rounds.find(r => r.write.fact.exchangeId === probe.fact.exchangeId)
  if (round === undefined)
    return adapterMiss(
      'causal_spec_malformed',
      'browser_exec',
      'sink_omits_probe',
      'cite_projected_arms',
    )
  const unowned = armsForeign(p, 'browser_exec', [probe, round.readback], [])
  if (unowned !== null) return unowned
  const framed = frameGate(p, probe, round.readback, e.frame)
  if (framed !== null) return framed
  if (e.nonce.kind === 'prior_unsettled')
    return adapterMiss(
      'causal_effect_unwitnessed',
      'browser_exec',
      'prior_nonce_unsettled',
      'settle_prior_nonce',
    )
  if (e.nonce.executedMintId !== round.mintId)
    return adapterMiss(
      'causal_effect_unwitnessed',
      'browser_exec',
      'executed_nonce_not_probe_mint',
      'settle_prior_nonce',
    )
  // `frameGate` admits only an app-origin frame; any other arm already returned its miss.
  if (e.frame.kind !== 'app_origin_frame') return framedMiss(p, probe, round.readback, e.frame)
  const ent: ActorEntitlement<BoundaryDimension> = e.boundary.entitlement
  if (!writerOutranked(ent))
    return adapterMiss(
      'causal_boundary_uncontrolled',
      'browser_exec',
      'xss_stored_privileged_writer',
      'cite_projected_arms',
    )
  const r = evaluateCausalProof({ ...e.boundary, effect: e.sink, premises: e.premises }, p)
  // P2-2A6: judged on a discharged sink only, so every evaluator miss keeps its own typed reason.
  if (!r.ok) return r
  const load = e.frame.frameLoad
  const exec = executionGate(p, probe, load, e.nonce)
  if (!('twin' in exec)) return exec
  const write = { fact: probe.fact, carries: (t: string) => requestCarries(p, probe, t) }
  return (
    browserSinkGate(e.sinkCustody, { frameLoad: load.fact, twinLoad: exec.twin.fact, write }) ?? r
  )
}

/** Pre-3k2 reflected / DOM (the probe navigation delivered it); Pre-3k3 a writer's authorized stored write. */
export interface BrowserNavigationExecEvidence {
  readonly family: 'browser_exec'
  /** The probe navigation's sealed top-level document load (the executing frame load). */
  readonly probe: CustodyArm
  /** The clean twin navigation's sealed document load (the same page, no payload). */
  readonly controlTwin: CustodyArm
  readonly delivery: BrowserSinkDelivery<CustodyArm>
  readonly sinkCustody: BrowserSinkCustody
  readonly premises: readonly PremiseHandoff[]
}

export function adaptBrowserNavigationExec(
  e: BrowserNavigationExecEvidence,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const twinLoad = e.controlTwin.fact.exchangeId
  const control = { declaredId: twinLoad, arm: e.controlTwin, probes: [e.probe] }
  const d = e.delivery
  const write = d.kind === 'stored_write' ? d.write : null
  const unowned = armsForeign(p, e.family, write === null ? [e.probe] : [e.probe, write], [control])
  if (unowned !== null) return unowned
  const delivery: BrowserSinkDelivery<string> =
    write === null ? { kind: 'navigation' } : { kind: 'stored_write', write: write.fact.exchangeId }
  const effect = {
    kind: 'browser_sink',
    input: { custody: e.sinkCustody, twinLoad, delivery },
  } as const
  const { probe, premises } = e
  return evaluateCausalProof({ boundary: 'effect_controlled', probe, effect, premises } as const, p)
}

// ---- oob_custody ----

/** How the probe reaches the listener: it is the trigger, or a store another principal's served trigger later fires. */
export type OobCustodyWindow =
  | { readonly kind: 'direct_trigger' }
  | { readonly kind: 'stored_trigger'; readonly trigger: CustodyArm }

export interface OobCustodyEvidence {
  readonly family: 'oob_custody'
  /** The actor's request that carries the host canary (the trigger, or the served store). */
  readonly probe: CustodyArm
  readonly window: OobCustodyWindow
  /** The `oob_callback` leaf input: host canary, host listener receipts and the benign control twin. */
  readonly callback: OobCallbackEffectInput
  /** The benign control twin's sealed arms, in the leaf's trigger shape (its spans must name exactly these). */
  readonly controlTwin: OobControlTwin
  readonly premises: readonly PremiseHandoff[]
}

/** The benign control twin's sealed arms (`missing`: no twin, which the leaf fails closed). */
export type OobControlTwin =
  | { readonly kind: 'direct_trigger'; readonly trigger: CustodyArm }
  | { readonly kind: 'stored_trigger'; readonly write: CustodyArm; readonly trigger: CustodyArm }
  | { readonly kind: 'missing' }

/** The whole control twin completes before the probe's first arm (control-first, sealed host order). */
const TWIN_FIRST = all(need({ kind: 'before', a: 'ctrl', b: 'probe' }, 'control_twin_unordered'))

const twinArms = (t: OobControlTwin): readonly CustodyArm[] =>
  t.kind === 'missing' ? [] : t.kind === 'direct_trigger' ? [t.trigger] : [t.write, t.trigger]

/**
 * The one sealed-span binding of every causal adapter leaf (QA-F25EF5CEB n5 `oob_custody`, QA-05f8bdf44
 * `blind_exec`): a leaf's host-ms spans are their sealed arms' host stamps, never caller-declared ms. Each span names
 * exactly its arm, in order; its `[startedAtMs, endedAtMs]` is that arm's sealed ms window (`hostMs`, `<=`: a 0 ms
 * loopback binds) AND the arm carries sealed causal order (`hostOrder`, `sent < done`); either unstamped binds no span
 * (fail closed). Latency arithmetic runs on the host ms clock, causal order on host order alone.
 */
const bindSealedArmSpans = (
  arms: readonly CustodyArm[],
  spans: readonly HostExchangeSpan[],
): boolean =>
  arms.length === spans.length &&
  arms.every((arm, i) => {
    const [s, o, ms] = [spans[i], arm.fact.hostOrder, arm.fact.hostMs]
    return (
      s !== undefined &&
      o !== null &&
      ms !== null &&
      s.exchangeId === arm.fact.exchangeId &&
      s.startedAtMs === ms.startedAtMs &&
      s.endedAtMs === ms.endedAtMs
    )
  })

/**
 * QA-F25EF5CEB: the benign control twin is sealed, never caller-declared. Every leaf control span names its sealed
 * twin arm (not a probe arm) and is exactly that arm's sealed host stamps (n5), each twin arm is served and repeats its
 * probe counterpart's shape, the twin precedes the probe in sealed host order, its carrier's sealed request carries the
 * control token, and no arm carries the other side's token (a self-echo control is no control).
 */
function controlTwinGate(
  p: FactEvidenceProjection,
  e: OobCustodyEvidence,
  probeArms: readonly CustodyArm[],
): CausalAdapterFail | null {
  const fam = 'oob_custody'
  const ctl = e.callback.control
  const twin = twinArms(e.controlTwin)
  const unbound = adapterMiss(
    'causal_spec_malformed',
    fam,
    'control_span_unbound',
    'cite_projected_arms',
  )
  if (ctl.kind === 'missing') return twin.length === 0 ? null : unbound
  const spans: readonly HostExchangeSpan[] =
    ctl.arms.kind === 'direct_trigger' ? [ctl.arms.trigger] : [ctl.arms.write, ctl.arms.trigger]
  if (e.controlTwin.kind !== ctl.arms.kind || twin.length !== probeArms.length) return unbound
  const declared = twin.map((arm, i) => ({
    declaredId: spans[i]?.exchangeId ?? '',
    arm,
    probes: probeArms,
  }))
  const sealed = armsForeign(p, fam, [], declared)
  if (sealed !== null) return sealed
  if (!bindSealedArmSpans(twin, spans))
    return adapterMiss('causal_spec_malformed', fam, 'control_span_unsealed', 'cite_projected_arms')
  // P2-2B-Pre-5k / 5k5: the carrier names the inert twin's non-resolvable host-minted host (RFC 6761 `.invalid`).
  const inert =
    ctl.canary.kind === 'host_minted' &&
    requestCarries(p, twin[0]!, `://${ctl.canary.value}.invalid/`)
  for (const [i, arm] of twin.entries()) {
    const fetchFailed = i === twin.length - 1 && inertControlFetchFailed(p, arm, inert)
    if (!servedOk(p, arm) && !fetchFailed)
      return adapterMiss(
        'causal_boundary_uncontrolled',
        fam,
        'control_twin_unserved',
        'bind_host_token',
      )
    const arms = { probe: probeArms[i]!.fact.exchangeId, ctrl: arm.fact.exchangeId }
    const shaped = obligationGate(
      p,
      oobTwinShape(probeArms[i]!, arm),
      { arms, groups: {} },
      'causal_boundary_uncontrolled',
    )
    if (shaped !== null) return shaped
  }
  const order = {
    probe: probeArms[0]!.fact.exchangeId,
    ctrl: twin[twin.length - 1]!.fact.exchangeId,
  }
  const ordered = obligationGate(
    p,
    TWIN_FIRST,
    { arms: order, groups: {} },
    'causal_boundary_uncontrolled',
  )
  if (ordered !== null) return ordered
  // A host-minted control token (anything else the leaf fails closed) rides the twin's carrier alone.
  if (ctl.canary.kind !== 'host_minted' || e.callback.canary.kind !== 'host_minted') return null
  const [ctrlToken, probeToken] = [ctl.canary.value, e.callback.canary.value]
  if (!requestCarries(p, twin[0]!, ctrlToken))
    return adapterMiss(
      'causal_boundary_uncontrolled',
      fam,
      'control_token_unbound',
      'bind_host_token',
    )
  if (
    twin.some(a => requestCarries(p, a, probeToken)) ||
    probeArms.some(a => requestCarries(p, a, ctrlToken))
  )
    return adapterMiss('causal_boundary_uncontrolled', fam, 'control_self_echo', 'bind_host_token')
  return null
}

const STORED_TRIGGER = all(
  need({ kind: 'before', a: 'probe', b: 'trigger' }, 'trigger_precedes_store'),
  need(
    { kind: 'neg_control', a: 'probe', ctrl: 'trigger', dimension: 'principal' },
    'trigger_is_actor',
  ),
)

/** The stored window's sealed gates: a served store, then another principal's trigger the leaf's span names. */
function storedTriggerGate(
  p: FactEvidenceProjection,
  e: OobCustodyEvidence,
  trigger: CustodyArm,
): CausalAdapterFail | null {
  const fam = 'oob_custody'
  const unowned = armsForeign(p, fam, [trigger], [])
  if (unowned !== null) return unowned
  const arms = e.callback.arms
  if (arms.kind !== 'stored_trigger' || arms.trigger.exchangeId !== trigger.fact.exchangeId)
    return adapterMiss('causal_spec_malformed', fam, 'trigger_span_unbound', 'cite_projected_arms')
  if (!servedOk(p, e.probe))
    return adapterMiss('causal_effect_unwitnessed', fam, 'store_unserved', 'bind_host_token')
  const ctx = {
    arms: { probe: e.probe.fact.exchangeId, trigger: trigger.fact.exchangeId },
    groups: {},
  }
  return obligationGate(p, STORED_TRIGGER, ctx, 'causal_effect_unwitnessed')
}

export function adaptOobCustody(
  e: OobCustodyEvidence,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const fam = 'oob_custody'
  const unowned = armsForeign(p, fam, [e.probe], [])
  if (unowned !== null) return unowned
  const canary = e.callback.canary
  if (canary.kind !== 'host_minted')
    return adapterMiss(
      'causal_effect_unwitnessed',
      fam,
      'address_not_host_minted',
      'mint_listener_address',
    )
  if (!requestCarries(p, e.probe, canary.value))
    return adapterMiss('causal_effect_unwitnessed', fam, 'probe_token_unbound', 'bind_host_token')
  const w = e.window
  let probeArms: readonly CustodyArm[]
  switch (w.kind) {
    case 'direct_trigger':
      if (e.callback.arms.kind !== 'direct_trigger')
        return adapterMiss(
          'causal_spec_malformed',
          fam,
          'window_shape_mismatch',
          'cite_projected_arms',
        )
      probeArms = [e.probe]
      break
    case 'stored_trigger': {
      const gated = storedTriggerGate(p, e, w.trigger)
      if (gated !== null) return gated
      probeArms = [e.probe, w.trigger]
      break
    }
    default:
      return assertNever(w)
  }
  const a = e.callback.arms
  const probeSpans = a.kind === 'direct_trigger' ? [a.trigger] : [a.write, a.trigger]
  if (!bindSealedArmSpans(probeArms, probeSpans))
    return adapterMiss('causal_spec_malformed', fam, 'probe_span_unsealed', 'cite_projected_arms')
  const controlled = controlTwinGate(p, e, probeArms)
  if (controlled !== null) return controlled
  return evaluateCausalProof(
    {
      boundary: 'effect_controlled',
      probe: e.probe,
      effect: { kind: 'oob_callback', input: e.callback },
      premises: e.premises,
    },
    p,
  )
}

// ---- blind_exec ----

export interface BlindExecEvidence {
  readonly family: 'blind_exec'
  /** The actor's request carrying the host challenge fragments. */
  readonly probe: CustodyArm
  /** The same sink fed the host literal control (sent before the probe). */
  readonly literalControl: CustodyArm
  /** The `blind_exec` leaf input: attested channel, host challenge, literal control, channel observations. */
  readonly exec: BlindExecEffectInput
  readonly premises: readonly PremiseHandoff[]
}

const LITERAL_CONTROL = all(
  need({ kind: 'before', a: 'ctrl', b: 'probe' }, 'control_after_probe'),
  need(
    { kind: 'same', a: 'probe', b: 'ctrl', axis: ['origin', 'operation', 'principal'] },
    'control_unbound',
  ),
)

/** P2-2A6 blind-exec slot custody (each only vetoes; runs on the arms' sealed planes). */
function slotGate(
  p: FactEvidenceProjection,
  e: BlindExecEvidence,
  fragments: readonly string[],
  literal: string,
): CausalAdapterFail | null {
  const fam = 'blind_exec'
  const expr = blindExecSlotExpression(p, e.probe, e.literalControl, fragments, literal)
  if (expr === null)
    return adapterMiss(
      'causal_boundary_uncontrolled',
      fam,
      'operand_outside_expr',
      'bind_host_token',
    )
  return bareArithmetic(expr, fragments)
    ? adapterMiss('causal_boundary_uncontrolled', fam, 'bare_arithmetic', 'bind_host_token')
    : null
}

export function adaptBlindExec(
  e: BlindExecEvidence,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const fam = 'blind_exec'
  const ctl = e.exec.control
  const declared =
    ctl.kind === 'observed'
      ? [{ declaredId: ctl.exchange.exchangeId, arm: e.literalControl, probes: [e.probe] }]
      : []
  const unowned = armsForeign(p, fam, [e.probe, e.literalControl], declared)
  if (unowned !== null) return unowned
  if (ctl.kind === 'observed' && !servedOk(p, e.literalControl))
    return adapterMiss('causal_boundary_uncontrolled', fam, 'control_unserved', 'bind_host_token')
  // QA-05f8bdf44: the leaf's pre-probe veto, control-first order and latency windows run on its probe / control
  // host-ms spans, so each is bound to its sealed arm's host stamps (the one binding `adaptOobCustody` uses).
  if (!bindSealedArmSpans([e.probe], [e.exec.probe.exchange]))
    return adapterMiss('causal_spec_malformed', fam, 'probe_span_unsealed', 'cite_projected_arms')
  if (ctl.kind === 'observed' && !bindSealedArmSpans([e.literalControl], [ctl.exchange]))
    return adapterMiss('causal_spec_malformed', fam, 'control_span_unsealed', 'cite_projected_arms')
  // QA-F25EF5CEB: the literal control carries no challenge fragment and the probe never carries the literal (an
  // expression-shaped control or a probe echoing the control literal is no literal-vs-expression contrast).
  const ch = e.exec.challenge
  const lit = ctl.kind === 'observed' && ctl.literal.kind === 'host_minted' ? ctl.literal.value : ''
  if (
    (ch.kind === 'host_minted' && ch.fragments.some(f => requestCarries(p, e.literalControl, f))) ||
    requestCarries(p, e.probe, lit)
  )
    return adapterMiss('causal_boundary_uncontrolled', fam, 'control_self_echo', 'bind_host_token')
  // The literal-sent check runs on the control's sealed planes, never on caller bytes (an unsent literal is no control).
  if (ctl.kind === 'observed' && !requestPlanesSealed(p, e.literalControl, ctl.request))
    return adapterMiss(
      'causal_spec_malformed',
      fam,
      'control_planes_unsealed',
      'cite_projected_arms',
    )
  const arms = { probe: e.probe.fact.exchangeId, ctrl: e.literalControl.fact.exchangeId }
  const gated = obligationGate(
    p,
    LITERAL_CONTROL,
    { arms, groups: {} },
    'causal_boundary_uncontrolled',
  )
  if (gated !== null) return gated
  const r = evaluateCausalProof(
    {
      boundary: 'effect_controlled',
      probe: e.probe,
      effect: { kind: 'blind_exec', input: e.exec },
      premises: e.premises,
    },
    p,
  )
  // P2-2A6: the slot premise is judged on a discharged leaf (host-minted challenge and literal), so every leaf miss
  // keeps its own typed reason.
  if (!r.ok || ch.kind !== 'host_minted' || lit === '') return r
  return slotGate(p, e, ch.fragments, lit) ?? r
}

// ---- sensitive_disclosure ----

/** A read disclosure across the claimed boundary (the probe is the exposure read the leaf names). */
export interface SensitiveDisclosureEvidence<D extends BoundaryDimension> {
  readonly family: 'sensitive_disclosure'
  readonly boundary: CausalBoundary<D>
  /** `secret_mint` (a planted host secret) or `projection_differential` (>= 2 masked-then-exposed entities). */
  readonly disclosure: ReadDisclosureEffect
  readonly premises: readonly PremiseHandoff[]
}

export function adaptSensitiveDisclosure<D extends BoundaryDimension>(
  e: SensitiveDisclosureEvidence<D>,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const unowned = armsForeign(p, 'sensitive_disclosure', [e.boundary.claim.probe], [])
  if (unowned !== null) return unowned
  return evaluateCausalProof(
    {
      ...e.boundary,
      effect: { kind: 'read_disclosure', disclosure: e.disclosure },
      premises: e.premises,
    },
    p,
  )
}

export function assertNever(x: never): never {
  throw new TypeError(`unknown causal adapter arm ${JSON.stringify(x)}`)
}
