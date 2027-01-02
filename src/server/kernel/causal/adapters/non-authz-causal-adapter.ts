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
 * custody); a self-controlled one an `effect_controlled` spec whose effect leaf judges its own control twin.
 * `browser_exec` has its own adapter (`browser-navigation-exec-adapter.ts`). Families:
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
import { headerCI } from '../../../core/http/header-read.ts'
import { collectJsonLeavesBounded } from '../../support/bounded-json-walk.ts'
import { asJson, repeatsJsonKey } from '../../support/json-leaves.ts'
import {
  exchangeIsPostRedirectGet,
  foldSealedOutcome,
  outcomeAdmits,
  returnToRedirectResidue,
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
import { inertControlFetchFailed, oobTwinShape, servedReadShows } from './oob-boundary-tier.ts'
import {
  evaluateCausalProof,
  type ActorEntitlement,
  type CausalProofEvaluation,
  type CausalRejectCode,
  type CausalUnsat,
  requestPlanesSealed,
} from '../evaluator.ts'
import { percentDecodedOnce } from '../entity-slot-codec.ts'
import { probeBodyCodecOf } from '../form-request-body.ts'
import type { BoundaryDimension, Claim, NegControl, SingleDimension } from '../neg-control.ts'
import type { PremiseHandoff } from '../premise-chain.ts'

// ---- shared adapter result shape (reused by the auth-lifecycle and stream adapters) ----

/** The re-witness move of a family gate miss (an obligation-IR miss carries the IR's own injective move). */
export type CausalAdapterMove =
  | 'cite_projected_arms'
  | 'attest_executing_frame'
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

const isAlnumCode = (c: number): boolean =>
  (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)
const isSchemeCode = (c: number): boolean =>
  isAlnumCode(c) || c === 0x2b || c === 0x2d || c === 0x2e
const isDigitCode = (c: number): boolean => c >= 0x30 && c <= 0x39

/**
 * Whether the URL authority read up to `end` closes there, past an optional `:port`: at a `/`, `?` or `#`, or (`whole`:
 * the text is one whole value) at its end. A longer host (`.invalid.other.example`) or userinfo
 * (`.invalid:80@other.example`) names another host and never closes.
 */
function authorityCloses(text: string, end: number, whole: boolean): boolean {
  let at = end
  if (text[at] === ':') {
    at += 1
    while (isDigitCode(text.charCodeAt(at))) at += 1
  }
  return at === text.length ? whole : '/?#'.includes(text[at]!)
}

/** Some URL written out in `text` has the authority `host` (`://<token>.invalid`). */
function textNamesHost(text: string, host: string): boolean {
  for (let i = text.indexOf(host); i >= 0; i = text.indexOf(host, i + 1))
    if (authorityCloses(text, i + host.length, false)) return true
  return false
}

/** `value` is itself a URL on `host`. */
function valueIsOnHost(value: string, host: string): boolean {
  const at = value.indexOf(host)
  if (at <= 0) return false
  for (let i = 0; i < at; i++) if (!isSchemeCode(value.charCodeAt(i))) return false
  return authorityCloses(value, at + host.length, true)
}

/**
 * The string leaves of a JSON object or array text, JSON nested in a string included; any other text is its own value.
 * A repeated key has no one reading and a walk cut short has no whole one: neither yields a value.
 */
function jsonValuesOf(text: string): readonly string[] {
  const root = asJson(text)
  if (root === undefined) return [text]
  if (repeatsJsonKey(text)) return []
  const leaves = collectJsonLeavesBounded(root)
  if (leaves.kind === 'exhausted') return []
  return leaves.value.flatMap(l => (typeof l.value === 'string' ? jsonValuesOf(l.value) : []))
}

/** The values of a raw `name=value&...` text, each percent-decoded once as its server reads it. */
const formValuesOf = (text: string): readonly string[] =>
  text
    .split('&')
    .filter(pair => pair.includes('='))
    .flatMap(pair => jsonValuesOf(percentDecodedOnce(pair.slice(pair.indexOf('=') + 1))))

/**
 * U-01: the arm's sealed request names the RFC 6761 host `<token>.invalid`, which never resolves: a URL written out on
 * any raw plane, or a whole decoded value (path segment, query or form value, header, JSON string) that is such a URL.
 * Each value is decoded exactly as its plane is read, never twice, so an escape that is still part of the URL
 * (`.invalid%2F@other.example`) is not taken for its delimiter. Slashless URLs inside XML or multipart text stay unread.
 */
function namesInertHost(p: FactEvidenceProjection, arm: CustodyArm, token: string): boolean {
  if (token.length === 0) return false
  const host = `://${token}.invalid`
  const raw = p.view.rawBodyText(arm.ref, 'request')
  const body = 'kind' in raw ? '' : p.view.read(raw)
  const target = arm.fact.pathAndQuery
  const headers = Object.values(arm.fact.requestHeaders)
  const isForm =
    probeBodyCodecOf(headerCI(arm.fact.requestHeaders, 'content-type'))?.kind === 'form_urlencoded'
  if ([target, body, ...headers].some(t => textNamesHost(t, host))) return true
  const q = target.indexOf('?')
  const [path, query] = q < 0 ? [target, ''] : [target.slice(0, q), target.slice(q + 1)]
  const values = [
    ...path.split('/').map(percentDecodedOnce),
    ...formValuesOf(query),
    ...headers.map(h => (h.includes(host) ? h : percentDecodedOnce(h))),
    ...(isForm ? formValuesOf(body) : jsonValuesOf(body)),
  ]
  return values.some(v => valueIsOnHost(v, host))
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

/** A write answered by a same-origin `302` / `303`: never a login sink, nor a gate that names the way back. */
const redirectsAfterWrite = (arm: CustodyArm): boolean =>
  !arm.fact.isReadOperation &&
  exchangeIsPostRedirectGet(arm.fact) &&
  returnToRedirectResidue(arm.fact) === null

/**
 * The inert twin's answer is the redirect a form app gives every submission. A redirect proves no acceptance (a refused
 * write bounces the same way), so it counts for no more than the `400` / `422` an inert twin may already draw, and only
 * when the probe was answered by such a redirect too, the last `afterRead` sent after the probe is a served same-origin
 * read that shows the broker's secret no earlier answer showed, and no listener receipt names the control token. Necessary, never sufficient:
 * `adaptOobCustody` also requires the derived tier to be that readback (`readbackTier`).
 */
function twinRestsOnReadback(
  p: FactEvidenceProjection,
  e: OobCustodyEvidence,
  twin: CustodyArm,
  probe: CustodyArm,
  controlToken: string,
): boolean {
  const { boundary, listener } = e.callback
  if (!redirectsAfterWrite(twin) || !redirectsAfterWrite(probe)) return false
  if (foldSealedOutcome(p.view, twin.ref).kind !== 'other') return false
  if (listener.hits.some(h => h.token.toLowerCase() === controlToken.toLowerCase())) return false
  if (boundary.kind !== 'broker_custody' || boundary.readback.kind === 'none') return false
  const lastId = boundary.readback.afterRead.at(-1)
  const read = lastId === undefined ? null : sealedArmById(p, lastId)
  if (read === null || read.fact.origin !== twin.fact.origin) return false
  return servedReadShows(p, probe, read, boundary.readback)
}

const twinUnserved = (): CausalAdapterFail =>
  adapterMiss(
    'causal_boundary_uncontrolled',
    'oob_custody',
    'control_twin_unserved',
    'bind_host_token',
  )

/** What settles a control twin: its own answers, or (a redirected one) nothing but a confirmed Tier A readback. */
type TwinBasis = 'answers' | 'readback'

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
): CausalAdapterFail | TwinBasis {
  const fam = 'oob_custody'
  const ctl = e.callback.control
  const twin = twinArms(e.controlTwin)
  const unbound = adapterMiss(
    'causal_spec_malformed',
    fam,
    'control_span_unbound',
    'cite_projected_arms',
  )
  if (ctl.kind === 'missing') return twin.length === 0 ? 'answers' : unbound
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
  const controlToken = ctl.canary.kind === 'host_minted' ? ctl.canary.value : null
  const inert = controlToken !== null && namesInertHost(p, twin[0]!, controlToken)
  let basis: TwinBasis = 'answers'
  for (const [i, arm] of twin.entries()) {
    const last = i === twin.length - 1
    if (!servedOk(p, arm) && !(last && inertControlFetchFailed(p, probeArms[i]!, arm, inert))) {
      if (!last || !inert || !twinRestsOnReadback(p, e, arm, probeArms[i]!, controlToken))
        return twinUnserved()
      basis = 'readback'
    }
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
  if (ctl.canary.kind !== 'host_minted' || e.callback.canary.kind !== 'host_minted') return basis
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
  return basis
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

/** The proof discharged on the Tier A readback itself (no other derived tier carries this name). */
const readbackConfirmed = (r: CausalProofEvaluation): boolean =>
  r.ok &&
  r.evidence.effect === 'oob_callback' &&
  r.evidence.oobBoundaryTier === 'response_secret_readback'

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
  if (typeof controlled !== 'string') return controlled
  const r = evaluateCausalProof(
    {
      boundary: 'effect_controlled',
      probe: e.probe,
      effect: { kind: 'oob_callback', input: e.callback },
      premises: e.premises,
    },
    p,
  )
  // The one derived tier decides: a redirected twin never borrows a blind tier its readback did not confirm.
  return controlled === 'readback' && !readbackConfirmed(r) ? twinUnserved() : r
}

// ---- blind_exec ----

export interface BlindExecEvidence {
  readonly family: 'blind_exec'
  /** The actor's request carrying the host challenge fragments. */
  readonly probe: CustodyArm
  /** The same sink fed the host literal control (sent before the probe). */
  readonly literalControl: CustodyArm
  /** The `blind_exec` leaf input: attested channel, host challenge, literal control, observations, actor boundary. */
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

/** P2-2A6 blind-exec slot custody (each only vetoes; runs on the arms' sealed planes): the slot's expression, or why not. */
function slotGate(
  p: FactEvidenceProjection,
  e: BlindExecEvidence,
  fragments: readonly string[],
  literal: string,
): CausalAdapterFail | { readonly ok: true; readonly expr: string } {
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
    : { ok: true, expr }
}

/** FP-13: the lower tier's replay follows the literal control on the probe's own origin and operation. */
const LOWER_REPLAY = all(
  need({ kind: 'before', a: 'ctrl', b: 'lower' }, 'lower_replay_unordered'),
  need(
    { kind: 'same', a: 'probe', b: 'lower', axis: ['origin', 'operation'] },
    'lower_replay_unbound',
  ),
)
const SAME_ACTOR = need({ kind: 'same', a: 'probe', b: 'lower', axis: ['principal'] }, 'same_actor')

/**
 * Whether a privileged actor's `lowerReplay` is the sealed exchange it names: its span and planes are that arm's, another
 * persona sent it, it carries the probe's slot expression `expr` with its own operands in place, and no other exchange
 * of the ledger carried those operands. The rest of the request may differ (each persona binds its own credentials and
 * anti-forgery token). The leaf already judged what the channel shows of it.
 */
function lowerReplaySealed(
  p: FactEvidenceProjection,
  e: BlindExecEvidence,
  fragments: readonly string[],
  expr: string,
): boolean {
  const b = e.exec.actorBoundary
  if (b.actor !== 'privileged') return true
  const lower = b.lowerReplay
  if (lower.kind !== 'observed' || lower.challenge.kind !== 'host_minted') return false
  const arm = sealedArmById(p, lower.probe.exchange.exchangeId)
  const own = lower.challenge.fragments
  if (arm === null || own.length !== fragments.length) return false
  const [probe, ctrl, low] = [e.probe, e.literalControl, arm].map(a => a.fact.exchangeId)
  const ctx = { arms: { probe: probe!, ctrl: ctrl!, lower: low! }, groups: {} }
  return (
    low !== probe &&
    low !== ctrl &&
    arm.fact.actorPersona !== null &&
    arm.fact.actorPersona !== e.probe.fact.actorPersona &&
    bindSealedArmSpans([arm], [lower.probe.exchange]) &&
    requestPlanesSealed(p, arm, lower.probe.request) &&
    obligationGate(p, LOWER_REPLAY, ctx, 'causal_boundary_uncontrolled') === null &&
    // The same credentials under another persona's name are still the privileged actor.
    obligationGate(p, SAME_ACTOR, ctx, 'causal_boundary_uncontrolled') !== null &&
    requestCarries(
      p,
      arm,
      fragments.reduce((t, f, k) => t.split(f).join(own[k]!), expr),
    ) &&
    p.facts.every(f => {
      if (f.exchangeId === low) return true
      const other = p.arm(f)
      return other !== null && !own.some(t => requestCarries(p, other, t))
    })
  )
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
  const slot = slotGate(p, e, ch.fragments, lit)
  if (!slot.ok) return slot
  return lowerReplaySealed(p, e, ch.fragments, slot.expr)
    ? r
    : adapterMiss(
        'causal_boundary_uncontrolled',
        fam,
        'privileged_actor_exec_only',
        'bind_host_token',
      )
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
