/**
 * P2-2B-Pre-3k2: the `browser_sink` self-controlled causal effect (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist) for reflected / DOM browser execution. The probe navigation's own sealed top-level document
 * load delivered the host-minted sink nonce (the claim's probe), and the leaf judges its own control: the silent clean
 * twin, an independent navigation of the same page without the payload. Judged only on one sealed fact projection:
 *  - twin: a sealed, served document load other than the probe's, on the probe load's origin, HTTP method and page
 *    route (`pageRoute`: the same page), whose sealed request never carries the nonce (`false` only: an unobservable
 *    plane never rules it out);
 *  - reflected: the probe load's sealed request target or raw body (a plane another origin can force a victim's
 *    navigation to send; never only a header) carries the nonce verbatim (the host `carriesNonce` flag alone never
 *    attests delivery); a DOM execution may ride a fragment the wire never sees, so it binds no request plane;
 *  - sole delivery: no other sealed exchange carries (or may carry) the nonce, save a read sealed after the probe load;
 *  - Playwright custody: the veto-only `browserSinkGate` (`../adapters/browser-exec-parity.ts`) with no stored write, so
 *    the `c56-h2` nonce tier / channel, binding installed + invoked, in-window witness from the frame's origin, the
 *    `gen10-w1` / `peel4` executing contexts (`about:srcdoc`, sandboxed, off-page and cross-origin frames reject) and the
 *    silent twin (installed, never invoked, no payload, bound to the sealed twin load) all hold; a stored execution
 *    cites a sealed write and never discharges here (`execution_write_mismatch`).
 * P2-2B-Pre-3k3: an authorized stored write (`delivery: stored_write`): a declared `low` / wire-attested credential-free
 * `anon` writer's own sealed, committed (`2xx` or Post-Redirect-Get) write planted the host-minted nonce (any tier:
 * `mintedByHost` only), and a DISTINCT viewer's later load (the probe) executed it. Never a boundary claim
 * (`writerOutranked`): the boundary is the second principal. Each seal only vetoes: twin before write before view, the
 * twin the viewer's own visit (same principal), the view's sealed request never carrying the nonce, and writer !=
 * viewer (a credentialed write contradicts the viewer's principal AND both hops are broker-attested personas that
 * contradict; a credential-free write's viewer is a broker-attested persona).
 * The leaf carries the sink nonce's base64url entropy (`6` bits per char; the gate admits only `>= 72`-bit nonces).
 */
import { all, evaluateObligationTree, need } from '../../primitives/obligation-core.ts'
import type { ObligationUnsat } from '../../primitives/obligation-types.ts'
import { pageOfHttpUrl } from '../../support/browser-page-route.ts'
import { bindEvidence } from '../../support/evidence-binding.ts'
import {
  exchangeIsPostRedirectGet,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { browserSinkGate, type BrowserSinkCustody } from '../adapters/browser-exec-parity.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'
import { requestCarries, served } from './read-disclosure-effect.ts'
import {
  definePureEffectModule,
  type EffectDischarge,
  type EffectRejectCode,
} from './effect-module-contract.ts'

/** How the nonce reached the executing page: the probe navigation itself, or (3k3) a writer's authorized stored write. */
export type BrowserSinkDelivery<A> =
  | { readonly kind: 'navigation' }
  | { readonly kind: 'stored_write'; readonly write: A }

/** A browser execution's custody and its clean twin's sealed document load (the probe is the claim's). */
export interface BrowserSinkEffectInput {
  /** The host Playwright sink custody of the probe navigation and its clean twin. */
  readonly custody: BrowserSinkCustody
  /** Sealed exchange id of the clean twin navigation's top-level document load. */
  readonly twinLoad: string
  /** `navigation`: reflected / DOM; `stored_write`: the sealed exchange id of the writer's authorized stored write. */
  readonly delivery: BrowserSinkDelivery<string>
}

interface BrowserSinkStageMove {
  readonly causal_spec_malformed: 'cite_projected_arms'
  readonly causal_boundary_uncontrolled: 'witness_dimension_control'
  readonly causal_effect_unwitnessed: 'redraw_host_entropy'
}
/** A fail-closed miss no obligation leaf reports (shape of the evaluator's `CausalPrimitiveMiss`). */
interface BrowserSinkMiss {
  readonly ok: false
  readonly kind: 'primitive'
  readonly primitive: 'browser_sink'
  readonly reason: string
  readonly nextMove: BrowserSinkStageMove[EffectRejectCode]
}
type Discharge = EffectDischarge<ObligationUnsat<string> | BrowserSinkMiss>

const STAGE_MOVE: BrowserSinkStageMove = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
})
const miss = (rejectCode: EffectRejectCode, reason: string): Discharge =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'browser_sink',
      reason,
      nextMove: STAGE_MOVE[rejectCode],
    }),
  })

/** The sealed load's page (`pageOfHttpUrl`: origin + route); an origin-form target only, else `null`. */
const pageOf = (arm: CustodyArm) =>
  arm.fact.pathAndQuery.startsWith('/') && !arm.fact.pathAndQuery.startsWith('//')
    ? pageOfHttpUrl(`${arm.fact.origin}${arm.fact.pathAndQuery}`)
    : null

/**
 * The clean twin renders the probe's page: one origin (bound, `bindEvidence`), one HTTP method and one `pageRoute`
 * (the `:id` fold extended to an id segment with a literal extension: `/f/<uuidA>.svg` and `/f/<uuidB>.svg` are one
 * page; `.svg` vs `.png`, or another directory, are not). An unparseable or non-origin-form target fails closed.
 */
function samePageRoute(probe: CustodyArm, twin: CustodyArm): boolean {
  const a = pageOf(probe)
  const b = pageOf(twin)
  if (a === null || b === null) return false
  const origin = {
    dimension: 'origin',
    claim: probe.fact.origin,
    citation: twin.fact.origin,
  } as const
  return (
    bindEvidence([origin]).bound &&
    probe.fact.method === twin.fact.method &&
    a.origin === b.origin &&
    a.pathTemplate === b.pathTemplate
  )
}

/**
 * The stored write committed on the wire: served `2xx`, or the kernel's own Post-Redirect-Get (a same-origin `302` /
 * `303` of a decoded non-read, never a login sink). A PRG alone may be a validation flash re-rendered to its writer:
 * `storedViewGate`'s writer != viewer seals rule that out, exactly as for a `2xx` write.
 */
function writeCommitted(p: FactEvidenceProjection, write: CustodyArm): boolean {
  if (served(p, write)) return true
  const op = p.view.decodedOperation(write.ref)
  return op.ok && !op.value.isReadOperation && exchangeIsPostRedirectGet(write.fact)
}

/** The sealed arm a declared exchange id names (`null`: no admitted ledger exchange carries it). */
function sealedArm(p: FactEvidenceProjection, id: unknown): CustodyArm | null {
  const f = typeof id === 'string' ? p.facts.find(x => x.exchangeId === id) : undefined
  return f === undefined ? null : p.arm(f)
}

/** The token rides the sealed load's request target or its whole raw body (an unreadable body carries nothing). */
function forceableCarries(p: FactEvidenceProjection, arm: CustodyArm, token: string): boolean {
  if (arm.fact.pathAndQuery.includes(token)) return true
  const body = p.view.rawBodyText(arm.ref, 'request')
  return !('kind' in body) && p.view.read(body).includes(token)
}

const asciiAlnum = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)

/** HTML character-reference syntax (`&#…`, `&name;`) the browser decodes when it parses stored markup. */
function spellsCharRef(t: string): boolean {
  for (let i = t.indexOf('&'); i !== -1; i = t.indexOf('&', i + 1)) {
    if (t[i + 1] === '#') return true
    let j = i + 1
    while (j < t.length && asciiAlnum(t.charCodeAt(j))) j++
    if (j > i + 1 && t[j] === ';') return true
  }
  return false
}

/** A request plane (raw or percent-decoded) spells an escape the kernel never decodes: it may carry any needle. */
function requestEscapeOpaque(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const planes = [arm.fact.pathAndQuery, ...Object.values(arm.fact.requestHeaders)]
  const body = p.view.rawBodyText(arm.ref, 'request')
  if (!('kind' in body)) planes.push(p.view.read(body))
  return planes.some(raw =>
    [raw, raw.includes('%') ? decodeComponentOrNull(raw) : raw].some(
      t => t === null || t.includes('\\u') || spellsCharRef(t),
    ),
  )
}

/**
 * Direct navigation: the probe load must be the sink nonce's sole sealed delivery. Any other projected exchange (an
 * unprojectable one included) that carries, may carry or cannot be read for the nonce is an alternate planting path (a
 * stored write the `reflected` / `dom` label would launder past the privileged-writer veto), unless the host seals it
 * strictly after the probe load as a decoded read (the probe page's own subresource echoing its URL never plants).
 * A request spelling an undecoded escape (an HTML character reference the browser decodes on render, a JSON `\u`) may
 * carry it: only a `false` over escape-free planes rules a write out.
 */
function nonceDeliveredOffProbe(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  nonce: string,
): boolean {
  return p.facts.some(fact => {
    if (fact.exchangeId === probe.fact.exchangeId) return false
    const arm = p.arm(fact)
    if (arm === null) return true
    if (requestCarries(p, arm, nonce) === false && !requestEscapeOpaque(p, arm)) return false
    const op = p.view.decodedOperation(arm.ref)
    const laterRead = op.ok && op.value.isReadOperation
    return !(laterRead && p.view.order(probe.ref, arm.ref) === 'before')
  })
}

/** 3k3: the clean twin is the viewer's own visit before the write, and the write precedes the executing view. */
const STORED_VIEW = all(
  need({ kind: 'before', a: 'twin', b: 'write' }, 'clean_twin_after_sink_write'),
  need({ kind: 'before', a: 'write', b: 'probe' }, 'frame_precedes_sink_write'),
  need({ kind: 'same', a: 'twin', b: 'probe', axis: ['principal'] }, 'clean_twin_not_viewer'),
)
/** 3k3: a credentialed writer's principal contradicts the viewer's (a same-principal render is self-XSS). */
const WRITER_NOT_VIEWER = all(
  need(
    { kind: 'neg_control', a: 'write', ctrl: 'probe', dimension: 'principal' },
    'frame_is_writer_self_render',
  ),
)
const tree = (
  p: FactEvidenceProjection,
  node: typeof STORED_VIEW | typeof WRITER_NOT_VIEWER,
  arms: Readonly<Record<string, string>>,
): Discharge | null => {
  const r = evaluateObligationTree(node, p.view, { arms, groups: {} })
  return r.ok
    ? null
    : Object.freeze({ ok: false, rejectCode: 'causal_boundary_uncontrolled', unsat: r })
}
/** A broker-attested credentialed persona (never an unbound, jar-only or liveness-ablated hop). */
const attestedPersona = (f: CustodyArm['fact']): boolean => {
  const c = f.wireAuthCustody
  return (
    c !== null &&
    c.hostPersonaBinding.kind === 'persona' &&
    c.wireCredentialAtoms.length > 0 &&
    c.livenessAblatedAtomHmac === null
  )
}

/** 3k3 stored-view seals on a gate-admitted stored custody (each only vetoes; `null`: every seal holds). */
function storedViewGate(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  twin: CustodyArm,
  write: CustodyArm,
  c: BrowserSinkCustody,
): Discharge | null {
  if (c.mint.mintedByHost !== true)
    return miss('causal_effect_unwitnessed', 'stored_nonce_not_host_minted')
  if (!writeCommitted(p, write)) return miss('causal_effect_unwitnessed', 'stored_write_unserved')
  if (requestCarries(p, probe, c.mint.nonce) !== false)
    return miss('causal_effect_unwitnessed', 'stored_render_carries_payload')
  const ids = { probe: probe.fact.exchangeId, twin: twin.fact.exchangeId }
  const arms = { ...ids, write: write.fact.exchangeId }
  const order = tree(p, STORED_VIEW, arms)
  if (order !== null) return order
  // A broker-attested credential-free write (the gate admits an `anon` writer only so) is no principal: the viewer must be.
  const w = write.fact.wireAuthCustody
  if (w !== null && w.wireCredentialAtoms.length === 0 && w.hostPersonaBinding.kind === 'unbound')
    return attestedPersona(probe.fact)
      ? null
      : miss('causal_boundary_uncontrolled', 'viewer_not_attested_persona')
  const distinct = tree(p, WRITER_NOT_VIEWER, { write: arms.write, probe: arms.probe })
  if (distinct !== null) return distinct
  // Two sessions of one account contradict on atoms yet are one principal: only a wire-attested persona CONTRADICTION
  // (both hops broker-attested personas, different handles) proves writer != viewer. A bound persona is a self-render;
  // an unbound / unattested persona on either hop is indistinguishable from one and fails closed.
  if (!attestedPersona(write.fact) || !attestedPersona(probe.fact))
    return miss('causal_boundary_uncontrolled', 'writer_viewer_persona_unattested')
  const persona = p.view.bind(write.ref, probe.ref, ['persona'], { baseline: null })
  if (!('kind' in persona))
    return miss('causal_boundary_uncontrolled', 'frame_is_writer_self_render')
  return persona.fact.kind === 'contradicted' && persona.dimension === 'persona'
    ? null
    : miss('causal_boundary_uncontrolled', 'writer_viewer_persona_unattested')
}

function evaluateBrowserSinkEffect(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  input: BrowserSinkEffectInput,
): Discharge {
  const twin = sealedArm(p, input.twinLoad)
  if (twin === null || twin.fact.exchangeId === probe.fact.exchangeId)
    return miss('causal_spec_malformed', 'clean_twin_unsealed')
  if (!served(p, twin)) return miss('causal_boundary_uncontrolled', 'clean_twin_unserved')
  if (!samePageRoute(probe, twin))
    return miss('causal_boundary_uncontrolled', 'clean_twin_not_same_page')
  // A replayed input that predates the delivery tag, or names an unknown one, fails closed.
  const d: BrowserSinkDelivery<string> | undefined = input.delivery
  const write = d?.kind === 'stored_write' ? sealedArm(p, d.write) : null
  const reused = (w: CustodyArm) => [probe, twin].some(a => a.fact.exchangeId === w.fact.exchangeId)
  if (d?.kind !== 'navigation' && (write === null || reused(write)))
    return miss('causal_spec_malformed', 'stored_write_unsealed')
  const c = input.custody
  const sealedWrite =
    write === null
      ? null
      : { fact: write.fact, carries: (t: string) => requestCarries(p, write, t) === true }
  const sinkArms = { frameLoad: probe.fact, twinLoad: twin.fact, write: sealedWrite }
  const vetoed = browserSinkGate(c, sinkArms)
  if (vetoed !== null) return miss(vetoed.rejectCode, vetoed.unsat.reason)
  // `browserSinkGate` admitted the custody: its nonce is a well-formed host sink nonce.
  const nonce = c.mint.nonce
  if (requestCarries(p, twin, nonce) !== false)
    return miss('causal_boundary_uncontrolled', 'clean_twin_load_carries_payload')
  if (write !== null) {
    const stored = storedViewGate(p, probe, twin, write, c)
    if (stored !== null) return stored
  } else if (c.execution.kind === 'reflected' && !forceableCarries(p, probe, nonce))
    return miss('causal_effect_unwitnessed', 'reflected_load_lacks_payload')
  else if (nonceDeliveredOffProbe(p, probe, nonce))
    return miss('causal_effect_unwitnessed', 'sink_nonce_delivered_off_probe')
  return Object.freeze({ ok: true, entropyBits: nonce.length * 6 })
}

/** The discovered `browser_sink` module (`generated-effects-index.ts`): its silent clean twin is its own control. */
export const browserSinkEffectModule = definePureEffectModule({
  kind: 'browser_sink',
  boundary: 'effect_controlled',
  evaluate: (ctx, input: BrowserSinkEffectInput): Discharge =>
    evaluateBrowserSinkEffect(ctx.projection, ctx.probe, input),
})
