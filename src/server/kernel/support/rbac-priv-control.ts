/**
 * K3 privileged control of the intra-tenant RBAC oracle: the higher-role exchange that shows the probed operation
 * succeeds for a principal entitled to it. Pure, sync, fail-closed; every wire read goes through the caller's sealed view.
 *
 * The control's tenant / role labels are necessary, never sufficient. Its privilege must also hold on the wire:
 *   - it is served on the probe's exact target (same credit target, attested twin, or a peer-tenant org-delete analog
 *     that never addresses the probe's own object: a peer label attests no privilege over the actor tenant's object);
 *   - the pre-probe capability lattice never refutes it over the probe actor (a counter cell or reverse edge contradicts
 *     the label; an overflowed lattice cannot rule that out);
 *   - it committed: a host-ok `2xx`, or a same-origin `302` / `303` Post-Redirect-Get ONLY when a fresh control canary
 *     (a host-marker token only the control's own request carried, served nowhere before it) is read back by the
 *     before-read strictly between the control and the probe. A redirect-back app answers refused and committed writes
 *     with the same status and `Location`, so the redirect alone is no witness.
 * Every `invalid_privileged_control` names one typed `PrivControlFault`.
 */
import { hasReflectionInRequest, isHttp2xx } from '../fact-graph/predicates.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import type { CapabilityLattice } from './capability-lattice.ts'
import { latticeRoleOrder } from './lattice-role-order.ts'
import { HOST_MARKER_RE } from './rbac-probe-marker.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { principalCredParity } from './request-credentials.ts'
import { requestContainsLiteral } from './tenancy-visibility-helpers.ts'
import { isAnonExchange, isNamedTenant, normStr } from './tenant-identity.ts'
import { exchangeIsPostRedirectGet, readRequestWireBody } from './typed-outcome.ts'
import { isLossyWireJson } from './wire-collision.ts'
import { MAX_WIRE_BODY_CHARS } from '../wire-leaves.ts'

/** The oracle exchange fields the control reads (structural: the RBAC oracle's exchange type satisfies it). */
export interface PrivControlExchange {
  readonly exchangeId: string
  readonly seq?: number
  readonly actorPersona: string | null
  readonly actorTenant: string | null
  readonly actorRole: string | null
  readonly credentialFingerprint?: string | null
}
type Ex = PrivControlExchange
/** A disposable-twin control verdict (the oracle's twin evaluator owns the minting proof). */
export type PrivControlTwin =
  | {
      readonly ok: true
      readonly targetId: string
      readonly privId: string
      /** `readback`: the twin's disposal is read back on the wire (a PRG form `POST` control's commit witness). */
      readonly disposal: 'method' | 'readback'
    }
  | { readonly ok: false; readonly code: string }

/** Why a privileged control is `invalid_privileged_control` (the typed sub-reason in the verdict reason). */
export type PrivControlFault =
  | 'principal_unscoped'
  | 'same_persona'
  | 'below_required_role'
  | 'not_before_probe'
  | 'unsealed_control'
  | 'twin_operation_mismatch'
  | 'target_mismatch'
  | 'peer_control_on_probe_target'
  | 'privilege_refuted'
  | 'privilege_unobserved'
  | 'control_not_committed'
  | 'prg_control_canary_unverified'

export type PrivControlResult =
  | {
      readonly kind: 'ok'
      readonly usedPeerControl: boolean
      readonly twin: { readonly targetId: string; readonly privId: string } | null
    }
  | {
      readonly kind: 'reject'
      readonly code: string
      readonly reason: 'privileged control invalid'
    }
  | {
      readonly kind: 'invalid'
      readonly code: 'invalid_privileged_control'
      readonly reason: PrivControlFault
    }

/** The caller's sealed wire, lattice and role / effect admissions. */
export interface PrivControlScope {
  readonly view: EvidenceView | null
  readonly graph: EvidenceFactGraph
  /** Pre-probe capability lattice (the one `actorRoleOrder` reads). */
  readonly lattice: CapabilityLattice
  readonly pf: FactExchange
  readonly tenant: string
  readonly atLeast: (role: string | null) => boolean
  readonly allowPeerOrgDelete: boolean
  readonly allowTwin: boolean
}

/** The scope plus the exchanges and exact-target ports the oracle binds (all required: no silent fallback). */
export interface PrivControlContext extends PrivControlScope {
  readonly priv: Ex | undefined
  readonly probe: Ex
  /** Window opener the control must precede (capability-unlock before-read, else before-read). */
  readonly windowBefore: Ex | undefined
  /** The before-read a PRG control's canary must land in. */
  readonly beforeRead: Ex | undefined
  /** Sealed host order over oracle fact ids: `a` strictly before `b`. */
  readonly before: (a: string, b: string) => boolean
  /** Same-tenant exact target: one credit-target reading, or the marker-swap twin. */
  readonly sameTarget: (privF: FactExchange) => boolean
  /** Peer-tenant analog: same operation with unambiguous query / body readings on both arms. */
  readonly peerAnalog: (privF: FactExchange) => boolean
  /** Disposable-twin verdict of a same-tenant distinct-target control (`null`: the probe takes no twin). */
  readonly disposableTwin: (privF: FactExchange) => PrivControlTwin | null
  /** The probe's id-addressed target hint (`null`: none), the object a peer control may never address. */
  readonly targetHint: string | null
}

/** A placeholder role label (no principal role recorded). */
export const NO_ROLE_RE = /^(?:|unknown|none|null|undefined)$/
const GLOBAL_TENANTS: ReadonlySet<string> = new Set(['global', 'system', 'default', 'all', '*'])
const isOk2xx = (f: FactExchange): boolean =>
  isHttp2xx(f.status) && f.semanticOutcome === 'ok' && !f.hasTypedDenialError

const isHex = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)

/**
 * Host-marker tokens of `text` (maximal `[A-Za-z0-9_-]` runs matching the host-marker format). An RFC 3986
 * percent-encoded octet (`%HH`) is one separator, so `f%3Dkovo_tc_...` yields the marker, never `3Dkovo_tc_...`.
 */
function hostMarkerTokens(text: string): string[] {
  const out = new Set<string>()
  let cur = ''
  const flush = (): void => {
    if (HOST_MARKER_RE.test(cur)) out.add(cur)
    cur = ''
  }
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i)
    if (c === 37 && isHex(text.charCodeAt(i + 1)) && isHex(text.charCodeAt(i + 2))) {
      flush()
      i += 2
    } else if (
      (c >= 48 && c <= 57) ||
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 45 ||
      c === 95
    )
      cur += text[i]
    else flush()
  }
  flush()
  return [...out]
}

/** Whole sealed request text of `f` (`''` when it has no body; `null` when unsealed, cut or pre-parsed only). */
function requestText(view: EvidenceView, f: FactExchange): string | null {
  const ref = view.ref(f.exchangeId)
  if ('kind' in ref) return null
  const t = view.rawBodyText(ref, 'request')
  if ('kind' in t) return t.suffix === 'envelope_absent' ? '' : null
  return view.read(t)
}

/** Exact JSON equality once every `field`-keyed value is masked (the key's presence still compares). */
function equalBesides(a: unknown, b: unknown, field: string): boolean {
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object')
    return Object.is(a, b)
  if (Array.isArray(a) !== Array.isArray(b)) return false
  const [ra, rb] = [a as Record<string, unknown>, b as Record<string, unknown>]
  const ka = Object.keys(ra)
  if (ka.length !== Object.keys(rb).length || ka.some(k => !Object.hasOwn(rb, k))) return false
  return ka.every(k => k === field || equalBesides(ra[k], rb[k], field))
}

/** The losslessly decoded JSON of a sealed request text (`undefined`: empty, cut, non-JSON or lossy). */
function wireJson(text: string | null): unknown {
  if (!text || text.length > MAX_WIRE_BODY_CHARS || isLossyWireJson(text)) return undefined
  const w = readRequestWireBody(text, undefined)
  return w.kind === 'raw_wire' && w.decoded.ok ? w.decoded.value : undefined
}

/**
 * Readback-field reset: `f` is the probe's request (same origin, operation and byte-identical URL) whose sealed JSON body
 * differs from the probe's only at `field`-keyed values, so it can rewrite nothing but the probe target's readback field.
 * Unsealed, non-JSON, lossy or field-less bodies are never a reset (fail closed).
 */
export function isReadbackFieldReset(
  view: EvidenceView | null,
  f: FactExchange,
  pf: FactExchange,
  field: string,
): boolean {
  if (!view || !field) return false
  if (!(bindEvidence([operationRequirement(f, pf)]).bound && f.pathAndQuery === pf.pathAndQuery))
    return false
  const [a, b] = [wireJson(requestText(view, f)), wireJson(requestText(view, pf))]
  return a !== undefined && b !== undefined && equalBesides(a, b, field)
}

/** Whole sealed response text of `f` (`''` when it has no body; `null` when unsealed, cut or pre-parsed only). */
function responseText(view: EvidenceView, f: FactExchange): string | null {
  const ref = view.ref(f.exchangeId)
  if ('kind' in ref) return null
  const t = view.rawBodyText(ref, 'response')
  if ('kind' in t) return t.suffix === 'envelope_absent' ? '' : null
  return view.read(t)
}

/**
 * A fresh control canary lands in the before-read: the control's sealed request carries a host-marker token the probe
 * never sent, no other exchange ever sent it, every sealed response serving it comes strictly after the control, and the
 * authenticated `2xx` before-read on the control's origin serves it strictly between the control and the probe.
 */
function controlCanaryLanded(c: PrivControlContext, privF: FactExchange): boolean {
  const { view, graph, beforeRead, pf, before } = c
  const bF = beforeRead && graph.exchangesById.get(oracleFactId(beforeRead))
  const body = view && requestText(view, privF)
  if (!view || !bF || body === null || isAnonExchange(beforeRead)) return false
  if (!bF.isReadOperation || !isOk2xx(bF) || bF.origin !== privF.origin) return false
  if (!before(privF.exchangeId, bF.exchangeId) || !before(bF.exchangeId, pf.exchangeId))
    return false
  const seen = responseText(view, bF)
  // An unsealed response may serve the token (fail closed: it must then come after the control).
  const servedOnlyAfter = (f: FactExchange, token: string): boolean =>
    !(responseText(view, f) ?? token).includes(token) || before(privF.exchangeId, f.exchangeId)
  return (
    seen !== null &&
    hostMarkerTokens(body).some(
      token =>
        seen.includes(token) &&
        !requestContainsLiteral(pf, token) &&
        graph.exchanges.every(
          f => f === privF || (!hasReflectionInRequest(f, token) && servedOnlyAfter(f, token)),
        ),
    )
  )
}

/** K3 privileged control: labels, host order, distinct principal, exact target, wire privilege, committed effect. */
export function verifyPrivilegedControl(c: PrivControlContext): PrivControlResult {
  const { graph, priv, probe, pf, tenant } = c
  const ordered = (a: Ex, b: Ex): boolean => c.before(oracleFactId(a), oracleFactId(b))
  const reject = (code: string): PrivControlResult => ({
    kind: 'reject',
    code,
    reason: 'privileged control invalid',
  })
  const invalid = (reason: PrivControlFault): PrivControlResult => ({
    kind: 'invalid',
    code: 'invalid_privileged_control',
    reason,
  })
  if (!priv) return reject('missing_privileged_control')
  const privTenant = normStr(priv.actorTenant),
    sameTenant = privTenant === tenant
  const peerOk =
    c.allowPeerOrgDelete &&
    !sameTenant &&
    isNamedTenant(privTenant) &&
    !GLOBAL_TENANTS.has(privTenant)
  if (isAnonExchange(priv) || (!sameTenant && !peerOk)) return invalid('principal_unscoped')
  if (NO_ROLE_RE.test(normStr(priv.actorRole))) return reject('missing_principal_role')
  if (normStr(priv.actorPersona) === normStr(probe.actorPersona)) return invalid('same_persona')
  if (!c.atLeast(priv.actorRole)) return invalid('below_required_role')
  if (!ordered(priv, probe)) return invalid('not_before_probe')
  if (c.windowBefore !== undefined && !ordered(priv, c.windowBefore))
    return reject('privileged_control_not_before_readback')
  const privF = graph.exchangesById.get(oracleFactId(priv))
  if (!privF) return invalid('unsealed_control')
  // C10: same fingerprint or principal credential identity (sealed custody atoms first; masked never collapse).
  const fa = normStr(priv.credentialFingerprint)
  if (
    (fa && fa === normStr(probe.credentialFingerprint)) ||
    principalCredParity(privF, pf) === 'same'
  )
    return reject('same_principal_credential_fingerprint')
  // C26-W2/F6: distinct-entity REST DELETE or RPC mutation control (plain premise) must be an attested twin.
  const dt = c.allowTwin && sameTenant && !c.sameTarget(privF) ? c.disposableTwin(privF) : null
  if (dt && !dt.ok)
    return pf.transport !== 'rest' && dt.code === 'disposable_twin_operation_mismatch'
      ? invalid('twin_operation_mismatch')
      : reject(dt.code)
  if (dt === null && !(sameTenant ? c.sameTarget(privF) : c.peerAnalog(privF)))
    return invalid('target_mismatch')
  // A peer label attests privilege over the peer's own object only, never the probe's id-addressed target: the control
  // may not carry the probe's target hint (literally, as a case-folded path / query token, or reflected when scannable).
  const hint = sameTenant ? null : c.targetHint
  // @syntactic-regex: URL path / query delimiters
  const tokens = (hint === null ? '' : privF.pathAndQuery.toLowerCase()).split(/[/?&=#;]/)
  if (
    hint !== null &&
    (tokens.includes(hint) ||
      requestContainsLiteral(privF, hint) ||
      (hint.length >= 4 && hasReflectionInRequest(privF, hint)))
  )
    return invalid('peer_control_on_probe_target')
  const order = latticeRoleOrder(c.lattice, tenant, pf.canonicalActor ?? '', [
    privF.canonicalActor ?? '',
  ])
  if (order.kind === 'refuted') return invalid('privilege_refuted')
  if (order.kind === 'unobserved') return invalid('privilege_unobserved')
  if (isOk2xx(privF)) return { kind: 'ok', usedPeerControl: !sameTenant, twin: dt?.ok ? dt : null }
  const prg =
    !privF.hasTypedDenialError &&
    Object.keys(privF.responseHeaders).filter(k => k.trim().toLowerCase() === 'location').length ===
      1 &&
    exchangeIsPostRedirectGet({
      status: privF.status,
      origin: privF.origin,
      pathAndQuery: privF.pathAndQuery,
      responseHeaders: privF.responseHeaders,
    })
  if (!prg) return invalid('control_not_committed')
  // NC-R2: a PRG twin control's commit is its twin's read-back disposal; any other PRG control lands a fresh canary.
  if (!(dt?.ok === true && dt.disposal === 'readback') && !controlCanaryLanded(c, privF))
    return invalid('prg_control_canary_unverified')
  return { kind: 'ok', usedPeerControl: !sameTenant, twin: dt?.ok ? dt : null }
}
