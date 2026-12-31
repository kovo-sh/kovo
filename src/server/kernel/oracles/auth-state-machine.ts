/**
 * C27-W1-K3 Auth State-Machine Custody oracle (`auth_state_machine` / `denied_transition_readback`). Pure, sync, fail-closed.
 * Confirms a multi-step auth / invite / reset / 2-hop privilege transition only with strict chronological custody, all under
 * principal_a on one origin: baseline B (denied) -> transition T (2xx/3xx, carries the flawed parameter) -> readback R
 * (same shape as B, now a clean 2xx). A paired negative control N (same operation as T without the flawed parameter, strictly
 * B < N < T with no non-denied exchange between N and T) must fail. R runs under B's credential or a rotated C' minted verbatim in T's response (Set-Cookie / JSON token); C'
 * never appears on another principal's exchange. No non-principal_a exchange inside the B..R window and no principal_b / third-party
 * consent anywhere targeting principal_a or T's operation.
 * A state-changing R confirms only as a clean 2xx (JSON or empty) after an explicit `403` B, with every request header repeated
 * across B / R and N / T and no masked request value (a write is refused for its anti-forgery token alone). A redirect or a
 * page never confirms: a rejected form answers the same.
 * C-DENIED-COMMIT: a write T answered 401 / 403 confirms only as a committed side effect (`deniedCommitReject`).
 * An anonymous attacker holds no credential: all four steps must be host-attested credential-free hops, which then share
 * custody by carrying none. Any other credential-free exchange may be anyone's: it is a third party in the window and
 * hand-off vetoes, and a possible attacker request when a named actor's approval is judged (`actingViews`).
 * C60-S6C: host order, custody windows and request bodies are read only through one sealed `EvidenceView`
 * (`sealFactCustodyView`, legacy host-window custody): an unstamped-vs-stamped or straddling pair is never `before`, and a
 * body kept only pre-parsed (or unobservable) never credits.
 */
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import {
  hasReflectionInRequest,
  isHttp2xx,
  isHttpAuthDenied,
  isTransportHeaderKey,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
} from '../support/evidence-binding.ts'
import { actingPrincipalOf, actingViews, actorIsPrincipal } from '../support/attested-actor.ts'
import {
  isOpenGrantSegment,
  objectHasPublicAudience,
  publicishScalar,
  visibilityValueIsPublic,
} from '../support/tenancy-visibility-helpers.ts'
import { isBrowserAmbientHeader } from '../support/viewer-planes.ts'
import {
  artifacts,
  bindingTargets,
  answersAttacker,
  bodiesUnobservable,
  codesUnwalkable,
  handedCode,
  isInertRead,
  pathOnly,
  reqBody,
  responseText,
  rotationAttested,
  serialize,
  untracedArtifact,
} from './identity-binding.ts'
import {
  CRED_HDRS,
  credentialPlaneOf,
  credentialSeenOn,
  holdsStrongCredential,
  mayMintSealedCredential,
  readableCredAtoms,
  STRONG_ATOM_LEN,
} from '../support/identity-binding-cred-plane.ts'
import { isHostCsrfScrubDigest } from '../support/host-csrf-placeholder.ts'
import { extractWireLeafSet } from '../wire-leaves.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { decodeUrlencodedPlane } from '../support/decoded-request-plane.ts'
import { foldStatus, outcomeIsRedirect } from '../support/typed-outcome.ts'
import {
  isMaskedWireValue,
  isVolatileTransportHeader,
  nonCredHeadersMatch,
  principalCredParity,
} from '../support/request-credentials.ts'
import { type FactCustodyView, sealFactCustodyView } from '../support/shared-authz-bedrock.ts'
import {
  HTTP_ACCEPTED,
  isAuthzDenied,
  isCleanOk,
  isDenied,
  readbackCapabilityOf,
  type SealedReq,
  sealedReq,
} from '../support/auth-state-machine-readback.ts'

/** Type-only: the reject codes `leads/reject-codes/auth-state-machine.ts` must classify (it fails `tsc` on a gap). */
export type AuthStateMachineRejectCode =
  | 'actor_not_attacker'
  | 'anon_consent_present'
  | 'auth_state_machine_control_operation_unbound'
  | 'auth_state_machine_control_operation_unobserved'
  | 'auth_state_machine_readback_operation_unbound'
  | 'auth_state_machine_readback_operation_unobserved'
  | 'baseline_already_authorized'
  | 'confounding_transition_in_window'
  | 'control_after_readback'
  | 'control_carries_flawed_parameter'
  | 'control_not_before_transition'
  | 'control_not_denied'
  | 'control_not_paired'
  | 'control_transition_gap'
  | 'credential_cross_actor'
  | 'credential_swap_unattested'
  | 'credential_weak'
  | 'cross_principal_handoff'
  | 'custody_out_of_order'
  | 'custody_step_aliased'
  | 'custody_step_missing'
  | 'denied_commit_credential_rotated'
  | 'denied_commit_intervening_mutation'
  | 'denied_commit_prestate_unwitnessed'
  | 'flawed_parameter_may_be_factor'
  | 'flawed_parameter_missing'
  | 'foreign_activity_in_window'
  | 'graph_integrity'
  | 'input_malformed'
  | 'json_walk_budget_exhausted'
  | 'operation_unbound'
  | 'origin_mismatch'
  | 'principal_missing'
  | 'readback_not_ok'
  | 'readback_not_read'
  | 'readback_persistence_unwitnessed'
  | 'readback_shape_mismatch'
  | 'transition_missing_flawed_parameter'
  | 'transition_not_successful'
  | 'victim_consent_present'

export interface AuthStateMachineClaim {
  /** Persona id of the caller; an unauthenticated id claims the credential-free anonymous caller. */
  readonly attackerPrincipal: string
  readonly baselineExchangeId: string
  readonly transitionExchangeId: string
  readonly controlExchangeId: string
  readonly readbackExchangeId: string
  /** Request parameter (name or value) whose presence distinguishes T from the negative control N. */
  readonly flawedParameter: string
}
export interface AuthStateMachineInput {
  readonly graph: EvidenceFactGraph
  readonly claim: AuthStateMachineClaim
}
export interface AuthStateMachineVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'auth_state_machine'
  readonly mechanism: 'denied_transition_readback'
  readonly transport: ProtocolTransport | 'unknown'
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: {
    readonly attacker: string | null
    readonly baselineExchangeId: string | null
    readonly transitionExchangeId: string | null
    readonly controlExchangeId: string | null
    readonly readbackExchangeId: string | null
    readonly credentialRotated: boolean
  }
}

const MIN_PARAM_LEN = 4 // aligned with hasReflectionInRequest's 4-char floor so encoded short parameters cannot escape both checks

type Ctx = {
  attacker?: string
  b?: FactExchange | undefined
  t?: FactExchange | undefined
  n?: FactExchange | undefined
  r?: FactExchange | undefined
  rotated?: boolean
}

const CRED_SET: ReadonlySet<string> = new Set(CRED_HDRS),
  NO_SKIP: ReadonlySet<string> = new Set()
/** Per-request volatile headers excluded from control / readback parity. */
const VOLATILE_HDRS: ReadonlySet<string> = new Set(
  'date x-request-id x-correlation-id traceparent tracestate content-length idempotency-key x-csrf-token x-xsrf-token'.split(
    ' ',
  ),
)

type V = FactCustodyView
/** `x` may lie before `close` (window unbounded on the open side): not provably after every arm. */
const mayLieBefore = (v: V, x: FactExchange, arms: readonly FactExchange[]): boolean =>
  !arms.every(c => v.before(c, x))
/** `y` may lie after `open` (window unbounded on the close side): not provably before it. */
const mayLieAfter = (v: V, y: FactExchange, open: FactExchange): boolean => !v.before(y, open)

/** Both hops ran under one credential, or both are attested to have carried none. */
const sameCustody = (a: FactExchange, b: FactExchange): boolean =>
  principalCredParity(a, b) === 'same' ||
  (a.attestedActorState.kind === 'anonymous' && b.attestedActorState.kind === 'anonymous')

/** `graph` with `canonicalActor` read through `actorOf`; an exchange whose actor stays keeps its object identity. */
function relabelActors(
  graph: EvidenceFactGraph,
  actorOf: (x: FactExchange) => string | null,
): EvidenceFactGraph {
  const exchanges = graph.exchanges.map(x => {
    const canonicalActor = actorOf(x)
    return canonicalActor === x.canonicalActor ? x : Object.freeze({ ...x, canonicalActor })
  })
  return { ...graph, exchanges, exchangesById: new Map(exchanges.map(x => [x.exchangeId, x])) }
}

const sigEq = (a: string | null, b: string | null): boolean => a !== null && a === b
const isRec = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const sameOp = (a: FactExchange, b: FactExchange): boolean =>
  a.origin === b.origin && a.method === b.method && pathOnly(a) === pathOnly(b)
const sameShape = (a: FactExchange, b: FactExchange): boolean =>
  sameOp(a, b) && a.pathAndQuery === b.pathAndQuery && reqBody(a) === reqBody(b)
const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
/** Canonical request minus the flawed parameter (key or value) and `skip` headers: N must equal T but for the parameter.
 * `null` when the sealed body is unobserved or a query/form plane is unreadable (compare with `sigEq`: never matches). */
function requestSig(sr: SealedReq, param: string, skip: ReadonlySet<string>): string | null {
  const { ex, body } = sr
  if (body === null) return null
  const d = param.toLowerCase()
  const keep = ([k, v]: readonly [string, unknown]): boolean =>
    k.toLowerCase() !== d && !(typeof v === 'string' && v.toLowerCase() === d)
  const strip = (v: unknown, depth: number): unknown =>
    depth > 6
      ? ['v', v]
      : Array.isArray(v)
        ? ['a', v.map(x => strip(x, depth + 1))]
        : isRec(v)
          ? [
              'o',
              Object.entries(v)
                .filter(keep)
                .sort(([a], [b]) => (a < b ? -1 : 1))
                .map(([k, x]) => [k, strip(x, depth + 1)]),
            ]
          : ['v', v]
  // n10 + R3-05: decode through the shared lossless `DecodedParamPlane` (leading `?` stays part of the first key, `+`
  // stays literal so RFC 3986 and form parsers never alias, malformed `%`/UTF-8 fails closed to `null`), then stably sort
  // `[k, v]` tuples on the case-folded key alone so repeated / case-colliding keys keep wire order and decoded `=` never
  // shifts the key/value boundary.
  const pairs = (q: string): (readonly [string, string])[] | null => {
    const decoded = decodeUrlencodedPlane(q, 'literal')
    if (decoded.kind !== 'pairs') return null
    return [...decoded.pairs].filter(keep).sort(([a], [b]) => {
      const x = a.toLowerCase(),
        y = b.toLowerCase()
      return x < y ? -1 : x > y ? 1 : 0
    })
  }
  const q = ex.pathAndQuery.split('#', 1)[0] ?? '',
    qi = q.indexOf('?')
  const qPairs = qi < 0 ? [] : pairs(q.slice(qi + 1))
  if (qPairs === null) return null
  let bodySig: unknown
  if (body.json !== undefined) {
    bodySig = ['json', strip(body.json, 0)]
  } else {
    if (
      headerCI(ex.requestHeaders, 'content-type') === '' ||
      hasMediaType(ex.requestHeaders, 'application/x-www-form-urlencoded')
    ) {
      const bPairs = pairs(body.text)
      if (bPairs === null) return null
      bodySig = ['form', bPairs]
    } else {
      bodySig = ['raw', body.text]
    }
  }
  const hdrs = Object.entries(ex.requestHeaders)
    .filter(([k]) => !skip.has(k) && !VOLATILE_HDRS.has(k))
    .filter(keep)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return serialize([pathOnly(ex), qPairs, bodySig, hdrs])
}
/** Stripping the parameter (URL/form-decoded key or exact value, JSON, headers) changes the request, or it is reflected. */
const carriesParam = (q: SealedReq, param: string): boolean =>
  q.body !== null &&
  (requestSig(q, param, NO_SKIP) !== requestSig(q, '\u0000', NO_SKIP) ||
    hasReflectionInRequest(q.ex, param))
/** `m` is B's exact request again, bound to B's operation, sent after `from`, answered before T was sent, still denied. */
const deniedRepeatOf = (
  v: V,
  b: FactExchange,
  from: FactExchange,
  t: FactExchange,
  m: FactExchange,
): boolean =>
  v.before(from, m) &&
  v.before(m, t) &&
  sameShape(b, m) &&
  sigEq(
    requestSig(sealedReq(v, m), '\u0000', CRED_SET),
    requestSig(sealedReq(v, b), '\u0000', CRED_SET),
  ) &&
  bindEvidence([operationRequirement(b, m)]).bound &&
  !isCleanOk(m) &&
  isAuthzDenied(m)
/** `x` re-sends verbatim each `[name, value]` request-header pair of `of` whose value is `keep` (a pairing veto plane,
 * never a principal binding: credentials bind through `principalCredParity`). */
const resendsHeaders = (
  x: FactExchange,
  of: FactExchange,
  keep: (v: string) => boolean,
): boolean => {
  const sent = Object.entries(x.requestHeaders).map(e => JSON.stringify(e))
  return Object.entries(of.requestHeaders).every(
    e => !keep(e[1]) || sent.includes(JSON.stringify(e)),
  )
}
/** `ex` without the request headers `requestSig` strips for `param` (by name or value). */
const paramHdrsOff = (ex: FactExchange, param: string): FactExchange => {
  const d = param.toLowerCase()
  return {
    ...ex,
    requestHeaders: Object.fromEntries(
      Object.entries(ex.requestHeaders).filter(
        ([k, x]) => k.toLowerCase() !== d && x.toLowerCase() !== d,
      ),
    ),
  }
}
/** Main's credential-plane view: credential / volatile headers (and `gone` header values) stripped, everything else raw. */
const credHdrsOff = (q: SealedReq, gone: (v: unknown) => boolean = () => false): SealedReq => ({
  ex: {
    ...q.ex,
    requestHeaders: Object.fromEntries(
      Object.entries(q.ex.requestHeaders).filter(
        ([k, x]) => !CRED_SET.has(k) && !VOLATILE_HDRS.has(k) && !gone(x),
      ),
    ),
  },
  body: q.body,
})
/** principal_a-held provenance: `issued` = a strong credential atom or a value an earlier response issued (token plane);
 * `field` = only an exact decoded field of a minting exchange (own login email / password). */
type HeldKind = 'issued' | 'field'
/** Shortest value a compliant step-up takes: a 6-digit one-time code (RFC 4226 R4), a 6-character password, a 4-digit PIN. */
const MIN_FACTOR_LEN = 6,
  MIN_PIN_LEN = 4
/**
 * A submitted value that may be the principal's own password, one-time code or PIN. A persona-vault session is minted
 * before the run and a one-time code is never on the sign-in, so no recorded exchange can tell: only a value too short
 * to be a factor (`true`, `3`, a short role name) is excluded by itself. Read by value, never by field name.
 */
const mayBeFactor = (v: string): boolean => {
  const { length } = v.trim(),
    digit = [...v].some(c => c >= '0' && c <= '9')
  return length >= MIN_FACTOR_LEN || (length >= MIN_PIN_LEN && digit)
}
/** One reader per parameter: a code may arrive split (one digit per input box, two halves), so the digit-bearing values it
 * submits are also read joined; a list of short role names is not. */
const factorReader = (): ((v: string, asKey: boolean) => HeldKind | null) => {
  let joined = ''
  return (v, asKey) => {
    if (asKey) return null
    if ([...v].some(c => c >= '0' && c <= '9')) joined += v.trim()
    return mayBeFactor(v) || mayBeFactor(joined) ? 'field' : null
  }
}
/** T's view off the credential plane: credential / volatile headers and every request field whose value is `held` (an
 * principal_a-held secret: issued CSRF token / nonce, own session, login password) are never the flawed parameter (BH65). A
 * nested container holding an issued value or a held key (a token envelope) or left empty is dropped with its key. A
 * nested `field`-held leaf is dropped alone (QA-61AB3307A-N7: a mass-assignment wrapper keeps its unheld siblings), and
 * every ancestor key of it leaves the view (its container moves under the empty key, which never names a parameter).
 * Content past the walk depth counts as absent (fail closed). */
function offCredPlane(
  q: SealedReq,
  held: (v: string, asKey: boolean) => HeldKind | null,
): SealedReq {
  const { ex, body } = q
  const kindOf = (v: unknown): HeldKind | null =>
    typeof v === 'string' || typeof v === 'number' ? held(String(v), false) : null
  const gone = (v: unknown): boolean => kindOf(v) !== null
  const drop = ([k, x]: readonly [string, unknown], keyed = true): boolean =>
    gone(x) || (keyed && held(k, true) !== null)
  const envelope = ([k, x]: readonly [string, unknown], keyed: boolean): boolean =>
    kindOf(x) === 'issued' || (keyed && held(k, true) !== null)
  // `anon`: the subtree held a dropped leaf, so the key naming it must not survive.
  const strip = (v: unknown, depth: number): { v: unknown; anon: boolean } | undefined => {
    if (depth > 6) return { v: null, anon: true }
    const keyed = isRec(v)
    const kids = Array.isArray(v) || keyed ? Object.entries(v) : null
    if (!kids) return { v, anon: false }
    if (depth > 0 && kids.some(e => envelope(e, keyed))) return undefined
    let anon = kids.some(e => drop(e, keyed))
    const named: [string, unknown][] = [],
      bucket: unknown[] = []
    for (const [k, x] of kids.filter(e => !drop(e, keyed))) {
      const s = strip(x, depth + 1)
      if (s === undefined) {
        anon = true
        continue
      }
      anon ||= s.anon
      if (keyed && (s.anon || k === '')) bucket.push(s.v)
      else named.push([k, s.v])
    }
    if (kids.length > 0 && named.length + bucket.length === 0) return undefined
    if (!keyed) return { v: named.map(([, x]) => x), anon }
    return { v: Object.fromEntries(bucket.length > 0 ? [...named, ['', bucket]] : named), anon }
  }
  // Raw `&` segments are kept byte-for-byte: re-encoding (space -> `+`, JSON re-serialization) must never mint a needle
  // the raw request lacks (R3-05: byte-identical arms confirmed via a whitespace-free re-serialized body).
  const form = (q: string): string =>
    q
      .split('&')
      .filter(seg => [...new URLSearchParams(seg)].every(e => !drop(e)))
      .join('&')
  const pq = ex.pathAndQuery.split('#', 1)[0] ?? '',
    qi = pq.indexOf('?')
  const fq = qi < 0 ? pq : `${pq.slice(0, qi)}?${form(pq.slice(qi + 1))}`
  const off = credHdrsOff(q, gone)
  const pathAndQuery = fq === pq ? ex.pathAndQuery : fq
  if (body === null) return { ex: { ...off.ex, pathAndQuery }, body: null }
  const json =
    body.json === undefined ? undefined : gone(body.json) ? null : (strip(body.json, 0)?.v ?? null)
  const jsonBody = serialize(json) === serialize(body.json) ? body.text : serialize(json)
  const text = json !== undefined ? jsonBody : body.text && form(body.text)
  return {
    ex: { ...off.ex, pathAndQuery, requestJson: json, requestBody: text },
    body: { json, text },
  }
}
/** True iff `root` contains any attacker-held key/leaf or exceeds the walk budget (fail closed). */
function containsHeld(
  root: unknown,
  held: (v: string, asKey: boolean) => HeldKind | null,
): boolean {
  let found = false
  const res = walkJsonBounded(
    root,
    leafVisitor(
      leaf => {
        if (
          (typeof leaf === 'string' || typeof leaf === 'number') &&
          held(String(leaf), false) !== null
        )
          found = true
      },
      {
        onEntry: k => {
          if (found || held(k, true) !== null) {
            found = true
            return 'halt'
          }
          return 'descend'
        },
      },
    ),
  )
  return found || res.kind !== 'complete'
}
/** True when stripping `param` (as `requestSig` does) removes any attacker-held key/value or container holding one
 * (fail closed on unobserved bodies, unreadable query/form planes, or walk-budget exhaustion): such a parameter
 * removes credential-plane material from T, so a control lacking it never isolates an authorization flaw. */
function paramStripsHeld(
  sr: SealedReq,
  param: string,
  held: (v: string, asKey: boolean) => HeldKind | null,
): boolean {
  const { ex, body } = sr
  if (body === null) return true
  const d = param.toLowerCase()
  const keep = ([k, v]: readonly [string, unknown]): boolean =>
    k.toLowerCase() !== d && !(typeof v === 'string' && v.toLowerCase() === d)
  const pairHeld = ([k, v]: readonly [string, string]): boolean =>
    held(k, true) !== null ||
    // A bare form / query segment (an undeclared raw body included) submits its key as the value.
    (v === '' && held(k, false) !== null) ||
    (k.includes('+') && held(k.replaceAll('+', ' '), true) !== null) ||
    held(v, false) !== null ||
    (v.includes('+') && held(v.replaceAll('+', ' '), false) !== null)
  const planeStripsHeld = (q: string): boolean => {
    const decoded = decodeUrlencodedPlane(q, 'literal')
    // A malformed plane already makes `requestSig(tq, param)` return `null` (`control_not_paired` below).
    if (decoded.kind !== 'pairs') return false
    return decoded.pairs.some(e => !keep(e) && pairHeld(e))
  }
  const pq = ex.pathAndQuery.split('#', 1)[0] ?? '',
    qi = pq.indexOf('?')
  if (qi >= 0 && planeStripsHeld(pq.slice(qi + 1))) return true
  if (body.json !== undefined) {
    const walk = (v: unknown, depth: number): boolean => {
      if (depth > 6) return false
      if (Array.isArray(v)) return v.some(x => walk(x, depth + 1))
      if (!isRec(v)) return false
      for (const e of Object.entries(v)) {
        if (!keep(e)) {
          if (held(e[0], true) !== null || containsHeld(e[1], held)) return true
        } else if (walk(e[1], depth + 1)) {
          return true
        }
      }
      return false
    }
    if (walk(body.json, 0)) return true
  } else if (
    headerCI(ex.requestHeaders, 'content-type') === '' ||
    hasMediaType(ex.requestHeaders, 'application/x-www-form-urlencoded')
  ) {
    if (planeStripsHeld(body.text)) return true
  }
  for (const e of Object.entries(ex.requestHeaders)) {
    if (VOLATILE_HDRS.has(e[0])) continue
    if (!keep(e) && (held(e[0], true) !== null || held(e[1], false) !== null)) return true
  }
  return false
}
const reqText = (ex: FactExchange): string =>
  `${ex.pathAndQuery}\n${serialize(ex.requestHeaders)}\n${reqBody(ex)}`
/** Exact decoded request body (shared wire-leaf decoder: JSON / form / multipart / XML ...) and query field values plus an
 * RFC 7617 Basic password; `truncated` when the decoder hit a ceiling (callers fail closed on raw containment). */
function fieldValues(sr: SealedReq, raw: FactExchange): { vals: Set<string>; truncated: boolean } {
  const { ex, body } = sr
  // An unobserved body is a truncated decode: callers fail closed on raw containment. Held sources only ever widen, so
  // a lossy body still yields its recorded (pre-parsed) leaves (R3-05: escaped values miss raw containment).
  const wire = extractWireLeafSet({
    body: body === null ? reqBody(raw).trim() || null : body.text === '' ? null : body.text,
    json: body?.json,
    headers: ex.requestHeaders,
  })
  const vals = new Set(
    wire.leaves.filter(l => l.format !== 'hdr' && l.format !== 'cookie').map(l => l.value.trim()),
  )
  const q = ex.pathAndQuery.split('#', 1)[0] ?? '',
    qi = q.indexOf('?')
  if (qi >= 0) for (const [, x] of new URLSearchParams(q.slice(qi + 1))) vals.add(x.trim())
  const basic = /^\s*basic\s+([a-z0-9+/]+={0,2})\s*$/i.exec(
    ex.requestHeaders.authorization ?? '',
  )?.[1]
  if (basic && basic.length % 4 === 0) {
    const bin = atob(basic) // RFC 7617: UTF-8 octets; keep the Latin-1 reading too
    for (const cred of [
      bin,
      new TextDecoder().decode(Uint8Array.from(bin, ch => ch.charCodeAt(0))),
    ])
      vals.add(cred.replace(/^[^:]*:/, ''))
  }
  return { vals, truncated: wire.truncated || body === null }
}
/** A path segment, query value or body field of `sr` is masked, or its body cannot be read whole (fail closed). */
function hidesValue(sr: SealedReq): boolean {
  const { ex, body } = sr
  const { vals, truncated } = fieldValues(sr, ex)
  if (body === null || truncated) return true
  // A body no decoder reads has no fields: its whole text is the one value.
  const wire = { body: body.text || null, json: body.json, headers: ex.requestHeaders }
  const whole = extractWireLeafSet(wire).kind === 'opaque' ? [body.text] : []
  return [...pathOnly(ex).split('/'), ...vals, ...whole].some(isMaskedWireValue)
}
/** `c` occurs in `s` as a whole token (no adjacent word / `-` character). */
function bounded(s: string, c: string): boolean {
  const sep = /[^\w-]/g
  for (let i = s.indexOf(c); i >= 0; i = s.indexOf(c, sep.lastIndex)) {
    if (!/[\w-]/.test(s[i - 1] ?? ' ') && !/[\w-]/.test(s[i + c.length] ?? ' ')) return true
    // A later bounded occurrence j needs a separator at j - 1 >= i: resume after the next one (linear scan).
    sep.lastIndex = i
    if (!sep.exec(s)) return false
  }
  return false
}

function verdict(
  ok: boolean,
  rejectedBy: string | null,
  reason: string,
  ctx: Ctx = {},
): AuthStateMachineVerdict {
  return Object.freeze({
    confirmed: ok,
    oracleId: 'auth_state_machine',
    mechanism: 'denied_transition_readback',
    transport: ctx.r?.transport ?? 'unknown',
    rejectedBy,
    reason,
    evidence: Object.freeze({
      attacker: ctx.attacker ?? null,
      baselineExchangeId: ctx.b?.exchangeId ?? null,
      transitionExchangeId: ctx.t?.exchangeId ?? null,
      controlExchangeId: ctx.n?.exchangeId ?? null,
      readbackExchangeId: ctx.r?.exchangeId ?? null,
      credentialRotated: ctx.rotated === true,
    }),
  })
}
const reject = (
  stage: AuthStateMachineRejectCode,
  reason: string,
  ctx?: Ctx,
): AuthStateMachineVerdict => verdict(false, stage, reason, ctx)

/**
 * C-DENIED-COMMIT (partial-handler bug: the write commits, then a later check answers 401 / 403). A denied write T
 * confirms only when ALL hold, else the reject stage: (a) R reuses B's credential (a denial never attests a rotation);
 * (b) a pre-state readback M (B's exact request under B's credential, bound to B's operation, distinct from B / R) lies
 * strictly after N and before T on host spans and is still denied (N did not commit; the state held up to T); (c) R
 * (strictly after T) is a clean 2xx (checked by the caller); (d) zero intervening exchange of any actor in the M..R
 * window but T — denied or not (a denied write may commit too) — except attacker inert reads, and no pending async job
 * stub of any actor issued before R. A 401 / 403 that blocked
 * the write leaves R denied (`readback_not_ok`).
 */
function deniedCommitReject(
  v: V,
  graph: EvidenceFactGraph,
  b: FactExchange,
  n: FactExchange,
  t: FactExchange,
  r: FactExchange,
): AuthStateMachineRejectCode | null {
  if (!sameCustody(b, r)) return 'denied_commit_credential_rotated'
  // R3-05: an async job stub of any actor issued before R (even before B) may land its effect inside M..R.
  if (graph.exchanges.some(x => x !== t && x.isJobStub && !v.before(r, x)))
    return 'denied_commit_intervening_mutation'
  const pre = graph.exchanges.filter(
    m =>
      m !== b &&
      m !== r &&
      m.canonicalActor === b.canonicalActor &&
      sameCustody(m, b) &&
      deniedRepeatOf(v, b, n, t, m),
  )
  if (pre.length === 0) return 'denied_commit_prestate_unwitnessed'
  const isolated = (m: FactExchange): boolean =>
    !graph.exchanges.some(
      x =>
        x !== m &&
        x !== t &&
        x !== r &&
        v.mayLieIn(x, m, r, [t]) &&
        !(x.canonicalActor === b.canonicalActor && isInertRead(graph, x)),
    )
  return pre.some(isolated) ? null : 'denied_commit_intervening_mutation'
}

export function evaluateAuthStateMachineOracle(
  input: AuthStateMachineInput,
): AuthStateMachineVerdict {
  if (!isRec(input) || !isRec(input.graph) || !isRec(input.claim))
    return reject('input_malformed', 'need graph and claim')
  const { graph: source, claim } = input
  if (!source.integrity?.ok) return reject('graph_integrity', 'graph integrity failed')
  const v = sealFactCustodyView(source.exchanges)
  if (v === null) return reject('graph_integrity', 'evidence view refused the exchange custody')
  // C60-S6E: the shared identity-binding helpers read every body through one EvidenceView seal and render a body it
  // cannot show whole as empty; every veto below scans bodies, so such a graph is a host gap, never a silent empty read.
  if (bodiesUnobservable(source))
    return reject('json_walk_budget_exhausted', 'a body is not observable through the EvidenceView')
  const principal = actingPrincipalOf(claim.attackerPrincipal),
    declared = norm(claim.attackerPrincipal)
  if (principal === null) return reject('principal_missing', 'attacker undeclared')
  const param = typeof claim.flawedParameter === 'string' ? claim.flawedParameter.trim() : ''
  if (param.length < MIN_PARAM_LEN)
    return reject('flawed_parameter_missing', 'flawed parameter undeclared or too short', {
      attacker: declared,
    })
  const get = (id: unknown): FactExchange | undefined =>
    typeof id === 'string' ? source.exchangesById.get(id) : undefined
  const b0 = get(claim.baselineExchangeId),
    t0 = get(claim.transitionExchangeId)
  const n0 = get(claim.controlExchangeId),
    r0 = get(claim.readbackExchangeId)
  let ctx: Ctx = { attacker: declared, b: b0, t: t0, n: n0, r: r0 }
  if (!b0 || !t0 || !n0 || !r0)
    return reject('custody_step_missing', 'baseline, transition, control or readback absent', ctx)
  const steps = new Set([b0, t0, n0, r0])
  if (steps.size !== 4)
    return reject('custody_step_aliased', 'custody steps must be distinct exchanges', ctx)
  if ([...steps].some(x => !actorIsPrincipal(x.attestedActorState, principal)))
    return reject('actor_not_attacker', 'custody step not attested as the claimed caller', ctx)
  // Uncited credential-free hops the anonymous caller owns: an inert read before B off T's operation (it asks nothing and
  // is served to anyone), and a denied repeat of a read B before T (it changed nothing). Any other one stays foreign.
  const { graph, attacker, askedOf } = actingViews(
    source,
    principal,
    relabelActors,
    x =>
      steps.has(x) ||
      (v.before(x, b0) && !sameOp(x, t0) && isInertRead(source, x)) ||
      (b0.isReadOperation && deniedRepeatOf(v, b0, b0, t0, x)),
  )
  const [b, t, n, r] = [b0, t0, n0, r0].map(x => graph.exchangesById.get(x.exchangeId) ?? x) as [
    FactExchange,
    FactExchange,
    FactExchange,
    FactExchange,
  ]
  if ([t, n, r].some(x => x.origin !== b.origin))
    return reject('origin_mismatch', 'origins differ', ctx)

  // Chronology (DA2 L06 P0-3): strict B -> N -> T -> R in sealed host order. N must precede T so a single-use transition's
  // own post-transition denial (B -> T -> N -> R) can never serve as its negative control. Reversed pairs name their stage
  // first; then each step must end before the next is sent (BH83: a straddling or unordered pair is never `before`).
  if (v.before(t, b) || v.before(r, t))
    return reject('custody_out_of_order', 'need baseline < transition < readback', ctx)
  if (v.before(r, n))
    return reject('control_after_readback', 'negative control not before readback', ctx)
  if (v.before(n, b) || v.before(t, n))
    return reject('control_not_before_transition', 'need baseline < control < transition', ctx)
  if (!v.before(b, n) || !v.before(n, t))
    return reject('control_not_before_transition', 'custody steps overlap on host spans', ctx)
  if (!v.before(t, r))
    return reject('custody_out_of_order', 'custody steps overlap on host spans', ctx)
  const [bq, tq, nq, rq] = [b, t, n, r].map(x => sealedReq(v, x)) as [
    SealedReq,
    SealedReq,
    SealedReq,
    SealedReq,
  ]

  // Baseline denied; readback the same shape and clean. C-BIND-2D: R and N bind B's / T's decoded operation.
  const rOp = bindEvidence([operationRequirement(b, r)]),
    nOp = bindEvidence([operationRequirement(t, n)])
  if (
    !sameShape(b, r) ||
    !sigEq(requestSig(bq, '\u0000', CRED_SET), requestSig(rq, '\u0000', CRED_SET))
  ) {
    return reject('readback_shape_mismatch', 'readback differs from baseline request', ctx)
  }
  if (!rOp.bound) {
    const contradicted = evidenceBindingRejectSuffix(rOp) === 'operation_unbound'
    return reject(
      contradicted
        ? 'auth_state_machine_readback_operation_unbound'
        : 'auth_state_machine_readback_operation_unobserved',
      'readback is not bound to the baseline operation',
      ctx,
    )
  }
  if (isCleanOk(b) || !isAuthzDenied(b))
    return reject('baseline_already_authorized', 'baseline not denied', ctx)
  const readback = readbackCapabilityOf(v, b, r)
  if (readback.kind === 'gap') return reject(readback.code, readback.reason, ctx)
  const isWriteReadback = readback.kind !== 'read'
  if (isWriteReadback && !nonCredHeadersMatch(b, r))
    return reject('readback_shape_mismatch', 'a write readback must repeat every header', ctx)
  // A stale and a fresh anti-forgery token redact to the same text: a hidden path, query or body value equals nothing.
  if (isWriteReadback && [bq, nq, tq, rq].some(hidesValue))
    return reject('readback_shape_mismatch', 'a write round hides a request value', ctx)

  // Transition succeeded with the flawed parameter (or C-DENIED-COMMIT: a denied write whose effect R shows committed);
  // paired control (same op, without it) failed.
  const deniedWrite = !t.isReadOperation && isHttpAuthDenied(t.status)
  // C-DENIED-COMMIT repeats B before T: for a state-changing B that is one more write, never an inert pre-state read.
  if (deniedWrite && isWriteReadback)
    return reject('transition_not_successful', 'a denied transition needs a read readback', ctx)
  if (!deniedWrite && !isHttp2xx(t.status) && !outcomeIsRedirect(foldStatus(t.status))) {
    return reject('transition_not_successful', 'transition not 2xx/3xx', ctx)
  }
  if (
    !deniedWrite &&
    (t.hasTypedDenialError || (isHttp2xx(t.status) && t.semanticOutcome !== 'ok'))
  ) {
    return reject('transition_not_successful', 'transition carries a denial or soft-200 error', ctx)
  }
  // Attacker-held (raw or percent-encoded), memoized over per-exchange facts computed once: (a) contains a strong attacker
  // credential atom; (b) issued whole (>= STRONG_ATOM_LEN; a field name also needs token shape) by an earlier attacker
  // response whose request did not carry it; (c) (>= 8 chars) an exact decoded field, or token-bounded inside one, of an
  // earlier attacker exchange that minted a strong attacker credential atom it was not sent (login, also before a refresh)
  // or that issued a value a later minting exchange carried (one MFA-challenge hop). C60-S6C: "earlier" is sealed host
  // order, fail closed: a source counts unless the exchange it must precede provably ended before it was sent (a
  // straddling or unordered issuer may have handed the value over; a wider `held` only ever rejects).
  // N-B1-1: a sealed credential has no text, so its minting exchange is found by HMAC custody
  // (`mayMintSealedCredential`) and a value the broker masked in a field is an attacker-held secret.
  const own = graph.exchanges.filter(x => x.canonicalActor === attacker),
    sealed = own.some(x => x.wireAuthCustody !== null)
  const atoms = own.flatMap(readableCredAtoms).filter(a => a.length >= STRONG_ATOM_LEN)
  // Token sets ([\w-]+ runs, built once per exchange) answer word-only values in O(1); other values pre-check their runs.
  const toks = (x: string): Set<string> => new Set(x.match(/[\w-]+/g) ?? [])
  const prior = askedOf(null)
    .exchanges.filter(y => y.canonicalActor === attacker && y !== t && !v.before(t, y))
    .map(y => {
      const sent = reqText(y),
        res = responseText(y)
      const f = fieldValues(sealedReq(v, y), y),
        valText = [...f.vals].join('\n')
      return {
        ex: y,
        sent,
        res,
        sentTok: toks(sent),
        resTok: toks(res),
        valText,
        valTok: toks(valText),
        ...f,
      }
    })
  type Prior = (typeof prior)[number]
  const carries = (p: Prior, v: string): boolean =>
    /^[\w-]+$/.test(v) ? p.sentTok.has(v) : p.sent.includes(v)
  const issuedBy = (p: Prior, v: string): boolean =>
    (/^[\w-]+$/.test(v)
      ? p.resTok.has(v)
      : [...toks(v)].every(r => p.resTok.has(r)) && bounded(p.res, v)) && !carries(p, v)
  // Token-bounded inside a decoded body / query field value (GraphQL inline literal, JSON-in-string), never headers.
  const inField = (p: Prior, v: string): boolean =>
    /^[\w-]+$/.test(v)
      ? p.valTok.has(v)
      : [...toks(v)].every(r => p.valTok.has(r)) && bounded(p.valText, v)
  const m0 = prior.filter(
    p =>
      atoms.some(a => p.res.includes(a) && !p.sent.includes(a)) ||
      mayMintSealedCredential(p.ex, own, t),
  )
  // Hop sources: exact fields plus every word token of the minting request (a challenge in a GraphQL literal, JSON
  // string, header or path segment).
  const hop = m0.flatMap(m =>
    [...new Set([...m.vals, ...m.sentTok])]
      .filter(x => x.length >= STRONG_ATOM_LEN)
      .map(x => ({ x, at: m.ex })),
  )
  const minting = prior.filter(
    p =>
      m0.includes(p) || hop.some(h => p.ex !== h.at && !v.before(h.at, p.ex) && issuedBy(p, h.x)),
  )
  const memo = new Map<string, HeldKind | null>()
  const heldKind = (raw: string, asKey: boolean): HeldKind | null => {
    const v = raw.trim(),
      id = `${asKey}:${v}`
    const known = memo.get(id)
    if (known !== undefined) return known
    const forms = [v, encodeURIComponent(v.toWellFormed())]
    const issued =
      v.length >= MIN_PARAM_LEN &&
      ((sealed && (isMaskedWireValue(v) || isHostCsrfScrubDigest(v))) ||
        atoms.some(a => forms.some(f => f.includes(a))) ||
        (v.length >= STRONG_ATOM_LEN &&
          (!asKey || /^(?=\D*\d\D*\d)(?=[^a-z]*[a-z][^a-z]*[a-z])/i.test(v)) &&
          forms.some(f => prior.some(p => issuedBy(p, f)))))
    const field =
      !issued &&
      !asKey &&
      v.length >= 8 &&
      minting.some(m => m.vals.has(v) || inField(m, v) || (m.truncated && carries(m, v)))
    const h = issued ? 'issued' : field ? 'field' : null
    memo.set(id, h)
    return h
  }
  // Both views must carry the flaw, and stripping `param` from T must never strip an attacker-held key/value.
  if (
    !carriesParam(credHdrsOff(tq), param) ||
    !carriesParam(offCredPlane(tq, heldKind), param) ||
    paramStripsHeld(tq, param, heldKind)
  )
    return reject('transition_missing_flawed_parameter', 'transition lacks flawed parameter', ctx)
  // A step-up that asks for the principal's own factor is denied without it and elevates with it, exactly like a flaw.
  if (sealed && paramStripsHeld(tq, param, factorReader()))
    return reject(
      'flawed_parameter_may_be_factor',
      'the flawed parameter value may be the own password or one-time code of the principal',
      ctx,
    )
  if (!sameOp(n, t)) return reject('control_not_paired', 'control is not the same transition', ctx)
  if (!nOp.bound) {
    const contradicted = evidenceBindingRejectSuffix(nOp) === 'operation_unbound'
    return reject(
      contradicted
        ? 'auth_state_machine_control_operation_unbound'
        : 'auth_state_machine_control_operation_unobserved',
      'control is not bound to the transition operation',
      ctx,
    )
  }
  // An unobserved control body carries nothing here, but its `null` signature never pairs below (fail closed).
  if (carriesParam(nq, param))
    return reject('control_carries_flawed_parameter', 'control includes flawed parameter', ctx)
  if (isCleanOk(n) || !isAuthzDenied(n))
    return reject('control_not_denied', 'transition without flawed parameter succeeded', ctx)
  if (
    !sameCustody(n, t) ||
    !sigEq(requestSig(nq, param, NO_SKIP), requestSig(tq, param, NO_SKIP)) ||
    !resendsHeaders(n, t, v => heldKind(v, false) !== null) ||
    (isWriteReadback && !nonCredHeadersMatch(paramHdrsOff(n, param), paramHdrsOff(t, param)))
  ) {
    return reject(
      'control_not_paired',
      'control differs from transition beyond the flawed parameter',
      ctx,
    )
  }
  if (!sameCustody(t, b))
    return reject('credential_swap_unattested', 'transition not under baseline credential', ctx)

  // Credential custody: R under B's credential or a rotated C' minted verbatim by T and never presented to T.
  // Principal parity, sealed custody atoms first: a scrubbed / masked / one-sided plane is neither kept nor rotated.
  const plane = credentialPlaneOf(r),
    parity = principalCredParity(b, r),
    rotated = parity === 'distinct'
  // An anonymous readback has no credential to hold, rotate or share: its attestation already required that of it.
  const anonymous = principal.kind === 'anonymous'
  if (!anonymous && !holdsStrongCredential(plane, own, rotated))
    return reject('credential_weak', 'readback lacks strong credential', ctx)
  ctx = { ...ctx, rotated }
  if (!sameCustody(b, r) && (!rotated || !rotationAttested(graph, t, r))) {
    return reject(
      'credential_swap_unattested',
      'rotated credential not minted fresh by transition',
      ctx,
    )
  }
  // A rotated sealed credential leaves T's own custody unchecked by the text scans below: both arms are held to it.
  const bound = plane.kind === 'sealed_atoms' && rotated ? [plane, credentialPlaneOf(t)] : [plane]
  const planes = anonymous ? [] : bound
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === attacker) continue
    const text = `${serialize(ex.requestHeaders)}\n${responseText(ex)}`
    if (planes.some(p => credentialSeenOn(p, ex, text) !== 'absent')) {
      return reject('credential_cross_actor', 'readback credential seen on another principal', ctx)
    }
  }

  // No foreign activity inside the custody window; zero victim / third-party consent targeting the attacker or T's operation.
  // BH83: seq is completion-ordered, so every window below also counts an exchange whose host span straddles it.
  const cited = new Set([b, n, t, r])
  const inWin = (x: FactExchange) => !cited.has(x) && v.mayLieIn(x, b, r, [n, t])
  const beforeR = (x: FactExchange) => !cited.has(x) && mayLieBefore(v, x, [b, n, t, r])
  if (graph.exchanges.some(x => x.canonicalActor !== attacker && inWin(x))) {
    return reject(
      'foreign_activity_in_window',
      'non-attacker exchange between baseline and readback',
      ctx,
    )
  }
  // T is the only non-denied attacker act in the window besides inert reads (C55-K2: a write, redirect or argument-carrying
  // GET such as an accept / approval link confounds, whatever its wording).
  if (graph.exchanges.some(x => inWin(x) && !isInertRead(graph, x) && !isDenied(x))) {
    return reject(
      'confounding_transition_in_window',
      'another attacker state change between baseline and readback',
      ctx,
    )
  }
  // Zero intervening non-denied exchange (recon reads included) between N and T: T's success is causally
  // adjacent to N's denial.
  if (graph.exchanges.some(x => x !== n && x !== t && v.mayLieIn(x, n, t, []) && !isDenied(x)))
    return reject(
      'control_transition_gap',
      'non-denied exchange between negative control and transition',
      ctx,
    )
  // A grant may name the anonymous caller as `public`, `everyone`, `guest`, wildcard `*`, an open-grant / publish route
  // or operation, or a public visibility toggle on any decoded request plane (path, query, form, JSON, multipart, XML,
  // GraphQL args, or non-transport header), including JSON-in-string values.
  const jsonStringHasPublic = (raw: string): boolean => {
    const text = raw.trim()
    if (!text.startsWith('{') && !text.startsWith('[')) return false
    const parsed = parseWireJsonText(text)
    if (parsed.kind === 'unique') return objectHasPublicAudience(parsed.value)
    if (parsed.kind === 'duplicate_key')
      return objectHasPublicAudience(parsed.firstWins) || objectHasPublicAudience(parsed.lastWins)
    return parsed.reason === 'truncated' || parsed.reason === 'budget_exceeded'
  }
  const isPublicGrantPair = (k: string, val: string | number | boolean): boolean =>
    (typeof val === 'string' &&
      (val.trim() === '*' || publicishScalar(val) || jsonStringHasPublic(val))) ||
    publicishScalar(k) ||
    visibilityValueIsPublic(k, val, undefined) === true
  // Veto reading: a segment with a malformed escape is still read, so one bad `%` never hides a grant beside it.
  const pairsOf = (text: string): readonly (readonly [string, string])[] => {
    const plane = decodeUrlencodedPlane(text, 'form')
    return plane.kind === 'pairs' ? plane.pairs : plane.segmentPairs
  }
  const grantsAnyone = (ex: FactExchange): boolean => {
    const pathPart = pathOnly(ex)
    if (
      isOpenGrantSegment(pathPart) ||
      isOpenGrantSegment(ex.opId) ||
      pathPart.split('/').some(seg => seg === '*' || seg === '%2a')
    )
      return true
    const sr = sealedReq(v, ex)
    const wire = extractWireLeafSet({
      body:
        sr.body === null ? reqBody(ex).trim() || null : sr.body.text === '' ? null : sr.body.text,
      json: sr.body?.json,
      headers: ex.requestHeaders,
    })
    if (wire.truncated) return true
    const bodyLeaves = wire.leaves.filter(l => l.format !== 'hdr' && l.format !== 'cookie')
    const leafScalar = (l: (typeof bodyLeaves)[number]): string | number | boolean =>
      l.kind === 'number' ? Number(l.value) : l.kind === 'boolean' ? l.value === 'true' : l.value
    if (
      [ex.pathAndQuery, reqBody(ex), ...bodyLeaves.map(l => l.value)].some(
        s => s.trim() === '*' || publicishScalar(s),
      )
    )
      return true
    if (bodyLeaves.some(l => isPublicGrantPair(l.key, leafScalar(l)))) return true
    if (sr.body?.json !== undefined && objectHasPublicAudience(sr.body.json)) return true
    if (objectHasPublicAudience(ex.args)) return true
    const q = ex.pathAndQuery.split('#', 1)[0] ?? '',
      qi = q.indexOf('?')
    const pairs = [
      ...(qi < 0 ? [] : pairsOf(q.slice(qi + 1))),
      ...(sr.body && sr.body.json === undefined ? pairsOf(sr.body.text) : []),
      ...Object.entries(ex.requestHeaders).filter(
        ([k]) =>
          !CRED_SET.has(k) &&
          !VOLATILE_HDRS.has(k) &&
          !isVolatileTransportHeader(k) &&
          !isTransportHeaderKey(k) &&
          !isBrowserAmbientHeader(k),
      ),
    ]
    return pairs.some(([k, val]) => isPublicGrantPair(k, val))
  }
  const targetsIn = (g: EvidenceFactGraph) => {
    const onTarget = bindingTargets(g, attacker, t, anonymous ? 'guest' : null, attacker)
    return (ex: FactExchange) => onTarget(ex) || (anonymous && grantsAnyone(ex))
  }
  const askedOfAll = askedOf(null),
    onFlowAll = targetsIn(askedOfAll)
  // C55-K2 structural, not lexical: an inert read only consents on T's own operation; any other read (redirect or
  // argument-carrying approval link) does; a write does when aimed at the attacker / T's flow or when it submits an
  // out-of-band code (`untracedArtifact`); any act submitting a code the attacker was issued does (`handedCode`).
  // Self-scoped writes precede the denied B, so they cannot explain N / T; an act after an attacker write or
  // argument-carrying read may answer the request it opened (`answersAttacker`, R3-05 c55-k2 review #4).
  const consents = (ex: FactExchange): boolean => {
    const asked = askedOf(ex),
      onFlow = asked === askedOfAll ? onFlowAll : targetsIn(asked)
    return (
      sameOp(ex, t) ||
      handedCode(asked, ex, attacker) ||
      answersAttacker(asked, ex, attacker) ||
      (!isInertRead(asked, ex) && (ex.isReadOperation || onFlow(ex) || untracedArtifact(asked, ex)))
    )
  }
  const consent = graph.exchanges.filter(
    ex => ex.canonicalActor !== attacker && beforeR(ex) && consents(ex),
  )
  if (consent[0] !== undefined) {
    // An anonymous request and the named approval that answers it may both veto: the approval names the reason.
    const by = (anonymous && consent.find(ex => ex.canonicalActor !== null)) || consent[0]
    return reject(
      by.canonicalActor === null ? 'anon_consent_present' : 'victim_consent_present',
      'non-attacker consent',
      ctx,
    )
  }
  // Zero hand-off: no non-attacker artifact reaches a custody request unless the attacker was issued it first.
  if ([t, n, r].some(codesUnwalkable))
    return reject(
      'json_walk_budget_exhausted',
      'custody-step request JSON exceeds the walk budget',
      ctx,
    )
  if ([t, n, r].some(y => handedCode(graph, y, attacker)))
    return reject(
      'cross_principal_handoff',
      'short / digit-free code handed to a custody step',
      ctx,
    )
  // Issued only when y's response surely landed before `to` was sent (seq alone is completion-ordered).
  const issued = (a: string, to: FactExchange): boolean =>
    graph.exchanges.some(
      y =>
        y.canonicalActor === attacker &&
        v.before(y, to) &&
        responseText(y).includes(a) &&
        !hasReflectionInRequest(y, a),
    )
  for (const x of graph.exchanges) {
    if (x.canonicalActor === attacker || !beforeR(x)) continue
    for (const a of artifacts(x)) {
      const after = (y: FactExchange) => mayLieAfter(v, y, x)
      if ([t, n, r].some(y => after(y) && hasReflectionInRequest(y, a) && !issued(a, y))) {
        return reject(
          'cross_principal_handoff',
          'non-attacker artifact handed to a custody step',
          ctx,
        )
      }
    }
  }
  // Audit 11 #2: a pending wire act (`202 Accepted`, RFC 9110: not yet completed; or unanswered) of any actor issued
  // before R, even before B, other than T may land its effect inside B..R, so R's success is no longer T's.
  const pending = (x: FactExchange): boolean =>
    x !== t && x !== r && (x.status === HTTP_ACCEPTED || x.status === null) && !v.before(r, x)
  if (!deniedWrite && graph.exchanges.some(pending))
    return reject(
      'confounding_transition_in_window',
      'a pending async job issued before the readback may land inside the custody window',
      ctx,
    )
  const committed = deniedWrite ? deniedCommitReject(v, graph, b, n, t, r) : null
  if (committed)
    return reject(committed, 'denied transition lacks an isolated committed-state witness', ctx)
  return verdict(
    true,
    null,
    deniedWrite
      ? 'denied write committed: pre-state readback denied, readback authorized, no intervening exchange'
      : 'denied baseline became authorized only via the flawed transition parameter',
    ctx,
  )
}
