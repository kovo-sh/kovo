/**
 * C27-W1-K3 Auth State-Machine Custody oracle (`auth_state_machine` / `denied_transition_readback`). Pure, sync, fail-closed.
 * Confirms a multi-step auth / invite / reset / 2-hop privilege transition only with strict chronological custody, all under
 * the attacker on one origin: baseline B (denied) -> transition T (2xx/3xx, carries the flawed parameter) -> readback R
 * (same shape as B, now a clean 2xx). A paired negative control N (same operation as T without the flawed parameter, strictly
 * B < N < T with no non-denied exchange between N and T) must fail. R runs under B's credential or a rotated C' minted verbatim in T's response (Set-Cookie / JSON token); C'
 * never appears on another principal's exchange. No non-attacker exchange inside the B..R window and no victim / third-party
 * consent anywhere targeting the attacker or T's operation.
 * C-DENIED-COMMIT: a write T answered 401 / 403 confirms only as a committed side effect (`deniedCommitReject`).
 */
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import {
  hasReflectionInRequest,
  isHttp2xx,
  isHttpAuthDenied,
  isHttpDeniedOrNotFound,
  isNotFoundOutcome,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationRequirement,
} from '../support/evidence-binding.ts'
import {
  artifacts,
  bindingTargets,
  answersAttacker,
  CRED_HDRS,
  credAtoms,
  credKey,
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
import { extractWireLeafSet } from '../wire-leaves.ts'
import { mayLieInWindow, precedes } from '../support/host-window.ts'

export interface AuthStateMachineClaim {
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

const STRONG_ATOM_LEN = 12,
  MIN_PARAM_LEN = 4 // aligned with hasReflectionInRequest's 4-char floor so encoded short parameters cannot escape both checks
const CRED_SET: ReadonlySet<string> = new Set(CRED_HDRS),
  NO_SKIP: ReadonlySet<string> = new Set()
/** Per-request volatile headers excluded from control / readback parity. */
const VOLATILE_HDRS: ReadonlySet<string> = new Set(
  'date x-request-id x-correlation-id traceparent tracestate content-length idempotency-key x-csrf-token x-xsrf-token'.split(
    ' ',
  ),
)

type Ctx = {
  attacker?: string
  b?: FactExchange | undefined
  t?: FactExchange | undefined
  n?: FactExchange | undefined
  r?: FactExchange | undefined
  rotated?: boolean
}

const isRec = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const sameOp = (a: FactExchange, b: FactExchange): boolean =>
  a.origin === b.origin && a.method === b.method && pathOnly(a) === pathOnly(b)
const sameShape = (a: FactExchange, b: FactExchange): boolean =>
  sameOp(a, b) && a.pathAndQuery === b.pathAndQuery && reqBody(a) === reqBody(b)
const isCleanOk = (ex: FactExchange): boolean =>
  isHttp2xx(ex.status) &&
  ex.semanticOutcome === 'ok' &&
  !ex.hasTypedDenialError &&
  !ex.isMasked &&
  !ex.isJobStub
/** Authorization denial only: a soft-200 error / invalid body is not a denied baseline or control. */
const isDenied = (ex: FactExchange): boolean =>
  isHttpDeniedOrNotFound(ex.status) ||
  ex.hasTypedDenialError ||
  (isHttp2xx(ex.status) && (ex.semanticOutcome === 'denied' || ex.semanticOutcome === 'not_found'))
/** BH51: B / N custody denial of an existing object; a not-found baseline is an absent object, never a delta. */
const isAuthzDenied = (ex: FactExchange): boolean =>
  isDenied(ex) && !isNotFoundOutcome(ex) && ex.semanticOutcome !== 'not_found'
/** Canonical request minus the flawed parameter (key or value) and `skip` headers: N must equal T but for the parameter. */
function requestSig(ex: FactExchange, param: string, skip: ReadonlySet<string>): string {
  const d = param.toLowerCase()
  const keep = ([k, v]: readonly [string, unknown]): boolean =>
    k.toLowerCase() !== d && !(typeof v === 'string' && v.toLowerCase() === d)
  const strip = (v: unknown, depth: number): unknown =>
    depth > 6
      ? v
      : Array.isArray(v)
        ? v.map(x => strip(x, depth + 1))
        : isRec(v)
          ? Object.entries(v)
              .filter(keep)
              .sort(([a], [b]) => (a < b ? -1 : 1))
              .map(([k, x]) => [k, strip(x, depth + 1)])
          : v
  const pairs = (q: string): string[] =>
    [...new URLSearchParams(q)]
      .filter(keep)
      .map(kv => kv.join('='))
      .sort()
  const q = ex.pathAndQuery.split('#', 1)[0] ?? '',
    qi = q.indexOf('?')
  const hdrs = Object.entries(ex.requestHeaders)
    .filter(([k]) => !skip.has(k) && !VOLATILE_HDRS.has(k))
    .filter(keep)
    .sort()
  return serialize([
    pathOnly(ex),
    qi < 0 ? [] : pairs(q.slice(qi + 1)),
    ex.requestJson !== undefined ? strip(ex.requestJson, 0) : pairs(ex.requestBody ?? ''),
    hdrs,
  ])
}
/** Stripping the parameter (URL/form-decoded key or exact value, JSON, headers) changes the request, or it is reflected. */
const carriesParam = (ex: FactExchange, param: string): boolean =>
  requestSig(ex, param, NO_SKIP) !== requestSig(ex, '\u0000', NO_SKIP) ||
  hasReflectionInRequest(ex, param)
/** Main's credential-plane view: credential / volatile headers (and `gone` header values) stripped, everything else raw. */
const credHdrsOff = (
  ex: FactExchange,
  gone: (v: unknown) => boolean = () => false,
): FactExchange => ({
  ...ex,
  requestHeaders: Object.fromEntries(
    Object.entries(ex.requestHeaders).filter(
      ([k, x]) => !CRED_SET.has(k) && !VOLATILE_HDRS.has(k) && !gone(x),
    ),
  ),
})
/** T's view off the credential plane: credential / volatile headers and every request field whose value is `held` (an
 * attacker-held secret: issued CSRF token / nonce, own session, login password) are never the flawed parameter (BH65). A
 * nested container holding such a value (a token envelope) or left empty is dropped with its key; content past the walk
 * depth counts as absent (fail closed). */
function offCredPlane(
  ex: FactExchange,
  held: (v: string, asKey: boolean) => boolean,
): FactExchange {
  const gone = (v: unknown): boolean =>
    (typeof v === 'string' || typeof v === 'number') && held(String(v), false)
  const drop = ([k, x]: readonly [string, unknown], keyed = true): boolean =>
    gone(x) || (keyed && held(k, true))
  const strip = (v: unknown, depth: number): unknown => {
    if (depth > 6) return null
    const keyed = isRec(v)
    const kids = Array.isArray(v) || keyed ? Object.entries(v) : null
    if (!kids) return v
    if (depth > 0 && kids.some(e => drop(e, keyed))) return undefined
    const kept = kids
      .filter(e => !drop(e, keyed))
      .map(([k, x]) => [k, strip(x, depth + 1)] as const)
      .filter(([, x]) => x !== undefined)
    if (kids.length > 0 && kept.length === 0) return undefined
    return keyed ? Object.fromEntries(kept) : kept.map(([, x]) => x)
  }
  // Raw `&` segments are kept byte-for-byte: re-encoding (space -> `+`, JSON re-serialization) must never mint a needle
  // the raw request lacks (R3-05: byte-identical arms confirmed via a whitespace-free re-serialized body).
  const form = (q: string): string =>
    q
      .split('&')
      .filter(seg => [...new URLSearchParams(seg)].every(e => !drop(e)))
      .join('&')
  const q = ex.pathAndQuery.split('#', 1)[0] ?? '',
    qi = q.indexOf('?')
  const fq = qi < 0 ? q : `${q.slice(0, qi)}?${form(q.slice(qi + 1))}`
  const json =
    ex.requestJson === undefined
      ? undefined
      : gone(ex.requestJson)
        ? null
        : (strip(ex.requestJson, 0) ?? null)
  const jsonBody = serialize(json) === serialize(ex.requestJson) ? ex.requestBody : serialize(json)
  return {
    ...credHdrsOff(ex, gone),
    pathAndQuery: fq === q ? ex.pathAndQuery : fq,
    requestJson: json,
    requestBody: json !== undefined ? jsonBody : ex.requestBody && form(ex.requestBody),
  }
}
const reqText = (ex: FactExchange): string =>
  `${ex.pathAndQuery}\n${serialize(ex.requestHeaders)}\n${reqBody(ex)}`
/** Exact decoded request body (shared wire-leaf decoder: JSON / form / multipart / XML ...) and query field values plus an
 * RFC 7617 Basic password; `truncated` when the decoder hit a ceiling (callers fail closed on raw containment). */
function fieldValues(ex: FactExchange): { vals: Set<string>; truncated: boolean } {
  const wire = extractWireLeafSet({
    body: ex.requestBody,
    json: ex.requestJson,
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
  return { vals, truncated: wire.truncated }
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
const reject = (stage: string, reason: string, ctx?: Ctx): AuthStateMachineVerdict =>
  verdict(false, stage, reason, ctx)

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
  graph: EvidenceFactGraph,
  b: FactExchange,
  n: FactExchange,
  t: FactExchange,
  r: FactExchange,
): string | null {
  if (credKey(b) !== credKey(r)) return 'denied_commit_credential_rotated'
  // R3-05: an async job stub of any actor issued before R (even before B) may land its effect inside M..R.
  if (graph.exchanges.some(x => x !== t && x.isJobStub && !precedes(r, x)))
    return 'denied_commit_intervening_mutation'
  const sig = requestSig(b, '\u0000', CRED_SET)
  const pre = graph.exchanges.filter(
    m =>
      m !== b &&
      m !== r &&
      m.canonicalActor === b.canonicalActor &&
      credKey(m) === credKey(b) &&
      sameShape(b, m) &&
      requestSig(m, '\u0000', CRED_SET) === sig &&
      bindEvidence([operationRequirement(b, m)]).bound &&
      precedes(n, m) &&
      precedes(m, t) &&
      !isCleanOk(m) &&
      isAuthzDenied(m),
  )
  if (pre.length === 0) return 'denied_commit_prestate_unwitnessed'
  const isolated = (m: FactExchange): boolean =>
    !graph.exchanges.some(
      x =>
        x !== m &&
        x !== t &&
        x !== r &&
        mayLieInWindow(x, m, r, [t]) &&
        !(x.canonicalActor === b.canonicalActor && isInertRead(graph, x)),
    )
  return pre.some(isolated) ? null : 'denied_commit_intervening_mutation'
}

export function evaluateAuthStateMachineOracle(
  input: AuthStateMachineInput,
): AuthStateMachineVerdict {
  if (!isRec(input) || !isRec(input.graph) || !isRec(input.claim))
    return reject('input_malformed', 'need graph and claim')
  const { graph, claim } = input
  if (!graph.integrity?.ok) return reject('graph_integrity', 'graph integrity failed')
  const attacker = norm(claim.attackerPrincipal)
  if (!attacker) return reject('principal_missing', 'attacker undeclared')
  const param = typeof claim.flawedParameter === 'string' ? claim.flawedParameter.trim() : ''
  if (param.length < MIN_PARAM_LEN)
    return reject('flawed_parameter_missing', 'flawed parameter undeclared or too short', {
      attacker,
    })
  const get = (id: unknown): FactExchange | undefined =>
    typeof id === 'string' ? graph.exchangesById.get(id) : undefined
  const b = get(claim.baselineExchangeId),
    t = get(claim.transitionExchangeId)
  const n = get(claim.controlExchangeId),
    r = get(claim.readbackExchangeId)
  let ctx: Ctx = { attacker, b, t, n, r }
  if (!b || !t || !n || !r)
    return reject('custody_step_missing', 'baseline, transition, control or readback absent', ctx)
  if (new Set([b, t, n, r]).size !== 4)
    return reject('custody_step_aliased', 'custody steps must be distinct exchanges', ctx)
  if ([b, t, n, r].some(x => x.canonicalActor !== attacker))
    return reject('actor_not_attacker', 'custody step not attacker', ctx)
  if ([t, n, r].some(x => x.origin !== b.origin))
    return reject('origin_mismatch', 'origins differ', ctx)

  // Chronology (DA2 L06 P0-3): strict B -> N -> T -> R. N must precede T so a single-use transition's own post-transition
  // denial (B -> T -> N -> R) can never serve as its negative control.
  if (!(b.seq < t.seq && t.seq < r.seq))
    return reject('custody_out_of_order', 'need baseline < transition < readback', ctx)
  if (n.seq >= r.seq)
    return reject('control_after_readback', 'negative control not before readback', ctx)
  if (!(b.seq < n.seq && n.seq < t.seq))
    return reject('control_not_before_transition', 'need baseline < control < transition', ctx)
  // BH83: seq is completion-ordered; each custody step must also end before the next is sent (host spans).
  if (!precedes(b, n) || !precedes(n, t))
    return reject('control_not_before_transition', 'custody steps overlap on host spans', ctx)
  if (!precedes(t, r))
    return reject('custody_out_of_order', 'custody steps overlap on host spans', ctx)

  // Baseline denied; readback the same shape and clean. C-BIND-2D: R and N bind B's / T's decoded operation.
  const rOp = bindEvidence([operationRequirement(b, r)]),
    nOp = bindEvidence([operationRequirement(t, n)])
  if (!sameShape(b, r) || requestSig(b, '\u0000', CRED_SET) !== requestSig(r, '\u0000', CRED_SET)) {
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
  if (!r.isReadOperation) return reject('readback_not_read', 'readback is not a read', ctx)
  if (!isCleanOk(r)) return reject('readback_not_ok', 'readback not a clean 2xx', ctx)

  // Transition succeeded with the flawed parameter (or C-DENIED-COMMIT: a denied write whose effect R shows committed);
  // paired control (same op, without it) failed.
  const deniedWrite = !t.isReadOperation && isHttpAuthDenied(t.status)
  if (
    !deniedWrite &&
    !isHttp2xx(t.status) &&
    !(typeof t.status === 'number' && t.status >= 300 && t.status < 400)
  ) {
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
  // or that issued a value a later minting exchange carried (one MFA-challenge hop).
  const atoms = graph.exchanges
    .filter(x => x.canonicalActor === attacker)
    .flatMap(credAtoms)
    .filter(a => a.length >= STRONG_ATOM_LEN)
  // Token sets ([\w-]+ runs, built once per exchange) answer word-only values in O(1); other values pre-check their runs.
  const toks = (x: string): Set<string> => new Set(x.match(/[\w-]+/g) ?? [])
  const prior = graph.exchanges
    .filter(y => y.canonicalActor === attacker && y.seq < t.seq)
    .map(y => {
      const sent = reqText(y),
        res = responseText(y)
      const f = fieldValues(y),
        valText = [...f.vals].join('\n')
      return {
        seq: y.seq,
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
  const m0 = prior.filter(p => atoms.some(a => p.res.includes(a) && !p.sent.includes(a)))
  // Hop sources: exact fields plus every word token of the minting request (a challenge in a GraphQL literal, JSON
  // string, header or path segment).
  const hop = m0.flatMap(m =>
    [...new Set([...m.vals, ...m.sentTok])]
      .filter(x => x.length >= STRONG_ATOM_LEN)
      .map(x => ({ x, seq: m.seq })),
  )
  const minting = prior.filter(
    p => m0.includes(p) || hop.some(h => p.seq < h.seq && issuedBy(p, h.x)),
  )
  const memo = new Map<string, boolean>()
  const held = (raw: string, asKey: boolean): boolean => {
    const v = raw.trim(),
      id = `${asKey}:${v}`
    const known = memo.get(id)
    if (known !== undefined) return known
    const forms = [v, encodeURIComponent(v.toWellFormed())]
    const h =
      v.length >= MIN_PARAM_LEN &&
      (atoms.some(a => forms.some(f => f.includes(a))) ||
        (v.length >= STRONG_ATOM_LEN &&
          (!asKey || /^(?=\D*\d\D*\d)(?=[^a-z]*[a-z][^a-z]*[a-z])/i.test(v)) &&
          forms.some(f => prior.some(p => issuedBy(p, f)))) ||
        (!asKey &&
          v.length >= 8 &&
          minting.some(m => m.vals.has(v) || inField(m, v) || (m.truncated && carries(m, v)))))
    memo.set(id, h)
    return h
  }
  // Both views must carry the flaw: the held-stripped view never widens main's raw header-stripped view.
  if (!carriesParam(credHdrsOff(t), param) || !carriesParam(offCredPlane(t, held), param))
    return reject('transition_missing_flawed_parameter', 'transition lacks flawed parameter', ctx)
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
  if (carriesParam(n, param))
    return reject('control_carries_flawed_parameter', 'control includes flawed parameter', ctx)
  if (isCleanOk(n) || !isAuthzDenied(n))
    return reject('control_not_denied', 'transition without flawed parameter succeeded', ctx)
  if (
    credKey(n) !== credKey(t) ||
    requestSig(n, param, NO_SKIP) !== requestSig(t, param, NO_SKIP) ||
    Object.entries(t.requestHeaders).some(([k, v]) => held(v, false) && n.requestHeaders[k] !== v)
  ) {
    return reject(
      'control_not_paired',
      'control differs from transition beyond the flawed parameter',
      ctx,
    )
  }
  if (credKey(t) !== credKey(b))
    return reject('credential_swap_unattested', 'transition not under baseline credential', ctx)

  // Credential custody: R under B's credential or a rotated C' minted verbatim by T and never presented to T.
  const rAtoms = credAtoms(r)
  if (!rAtoms.some(a => a.length >= STRONG_ATOM_LEN))
    return reject('credential_weak', 'readback lacks strong credential', ctx)
  const rotated = credKey(b) !== credKey(r)
  ctx = { ...ctx, rotated }
  if (rotated && !rotationAttested(graph, t, r)) {
    return reject(
      'credential_swap_unattested',
      'rotated credential not minted fresh by transition',
      ctx,
    )
  }
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === attacker) continue
    if (
      rAtoms.some(a => serialize(ex.requestHeaders).includes(a) || responseText(ex).includes(a))
    ) {
      return reject('credential_cross_actor', 'readback credential seen on another principal', ctx)
    }
  }

  // No foreign activity inside the custody window; zero victim / third-party consent targeting the attacker or T's operation.
  // BH83: seq is completion-ordered, so every window below also counts an exchange whose host span straddles it.
  const cited = new Set([b, n, t, r])
  const inWin = (x: FactExchange) => !cited.has(x) && mayLieInWindow(x, b, r, [n, t])
  const beforeR = (x: FactExchange) => !cited.has(x) && mayLieInWindow(x, null, r, [b, n, t])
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
  if (graph.exchanges.some(x => x !== n && x !== t && mayLieInWindow(x, n, t) && !isDenied(x)))
    return reject(
      'control_transition_gap',
      'non-denied exchange between negative control and transition',
      ctx,
    )
  const onFlow = bindingTargets(graph, attacker, t, null, attacker)
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === attacker || !beforeR(ex)) continue
    // C55-K2 structural, not lexical: an inert read only consents on T's own operation; any other read (redirect or
    // argument-carrying approval link) does; a write does when aimed at the attacker / T's flow or when it submits an
    // out-of-band code (`untracedArtifact`); any act submitting a code the attacker was issued does (`handedCode`).
    // Self-scoped writes precede the denied B, so they cannot explain N / T; an act after an attacker write or
    // argument-carrying read may answer the request it opened (`answersAttacker`, R3-05 c55-k2 review #4).
    const consents =
      sameOp(ex, t) ||
      handedCode(graph, ex, attacker) ||
      answersAttacker(graph, ex, attacker) ||
      (!isInertRead(graph, ex) && (ex.isReadOperation || onFlow(ex) || untracedArtifact(graph, ex)))
    if (!consents) continue
    return reject(
      ex.canonicalActor === null ? 'anon_consent_present' : 'victim_consent_present',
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
        precedes(y, to) &&
        responseText(y).includes(a) &&
        !hasReflectionInRequest(y, a),
    )
  for (const x of graph.exchanges) {
    if (x.canonicalActor === attacker || !beforeR(x)) continue
    for (const a of artifacts(x)) {
      const after = (y: FactExchange) => mayLieInWindow(y, x, null)
      if ([t, n, r].some(y => after(y) && hasReflectionInRequest(y, a) && !issued(a, y))) {
        return reject(
          'cross_principal_handoff',
          'non-attacker artifact handed to a custody step',
          ctx,
        )
      }
    }
  }
  const committed = deniedWrite ? deniedCommitReject(graph, b, n, t, r) : null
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
