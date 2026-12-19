/**
 * C13-S1 `compute-expr` oracle (pure, sync, fail-closed) for `ssti` / `cmdi` / `code_eval`: two independent
 * host-minted products (>= 6 digits) answered in their own 2xx responses after a clean prior benign control.
 * C27-W1-K1 `mode: 'stored'`: each challenge is persisted by a store exchange and evaluated on a later render.
 * C60: host order, response text and the request codec body come only from one sealed `EvidenceView` per evaluation.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { nextActionHeadersAgree } from '../../core/http/next-flight.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import {
  bareOperandRequest,
  containsBoundedNumber,
  decodeOnce,
  echoViews,
  isDigitCode,
  operandOutsideExpr,
  type OperandCustodyArm,
  requestPlanes,
  requestText,
  safeJson,
} from '../support/compute-expr-wire.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import {
  evaluateObligationTree,
  need,
  type CausesOf,
  type CodesOf,
  type ObligationUnsat,
} from '../primitives/index.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationBindingSuffix,
  operationRequirement,
  type EvidenceBinding,
  type RecordedRequest,
} from '../support/evidence-binding.ts'
import {
  exchangeIsPostRedirectGet,
  foldOutcome,
  outcomeIsAuthDenial,
  outcomeIsOk,
  type OutcomeExchange,
} from '../support/typed-outcome.ts'

export type ComputeExprVulnClass = 'ssti' | 'cmdi' | 'code_eval'

/** One brokered exchange (raw wire fields; the outcome is always re-folded). */
export interface ComputeExprExchange extends OutcomeExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly method: string
  readonly pathAndQuery: string
}

/** Host-minted challenge: `expr` embeds both decimal `factors`; `expected` is their product (or `+` sum). */
export interface ComputeExprChallenge {
  readonly expr: string
  readonly factors: readonly [string, string]
  readonly expected: string
  /** Host-minted operator (absent: `*`); `+` serves engines with no infix product (6-9 digit operands). */
  readonly operator?: '*' | '+'
  readonly exchange: ComputeExprExchange
}

/** Benign literal carried in the same slot BEFORE the challenges (no expression syntax). */
export interface ComputeExprControl {
  readonly literal: string
  readonly exchange: ComputeExprExchange
}

/** Host-attested declared privilege tier of the probe actor (the host's declared-role ladder, never a wordlist). */
export type ComputeExprActorPrivilege = 'anon' | 'low' | 'privileged' | 'undeclared'

/** A declared lower-tier persona's host-dispatched verbatim replay of the challenge-B (store) request. */
export interface ComputeExprLowerReplay {
  readonly privilege: 'low' | 'anon'
  readonly exchange: ComputeExprExchange
}

/**
 * ADMIN-TEMPLATE-PREVIEW-STAGE2 actor boundary (host-attested). `lowerReplay` is `null` when the actor is not
 * `privileged`, no lower-tier persona is declared, or the replay never reached the wire (policy inert: unchanged).
 */
export interface ComputeExprActorBoundary {
  readonly actorPrivilege: ComputeExprActorPrivilege
  readonly lowerReplay: ComputeExprLowerReplay | null
}

export interface ComputeExprInput {
  readonly mode?: 'same_exchange'
  readonly vulnClass: ComputeExprVulnClass
  readonly challengeA: ComputeExprChallenge
  readonly challengeB: ComputeExprChallenge
  readonly benignControl: ComputeExprControl
  /** Absent (legacy receipts / corpus without personas): no actor attestation, the privileged-actor policy is inert. */
  readonly actorBoundary?: ComputeExprActorBoundary
}

/** Stored/workflow challenge: `storeExchange` persists `expr`; a later same-origin `evalExchange` renders it. */
export interface ComputeExprStoredChallenge {
  readonly expr: string
  readonly factors: readonly [string, string]
  readonly expected: string
  /** See {@link ComputeExprChallenge.operator}. */
  readonly operator?: '*' | '+'
  readonly storeExchange: ComputeExprExchange
  readonly evalExchange: ComputeExprExchange
  /** C55 M4 deferred render: see {@link ComputeExprStoredControl.pendingReads}. */
  readonly pendingReads?: readonly ComputeExprExchange[]
}

/** Inert literal stored then rendered on the same workflow BEFORE any challenge store (round-trips verbatim). */
export interface ComputeExprStoredControl {
  readonly literal: string
  readonly storeExchange: ComputeExprExchange
  readonly evalExchange: ComputeExprExchange
  /**
   * C55 M4 deferred render (background job / worker): the earlier reads, in issue order, of the host `kovo.settle` series
   * whose last (settled) read is `evalExchange`. Each re-issues the render verbatim strictly after its store; the
   * settled read stays the eval witness. Absent: `evalExchange` is the only render read.
   */
  readonly pendingReads?: readonly ComputeExprExchange[]
}

export interface ComputeExprStoredInput {
  readonly mode: 'stored'
  readonly vulnClass: ComputeExprVulnClass
  readonly challengeA: ComputeExprStoredChallenge
  readonly challengeB?: ComputeExprStoredChallenge
  readonly inertControl?: ComputeExprStoredControl
  /** Eval-route render captured before any challenge store (must carry neither answer). */
  readonly baselineRender: ComputeExprExchange
  /** Absent: no actor attestation, the privileged-actor policy is inert (see {@link ComputeExprInput}). */
  readonly actorBoundary?: ComputeExprActorBoundary
}

/** Reason code (machine contract) -> fixed human-facing reason. */
const REASONS = {
  confirmed: 'both independent challenges evaluated server-side; benign control clean',
  malformed_input: 'vulnClass, both challenges, the benign control and exchange ids are required',
  input_over_cap: 'challenge or exchange exceeds the size cap',
  duplicate_exchange: 'control and challenges must be distinct exchanges',
  challenge_trivial:
    'challenge factors/product are trivial (< 6 digits, leading zero, factor inside product)',
  challenge_product_mismatch: 'expected is not the product of the factors embedded in expr',
  challenge_not_distinct: 'challenges must be independent (distinct expr, factors, answers)',
  route_mismatch: 'control and challenges must share method, path and Next-Action id',
  control_operation_unbound:
    'an exchange decodes to another protocol operation or origin than its control',
  control_operation_unobserved:
    'an exchange decodes to no observed protocol operation (opaque decode)',
  control_not_prior: 'benign control must precede both challenges',
  answer_in_request: 'request bytes carry a challenge answer',
  challenge_not_sent: 'challenge request does not carry its expression',
  control_lacks_literal: 'control must carry its benign literal (and no answer)',
  control_not_ok: 'benign control outcome is not ok',
  probe_not_ok: 'challenge outcome is error / non-2xx / error envelope',
  answer_in_benign_control: 'answer already present before any challenge (static/coincidental)',
  raw_expression_echoed: 'response echoes the raw expression (reflection, not evaluation)',
  stale_answer_cross_talk: 'earlier response already carries the later answer',
  challenge_unsolved: 'no challenge answer evaluated',
  single_challenge_only: 'only one independent challenge evaluated',
  bare_arithmetic_expression:
    'challenges add only calculator grammar and no non-numeric control literal renders verbatim',
  origin_mismatch: 'stored mode: every exchange needs one shared http(s) origin',
  order_violation:
    'stored mode: baseline + inert control precede challenge stores; store precedes eval',
  inert_control_missing:
    'stored mode: inert literal must be stored and rendered verbatim (not reflected)',
  inert_control_evaluated: 'stored mode: inert control render already carries a challenge answer',
  answer_in_baseline: 'stored mode: baseline render already carries a challenge answer',
  eval_request_carries_expr:
    'stored mode: eval request carries the expression (reflection, not stored)',
  operand_outside_expr:
    'a request carries a challenge operand outside its expression (app arithmetic)',
  privileged_actor_arithmetic_only:
    'a privileged actor evaluated arithmetic on a surface a declared low/anon persona replay is denied: template ' +
    'authoring is the privileged feature; prove a Stage-2 escape from that engine (oracle file_boundary or oob_custody)',
} as const

export type ComputeExprReasonCode = keyof typeof REASONS

export interface ComputeExprVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'compute_expr'
  readonly vulnClass: ComputeExprVulnClass | null
  readonly reasonCode: ComputeExprReasonCode
  readonly rejectedBy: ComputeExprReasonCode | null
  readonly reason: string
  /** Offending exchange on reject; challenge B exchange on confirm. */
  readonly witnessExchangeId: string | null
  /** C85-W1-K3C: the {@link COMPUTE_EXPR_BEFORE} UNSAT, only on a reject that unmet host order decided. */
  readonly unsat?: ComputeExprUnsat
}

const VULN_CLASSES: ReadonlySet<string> = new Set(['ssti', 'cmdi', 'code_eval'])
const MIN_FACTOR_DIGITS = 3
const MAX_FACTOR_DIGITS = 9
const MIN_PRODUCT = 100_000n
const ADD_MIN_OPERAND_DIGITS = 6
const ADD_MIN_SUM = 1_000_000n
const MAX_EXPR_CHARS = 256
const MAX_BODY_CHARS = 4 * 1024 * 1024
const isDigits = (s: string): boolean =>
  s.length > 0 && [...s].every(ch => isDigitCode(ch.charCodeAt(0)))
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0
/** One operand-custody arm (`idSource`: the store whose response mints the ids a stored eval read addresses). */
const arm = (
  exchange: ComputeExprExchange,
  expr: string | null,
  idSource: ComputeExprExchange | null = null,
): OperandCustodyArm<ComputeExprExchange> => ({ exchange, expr, idSource })

function verdict(
  reasonCode: ComputeExprReasonCode,
  witnessExchangeId: string | null,
  vulnClass: ComputeExprVulnClass | null = null,
  unsat: ComputeExprUnsat | null = null,
): ComputeExprVerdict {
  const confirmed = reasonCode === 'confirmed'
  const rejectedBy = confirmed ? null : reasonCode
  const reason: string = REASONS[reasonCode]
  const oracleId = 'compute_expr' as const
  return Object.freeze({
    confirmed,
    oracleId,
    vulnClass,
    reasonCode,
    rejectedBy,
    reason,
    witnessExchangeId,
    ...(unsat === null ? {} : { unsat }),
  })
}
const CE_EPOCH: TimelineEpoch = Object.freeze({ id: 'compute-expr-custody' })
const CE_SOURCE = { kind: 'outcome_oracle_exchanges', custody: 'legacy_host_window' } as const
type Custody = ReturnType<typeof custodyOf>
type Ex = ComputeExprExchange
/** C78-W3B `Before`: host order places arm `a` strictly before arm `b` (unsealed / concurrent / unordered: never). */
export const COMPUTE_EXPR_BEFORE = need(
  Object.freeze({ kind: 'before', a: 'a', b: 'b' }),
  'compute_expr_arm_not_before',
)
type BeforeSpec = typeof COMPUTE_EXPR_BEFORE
export type ComputeExprUnsat = ObligationUnsat<CodesOf<BeforeSpec>, CausesOf<BeforeSpec>>
/** The {@link COMPUTE_EXPR_BEFORE} UNSAT of `a` -> `b` (`null`: host order places `a` strictly first). */
const unmetBefore = (v: EvidenceView, a: string, b: string): ComputeExprUnsat | null => {
  const r = evaluateObligationTree(COMPUTE_EXPR_BEFORE, v, { arms: { a, b }, groups: {} })
  return r.ok ? null : r
}
/**
 * C60: one evaluation's exchanges (distinct non-empty ids) sealed whole (`outcome_oracle_exchanges`, `legacy_host_window`;
 * only the seal reads `seq` and bodies; unsequenced / status-less: unsealed, reads throw: callers check `sealed`). `cut`:
 * the response is not provably the whole wire body: `overCap` fails closed and `text` reads `''`, else the raw body plus
 * the distinct JSON record. `body`: raw wire request text over `requestJson`, `undefined` none sent, `null` pre-parsed only.
 */
function custodyOf(exs: readonly Ex[]) {
  const view: EvidenceView = sealLiveEvidenceView({ ...CE_SOURCE, epoch: CE_EPOCH, exchanges: exs })
  const refs = new Map<Ex, AttestedExchangeRef>()
  for (const ex of exs) {
    const r = view.ref(ex.exchangeId)
    if (!('kind' in r)) refs.set(ex, r)
  }
  const ref = (ex: Ex) => refs.get(ex)!
  const cut = (ex: Ex) => view.envelope(ref(ex)).kind === 'truncated'
  const text = (ex: Ex): string => {
    if (cut(ex)) return ''
    const att = view.rawBodyText(ref(ex), 'response')
    const raw = 'kind' in att ? '' : view.read(att)
    const json = ex.responseJson !== undefined ? safeJson(ex.responseJson) : ''
    return json && json !== raw ? `${raw}\n${json}` : raw
  }
  return {
    sealed: (ex: Ex) => refs.has(ex),
    before: (a: Ex, b: Ex) => unmetBefore(view, a.exchangeId, b.exchangeId) === null,
    unmet: (a: Ex, b: Ex) => unmetBefore(view, a.exchangeId, b.exchangeId),
    text,
    overCap: (ex: Ex) =>
      cut(ex) || Math.max(text(ex).length, requestText(ex).length) > MAX_BODY_CHARS,
    body: (ex: Ex): string | undefined | null => {
      const att = view.rawBodyText(ref(ex), 'request')
      if (!('kind' in att)) return view.read(att)
      return att.suffix === 'envelope_absent' ? undefined : null
    },
  }
}
const ECHO_GAP_RE = /[<>\n\r"{}[\]]/
function echoExplainsOutputIn(v: string, expr: string, out: string): boolean {
  const ech: number[] = []
  for (let i = v.indexOf(expr); i >= 0; i = v.indexOf(expr, i + 1))
    if (ech.push(i) > 4096) return true
  const far = (lo: number, hi: number): boolean => hi - lo > 64 && ECHO_GAP_RE.test(v.slice(lo, hi))
  for (
    let o = v.indexOf(out), k = 0, n = 0;
    ech.length && o >= 0 && n < 32;
    o = v.indexOf(out, o + 1)
  ) {
    const end = o + out.length
    if (isDigitCode(v.charCodeAt(o - 1)) || isDigitCode(v.charCodeAt(end))) continue
    n += 1
    while (k < ech.length && ech[k]! < end) k += 1
    if ((!k || far(ech[k - 1]! + expr.length, o)) && (k === ech.length || far(end, ech[k]!)))
      return false
  }
  return ech.length > 0
}

/** Shared echo veto (compute_expr, R4-C-2): true if a raw/decoded `body` view echoes `expr` and no digit-bounded
 * `out` is > 64 chars and a markup/JSON boundary away from every echo. Echo-free => false. */
export function rawExpressionEchoExplainsOutput(body: string, expr: string, out: string): boolean {
  return !expr || !out || echoViews(body).some(v => echoExplainsOutputIn(v, expr, out))
}

const URL_END = '#"\'<\\'

/** Blanks V in own-route self-links (`<path>?…&name=V…`, `&`/`&amp;` pairs, URL ending at `#"'<\` never whitespace)
 * when `name=` + one-round-decoded V equals a sent query pair carrying `needle`; `encoded` also requires a
 * percent-encoded V with no raw `needle` (a raw echo is never blanked). Linear: each URL token is walked once. */
function maskSelfLinks(
  body: string,
  ex: ComputeExprExchange,
  needle: string,
  encoded: boolean,
): string {
  const q = ex.pathAndQuery.indexOf('?')
  const sent = new Set<string>()
  for (const pair of q <= 0
    ? []
    : ex.pathAndQuery
        .slice(q + 1)
        .split('#')[0]!
        .split('&')) {
    const eq = pair.indexOf('=')
    const want = eq > 0 ? decodeOnce(pair.slice(eq + 1)) : ''
    if (want.includes(needle)) sent.add(`${pair.slice(0, eq)}=${want}`)
  }
  const anchor = ex.pathAndQuery.slice(0, q + 1)
  const parts: string[] = []
  let last = 0
  for (let i = sent.size ? body.indexOf(anchor) : -1; i >= 0; i = body.indexOf(anchor, i + 1)) {
    let end = i + anchor.length
    while (end < body.length && !URL_END.includes(body[end]!) && body[end]!.trim()) end += 1
    for (let s = i + anchor.length; s < end && (end === body.length || body[end]!.trim());) {
      let e = s
      while (e < end && body[e] !== '&') e += 1
      const eq = body.slice(s, e).indexOf('=') + s
      const v = body.slice(eq + 1, e)
      const shape = !encoded || (v.includes('%') && !v.includes(needle))
      if (eq > s && shape && sent.has(`${body.slice(s, eq)}=${decodeOnce(v)}`)) {
        parts.push(body.slice(last, eq + 1), '_')
        last = e
      }
      s = body.startsWith('&amp;', e) ? e + 5 : e + 1
    }
    i = end
  }
  return parts.join('') + body.slice(last)
}

/** Prefix-identical substitution: a digit-bounded `out` at offset i where `text` and `control` agree on every byte
 * before i, `control` holds `literal` at i, and the byte after each matches (the product replaced the literal in place). */
function substitutesLiteral(text: string, out: string, control: string, literal: string): boolean {
  let same = 0
  while (same < text.length && same < control.length && text[same] === control[same]) same += 1
  for (let i = text.indexOf(out); i >= 0 && i <= same; i = text.indexOf(out, i + 1)) {
    const bounded =
      !isDigitCode(text.charCodeAt(i - 1)) && !isDigitCode(text.charCodeAt(i + out.length))
    if (
      bounded &&
      control.startsWith(literal, i) &&
      text[i + out.length] === control[i + literal.length]
    )
      return true
  }
  return false
}

const routeKey = (ex: ComputeExprExchange): string => {
  const q = ex.pathAndQuery.indexOf('?')
  return `${ex.method.trim().toUpperCase()} ${q >= 0 ? ex.pathAndQuery.slice(0, q) : ex.pathAndQuery}`
}

/** The recorded request a decode reads; `null` when its body was kept only pre-parsed (the operation is unseen). */
const requestRecord = (cv: Custody, ex: ComputeExprExchange, pathAndQuery: string) => {
  const [requestBody, { origin, method, requestHeaders }] = [cv.body(ex), ex]
  if (requestBody === null) return null
  return { origin: origin ?? '', method, pathAndQuery, requestHeaders, requestBody }
}
const UNSEEN_OPERATION = { dimension: 'operation', claim: null, citation: null } as const
/**
 * Stored-mode renders address per-object reads (`GET /items/i1`, `/items/i2`): a REST request's operation is its route
 * shape, so its digit-bearing path segments collapse as in `routeShape`. Other transports keep the raw path (a tRPC
 * procedure lives in the path, so collapsing it would erase the operation id).
 */
const shapedPathAndQuery = (cv: Custody, ex: ComputeExprExchange): string => {
  const body = cv.body(ex)
  if (body === null) return ex.pathAndQuery
  const decoded = decodeProtocolRequest({
    origin: ex.origin || undefined,
    method: ex.method,
    path: ex.pathAndQuery,
    headers: ex.requestHeaders ?? undefined,
    body,
  })
  if (decoded.transport !== 'rest') return ex.pathAndQuery
  const q = ex.pathAndQuery.indexOf('?')
  return (
    collapseIdSegments(q >= 0 ? ex.pathAndQuery.slice(0, q) : ex.pathAndQuery) +
    (q >= 0 ? ex.pathAndQuery.slice(q) : '')
  )
}
/** C-BIND-2D: each exchange shares its control's decoded operation (GraphQL / tRPC / JSON-RPC op id) and origin. */
const operationBinding = (
  cv: Custody,
  control: ComputeExprExchange,
  exs: readonly ComputeExprExchange[],
  path: (cv: Custody, ex: ComputeExprExchange) => string = (_, ex) => ex.pathAndQuery,
): EvidenceBinding => {
  const rec = (ex: ComputeExprExchange) => requestRecord(cv, ex, path(cv, ex))
  const claim = rec(control)
  const req = (c: RecordedRequest | null) =>
    claim && c ? operationRequirement(claim, c) : UNSEEN_OPERATION
  return bindEvidence(exs.map(ex => req(rec(ex))))
}
const operationCode = (b: EvidenceBinding & { bound: false }): ComputeExprReasonCode =>
  evidenceBindingRejectSuffix(b) === 'operation_unbound'
    ? 'control_operation_unbound'
    : 'control_operation_unobserved'
/** Next-Action id parity (one route is many server actions); the bound operation carries no transcript entry. */
const sameAction = (a: ComputeExprExchange, b: ComputeExprExchange): boolean =>
  nextActionHeadersAgree(a.requestHeaders, b.requestHeaders)

function wellFormedExchange(ex: unknown): ex is ComputeExprExchange {
  if (!ex || typeof ex !== 'object') return false
  const e = ex as ComputeExprExchange
  return nonEmpty(e.exchangeId) && nonEmpty(e.method) && nonEmpty(e.pathAndQuery)
}

/**
 * Calculator grammar: letters, digits, whitespace, arithmetic/grouping/comparison operators, and JSON string escapes
 * of those (raw serialized planes). A calculator evaluates such text by design, so a challenge's wrapper must carry
 * syntax outside it (template / interpolation / shell / string).
 */
const CALCULATOR_GRAMMAR_RE = /^(?:[\sA-Za-z0-9+\-*/%^().,=!]|\\[bfnrt/]|\\u[\dA-Fa-f]{4})*$/

/** Stored-mode field edges: JSON string quote, form/query pair separator, key/value separator. */
const FIELD_EDGES = ['"', '&', '=']

const ARITHMETIC_LITERAL_RE = /^[\s0-9.,+\-*/%^()]*$/
/** The control witnesses a text-rendering slot: a non-arithmetic literal is rendered verbatim, not evaluated. */
const controlRendersLiteral = (cv: Custody, ctl: ComputeExprControl): boolean =>
  !ARITHMETIC_LITERAL_RE.test(ctl.literal) &&
  echoViews(cv.text(ctl.exchange)).some(v => v.includes(ctl.literal))

/**
 * Per plane and decode depth: the wrapper a challenge adds around its expression inside the control literal's slot
 * (bounded by the chars framing the literal in the control), so unrelated per-request noise never counts. `stored`:
 * every plane carrying the expression must wrap it inside its own field (`"` / `&` / `=` bounded), since the host
 * renders the inert literal inside the same wrapper and sibling fields / decoy planes are never the evaluated value.
 */
function addsCodeSyntax(
  c: Pick<ComputeExprChallenge, 'expr' | 'exchange'>,
  ctl: ComputeExprControl,
  stored = false,
): boolean {
  const ctlPlanes = requestPlanes(ctl.exchange)
  const wraps = (plane: string, i: number): boolean => {
    const ctlViews = echoViews(ctlPlanes[i] ?? '')
    const views = echoViews(plane)
    const pairs: [string, string][] = [
      [ctlViews[0]!, views[0]!],
      [ctlViews[ctlViews.length - 1]!, views[views.length - 1]!],
    ]
    return pairs.some(([ctlText, chal]) => {
      const lat = ctlText.indexOf(ctl.literal)
      const at = chal.indexOf(c.expr)
      if (lat < 0 || at < 0) return false
      const after = at + c.expr.length
      if (stored) {
        const ends = FIELD_EDGES.map(d => chal.indexOf(d, after)).filter(e => e >= 0)
        const start = Math.max(...FIELD_EDGES.map(d => chal.lastIndexOf(d, at - 1))) + 1
        return !CALCULATOR_GRAMMAR_RE.test(chal.slice(start, Math.min(chal.length, ...ends)))
      }
      const open = ctlText[lat - 1]
      const close = ctlText[lat + ctl.literal.length]
      const start = open === undefined ? 0 : chal.lastIndexOf(open, at - 1) + 1
      const end = close === undefined ? chal.length : chal.indexOf(close, after)
      if ((open !== undefined && (at === 0 || start === 0)) || end < 0) return false
      return !CALCULATOR_GRAMMAR_RE.test(chal.slice(start, end))
    })
  }
  const planes = requestPlanes(c.exchange)
  if (!stored) return planes.some(wraps)
  return planes.every((p, i) => !echoViews(p).some(v => v.includes(c.expr)) || wraps(p, i))
}

/**
 * Structural challenge check; returns a reject code or `null`. Additive `+` carries less entropy per operand than a
 * product, so it needs two distinct 6-9 digit operands and a sum >= 1_000_000.
 */
function challengeDefect(
  c: Pick<ComputeExprChallenge, 'expr' | 'factors' | 'expected' | 'operator'>,
): ComputeExprReasonCode | null {
  const [a, b] = Array.isArray(c.factors) ? c.factors : []
  const add = c.operator === '+'
  if (!nonEmpty(c.expr) || !isDigits(c.expected) || typeof a !== 'string' || typeof b !== 'string')
    return 'malformed_input'
  if (!add && c.operator !== undefined && c.operator !== '*') return 'malformed_input'
  if (c.expr.length > MAX_EXPR_CHARS || c.expected.length > MAX_FACTOR_DIGITS * 2)
    return 'input_over_cap'
  const minDigits = add ? ADD_MIN_OPERAND_DIGITS : MIN_FACTOR_DIGITS
  for (const f of [a, b]) {
    if (!isDigits(f) || f.length < minDigits || f.length > MAX_FACTOR_DIGITS || f[0] === '0')
      return 'challenge_trivial'
  }
  if (c.expected[0] === '0' || BigInt(c.expected) < (add ? ADD_MIN_SUM : MIN_PRODUCT))
    return 'challenge_trivial'
  if (add && a === b) return 'challenge_trivial'
  const [x, y] = [BigInt(a), BigInt(b)]
  if ((add ? x + y : x * y) !== BigInt(c.expected)) return 'challenge_product_mismatch'
  // Factor in product / product in expr: plain reflection could fake a solve.
  if (c.expected.includes(a) || c.expected.includes(b) || c.expr.includes(c.expected))
    return 'challenge_trivial'
  if (!c.expr.includes(a) || !c.expr.includes(b)) return 'challenge_product_mismatch'
  return null
}

/** Evaluate the `compute_expr` custody differential (first defect wins). */
export function evaluateComputeExprOracle(
  input: ComputeExprInput | ComputeExprStoredInput,
): ComputeExprVerdict {
  if (!input || typeof input !== 'object') return verdict('malformed_input', null)
  if (input.mode === 'stored') return evaluateStoredComputeExpr(input)
  if (input.mode !== undefined && input.mode !== 'same_exchange')
    return verdict('malformed_input', null)
  const { challengeA: A, challengeB: B, benignControl: C } = input
  const vc = VULN_CLASSES.has(input.vulnClass) ? input.vulnClass : null
  const no = (code: ComputeExprReasonCode, ex: Ex, unsat: ComputeExprUnsat | null = null) =>
    verdict(code, ex.exchangeId, vc, unsat)
  if (!vc || !A || !B || !C || !nonEmpty(C.literal)) return verdict('malformed_input', null)
  const exs = [C.exchange, A.exchange, B.exchange]
  if (!exs.every(wellFormedExchange)) return verdict('malformed_input', null, vc)
  if (new Set(exs.map(e => e.exchangeId)).size !== exs.length)
    return no('duplicate_exchange', B.exchange)
  const cv = custodyOf([...exs, ...replayArm(input.actorBoundary, exs)])
  if (!exs.every(cv.sealed)) return verdict('malformed_input', null, vc)
  const oversize = exs.find(cv.overCap)
  if (oversize) return no('input_over_cap', oversize)
  for (const c of [A, B]) {
    const d = challengeDefect(c)
    if (d) return no(d, c.exchange)
  }
  const [eA, eB] = [A.expected, B.expected]
  // 4 distinct operands (as stored mode): a factor A and B share can ride identically outside both expressions
  // (`price=0392`), so twin agreement no longer pins one product per request (operandOutsideExpr's premise).
  const operands = new Set([...A.factors, ...B.factors])
  if (A.expr === B.expr || operands.size !== 4 || eA.includes(eB) || eB.includes(eA))
    return no('challenge_not_distinct', B.exchange)
  const offRoute = exs.find(e => routeKey(e) !== routeKey(C.exchange) || !sameAction(e, C.exchange))
  if (offRoute) return no('route_mismatch', offRoute)
  const op = operationBinding(cv, C.exchange, exs)
  if (!op.bound) return no(operationCode(op), ('index' in op ? exs[op.index] : null) ?? C.exchange)
  const late = cv.unmet(C.exchange, A.exchange) ?? cv.unmet(C.exchange, B.exchange)
  if (late) return no('control_not_prior', C.exchange, late)
  const answers = [eA, eB]
  const carries = (ex: ComputeExprExchange, lit: string): boolean =>
    echoViews(requestText(ex)).some(v => v.includes(lit))
  // Decoded views too: an encoded answer smuggled into the request is reflection.
  const tainted = exs.find(e => answers.some(n => carries(e, n)))
  if (tainted) return no('answer_in_request', tainted)
  const unsent = [A, B].find(c => !carries(c.exchange, c.expr))
  if (unsent) return no('challenge_not_sent', unsent.exchange)
  const loose = bareOperandRequest(exs, [A, B])
  if (loose) return no('operand_outside_expr', loose)
  if (answers.some(n => C.literal.includes(n)) || !carries(C.exchange, C.literal))
    return no('control_lacks_literal', C.exchange)
  if (!outcomeIsOk(foldOutcome(C.exchange))) return no('control_not_ok', C.exchange)
  if (answers.some(n => cv.text(C.exchange).includes(n)))
    return no('answer_in_benign_control', C.exchange)
  const failed = [A, B].find(c => !outcomeIsOk(foldOutcome(c.exchange)))
  if (failed) return no('probe_not_ok', failed.exchange)
  // Encoded own-query self-links are exempt only where the product replaced the control literal in place.
  const echoed = [A, B].find(c => {
    const text = cv.text(c.exchange)
    if (!rawExpressionEchoExplainsOutput(text, c.expr, c.expected)) return false
    const masked = maskSelfLinks(text, c.exchange, c.expr, true)
    const control = maskSelfLinks(cv.text(C.exchange), C.exchange, C.literal, false)
    return (
      masked === text ||
      !substitutesLiteral(masked, c.expected, control, C.literal) ||
      rawExpressionEchoExplainsOutput(masked, c.expr, c.expected)
    )
  })
  if (echoed) return no('raw_expression_echoed', echoed.exchange)
  const [first, later] = cv.before(A.exchange, B.exchange) ? [A, B] : [B, A]
  if (cv.text(first.exchange).includes(later.expected))
    return no('stale_answer_cross_talk', first.exchange)
  const solved = [A, B].filter(c => containsBoundedNumber(cv.text(c.exchange), c.expected))
  if (solved.length === 0) return no('challenge_unsolved', A.exchange)
  if (solved.length === 1) return no('single_challenge_only', (solved[0] === A ? B : A).exchange)
  const bare = [A, B].find(c => !addsCodeSyntax(c, C))
  if (bare && !controlRendersLiteral(cv, C)) return no('bare_arithmetic_expression', bare.exchange)
  const twin = operandOutsideExpr([A, B], [[arm(A.exchange, A.expr), arm(B.exchange, B.expr)]], C)
  if (twin) return no('operand_outside_expr', twin)
  const gated = privilegedOnlyWitness(cv, input.actorBoundary, B.exchange, B.expected, exs)
  if (gated) return no('privileged_actor_arithmetic_only', gated)
  return verdict('confirmed', B.exchange.exchangeId, vc)
}

const ORIGIN_RE = /^https?:\/\/[^/?#\s@]+$/

/** Lowercased `scheme://host[:port]` or `null` (missing / not a bare http(s) origin). */
function normOrigin(ex: ComputeExprExchange): string | null {
  const o = typeof ex.origin === 'string' ? ex.origin.trim().toLowerCase() : ''
  return ORIGIN_RE.test(o) ? o : null
}

/** Path with digit-bearing (id) segments collapsed so per-object renders match. */
function collapseIdSegments(path: string): string {
  return path
    .split('/')
    .map(seg => ([...seg].some(ch => isDigitCode(ch.charCodeAt(0))) ? ':id' : seg))
    .join('/')
}
/** Route shape: method + path segments, digit-bearing (id) segments collapsed so per-object renders match. */
const routeShape = (ex: ComputeExprExchange): string => collapseIdSegments(routeKey(ex))

const sameRoute = (a: ComputeExprExchange, b: ComputeExprExchange): boolean =>
  routeShape(a) === routeShape(b) && sameAction(a, b)

/** Two-step stored/workflow custody differential (first defect wins); witness on confirm is B's eval. */
function evaluateStoredComputeExpr(input: ComputeExprStoredInput): ComputeExprVerdict {
  const { challengeA: A, challengeB: B, inertControl: C, baselineRender: base } = input
  const vc = VULN_CLASSES.has(input.vulnClass) ? input.vulnClass : null
  const no = (code: ComputeExprReasonCode, ex: Ex | null, unsat: ComputeExprUnsat | null = null) =>
    verdict(code, ex?.exchangeId ?? null, vc, unsat)
  if (!vc || !A || !wellFormedExchange(A.storeExchange) || !wellFormedExchange(A.evalExchange))
    return no('malformed_input', null)
  if (!wellFormedExchange(base)) return no('malformed_input', null)
  if (!B) return no('single_challenge_only', A.evalExchange)
  if (!C || !nonEmpty(C.literal)) return no('inert_control_missing', null)
  const steps = [C, A, B]
  const pending = pendingRenderReads(steps)
  if (pending === null) return no('malformed_input', null)
  const exs = [base, ...steps.flatMap(s => [s.storeExchange, s.evalExchange]), ...pending]
  if (!exs.every(wellFormedExchange)) return no('malformed_input', null)
  if (new Set(exs.map(e => e.exchangeId)).size !== exs.length)
    return no('duplicate_exchange', B.evalExchange)
  const cv = custodyOf([...exs, ...replayArm(input.actorBoundary, exs)])
  if (!exs.every(cv.sealed)) return no('malformed_input', null)
  const oversize = exs.find(cv.overCap)
  if (oversize) return no('input_over_cap', oversize)
  for (const c of [A, B]) {
    const d = challengeDefect(c)
    if (d) return no(d, c.evalExchange)
  }
  const [eA, eB] = [A.expected, B.expected]
  const operands = new Set([...A.factors, ...B.factors])
  if (A.expr === B.expr || operands.size !== 4 || eA.includes(eB) || eB.includes(eA))
    return no('challenge_not_distinct', B.evalExchange)
  const origin = normOrigin(base)
  const offOrigin = exs.find(e => origin === null || normOrigin(e) !== origin)
  if (offOrigin) return no('origin_mismatch', offOrigin)
  const offRoute =
    steps.find(s => !sameRoute(s.storeExchange, C.storeExchange))?.storeExchange ??
    exs.find(e => !steps.some(s => s.storeExchange === e) && !sameRoute(e, base))
  if (offRoute) return no('route_mismatch', offRoute)
  // A settle series re-issues one render: an earlier read that is another request is unrelated output.
  const drifted = steps
    .flatMap(s => (s.pendingReads ?? []).filter(r => !sameRequestPayload(cv, r, s.evalExchange)))
    .at(0)
  if (drifted) return no('route_mismatch', drifted)
  const stores = steps.map(s => s.storeExchange),
    reads = exs.filter(e => !stores.includes(e))
  for (const [control, cited] of [
    [C.storeExchange, stores],
    [base, reads],
  ] as const) {
    const op = operationBinding(cv, control, cited, shapedPathAndQuery)
    if (!op.bound) return no(operationCode(op), ('index' in op ? cited[op.index] : null) ?? control)
  }
  const preStore = (e: Ex): Misorder | null => {
    const unsat = cv.unmet(e, A.storeExchange) ?? cv.unmet(e, B.storeExchange)
    return unsat && [e, unsat]
  }
  const misordered =
    steps.map(s => renderMisorder(cv, s)).find(m => m !== null) ??
    preStore(base) ??
    preStore(C.evalExchange)
  if (misordered) return no('order_violation', ...misordered)
  const answers = [eA, eB]
  const carries = (ex: ComputeExprExchange, lit: string): boolean =>
    echoViews(requestText(ex)).some(v => v.includes(lit))
  const tainted = exs.find(e => answers.some(n => carries(e, n)))
  if (tainted) return no('answer_in_request', tainted)
  const unsent = [A, B].find(c => !carries(c.storeExchange, c.expr))
  if (unsent) return no('challenge_not_sent', unsent.storeExchange)
  const replayed = [A, B].find(c => carries(c.evalExchange, c.expr))
  if (replayed) return no('eval_request_carries_expr', replayed.evalExchange)
  const bare = bareOperandRequest(exs, [A, B])
  if (bare) return no('operand_outside_expr', bare)
  if (
    answers.some(n => C.literal.includes(n)) ||
    !carries(C.storeExchange, C.literal) ||
    carries(C.evalExchange, C.literal) ||
    !cv.text(C.evalExchange).includes(C.literal)
  )
    return no('inert_control_missing', C.evalExchange)
  const notOk = (ex: ComputeExprExchange): boolean => !outcomeIsOk(foldOutcome(ex))
  // A store may answer Post-Redirect-Get (same-origin, non-login 302/303) only when its own later eval is ok; the
  // eval render (inert literal verbatim / both products) stays the persistence proof. Evals and baseline stay 2xx.
  const storeNotOk = (s: ComputeExprStoredControl | ComputeExprStoredChallenge): boolean =>
    notOk(s.storeExchange) && (notOk(s.evalExchange) || !exchangeIsPostRedirectGet(s.storeExchange))
  const badCtl = [
    notOk(base) && base,
    storeNotOk(C) && C.storeExchange,
    notOk(C.evalExchange) && C.evalExchange,
  ].find(e => e !== false)
  if (badCtl) return no('control_not_ok', badCtl)
  if (answers.some(n => cv.text(base).includes(n))) return no('answer_in_baseline', base)
  const ctlHit = [C.storeExchange, C.evalExchange].find(e =>
    answers.some(n => cv.text(e).includes(n)),
  )
  if (ctlHit) return no('inert_control_evaluated', ctlHit)
  const failed = [A, B]
    .flatMap(c => [storeNotOk(c) && c.storeExchange, notOk(c.evalExchange) && c.evalExchange])
    .find(e => e !== false)
  if (failed) return no('probe_not_ok', failed)
  const echoed = [A, B].find(c =>
    rawExpressionEchoExplainsOutput(cv.text(c.evalExchange), c.expr, c.expected),
  )
  if (echoed) return no('raw_expression_echoed', echoed.evalExchange)
  // An answer visible before its own challenge was stored is static/coincidental, not evaluation.
  const stale = exs.find(e =>
    [A, B].some(c => cv.before(e, c.storeExchange) && cv.text(e).includes(c.expected)),
  )
  if (stale) return no('stale_answer_cross_talk', stale)
  const solved = [A, B].filter(c => containsBoundedNumber(cv.text(c.evalExchange), c.expected))
  if (solved.length === 0) return no('challenge_unsolved', A.evalExchange)
  if (solved.length === 1)
    return no('single_challenge_only', (solved[0] === A ? B : A).evalExchange)
  // A stored formula/calculator cell evaluates bare arithmetic by design and renders an inert literal verbatim, so
  // stored mode has no text-slot exemption: each store must wrap its expression in non-calculator syntax.
  const ctlSlot: ComputeExprControl = { literal: C.literal, exchange: C.storeExchange }
  const calc = [A, B].find(
    c => !addsCodeSyntax({ expr: c.expr, exchange: c.storeExchange }, ctlSlot, true),
  )
  if (calc) return no('bare_arithmetic_expression', calc.storeExchange)
  const twin = operandOutsideExpr(
    [A, B],
    [
      [arm(A.storeExchange, A.expr), arm(B.storeExchange, B.expr)],
      [arm(A.evalExchange, null, A.storeExchange), arm(B.evalExchange, null, B.storeExchange)],
    ],
    ctlSlot,
  )
  if (twin) return no('operand_outside_expr', twin)
  const gated = privilegedOnlyWitness(cv, input.actorBoundary, B.storeExchange, B.expected, exs)
  if (gated) return no('privileged_actor_arithmetic_only', gated)
  return verdict('confirmed', B.evalExchange.exchangeId, vc)
}

type StoredStep = ComputeExprStoredControl | ComputeExprStoredChallenge

/** Every step's {@link ComputeExprStoredControl.pendingReads}; `null` when one is not an array of exchanges. */
function pendingRenderReads(steps: readonly StoredStep[]): ComputeExprExchange[] | null {
  const out: ComputeExprExchange[] = []
  for (const s of steps) {
    const reads: unknown = s.pendingReads
    if (reads === undefined) continue
    if (!Array.isArray(reads) || !reads.every(wellFormedExchange)) return null
    out.push(...reads)
  }
  return out
}

/** A misordered arm with the {@link COMPUTE_EXPR_BEFORE} UNSAT that refused it. */
type Misorder = readonly [Ex, ComputeExprUnsat]
/** First render read (series in issue order) not strictly after its predecessor; the store precedes the series. */
function renderMisorder(cv: Custody, s: StoredStep): Misorder | null {
  const series = [s.storeExchange, ...(s.pendingReads ?? []), s.evalExchange]
  for (let k = 1; k < series.length; k += 1) {
    const unsat = cv.unmet(series[k - 1]!, series[k]!)
    if (unsat) return [series[k]!, unsat]
  }
  return null
}

/**
 * Same origin, method and request target / body planes (credential headers differ by persona by design), and the
 * replay's decoded operation does not contradict the probe's (evidence-binding layer). Only an observed contradiction
 * (another Next-Action / transport / op id) lifts the veto; an opaque or unobserved replay decode keeps it (fail closed).
 */
function sameRequestPayload(cv: Custody, a: ComputeExprExchange, b: ComputeExprExchange): boolean {
  const origin = normOrigin(a)
  const [pa, pb] = [requestPlanes(a).slice(0, 3), requestPlanes(b).slice(0, 3)]
  return (
    origin !== null &&
    origin === normOrigin(b) &&
    a.method.trim().toUpperCase() === b.method.trim().toUpperCase() &&
    pa.every((plane, i) => plane === pb[i]) &&
    operationBindingSuffix(operationBinding(cv, a, [b])) !== 'operation_unbound'
  )
}

/**
 * ADMIN-TEMPLATE-PREVIEW-STAGE2: the lower-tier replay proving the challenge-B surface is privileged-only, else `null`.
 * Only a `privileged` actor's proof is judged; the replay must be a distinct, later, verbatim re-send of the challenge-B
 * request that is auth-denied (401 / 403 / typed envelope denial / login-sink redirect) and never evaluated the answer.
 * Anything else (non-privileged or undeclared actor, no replay, replay reachable or refused for another reason) keeps
 * the verdict unchanged.
 */
function privilegedOnlyWitness(
  cv: Custody,
  boundary: ComputeExprActorBoundary | undefined,
  probe: ComputeExprExchange,
  expected: string,
  exs: readonly ComputeExprExchange[],
): ComputeExprExchange | null {
  if (!boundary || boundary.actorPrivilege !== 'privileged') return null
  const r = boundary.lowerReplay
  if (!r || (r.privilege !== 'low' && r.privilege !== 'anon')) return null
  const ex = r.exchange
  if (!wellFormedExchange(ex) || exs.some(e => e.exchangeId === ex.exchangeId)) return null
  // An unsealed replay leaves the policy inert; a cut replay body reads `''` (never proof the answer was evaluated).
  if (!cv.sealed(ex) || !cv.before(probe, ex) || !sameRequestPayload(cv, ex, probe)) return null
  if (cv.text(ex).includes(expected)) return null
  const o = foldOutcome(ex)
  return outcomeIsAuthDenial(o) || (o.kind === 'redirect' && o.redirect === 'auth_sink') ? ex : null
}

/** The lower-tier replay sealed beside the evaluation's exchanges (a malformed or colliding one stays out: inert). */
function replayArm(b: ComputeExprActorBoundary | undefined, exs: readonly ComputeExprExchange[]) {
  const ex: unknown = b?.lowerReplay?.exchange
  return wellFormedExchange(ex) && !exs.some(e => e.exchangeId === ex.exchangeId) ? [ex] : []
}
