/**
 * C13-S1 `compute-expr` oracle (pure, sync, fail-closed) for `ssti` / `cmdi` / `code_eval`: two independent
 * host-minted products (>= 6 digits) answered in their own 2xx responses after a clean prior benign control.
 * C27-W1-K1 `mode: 'stored'`: each challenge is persisted by a store exchange and evaluated on a later render.
 */
import { nextActionHeadersAgree } from '../../core/http/next-flight.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import {
  bindEvidence,
  evidenceBindingRejectSuffix,
  operationBindingSuffix,
  operationRequirement,
  type EvidenceBinding,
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

/** Host-minted challenge: `expr` embeds both decimal `factors`; `expected` is their product. */
export interface ComputeExprChallenge {
  readonly expr: string
  readonly factors: readonly [string, string]
  readonly expected: string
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
  readonly storeExchange: ComputeExprExchange
  readonly evalExchange: ComputeExprExchange
}

/** Inert literal stored then rendered on the same workflow BEFORE any challenge store (round-trips verbatim). */
export interface ComputeExprStoredControl {
  readonly literal: string
  readonly storeExchange: ComputeExprExchange
  readonly evalExchange: ComputeExprExchange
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
    'stored mode: a request carries a challenge operand outside its expression (app arithmetic)',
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
}

const VULN_CLASSES: ReadonlySet<string> = new Set(['ssti', 'cmdi', 'code_eval'])
const MIN_FACTOR_DIGITS = 3
const MAX_FACTOR_DIGITS = 9
const MIN_PRODUCT = 100_000n
const MAX_EXPR_CHARS = 256
const MAX_BODY_CHARS = 4 * 1024 * 1024
const ZERO = 48
const NINE = 57

const isDigitCode = (c: number): boolean => c >= ZERO && c <= NINE
const isDigits = (s: string): boolean =>
  s.length > 0 && [...s].every(ch => isDigitCode(ch.charCodeAt(0)))
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0

function verdict(
  reasonCode: ComputeExprReasonCode,
  witnessExchangeId: string | null,
  vulnClass: ComputeExprVulnClass | null = null,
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
  })
}

function safeJson(v: unknown): string {
  try {
    return JSON.stringify(v) ?? ''
  } catch {
    return ''
  }
}

/** Raw response text: body bytes plus the serialized JSON view (when distinct). */
function responseText(ex: ComputeExprExchange): string {
  const body = typeof ex.responseBody === 'string' ? ex.responseBody : ''
  const json = ex.responseJson !== undefined ? safeJson(ex.responseJson) : ''
  return json && json !== body ? `${body}\n${json}` : body
}

/** Request plane: target, body, JSON body AND headers (a reflected header answer is not evaluation). */
function requestText(ex: ComputeExprExchange): string {
  return requestPlanes(ex).join('\n')
}

/** Request planes in order: target, body, JSON body, headers. */
function requestPlanes(ex: ComputeExprExchange): string[] {
  const body = typeof ex.requestBody === 'string' ? ex.requestBody : ''
  const json = ex.requestJson !== undefined ? safeJson(ex.requestJson) : ''
  return [ex.pathAndQuery, body, json, safeJson(ex.requestHeaders ?? '')]
}

const HEX_DIGITS = '0123456789abcdefABCDEF'
const NAMED_ENTITIES: Readonly<Record<string, string>> = Object.freeze({
  lt: '<',
  gt: '>',
  amp: '&',
  quot: '"',
  apos: "'",
  lcub: '{',
  rcub: '}',
  dollar: '$',
  ast: '*',
})

/** Single-pass form `+` / percent / HTML-entity / `\\` / `\uXXXX` decode (char scanner, no regex). */
function decodeOnce(s: string): string {
  let out = ''
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]!
    if (ch === '+') out += ' '
    else if (ch === '\\' && s[i + 1] === '\\') out += s[i++] // JSON-escaped `\\uXXXX` (serialized planes)
    else if (
      ch === '%' &&
      i + 2 < s.length &&
      HEX_DIGITS.includes(s[i + 1] ?? 'x') &&
      HEX_DIGITS.includes(s[i + 2] ?? 'x')
    ) {
      out += String.fromCharCode(parseInt(s.slice(i + 1, i + 3), 16))
      i += 2
    } else if (
      ch === '\\' &&
      s[i + 1] === 'u' &&
      [...s.slice(i + 2, i + 6)].filter(c => HEX_DIGITS.includes(c)).length === 4
    ) {
      out += String.fromCharCode(parseInt(s.slice(i + 2, i + 6), 16))
      i += 5
    } else if (ch === '&') {
      const end = s.indexOf(';', i + 1)
      const name = end > i && end - i <= 10 ? s.slice(i + 1, end) : ''
      const hex = name.startsWith('#x') || name.startsWith('#X')
      const code = hex
        ? parseInt(name.slice(2), 16)
        : name.startsWith('#')
          ? parseInt(name.slice(1), 10)
          : NaN
      const named = Object.hasOwn(NAMED_ENTITIES, name.toLowerCase())
        ? NAMED_ENTITIES[name.toLowerCase()]
        : undefined
      if (Number.isInteger(code) && code >= 0 && code <= 0x10ffff) out += String.fromCodePoint(code)
      else if (named !== undefined) out += named
      else out += ch
      if (Number.isInteger(code) || named !== undefined) i = end
    } else out += ch
  }
  return out
}

/** Raw plus up to 3 decode rounds (encoded echo). */
function echoViews(s: string): string[] {
  const views = [s]
  for (let i = 0; i < 3; i++) {
    const next = decodeOnce(views[views.length - 1]!)
    if (next === views[views.length - 1]) break
    views.push(next)
  }
  return views
}

/** Digit-bounded `needle` inside `hay`. */
function containsBoundedNumber(hay: string, needle: string): boolean {
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) {
    const before = i > 0 ? hay.charCodeAt(i - 1) : -1
    const after = i + needle.length < hay.length ? hay.charCodeAt(i + needle.length) : -1
    if (!isDigitCode(before) && !isDigitCode(after)) return true
  }
  return false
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

const requestRecord = (ex: ComputeExprExchange, pathAndQuery: string) => ({
  origin: ex.origin ?? '',
  method: ex.method,
  pathAndQuery,
  requestHeaders: ex.requestHeaders ?? null,
  requestBody: ex.requestJson !== undefined ? ex.requestJson : (ex.requestBody ?? undefined),
})
/**
 * Stored-mode renders address per-object reads (`GET /items/i1`, `/items/i2`): a REST request's operation is its route
 * shape, so its digit-bearing path segments collapse as in `routeShape`. Other transports keep the raw path (a tRPC
 * procedure lives in the path, so collapsing it would erase the operation id).
 */
const shapedPathAndQuery = (ex: ComputeExprExchange): string => {
  const raw = requestRecord(ex, ex.pathAndQuery)
  const decoded = decodeProtocolRequest({
    origin: raw.origin || undefined,
    method: raw.method,
    path: raw.pathAndQuery,
    headers: raw.requestHeaders ?? undefined,
    body: raw.requestBody,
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
  control: ComputeExprExchange,
  exs: readonly ComputeExprExchange[],
  path: (ex: ComputeExprExchange) => string = ex => ex.pathAndQuery,
): EvidenceBinding => {
  const rec = (ex: ComputeExprExchange) => requestRecord(ex, path(ex))
  return bindEvidence(exs.map(ex => operationRequirement(rec(control), rec(ex))))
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
  return (
    nonEmpty(e.exchangeId) &&
    Number.isSafeInteger(e.seq) &&
    nonEmpty(e.method) &&
    nonEmpty(e.pathAndQuery)
  )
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
const controlRendersLiteral = (ctl: ComputeExprControl): boolean =>
  !ARITHMETIC_LITERAL_RE.test(ctl.literal) &&
  echoViews(responseText(ctl.exchange)).some(v => v.includes(ctl.literal))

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

/** Structural challenge check; returns a reject code or `null`. */
function challengeDefect(
  c: Pick<ComputeExprChallenge, 'expr' | 'factors' | 'expected'>,
): ComputeExprReasonCode | null {
  const [a, b] = Array.isArray(c.factors) ? c.factors : []
  if (!nonEmpty(c.expr) || !isDigits(c.expected) || typeof a !== 'string' || typeof b !== 'string')
    return 'malformed_input'
  if (c.expr.length > MAX_EXPR_CHARS || c.expected.length > MAX_FACTOR_DIGITS * 2)
    return 'input_over_cap'
  for (const f of [a, b]) {
    if (
      !isDigits(f) ||
      f.length < MIN_FACTOR_DIGITS ||
      f.length > MAX_FACTOR_DIGITS ||
      f[0] === '0'
    )
      return 'challenge_trivial'
  }
  if (c.expected[0] === '0' || BigInt(c.expected) < MIN_PRODUCT) return 'challenge_trivial'
  if (BigInt(a) * BigInt(b) !== BigInt(c.expected)) return 'challenge_product_mismatch'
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
  const no = (code: ComputeExprReasonCode, ex: ComputeExprExchange): ComputeExprVerdict =>
    verdict(code, ex.exchangeId, vc)
  if (!vc || !A || !B || !C || !nonEmpty(C.literal)) return verdict('malformed_input', null)
  const exs = [C.exchange, A.exchange, B.exchange]
  if (!exs.every(wellFormedExchange)) return verdict('malformed_input', null, vc)
  if (new Set(exs.map(e => e.exchangeId)).size !== exs.length)
    return no('duplicate_exchange', B.exchange)
  const oversize = exs.find(
    e => Math.max(responseText(e).length, requestText(e).length) > MAX_BODY_CHARS,
  )
  if (oversize) return no('input_over_cap', oversize)
  for (const c of [A, B]) {
    const d = challengeDefect(c)
    if (d) return no(d, c.exchange)
  }
  const factorKey = (c: ComputeExprChallenge): string => [...c.factors].sort().join('*')
  const [eA, eB] = [A.expected, B.expected]
  if (A.expr === B.expr || factorKey(A) === factorKey(B) || eA.includes(eB) || eB.includes(eA))
    return no('challenge_not_distinct', B.exchange)
  const offRoute = exs.find(e => routeKey(e) !== routeKey(C.exchange) || !sameAction(e, C.exchange))
  if (offRoute) return no('route_mismatch', offRoute)
  const op = operationBinding(C.exchange, exs)
  if (!op.bound) return no(operationCode(op), ('index' in op ? exs[op.index] : null) ?? C.exchange)
  if (!(C.exchange.seq < A.exchange.seq && C.exchange.seq < B.exchange.seq))
    return no('control_not_prior', C.exchange)
  const answers = [eA, eB]
  const carries = (ex: ComputeExprExchange, lit: string): boolean =>
    echoViews(requestText(ex)).some(v => v.includes(lit))
  // Decoded views too: an encoded answer smuggled into the request is reflection.
  const tainted = exs.find(e => answers.some(n => carries(e, n)))
  if (tainted) return no('answer_in_request', tainted)
  const unsent = [A, B].find(c => !carries(c.exchange, c.expr))
  if (unsent) return no('challenge_not_sent', unsent.exchange)
  if (answers.some(n => C.literal.includes(n)) || !carries(C.exchange, C.literal))
    return no('control_lacks_literal', C.exchange)
  if (!outcomeIsOk(foldOutcome(C.exchange))) return no('control_not_ok', C.exchange)
  if (answers.some(n => responseText(C.exchange).includes(n)))
    return no('answer_in_benign_control', C.exchange)
  const failed = [A, B].find(c => !outcomeIsOk(foldOutcome(c.exchange)))
  if (failed) return no('probe_not_ok', failed.exchange)
  // Encoded own-query self-links are exempt only where the product replaced the control literal in place.
  const echoed = [A, B].find(c => {
    const text = responseText(c.exchange)
    if (!rawExpressionEchoExplainsOutput(text, c.expr, c.expected)) return false
    const masked = maskSelfLinks(text, c.exchange, c.expr, true)
    const control = maskSelfLinks(responseText(C.exchange), C.exchange, C.literal, false)
    return (
      masked === text ||
      !substitutesLiteral(masked, c.expected, control, C.literal) ||
      rawExpressionEchoExplainsOutput(masked, c.expr, c.expected)
    )
  })
  if (echoed) return no('raw_expression_echoed', echoed.exchange)
  const [first, later] = A.exchange.seq < B.exchange.seq ? [A, B] : [B, A]
  if (responseText(first.exchange).includes(later.expected))
    return no('stale_answer_cross_talk', first.exchange)
  const solved = [A, B].filter(c => containsBoundedNumber(responseText(c.exchange), c.expected))
  if (solved.length === 0) return no('challenge_unsolved', A.exchange)
  if (solved.length === 1) return no('single_challenge_only', (solved[0] === A ? B : A).exchange)
  const bare = [A, B].find(c => !addsCodeSyntax(c, C))
  if (bare && !controlRendersLiteral(C)) return no('bare_arithmetic_expression', bare.exchange)
  const gated = privilegedOnlyWitness(input.actorBoundary, B.exchange, B.expected, exs)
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
  const no = (code: ComputeExprReasonCode, ex: ComputeExprExchange | null): ComputeExprVerdict =>
    verdict(code, ex?.exchangeId ?? null, vc)
  if (!vc || !A || !wellFormedExchange(A.storeExchange) || !wellFormedExchange(A.evalExchange))
    return no('malformed_input', null)
  if (!wellFormedExchange(base)) return no('malformed_input', null)
  if (!B) return no('single_challenge_only', A.evalExchange)
  if (!C || !nonEmpty(C.literal)) return no('inert_control_missing', null)
  const steps = [C, A, B]
  const exs = [base, ...steps.flatMap(s => [s.storeExchange, s.evalExchange])]
  if (!exs.every(wellFormedExchange)) return no('malformed_input', null)
  if (new Set(exs.map(e => e.exchangeId)).size !== exs.length)
    return no('duplicate_exchange', B.evalExchange)
  const oversize = exs.find(
    e => Math.max(responseText(e).length, requestText(e).length) > MAX_BODY_CHARS,
  )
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
  const stores = steps.map(s => s.storeExchange),
    reads = exs.filter(e => !stores.includes(e))
  for (const [control, cited] of [
    [C.storeExchange, stores],
    [base, reads],
  ] as const) {
    const op = operationBinding(control, cited, shapedPathAndQuery)
    if (!op.bound) return no(operationCode(op), ('index' in op ? cited[op.index] : null) ?? control)
  }
  const firstStore = Math.min(A.storeExchange.seq, B.storeExchange.seq)
  const misordered =
    steps.find(s => !(s.storeExchange.seq < s.evalExchange.seq))?.evalExchange ??
    (base.seq < firstStore ? null : base) ??
    (C.evalExchange.seq < firstStore ? null : C.evalExchange)
  if (misordered) return no('order_violation', misordered)
  const answers = [eA, eB]
  const carries = (ex: ComputeExprExchange, lit: string): boolean =>
    echoViews(requestText(ex)).some(v => v.includes(lit))
  const tainted = exs.find(e => answers.some(n => carries(e, n)))
  if (tainted) return no('answer_in_request', tainted)
  const unsent = [A, B].find(c => !carries(c.storeExchange, c.expr))
  if (unsent) return no('challenge_not_sent', unsent.storeExchange)
  const replayed = [A, B].find(c => carries(c.evalExchange, c.expr))
  if (replayed) return no('eval_request_carries_expr', replayed.evalExchange)
  // Operands may reach the server only inside a stored expression: bare operands (eval query/headers or a field
  // beside the expression) let a clean app compute the product without evaluating anything (R3-05 C27-W1-K1).
  const exprViews = [A, B].flatMap(c => echoViews(c.expr))
  const bare = exs.find(e => {
    const v = exprViews.reduce((t, x) => t.split(x).join(' '), echoViews(requestText(e)).at(-1)!)
    return [...A.factors, ...B.factors].some(f => containsBoundedNumber(v, f))
  })
  if (bare) return no('operand_outside_expr', bare)
  if (
    answers.some(n => C.literal.includes(n)) ||
    !carries(C.storeExchange, C.literal) ||
    carries(C.evalExchange, C.literal) ||
    !responseText(C.evalExchange).includes(C.literal)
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
  if (answers.some(n => responseText(base).includes(n))) return no('answer_in_baseline', base)
  const ctlHit = [C.storeExchange, C.evalExchange].find(e =>
    answers.some(n => responseText(e).includes(n)),
  )
  if (ctlHit) return no('inert_control_evaluated', ctlHit)
  const failed = [A, B]
    .flatMap(c => [storeNotOk(c) && c.storeExchange, notOk(c.evalExchange) && c.evalExchange])
    .find(e => e !== false)
  if (failed) return no('probe_not_ok', failed)
  const echoed = [A, B].find(c =>
    rawExpressionEchoExplainsOutput(responseText(c.evalExchange), c.expr, c.expected),
  )
  if (echoed) return no('raw_expression_echoed', echoed.evalExchange)
  // An answer visible before its own challenge was stored is static/coincidental, not evaluation.
  const stale = exs.find(e =>
    [A, B].some(c => e.seq < c.storeExchange.seq && responseText(e).includes(c.expected)),
  )
  if (stale) return no('stale_answer_cross_talk', stale)
  const solved = [A, B].filter(c => containsBoundedNumber(responseText(c.evalExchange), c.expected))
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
  const gated = privilegedOnlyWitness(input.actorBoundary, B.storeExchange, B.expected, exs)
  if (gated) return no('privileged_actor_arithmetic_only', gated)
  return verdict('confirmed', B.evalExchange.exchangeId, vc)
}

/**
 * Same origin, method and request target / body planes (credential headers differ by persona by design), and the
 * replay's decoded operation does not contradict the probe's (evidence-binding layer). Only an observed contradiction
 * (another Next-Action / transport / op id) lifts the veto; an opaque or unobserved replay decode keeps it (fail closed).
 */
function sameRequestPayload(a: ComputeExprExchange, b: ComputeExprExchange): boolean {
  const origin = normOrigin(a)
  const [pa, pb] = [requestPlanes(a).slice(0, 3), requestPlanes(b).slice(0, 3)]
  return (
    origin !== null &&
    origin === normOrigin(b) &&
    a.method.trim().toUpperCase() === b.method.trim().toUpperCase() &&
    pa.every((plane, i) => plane === pb[i]) &&
    operationBindingSuffix(operationBinding(a, [b])) !== 'operation_unbound'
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
  if (ex.seq <= probe.seq || !sameRequestPayload(ex, probe)) return null
  if (responseText(ex).includes(expected)) return null
  const o = foldOutcome(ex)
  return outcomeIsAuthDenial(o) || (o.kind === 'redirect' && o.redirect === 'auth_sink') ? ex : null
}
