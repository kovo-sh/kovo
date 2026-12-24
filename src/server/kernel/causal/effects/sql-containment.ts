/**
 * Council 2 M2: the 1-request SQL Token-Containment Law (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). One probe request carries a host-minted breakout canary `V` (random text around ONE host-placed SQL
 * quote at `quoteOffset`); the server's own statement log (Postgres `csvlog`, MySQL `general_log`) records the text it
 * executed. The probe confirms only when ONE statement the probe alone could have caused shows, by SQL lexical grammar
 * (`core/text/sql-tokens.ts`) and nothing else:
 *  1. `V` verbatim and contiguous inside the statement, inside the whole contiguous slot value `S` the probe sent;
 *  2. a string literal that opens strictly before `S` (the application's quote: never a byte the client sent) and
 *     closes exactly at `V`'s host-minted quote;
 *  3. the token right after that close starts inside `V` and is SQL syntax (`word` / `operator` / `comment`), never an
 *     adjacent literal the server would concatenate back into one string;
 *  4. the client sent no other SQL quote of `V`'s kind anywhere in the decoded request plane: none in `S` before `V`,
 *     none in any other leaf value, leaf name (query / form / JSON key, header name), the route (origin and path), the
 *     method or the decoded operation, raw or under any layer of percent-decoding (a server may decode a byte twice).
 *     A host-synthesized leaf (the JSON body's `body#shape` skeleton, the `multipart#frame` envelope) and a JSON leaf
 *     path (`body:$["k"]`) are host JSON encodings of client texts: only their decoded strings are client bytes. A JSON
 *     body's own string framing is a client byte at the raw-body layer too, so a `"` canary in a JSON body confirms
 *     only when RFC 8259 never admits `V` verbatim in a JSON text (its quote can neither open, close nor sit escaped).
 * An escaped literal (`''` / `\'`), a bound parameter, a client-side-interpolated ORM query and a split-word search
 * never carry `V` raw (`baseline_is_bound_param`); a literal or comment wholly holding `V`, a quote the client opened
 * (a SQL console, a filter DSL) and a statement-log site other than the server's top-level client-statement logger (a
 * stored function's `RAISE`, an internal / nested query, an absent `csvlog` location) never confirm.
 * Attribution: the canary is minted on the shared host order counter strictly before the probe was sent, no other
 * host exchange overlaps `[mint, probe done]`, every credited statement lies strictly inside the probe's span, and no
 * statement carries `V` before the probe was sent. Fail closed: a truncated journal or statement text, an unreadable
 * statement, an unstamped exchange or an epoch mismatch never confirms. Every failure is a typed miss in the
 * evaluator's `CausalRejectCode`.
 */
import type { OrderEpochId } from '../../../core/ports/kernel-host-ports.ts'
import {
  lexSqlTokens,
  type SqlDialect,
  type SqlLiteralDelimiter,
  type SqlToken,
} from '../../../core/text/sql-tokens.ts'
import { asJson } from '../../support/json-leaves.ts'
import type {
  ObservationalQuotientResult,
  OrderSpan,
  QuotientLeaf,
  QuotientRequest,
} from './observational-quotient-effect.ts'

/** Uniform canary floor (bits), as the quotient planes': a coincidental raw-statement hit occurs w.p. <= 2^-127. */
const CANARY_FLOOR_BITS = 127

/** The host-minted breakout canary `V`; `mintedOrder` stamps the mint on the shared host order counter. */
export type SqlBreakoutCanary =
  | {
      readonly kind: 'host_minted'
      readonly value: string
      /** Index in `value` of the ONE SQL quote the host placed (`'` or `"`). */
      readonly quoteOffset: number
      readonly entropyBits: number
      readonly mintedOrder: number
    }
  | { readonly kind: 'model_supplied' }

/**
 * Where the statement log's own site attests the entry: `client_statement` (the server's top-level statement logger:
 * the Postgres `csvlog` `location` of the simple-query / execute-message logger, a MySQL `general_log` `Query` /
 * `Execute` row), `other_site` (a user-logged message such as a stored function's `RAISE`, an internal or nested
 * query) or `absent` (no location column was logged).
 */
export type SqlLogLocation = 'client_statement' | 'other_site' | 'absent'
export type SqlStatementSource =
  | { readonly engine: 'postgres'; readonly log: 'csvlog'; readonly location: SqlLogLocation }
  | { readonly engine: 'mysql'; readonly log: 'general_log'; readonly location: SqlLogLocation }
export interface SqlStatementEntry {
  readonly orderEpochId: OrderEpochId
  readonly hostOrder: number
  readonly source: SqlStatementSource
  readonly text: { readonly kind: 'whole'; readonly sql: string } | { readonly kind: 'truncated' }
}
/** The cloned server's statement journal over the round (`truncated`: any dropped or cut log row). */
export type SqlStatementJournal =
  | {
      readonly kind: 'complete'
      readonly orderEpochId: OrderEpochId
      readonly entries: readonly SqlStatementEntry[]
    }
  | { readonly kind: 'truncated' }
/** One host-dispatched exchange on the round's counter (`span: null`: the host never stamped it). */
export interface SqlContainmentExchange {
  readonly exchangeId: string
  readonly span: OrderSpan | null
}
export interface SqlContainmentInput {
  readonly probe: SqlContainmentExchange & { readonly request: QuotientRequest }
  /** Every other exchange the round's host dispatched from the canary mint through the probe's completion. */
  readonly others: readonly SqlContainmentExchange[]
  readonly canary: SqlBreakoutCanary
  readonly journal: SqlStatementJournal
}

type Fail = Extract<ObservationalQuotientResult, { readonly ok: false }>
type Code = Fail['rejectCode']
/** The stage move each `CausalRejectCode` asks of the next round (the quotient effect's own mapping). */
function nextMoveOf(code: Code): Fail['unsat']['nextMove'] {
  switch (code) {
    case 'causal_spec_malformed':
      return 'cite_projected_arms'
    case 'causal_boundary_uncontrolled':
      return 'witness_dimension_control'
    case 'causal_effect_unwitnessed':
      return 'redraw_host_entropy'
    default:
      return unknownCode(code)
  }
}
const unknownCode = (code: never): never => {
  throw new TypeError(`sql containment: unknown reject code ${String(code)}`)
}
const miss = (rejectCode: Code, reason: string): Fail =>
  Object.freeze({
    ok: false,
    rejectCode,
    unsat: Object.freeze({
      ok: false,
      kind: 'primitive',
      primitive: 'observational_quotient',
      reason,
      nextMove: nextMoveOf(rejectCode),
    }),
  })
const spec = (reason: string): Fail => miss('causal_spec_malformed', reason)
const uncontrolled = (reason: string): Fail => miss('causal_boundary_uncontrolled', reason)
const unwitnessed = (reason: string): Fail => miss('causal_effect_unwitnessed', reason)

const isOrder = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) >= 0
const stampedOn = (epoch: OrderEpochId, s: OrderSpan | null): s is OrderSpan =>
  s !== null &&
  s.orderEpochId === epoch &&
  isOrder(s.startOrder) &&
  isOrder(s.endOrder) &&
  s.startOrder < s.endOrder
/** The SQL quote characters a host canary may place (`'` string literals; `"` MySQL string literals). */
const isSqlQuote = (ch: string): boolean => ch === "'" || ch === '"'
/** Whether a literal of `delimiter` closes at a lone `quote` character (a dollar-quoted body never closes at one). */
function closesAt(delimiter: SqlLiteralDelimiter, quote: string): boolean {
  switch (delimiter) {
    case 'single':
    case 'escape_single':
      return quote === "'"
    case 'double':
      return quote === '"'
    case 'dollar':
      return false
    default:
      return unknownToken(delimiter)
  }
}
/** Whether a token right after the closed literal is executable SQL syntax (never a literal, placeholder or name). */
function isBreakoutSyntax(kind: SqlToken['kind']): boolean {
  switch (kind) {
    case 'word':
    case 'operator':
    case 'comment':
      return true
    case 'string_literal':
    case 'numeric_literal':
    case 'bound_param':
    case 'quoted_identifier':
    case 'executable_comment_open':
      return false
    default:
      return unknownToken(kind)
  }
}
const unknownToken = (_x: never): false => false
/** The value of one ASCII hex digit, else `-1`. */
function hexDigit(ch: string): number {
  const c = ch.charCodeAt(0)
  if (c >= 48 && c <= 57) return c - 48
  const lower = c | 32
  return lower >= 97 && lower <= 102 ? lower - 87 : -1
}
/**
 * The fixpoint of lenient percent-decoding (every `%HH` becomes its byte, any other `%` stays), in one linear pass:
 * two `%HH` redexes never overlap (`%` is no hex digit), so every decoding order reaches this one normal form, and a
 * byte decoded now completes a new redex only as its last character (the stack never holds one).
 */
function percentDecodeFixpoint(text: string): string {
  const out: string[] = []
  for (let k = 0; k < text.length; k++) {
    out.push(text.charAt(k))
    for (let n = out.length; n >= 3 && out[n - 3] === '%'; n = out.length) {
      const hi = hexDigit(out[n - 2]!)
      const lo = hi >= 0 ? hexDigit(out[n - 1]!) : -1
      if (lo < 0) break
      out.length = n - 3
      out.push(String.fromCharCode(hi * 16 + lo))
    }
  }
  return out.join('')
}
/**
 * Whether client bytes `text` carry `quote` raw or under any percent-decoding layer: the server reads a request byte at
 * whichever layer its router or framework decodes. A quote is never part of a `%HH` redex, so it survives every later
 * layer: some layer carries it iff the decoding fixpoint does.
 */
function carriesQuote(text: string, quote: string): boolean {
  return text.includes(quote) || percentDecodeFixpoint(text).includes(quote)
}
/** The route's client texts (`[recorded origin, URL origin + path]`, the adapter's sealed route), else `null`. */
function routeTexts(route: string): readonly string[] | null {
  const parsed = asJson(route)
  return Array.isArray(parsed) && parsed.every(x => typeof x === 'string') ? parsed : null
}
const dialectOf = (s: SqlStatementSource): SqlDialect => s.engine

/*
 * The adapter's host-synthesized leaf grammar (`observational-quotient-adapter.ts` `bodyLeaves` / `multipartLeaves`):
 * a leaf path or value the host itself JSON-encoded. A drifted name is read raw, so drift only fails closed.
 */
const JSON_SHAPE_PATH = 'body#shape'
const MULTIPART_FRAME_PATH = 'multipart#frame'
const JSON_LEAF_PATH_PREFIX = 'body:$'
const isJsonWs = (ch: string): boolean => ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r'

/** Every string (object key or string value) of a host-encoded JSON document, else `null` (read the value raw). */
function decodedStrings(text: string): readonly string[] | null {
  const root = asJson(text)
  if (root === undefined) return null
  const out: string[] = []
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node === 'string') out.push(node)
    else if (Array.isArray(node)) for (const x of node as unknown[]) stack.push(x)
    else if (node !== null && typeof node === 'object')
      for (const [k, x] of Object.entries(node)) {
        out.push(k)
        stack.push(x)
      }
  }
  return out
}
/**
 * The client keys of a JSON leaf path (`$`, then `.ident`, `[index]` or `["json key"]` segments; `wire-body-dispatch.ts`
 * `jsonSeg`), else `null` (read the path raw). An `.ident` segment is returned as it stands, a bracketed key decoded.
 */
function jsonPathKeys(path: string): readonly string[] | null {
  const keys: string[] = []
  for (let k = JSON_LEAF_PATH_PREFIX.length; k < path.length;) {
    if (path[k] === '.') {
      let e = k + 1
      while (e < path.length && path[e] !== '.' && path[e] !== '[') e += 1
      keys.push(path.slice(k + 1, e))
      k = e
    } else if (path[k] === '[' && path[k + 1] === '"') {
      let e = k + 2
      while (e < path.length && path[e] !== '"') e += path[e] === '\\' ? 2 : 1
      const seg = path[e + 1] === ']' ? asJson(path.slice(k, e + 2)) : undefined
      if (!Array.isArray(seg) || seg.length !== 1 || typeof seg[0] !== 'string') return null
      keys.push(seg[0])
      k = e + 2
    } else if (path[k] === '[') {
      let e = k + 1
      while (path[e] !== undefined && path[e]! >= '0' && path[e]! <= '9') e += 1
      if (e === k + 1 || path[e] !== ']') return null
      k = e + 1
    } else return null
  }
  return keys
}
/** A leaf's client name texts: a JSON leaf path's decoded keys, any other path as it stands. */
const leafNameTexts = (path: string): readonly string[] =>
  (path.startsWith(JSON_LEAF_PATH_PREFIX) ? jsonPathKeys(path) : null) ?? [path]
/** A leaf's client value texts: a host-synthesized JSON leaf's decoded strings, any other value as it stands. */
const leafValueTexts = (l: QuotientLeaf): readonly string[] =>
  (l.path === JSON_SHAPE_PATH || l.path === MULTIPART_FRAME_PATH
    ? decodedStrings(l.value)
    : null) ?? [l.value]
/**
 * RFC 8259: a raw `"` sits in a JSON text only escaped (after `\`), opening a string (after `{ [ , :`, whitespace or at
 * the start) or closing one (before `} ] , :`, whitespace or at the end). When `V`'s own bytes around its quote admit
 * none of the three, no JSON text carries `V` verbatim, so the body's raw string framing never lies inside `V`.
 */
function jsonAdmitsVerbatim(v: string, quoteOffset: number): boolean {
  const before = v.charAt(quoteOffset - 1)
  const after = v.charAt(quoteOffset + 1)
  const opens = before === '' || isJsonWs(before) || '{[,:'.includes(before)
  const closes = after === '' || isJsonWs(after) || '}],:'.includes(after)
  return opens || closes || before === '\\'
}

/** Every index of `needle` in `hay` (overlaps included). */
function occurrences(hay: string, needle: string): number[] {
  const out: number[] = []
  for (let at = hay.indexOf(needle); at >= 0; at = hay.indexOf(needle, at + 1)) out.push(at)
  return out
}

/**
 * Does the statement show the law at `V`'s occurrence `vAt` (module doc rules 1-3)? `slot` = `S`, `vInSlot` = `V`'s
 * offset in `S`.
 */
function containedAt(
  sql: string,
  tokens: readonly SqlToken[],
  vAt: number,
  v: { readonly value: string; readonly quoteOffset: number },
  slot: { readonly value: string; readonly vInSlot: number },
): boolean {
  const sAt = vAt - slot.vInSlot
  if (sAt < 0 || !sql.startsWith(slot.value, sAt)) return false
  const close = vAt + v.quoteOffset
  const k = tokens.findIndex(t => t.end - 1 === close)
  const lit = tokens[k]
  if (lit === undefined || lit.kind !== 'string_literal' || !(lit.start < sAt)) return false
  if (!closesAt(lit.delimiter, v.value.charAt(v.quoteOffset))) return false
  const next = tokens[k + 1]
  return next !== undefined && next.start < vAt + v.value.length && isBreakoutSyntax(next.kind)
}

/** Judges one 1-request SQL Token-Containment round (module doc); pure: the same input always yields the same result. */
export function evaluateSqlContainment(i: SqlContainmentInput): ObservationalQuotientResult {
  const c = i.canary
  if (c.kind !== 'host_minted' || c.value.length === 0) return spec('canary_not_host_minted')
  if (!(c.entropyBits >= CANARY_FLOOR_BITS)) return spec('canary_entropy_too_narrow')
  const quote = isOrder(c.quoteOffset) ? c.value.charAt(c.quoteOffset) : ''
  if (!isSqlQuote(quote) || !isOrder(c.mintedOrder)) return spec('canary_not_host_minted')
  const j = i.journal
  if (j.kind !== 'complete') return unwitnessed('sensor_envelope_truncated')
  const epoch = j.orderEpochId
  const span = i.probe.span
  if (!stampedOn(epoch, span)) return spec('arm_stamp_malformed')
  if (!(c.mintedOrder < span.startOrder)) return uncontrolled('canary_not_fresh')
  // Attribution: only the probe's bytes can carry `V` into the target between the mint and the probe's completion.
  for (const o of i.others) {
    if (o.exchangeId === i.probe.exchangeId) return spec('duplicate_exchange')
    if (!stampedOn(epoch, o.span)) return uncontrolled('arm_unstamped')
    if (o.span.endOrder >= c.mintedOrder && o.span.startOrder <= span.endOrder)
      return uncontrolled('canary_cross_talk')
  }
  const req = i.probe.request
  if (req.kind === 'contradicted') return spec('request_contradicted')
  if (req.kind === 'truncated') return unwitnessed('request_truncated')
  const carriers = req.leaves.filter(l => l.value.includes(c.value))
  const slot = carriers[0]
  const vInSlot = slot?.value.indexOf(c.value) ?? -1
  if (carriers.length !== 1 || slot === undefined || occurrences(slot.value, c.value).length !== 1)
    return spec('canary_not_in_slot')
  // Rule 4: the client never sent the opening quote (a console / DSL slot, a second leaf completing the literal, or a
  // path segment, key or header name the application interpolates): every request byte but `V` itself is read.
  const route = routeTexts(req.route)
  if (route === null) return spec('request_route_unreadable')
  const jsonBody = req.leaves.some(l => l.path === JSON_SHAPE_PATH)
  if (jsonBody && quote === '"' && jsonAdmitsVerbatim(c.value, c.quoteOffset))
    return uncontrolled('operand_not_host_fresh')
  const clientTexts = [
    slot.value.slice(0, vInSlot),
    req.method,
    req.operation,
    ...route,
    ...req.leaves.flatMap(l => [
      ...leafNameTexts(l.path),
      ...(l === slot ? [] : leafValueTexts(l)),
    ]),
  ]
  if (clientTexts.some(t => carriesQuote(t, quote))) return uncontrolled('operand_not_host_fresh')
  let prev = -1
  let first: Fail | null = null
  for (const e of j.entries) {
    if (e.orderEpochId !== epoch) return unwitnessed('sensor_epoch_mismatch')
    if (!isOrder(e.hostOrder) || !(e.hostOrder > prev))
      return unwitnessed('sensor_order_not_monotonic')
    prev = e.hostOrder
    const inWindow = e.hostOrder > span.startOrder && e.hostOrder < span.endOrder
    if (e.text.kind !== 'whole') {
      if (inWindow) return unwitnessed('sensor_record_unread')
      continue
    }
    const at = occurrences(e.text.sql, c.value)
    if (at.length === 0) continue
    if (e.hostOrder <= span.startOrder) return uncontrolled('canary_cross_talk')
    if (!inWindow) continue
    if (e.source.location !== 'client_statement') {
      first ??= unwitnessed('statement_site_unattested')
      continue
    }
    const lexed = lexSqlTokens(e.text.sql, dialectOf(e.source))
    if (lexed.kind !== 'lexed') {
      first ??= unwitnessed(`sql_unreadable:${lexed.reason}`)
      continue
    }
    const sql = e.text.sql
    const v = { value: c.value, quoteOffset: c.quoteOffset }
    if (at.some(vAt => containedAt(sql, lexed.tokens, vAt, v, { value: slot.value, vInSlot })))
      return Object.freeze({ ok: true, entropyBits: c.entropyBits })
    first ??= unwitnessed('baseline_is_bound_param')
  }
  return first ?? unwitnessed('baseline_is_bound_param')
}
