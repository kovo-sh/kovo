/**
 * Council 2 M2: the 1-request SQL Token-Containment Law (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). One probe request carries a host-minted breakout canary `V` (random text around ONE host-placed SQL
 * quote at `quoteOffset`); the server's own statement log (Postgres `csvlog`, MySQL `general_log`, the host's uprobe on
 * SQLite's prepare entry) records the text it executed. The probe confirms only when ONE statement the probe alone could
 * have caused shows, by SQL lexical grammar (`core/text/sql-tokens.ts`) and nothing else:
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
 * stored function's `RAISE`, an internal / nested query, an absent `csvlog` location) never confirm. Nor does a SQLite
 * `"..."`: it may be an identifier or a string literal (`ambiguous_double_quoted`), so its close proves no breakout.
 * An unquoted canary (`host_minted_unquoted`: a subquery `(select(N)-N)` over two random numbers and ONE host-placed
 * binary SQL operator) proves the same breakout for a slot the application interpolates with no quote at all:
 *  U1. `S` is a plain scalar base followed by `V` and nothing else, and stands whole and contiguous in the statement;
 *  U2. `V` lexes there as that whole subquery, joined to a non-empty base by one operator: never inside a literal, name,
 *      comment or parameter. A shorter run (`N-N`, `(N)-N`) proves nothing: a digits-and-signs, arithmetic or slug filter
 *      keeps it whole, yet lets no predicate, `UNION` or subquery through;
 *  U3. the application's own token before `S` opens a scalar-VALUE position (`=`, `LIMIT`, `IN (`, `ORDER BY`, ...), never
 *      a predicate, projection or statement position an intended filter DSL or SQL console hands the client. A
 *      statement that projects `V` and repeats it in a `SELECT`, `GROUP BY` or `ORDER BY` list (`SELECT S ... GROUP BY
 *      S`, an expression console) is that hand-over; a projected value the same statement also compares or pages by
 *      (`SELECT S, sku ... WHERE cart_id = S`) is not;
 *  U4. no client text outside `S`, on any plane of rule 4, carries the SQL that leads into `S` or opens the statement: that
 *      context is the application's, never a second console field's. A client text with no certain SQL reading (a
 *      statement template's `$x` variables) is searched all the same, as is one inside a JSON document a leaf holds; a
 *      value beside the slot may itself be a template variable's, of any number of tokens, so the SQL that leads into
 *      that value counts too, even when a list variable's value holds the slot and the comma before it.
 * Attribution: the canary is minted on the shared host order counter strictly before the probe was sent, no other
 * host exchange overlaps `[mint, probe done]`, every credited statement lies strictly inside the probe's span, and no
 * statement carries `V` before the probe was sent. Every whole entry is read before any breakout is credited.
 * Fail closed: a truncated journal, a truncated statement text the probe's span holds before any whole breakout, an
 * unreadable statement, an unstamped exchange or an epoch mismatch never confirms. An entry nobody read after a whole
 * breakout (another engine's unread journal) or outside the span takes nothing back from it, nor does a later statement
 * whose context a client text happens to name (U4). Every failure is a typed miss in the evaluator's `CausalRejectCode`.
 */
import type { OrderEpochId } from '../../../core/ports/kernel-host-ports.ts'
import {
  endReadings,
  gapEnds,
  isSqlQuote,
  lexSqlTokens,
  sameToken,
  tokenEndAt,
  withoutComments,
  type LexedText,
  type SqlDialect,
  type SqlLiteralDelimiter,
  type SqlToken,
} from '../../../core/text/sql-tokens.ts'
import { booleanPairBaseValueRejection } from '../../support/boolean-pair.ts'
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
  | {
      readonly kind: 'host_minted_unquoted'
      readonly value: string
      /** Index in `value` of the ONE binary SQL operator the host placed (`+`, `-`, `*`, `/` or `=`). */
      readonly operatorOffset: number
      readonly entropyBits: number
      readonly mintedOrder: number
    }
  | { readonly kind: 'model_supplied' }
/** A breakout canary the host minted, of either style. */
export type HostBreakoutCanary = Exclude<SqlBreakoutCanary, { readonly kind: 'model_supplied' }>

/**
 * Where the statement log's own site attests the entry: `client_statement` (the server's top-level statement logger:
 * the Postgres `csvlog` `location` of the simple-query / execute-message logger, a MySQL `general_log` `Query` /
 * `Execute` row, a statement handed to SQLite's own `sqlite3_prepare_v2` / `_v3`), `other_site` (a user-logged message
 * such as a stored function's `RAISE`, an internal or nested query) or `absent` (no location column was logged).
 */
export type SqlLogLocation = 'client_statement' | 'other_site' | 'absent'
export type SqlStatementSource =
  | { readonly engine: 'postgres'; readonly log: 'csvlog'; readonly location: SqlLogLocation }
  | { readonly engine: 'mysql'; readonly log: 'general_log'; readonly location: SqlLogLocation }
  | { readonly engine: 'sqlite'; readonly log: 'prepare_uprobe'; readonly location: SqlLogLocation }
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
    case 'ambiguous_double_quoted':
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
 * `texts` under every layer of percent-decoding and JSON encoding (a form field may hold a whole JSON document, whose
 * escapes hide the SQL in its strings). No decoding lengthens a text, and a JSON string is shorter than its document.
 */
function decodedTexts(texts: readonly string[]): readonly string[] {
  const seen = new Set(texts)
  for (const t of seen) {
    seen.add(percentDecodeFixpoint(t))
    for (const s of decodedStrings(t) ?? []) seen.add(s)
  }
  return [...seen]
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

/** What a confirmed round proves, per canary style. */
export function sqlContainmentProofText(c: SqlBreakoutCanary): string {
  switch (c.kind) {
    case 'host_minted':
      return "the host canary's minted quote closed the application's SQL string literal in the server's own statement log"
    case 'host_minted_unquoted':
      return "the host canary's minted operator ran as SQL in its own subquery in the application's unquoted value slot in the server's own statement log"
    case 'model_supplied':
      return 'no host canary'
    default:
      return unknownCanary(c)
  }
}
const unknownCanary = (c: never): never => {
  throw new TypeError(`sql containment: unknown canary ${JSON.stringify(c)}`)
}

/** The binary SQL operators a host canary may place between its two numbers, or before them to join its base. */
function isUnquotedOperator(ch: string): boolean {
  switch (ch) {
    case '+':
    case '-':
    case '*':
    case '/':
    case '=':
      return true
    default:
      return false
  }
}
/** Whether the canary carries its host-placed quote / operator and a mint stamp. */
function canaryPlaced(c: HostBreakoutCanary): boolean {
  if (!isOrder(c.mintedOrder)) return false
  switch (c.kind) {
    case 'host_minted':
      return isOrder(c.quoteOffset) && isSqlQuote(c.value.charAt(c.quoteOffset))
    case 'host_minted_unquoted':
      return isOrder(c.operatorOffset) && isUnquotedOperator(c.value.charAt(c.operatorOffset))
    default:
      return unknownCanary(c)
  }
}

/** The bare word (lower case) or operator character at `k`, else `null`. */
const wordAt = (tokens: readonly SqlToken[], k: number): string | null => {
  const t = tokens[k]
  return t?.kind === 'word' ? t.text : null
}
const operatorAt = (tokens: readonly SqlToken[], k: number): string | null => {
  const t = tokens[k]
  return t?.kind === 'operator' ? t.text : null
}
/** A comparison or arithmetic operator: what follows it is one scalar operand. */
function isScalarOperator(op: string | null): boolean {
  switch (op) {
    case '=':
    case '<':
    case '>':
    case '+':
    case '-':
    case '*':
    case '/':
    case '%':
      return true
    default:
      return false
  }
}
const isSortBy = (tokens: readonly SqlToken[], k: number): boolean =>
  wordAt(tokens, k) === 'by' &&
  (wordAt(tokens, k - 1) === 'order' || wordAt(tokens, k - 1) === 'group')

/** Index of the `BY` whose `ORDER BY` / `GROUP BY` top-level list ends just before `end`, else `-1`. */
function sortListAt(tokens: readonly SqlToken[], end: number): number {
  let depth = 0
  for (let k = end - 1; k >= 0; k--) {
    const op = operatorAt(tokens, k)
    if (op === ')') depth += 1
    else if (op === '(') depth -= 1
    if (depth !== 0) continue
    if (op === ';') return -1
    if (isSortBy(tokens, k)) return k
    switch (wordAt(tokens, k)) {
      case 'select':
      case 'from':
      case 'where':
      case 'having':
      case 'union':
      case 'set':
        return -1
      default:
    }
  }
  return -1
}
/** Which clause of its nearest enclosing query a slot sits in (`other`: a row filter, a page bound or no query). */
type SlotClause = 'projection' | 'sort' | 'other'
/**
 * The clause of the slot after `before`, at any call depth: the nearest clause keyword of the nearest enclosing query.
 * A parenthesis that opens no query is a call or a group (`EXTRACT(YEAR FROM S)`).
 */
function slotClause(before: readonly SqlToken[]): SlotClause {
  let closed = 0
  let clause: SlotClause | null = null
  for (let k = before.length - 1; k >= 0; k--) {
    const op = operatorAt(before, k)
    if (op === ')') closed += 1
    else if (op === '(' && closed > 0) closed -= 1
    else if (op === '(') clause = null
    if (closed > 0) continue
    if (op === ';') break
    switch (wordAt(before, k)) {
      case 'select':
        return clause ?? 'projection'
      case 'by':
        clause ??= 'sort'
        break
      case 'from':
      case 'where':
      case 'having':
      case 'limit':
      case 'offset':
        clause ??= 'other'
        break
      default:
    }
  }
  return 'other'
}
/** Index of the innermost parenthesis still open after `tokens`, else `-1`. */
function openParenAt(tokens: readonly SqlToken[]): number {
  let closed = 0
  for (let k = tokens.length - 1; k >= 0; k--) {
    const op = operatorAt(tokens, k)
    if (op === ')') closed += 1
    else if (op === '(') {
      if (closed === 0) return k
      closed -= 1
    }
  }
  return -1
}
/** Rule U3: the application's tokens `before` the slot end where SQL grammar reads one scalar value. */
function opensScalarValue(before: readonly SqlToken[], dialect: SqlDialect): boolean {
  const last = before.length - 1
  const op = operatorAt(before, last)
  if (isScalarOperator(op)) return true
  if (op === '(' || op === ',') {
    const open = openParenAt(before)
    if (open >= 0) {
      const head = wordAt(before, open - 1)
      return head === 'in' || head === 'values' || isScalarOperator(operatorAt(before, open - 1))
    }
    const limitPair =
      (dialect === 'mysql' || dialect === 'sqlite') &&
      before[last - 1]?.kind === 'numeric_literal' &&
      wordAt(before, last - 2) === 'limit'
    return limitPair || sortListAt(before, last) >= 0
  }
  switch (wordAt(before, last)) {
    case 'limit':
    case 'offset':
    case 'between':
      return true
    case 'by':
      return isSortBy(before, last)
    case 'and':
      return wordAt(before, last - 2) === 'between' && isScalarToken(before[last - 1]?.kind)
    default:
      return false
  }
}

function isScalarToken(kind: SqlToken['kind'] | undefined): boolean {
  switch (kind) {
    case 'numeric_literal':
    case 'string_literal':
    case 'bound_param':
    case 'word':
    case 'quoted_identifier':
    case 'ambiguous_double_quoted':
      return true
    case 'operator':
    case 'comment':
    case 'executable_comment_open':
    case undefined:
      return false
    default:
      return unknownToken(kind)
  }
}
/** A client text with its {@link gapEnds}. */
interface ClientText {
  readonly text: string
  readonly gaps: Int32Array
}
/** Whether a token is a value, so a template variable may have put it there. */
function isValueToken(kind: SqlToken['kind'] | undefined): boolean {
  return kind === 'numeric_literal' || kind === 'string_literal' || kind === 'bound_param'
}
/**
 * Whether a token may name something of the statement's own: a keyword, function, table or column. A MySQL `"..."` lexes
 * as a string, yet is a name under `ANSI_QUOTES`.
 */
function mayBeName(t: SqlToken | undefined): boolean {
  switch (t?.kind) {
    case 'word':
    case 'quoted_identifier':
    case 'ambiguous_double_quoted':
      return true
    case 'string_literal':
      return t.delimiter === 'double'
    default:
      return false
  }
}
/**
 * One pair of side-by-side tokens of the statement text before the slot (`at`: its first token's index) and what a
 * client text holding it must also hold to be the slot's context: nothing (`alone`), or the slot's own opening token
 * somewhere after the pair (`before_opener`: the text between them is a template variable, however many tokens filled it).
 * A list variable (`IN ($ids)`) fills in the slot's opening comma too: there the SQL that opens the list counts as well.
 */
interface ContextPair {
  readonly at: number
  readonly proof: 'alone' | 'before_opener'
}
/** The {@link ContextPair}s by the lower-case first character of their first token. */
type ContextPairs = ReadonlyMap<string, readonly ContextPair[]>
const unknownProof = (p: never): never => {
  throw new TypeError(`sql containment: unknown context proof ${String(p)}`)
}
/**
 * The pairs of `before` that count `alone`: the last two tokens, the first two and, when the token before the last is a
 * scalar a template variable may have filled in (`"a" = 4 LIMIT`, sent as `"a" = $x LIMIT $y`), the nearest pair before
 * that scalar holding no value. A SQLite `"..."` may be that value or a name, so the nearest pair under each reading counts.
 */
function lonePairs({ tokens }: LexedText): readonly number[] {
  const last = tokens.length - 1
  if (!isScalarToken(tokens[last - 1]?.kind)) return [last - 1, 0]
  const nearest = (doubleQuotedIsValue: boolean): number => {
    const holdsValue = (n: number): boolean =>
      isValueToken(tokens[n]?.kind) ||
      (doubleQuotedIsValue && tokens[n]?.kind === 'ambiguous_double_quoted')
    let k = last - 3
    while (k > 0 && (holdsValue(k) || holdsValue(k + 1))) k -= 1
    return k
  }
  return [last - 1, 0, ...[nearest(false), nearest(true)].filter(k => k > 0)]
}
/**
 * Every pair of `before` that shows whose SQL leads into the slot. A filled-in value may be any number of tokens
 * (`-4`, `DATE '...'`, `f(a, b)`), so no index says where the client's template resumes before it: every earlier pair
 * counts `before_opener`, unless it holds a value or a list comma (a client's plain list of values or columns has those)
 * or names nothing.
 */
function contextPairs(before: LexedText): ContextPairs {
  const { text, tokens } = before
  const last = tokens.length - 1
  const pairs = new Map<string, ContextPair[]>()
  if (last < 1) return pairs
  const seen = new Set<string>()
  const add = (at: number, proof: ContextPair['proof']): void => {
    const [a, b] = [tokens[at]!, tokens[at + 1]!]
    const key = JSON.stringify([text.slice(a.start, a.end), text.slice(b.start, b.end)])
    if (seen.has(key)) return
    seen.add(key)
    const first = text.charAt(a.start).toLowerCase()
    const known = pairs.get(first)
    if (known === undefined) pairs.set(first, [{ at, proof }])
    else known.push({ at, proof })
  }
  for (const k of lonePairs(before)) add(k, 'alone')
  const mayShow = (k: number): boolean =>
    mayBeName(tokens[k]) || (tokens[k]?.kind === 'operator' && operatorAt(tokens, k) !== ',')
  for (let k = 1; k < last - 1; k++)
    if (mayShow(k) && mayShow(k + 1) && (mayBeName(tokens[k]) || mayBeName(tokens[k + 1])))
      add(k, 'before_opener')
  return pairs
}
/** Where the last whole copy of token `k` of `before` starts in `text`, else `-1`. */
function lastCopyAt(text: string, before: LexedText, k: number): number {
  let i = text.length - 1
  while (i >= 0 && tokenEndAt(text, i, before, k) < 0) i -= 1
  return i
}
/** The tokens of `before` that open the list whose later item the slot is (`IN` and `(`, `BY`, `LIMIT`), else none. */
function listHeads({ tokens }: LexedText): readonly number[] {
  const last = tokens.length - 1
  if (operatorAt(tokens, last) !== ',') return []
  const open = openParenAt(tokens)
  if (open >= 0) return [open - 1, open]
  if (wordAt(tokens, last - 2) === 'limit') return [last - 2]
  const by = sortListAt(tokens, last)
  return by >= 0 ? [by] : []
}
/** The last index of `text` where a `before_opener` pair may end: the slot's opener starts, or its list's head ends. */
function openerBound(text: string, before: LexedText): number {
  const headEnds = listHeads(before).map(k => {
    const at = lastCopyAt(text, before, k)
    return at < 0 ? -1 : tokenEndAt(text, at, before, k)
  })
  return Math.max(lastCopyAt(text, before, before.tokens.length - 1), ...headEnds)
}
/**
 * Whether client text `c` holds one of the {@link contextPairs} `pairs` of `before` side by side, with what its proof
 * asks. Read from the raw text, never from a lexed one: a statement template (`"a" = $x AND "b" = $y`) or a stray quote
 * leaves a client text with no certain SQL reading, and that must never pass for "no client context".
 */
function carriesPair(c: ClientText, before: LexedText, pairs: ContextPairs): boolean {
  const bound = openerBound(c.text, before)
  const proven = (proof: ContextPair['proof'], pairEnd: number): boolean => {
    switch (proof) {
      case 'alone':
        return true
      case 'before_opener':
        return pairEnd <= bound
      default:
        return unknownProof(proof)
    }
  }
  for (let i = 0; i < c.text.length; i++)
    for (const { at, proof } of pairs.get(c.text.charAt(i).toLowerCase()) ?? []) {
      const end = tokenEndAt(c.text, i, before, at)
      const pairEnd = end < 0 ? -1 : tokenEndAt(c.text, c.gaps[end]!, before, at + 1)
      if (pairEnd >= 0 && proven(proof, pairEnd)) return true
    }
  return false
}
/** Whether client reading `c` alone is the last operator of `before` (an operator field of a query builder). */
function isLastOperator(c: LexedText, before: LexedText): boolean {
  const last = before.tokens.length - 1
  return (
    c.tokens.length === 1 &&
    before.tokens[last]?.kind === 'operator' &&
    sameToken(c, 0, before, last)
  )
}

/**
 * What one occurrence of `V` in a client statement shows. `projected`: `V` runs as a `SELECT` list's own expression.
 * `expression_breakout`: a breakout in a `SELECT`, `GROUP BY` or `ORDER BY` list, where an expression console repeats
 * the expression it projects; beside a `projected` one it proves nothing.
 */
type Occurrence = 'breakout' | 'expression_breakout' | 'client_context' | 'projected' | 'contained'

/** Rule U2: whether `V` = `[vAt, vEnd)` lexes as `(select(N) operator N)`, after one joining operator when `joined`. */
function isSubqueryCanary(
  tokens: readonly SqlToken[],
  vAt: number,
  opAt: number,
  vEnd: number,
  joined: boolean,
): boolean {
  const first = tokens.findIndex(t => t.start === vAt)
  if (first < 0) return false
  if (joined && !isUnquotedOperator(operatorAt(tokens, first) ?? '')) return false
  const k = joined ? first + 1 : first
  const isNumber = (n: number): boolean => tokens[n]?.kind === 'numeric_literal'
  return (
    operatorAt(tokens, k) === '(' &&
    wordAt(tokens, k + 1) === 'select' &&
    operatorAt(tokens, k + 2) === '(' &&
    isNumber(k + 3) &&
    operatorAt(tokens, k + 4) === ')' &&
    tokens[k + 5]?.start === opAt &&
    isUnquotedOperator(operatorAt(tokens, k + 5) ?? '') &&
    isNumber(k + 6) &&
    operatorAt(tokens, k + 7) === ')' &&
    tokens[k + 7]?.end === vEnd
  )
}

/** Rules U1-U4 at the unquoted canary's occurrence `vAt`; `S` = `slot.value` ends with `V` (checked by the caller). */
function unquotedAt(
  sql: string,
  dialect: SqlDialect,
  tokens: readonly SqlToken[],
  vAt: number,
  c: Extract<SqlBreakoutCanary, { readonly kind: 'host_minted_unquoted' }>,
  slot: { readonly value: string; readonly vInSlot: number },
  texts: readonly ClientText[],
  readings: (dialect: SqlDialect) => readonly LexedText[],
): Occurrence {
  const sAt = vAt - slot.vInSlot
  if (sAt < 0 || !sql.startsWith(slot.value, sAt)) return 'contained'
  const vEnd = vAt + c.value.length
  for (const t of tokens) {
    if (t.end <= sAt || t.start >= vEnd) continue
    if (t.start < sAt) return 'contained'
    if (t.kind !== 'numeric_literal' && t.kind !== 'word' && t.kind !== 'operator')
      return 'contained'
  }
  if (!isSubqueryCanary(tokens, vAt, vAt + c.operatorOffset, vEnd, slot.vInSlot > 0))
    return 'contained'
  // A number or word glued to the slot's end is part of the application's value, not a token of its own.
  if (tokens.some(t => t.start === vEnd && (t.kind === 'numeric_literal' || t.kind === 'word')))
    return 'contained'
  const before = { text: sql, tokens: withoutComments(tokens.filter(t => t.end <= sAt)) }
  const clause = slotClause(before.tokens)
  if (!opensScalarValue(before.tokens, dialect))
    return clause === 'projection' ? 'projected' : 'contained'
  const pairs = contextPairs(before)
  if (
    texts.some(c => carriesPair(c, before, pairs)) ||
    readings(dialect).some(r => isLastOperator(r, before))
  )
    return 'client_context'
  return clause === 'other' ? 'breakout' : 'expression_breakout'
}

type JudgeOccurrence = (
  sql: string,
  dialect: SqlDialect,
  tokens: readonly SqlToken[],
  vAt: number,
) => Occurrence
/**
 * The canary style's reading of one occurrence of `V`, or `null` when the request alone already rules the round out: a
 * client quote of `V`'s kind (rule 4), or an unquoted slot that is no plain scalar base followed by `V` (rule U1).
 */
function occurrenceJudge(
  c: HostBreakoutCanary,
  slot: { readonly value: string; readonly vInSlot: number; readonly prefix: string },
  offSlotTexts: readonly string[],
  jsonBody: boolean,
): JudgeOccurrence | null {
  const { prefix } = slot
  switch (c.kind) {
    case 'host_minted': {
      // Rule 4: the client never sent the opening quote (a console / DSL slot, a second leaf completing the literal).
      const quote = c.value.charAt(c.quoteOffset)
      if (jsonBody && quote === '"' && jsonAdmitsVerbatim(c.value, c.quoteOffset)) return null
      if ([prefix, ...offSlotTexts].some(t => carriesQuote(t, quote))) return null
      return (sql, _dialect, tokens, vAt) =>
        containedAt(sql, tokens, vAt, c, slot) ? 'breakout' : 'contained'
    }
    case 'host_minted_unquoted': {
      const scalar =
        prefix === '' ||
        (prefix === prefix.trim() && booleanPairBaseValueRejection(prefix, 'numeric') === null)
      if (!scalar || slot.value.length !== prefix.length + c.value.length) return null
      const texts = decodedTexts(offSlotTexts)
      const clientTexts = texts.map(text => ({ text, gaps: gapEnds(text) }))
      const read = new Map<SqlDialect, readonly LexedText[]>()
      const readings = (dialect: SqlDialect): readonly LexedText[] => {
        const known = read.get(dialect)
        if (known !== undefined) return known
        const fresh = texts.flatMap(t => endReadings(t, dialect))
        read.set(dialect, fresh)
        return fresh
      }
      return (sql, dialect, tokens, vAt) =>
        unquotedAt(sql, dialect, tokens, vAt, c, slot, clientTexts, readings)
    }
    default:
      return unknownCanary(c)
  }
}

/** Judges one 1-request SQL Token-Containment round (module doc); pure: the same input always yields the same result. */
export function evaluateSqlContainment(i: SqlContainmentInput): ObservationalQuotientResult {
  const c = i.canary
  if (c.kind === 'model_supplied' || c.value.length === 0) return spec('canary_not_host_minted')
  if (!(c.entropyBits >= CANARY_FLOOR_BITS)) return spec('canary_entropy_too_narrow')
  if (!canaryPlaced(c)) return spec('canary_not_host_minted')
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
  const route = routeTexts(req.route)
  if (route === null) return spec('request_route_unreadable')
  // Every client byte outside the slot's own value, on every plane (a path segment, key or header name included).
  const offSlotTexts = [
    req.method,
    req.operation,
    ...route,
    ...req.leaves.flatMap(l => [
      ...leafNameTexts(l.path),
      ...(l === slot ? [] : leafValueTexts(l)),
    ]),
  ]
  const slotPrefix = slot.value.slice(0, vInSlot)
  const jsonBody = req.leaves.some(l => l.path === JSON_SHAPE_PATH)
  const judge = occurrenceJudge(
    c,
    { value: slot.value, vInSlot, prefix: slotPrefix },
    offSlotTexts,
    jsonBody,
  )
  if (judge === null) return uncontrolled('operand_not_host_fresh')
  let prev = -1
  let first: Fail | null = null
  let brokeOut = false
  // Every whole entry is read before a breakout counts: a later one may be out of order or show an expression console.
  for (const e of j.entries) {
    if (e.orderEpochId !== epoch) return unwitnessed('sensor_epoch_mismatch')
    if (!isOrder(e.hostOrder) || !(e.hostOrder > prev))
      return unwitnessed('sensor_order_not_monotonic')
    prev = e.hostOrder
    const inWindow = e.hostOrder > span.startOrder && e.hostOrder < span.endOrder
    if (e.text.kind !== 'whole') {
      // An unread entry (another engine's journal) never erases a breakout already read whole.
      if (inWindow && !brokeOut) return unwitnessed('sensor_record_unread')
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
    const { sql } = e.text
    const dialect = dialectOf(e.source)
    const seen = at.map(vAt => judge(sql, dialect, lexed.tokens, vAt))
    // A later statement's context (a `Referer` naming its column) never explains a breakout already read whole.
    if (
      (seen.includes('client_context') && !brokeOut) ||
      (seen.includes('projected') && seen.includes('expression_breakout'))
    )
      return uncontrolled('operand_not_host_fresh')
    if (seen.includes('breakout') || seen.includes('expression_breakout')) brokeOut = true
    else first ??= unwitnessed('baseline_is_bound_param')
  }
  if (brokeOut) return Object.freeze({ ok: true, entropyBits: c.entropyBits })
  return first ?? unwitnessed('baseline_is_bound_param')
}
