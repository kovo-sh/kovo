/**
 * Council #50 — the ONE spec-compliant, span-preserving GraphQL lexer + executable-document parser.
 *
 * Lexes per the GraphQL spec (ignored tokens: whitespace, line terminators, commas, BOM, `#` comments; punctuators;
 * names; Int/Float with the no-leading-zero / no-trailing-NameStart rules; `"..."` strings with validated escapes and
 * surrogate pairs; `"""..."""` block strings with spec dedent) and parses ONLY executable definitions (operations +
 * fragments). Any other top-level token — SDL, stray names such as `reset { cache }` — fails closed. Structural
 * validation: lone anonymous operation, unique operation / fragment names, known fragment spreads, no fragment cycles.
 * Aliases are ordinary GraphQL (`{ a: viewer { id } }` is a query). Every inline argument literal inside a selection
 * set carries its exact `[start, end)` source offsets so byte-preserving patchers can splice it.
 *
 * Bounded by `GRAPHQL_DOCUMENT_PARSE_BUDGETS`; any bound hit returns `{ ok: false, truncated: true }`.
 * Pure, synchronous, zero I/O; no path regexes or mount guessing — wire confirmation is
 * `isWireConfirmedGraphqlResponse` over the response media type + spec response envelope.
 */
import { GRAPHQL_DOCUMENT_PARSE_BUDGETS } from '../budgets/run-safety-budgets-transport.ts'
import { safeJsonParse } from '../ports/store-primitives.ts'

export type GraphqlOperationType = 'query' | 'mutation' | 'subscription'

/** Failure reasons; the budget ones (`*_too_large` / `*_budget_exceeded`) come with `truncated: true`. */
export type GraphqlParseFailure =
  | 'document_too_large'
  | 'token_budget_exceeded'
  | 'nesting_budget_exceeded'
  | 'fragment_expansion_budget_exceeded'
  | 'invalid_character'
  | 'invalid_number'
  | 'invalid_string_character'
  | 'invalid_string_escape'
  | 'unterminated_string'
  | 'unterminated_block_string'
  | 'empty_document'
  | 'unexpected_top_level_token'
  | 'unexpected_token'
  | 'unexpected_end'
  | 'no_operation'
  | 'anonymous_operation_not_alone'
  | 'duplicate_operation_name'
  | 'duplicate_fragment_name'
  | 'unknown_fragment'
  | 'fragment_cycle'

/** A root field of an operation (inline fragments flattened, fragment spreads resolved), `responseKey` = alias. */
export interface GraphqlRootSelection {
  readonly field: string
  readonly responseKey: string
}

export interface GraphqlOpSummary {
  readonly type: GraphqlOperationType
  readonly name: string | null
  readonly rootSelections: readonly GraphqlRootSelection[]
}

export interface GraphqlSelectedOp {
  readonly kind: GraphqlOperationType
  /** Index into `operations`. */
  readonly index: number
}

/** No single operation is executable: callers must fail closed (never assume the first operation ran). */
export interface GraphqlAmbiguousOp {
  readonly kind: 'ambiguous'
  readonly cause: 'multiple_operations_without_name' | 'operation_name_not_found'
}

/**
 * One inline argument literal inside a selection set (field or directive argument, nested input objects/lists
 * included; variable defaults, enum values and `$var` references are not literals). `keyPath` is
 * `[argName, ...objectFieldOrListIndex]`; `[start, end)` are source offsets of the raw lexeme (quotes included).
 */
export interface GraphqlLiteralSpan {
  readonly keyPath: readonly string[]
  readonly start: number
  readonly end: number
  /** Decoded value; integers beyond 2^53 and non-finite floats keep their exact lexeme. */
  readonly value: string | number | boolean | null
  readonly valueKind: 'string' | 'number' | 'boolean' | 'null'
}

export type GraphqlDocumentParseResult =
  | {
      readonly ok: true
      readonly operations: readonly GraphqlOpSummary[]
      readonly selected: GraphqlSelectedOp | GraphqlAmbiguousOp
      readonly anyMutation: boolean
      readonly literalSpans: readonly GraphqlLiteralSpan[]
    }
  | { readonly ok: false; readonly reason: GraphqlParseFailure; readonly truncated: boolean }

type TokenKind = 'name' | 'punct' | 'int' | 'float' | 'string'
interface Token {
  readonly kind: TokenKind
  readonly start: number
  readonly end: number
  /** Name text, punctuator (`...` for spreads), number lexeme, or decoded string value. */
  readonly value: string
}
type ParseFailure = Extract<GraphqlDocumentParseResult, { ok: false }>
type LexStep = { readonly ok: true; readonly token: Token } | ParseFailure

const OPERATION_TYPES: ReadonlySet<string> = new Set<GraphqlOperationType>([
  'query',
  'mutation',
  'subscription',
])
const PUNCTUATORS = '!$&():=@[]{|}'
const SIMPLE_ESCAPES: ReadonlyMap<string, string> = new Map([
  ['"', '"'],
  ['\\', '\\'],
  ['/', '/'],
  ['b', '\b'],
  ['f', '\f'],
  ['n', '\n'],
  ['r', '\r'],
  ['t', '\t'],
])
const BUDGET_FAILURES: ReadonlySet<GraphqlParseFailure> = new Set<GraphqlParseFailure>([
  'document_too_large',
  'token_budget_exceeded',
  'nesting_budget_exceeded',
  'fragment_expansion_budget_exceeded',
])

const failWith = (reason: GraphqlParseFailure): ParseFailure => ({
  ok: false,
  reason,
  truncated: BUDGET_FAILURES.has(reason),
})

const isDigitAt = (src: string, i: number): boolean => {
  const c = src.charCodeAt(i)
  return c >= 0x30 && c <= 0x39
}
const isNameStartAt = (src: string, i: number): boolean => {
  const c = src.charCodeAt(i)
  return c === 0x5f || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)
}
const isNameContinueAt = (src: string, i: number): boolean =>
  isNameStartAt(src, i) || isDigitAt(src, i)
const isHighSurrogate = (c: number): boolean => c >= 0xd800 && c <= 0xdbff
const isLowSurrogate = (c: number): boolean => c >= 0xdc00 && c <= 0xdfff

/** Code units consumed by the source character at `i` inside a string (2 for a valid surrogate pair), 0 if invalid. */
function sourceCharWidth(src: string, i: number, allowLineTerminators: boolean): number {
  const c = src.charCodeAt(i)
  if (c === 0x0a || c === 0x0d) return allowLineTerminators ? 1 : 0
  if (c < 0x20 && c !== 0x09) return 0
  if (isHighSurrogate(c)) return isLowSurrogate(src.charCodeAt(i + 1)) ? 2 : 0
  return isLowSurrogate(c) ? 0 : 1
}

function readHex(src: string, from: number, to: number): number | null {
  if (to > src.length || to <= from) return null
  let value = 0
  for (let k = from; k < to; k += 1) {
    const d = Number.parseInt(src.charAt(k), 16)
    if (Number.isNaN(d)) return null
    value = value * 16 + d
  }
  return value
}

/** Decodes the escape sequence starting at the `\` at `i`; `null` for any escape the spec rejects. */
function readEscape(
  src: string,
  i: number,
): { readonly text: string; readonly next: number } | null {
  const esc = src.charAt(i + 1)
  const simple = SIMPLE_ESCAPES.get(esc)
  if (simple !== undefined) return { text: simple, next: i + 2 }
  if (esc !== 'u') return null
  if (src.charAt(i + 2) === '{') {
    const close = src.indexOf('}', i + 3)
    // Six hex digits reach U+10FFFF; a longer run is never a scalar value (leading zeros included, per graphql-js).
    const point = close < 0 || close - (i + 3) > 6 ? null : readHex(src, i + 3, close)
    if (point === null || point > 0x10ffff || isHighSurrogate(point) || isLowSurrogate(point))
      return null
    return { text: String.fromCodePoint(point), next: close + 1 }
  }
  const unit = readHex(src, i + 2, i + 6)
  if (unit === null || isLowSurrogate(unit)) return null
  if (!isHighSurrogate(unit)) return { text: String.fromCharCode(unit), next: i + 6 }
  const trail = src.startsWith('\\u', i + 6) ? readHex(src, i + 8, i + 12) : null
  if (trail === null || !isLowSurrogate(trail)) return null
  return { text: String.fromCharCode(unit, trail), next: i + 12 }
}

function readString(src: string, start: number): LexStep {
  let value = ''
  let chunk = start + 1
  let i = chunk
  while (i < src.length) {
    const c = src.charCodeAt(i)
    if (c === 0x22) {
      return {
        ok: true,
        token: { kind: 'string', start, end: i + 1, value: value + src.slice(chunk, i) },
      }
    }
    if (c === 0x0a || c === 0x0d) return failWith('unterminated_string')
    if (c === 0x5c) {
      const esc = readEscape(src, i)
      if (esc === null) return failWith('invalid_string_escape')
      value += src.slice(chunk, i) + esc.text
      i = esc.next
      chunk = i
      continue
    }
    const width = sourceCharWidth(src, i, false)
    if (width === 0) return failWith('invalid_string_character')
    i += width
  }
  return failWith('unterminated_string')
}

const indentWidth = (line: string): number => {
  let n = 0
  while (n < line.length && (line[n] === ' ' || line[n] === '\t')) n += 1
  return n
}

/** Spec `BlockStringValue()`: strip the common indent of lines 2+, then drop blank leading/trailing lines. */
function blockStringValue(raw: string): string {
  const lines = raw.split(/\r\n|[\n\r]/)
  let common = Number.POSITIVE_INFINITY
  for (let k = 1; k < lines.length; k += 1) {
    const line = lines[k] ?? ''
    const indent = indentWidth(line)
    if (indent < line.length) common = Math.min(common, indent)
  }
  const dedented = lines.map((line, k) =>
    k > 0 && Number.isFinite(common) ? line.slice(common) : line,
  )
  const isBlank = (line: string): boolean => indentWidth(line) === line.length
  let first = 0
  let last = dedented.length
  while (first < last && isBlank(dedented[first] ?? '')) first += 1
  while (last > first && isBlank(dedented[last - 1] ?? '')) last -= 1
  return dedented.slice(first, last).join('\n')
}

function readBlockString(src: string, start: number): LexStep {
  let raw = ''
  let chunk = start + 3
  let i = chunk
  while (i < src.length) {
    if (src.startsWith('"""', i)) {
      const value = blockStringValue(raw + src.slice(chunk, i))
      return { ok: true, token: { kind: 'string', start, end: i + 3, value } }
    }
    if (src.startsWith('\\"""', i)) {
      raw += `${src.slice(chunk, i)}"""`
      i += 4
      chunk = i
      continue
    }
    const width = sourceCharWidth(src, i, true)
    if (width === 0) return failWith('invalid_string_character')
    i += width
  }
  return failWith('unterminated_block_string')
}

function readNumber(src: string, start: number): LexStep {
  let i = start
  let isFloat = false
  if (src[i] === '-') i += 1
  if (src[i] === '0') {
    i += 1
    if (isDigitAt(src, i)) return failWith('invalid_number')
  } else {
    if (!isDigitAt(src, i)) return failWith('invalid_number')
    while (isDigitAt(src, i)) i += 1
  }
  if (src[i] === '.') {
    isFloat = true
    i += 1
    if (!isDigitAt(src, i)) return failWith('invalid_number')
    while (isDigitAt(src, i)) i += 1
  }
  if (src[i] === 'e' || src[i] === 'E') {
    isFloat = true
    i += 1
    if (src[i] === '+' || src[i] === '-') i += 1
    if (!isDigitAt(src, i)) return failWith('invalid_number')
    while (isDigitAt(src, i)) i += 1
  }
  if (src[i] === '.' || isNameStartAt(src, i)) return failWith('invalid_number')
  return {
    ok: true,
    token: { kind: isFloat ? 'float' : 'int', start, end: i, value: src.slice(start, i) },
  }
}

function readToken(src: string, i: number): LexStep {
  const ch = src.charAt(i)
  if (PUNCTUATORS.includes(ch))
    return { ok: true, token: { kind: 'punct', start: i, end: i + 1, value: ch } }
  if (src.startsWith('...', i))
    return { ok: true, token: { kind: 'punct', start: i, end: i + 3, value: '...' } }
  if (src.startsWith('"""', i)) return readBlockString(src, i)
  if (ch === '"') return readString(src, i)
  if (ch === '-' || isDigitAt(src, i)) return readNumber(src, i)
  if (!isNameStartAt(src, i)) return failWith('invalid_character')
  let end = i + 1
  while (isNameContinueAt(src, end)) end += 1
  return { ok: true, token: { kind: 'name', start: i, end, value: src.slice(i, end) } }
}

function lexDocument(
  src: string,
): { readonly ok: true; readonly tokens: readonly Token[] } | ParseFailure {
  if (src.length > GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxDocumentChars)
    return failWith('document_too_large')
  const tokens: Token[] = []
  let i = 0
  while (i < src.length) {
    const c = src.charCodeAt(i)
    if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d || c === 0x2c || c === 0xfeff) {
      i += 1
      continue
    }
    if (c === 0x23) {
      while (i < src.length && src.charCodeAt(i) !== 0x0a && src.charCodeAt(i) !== 0x0d) i += 1
      continue
    }
    if (tokens.length >= GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxTokens)
      return failWith('token_budget_exceeded')
    const step = readToken(src, i)
    if (!step.ok) return step
    tokens.push(step.token)
    i = step.token.end
  }
  return { ok: true, tokens }
}

type RawSelection =
  | { readonly kind: 'field'; readonly field: string; readonly responseKey: string }
  | { readonly kind: 'spread'; readonly name: string }
  | { readonly kind: 'inline'; readonly selections: readonly RawSelection[] }

interface RawDefinition {
  readonly selections: readonly RawSelection[]
  /** Fragment names spread anywhere inside the definition (any depth). */
  readonly spreads: ReadonlySet<string>
}
interface RawOperation extends RawDefinition {
  readonly type: GraphqlOperationType
  readonly name: string | null
}

/** Unwinds the recursive descent with a structured failure; caught only by `parseGraphqlExecutableDocument`. */
class GraphqlParseAbort extends Error {
  readonly failure: ParseFailure
  constructor(reason: GraphqlParseFailure) {
    super(reason)
    this.failure = failWith(reason)
  }
}

const numberLiteralValue = (token: Token): number | string => {
  const parsed = Number(token.value)
  const exact = token.kind === 'int' ? Number.isSafeInteger(parsed) : Number.isFinite(parsed)
  return exact ? parsed : token.value
}

/** Recursive descent over the executable-definition grammar; depth-bounded by `maxNestingDepth`. */
class ExecutableDocumentParser {
  readonly operations: RawOperation[] = []
  readonly fragments = new Map<string, RawDefinition>()
  readonly literalSpans: GraphqlLiteralSpan[] = []
  private readonly tokens: readonly Token[]
  private pos = 0
  private depth = 0
  private spreads = new Set<string>()

  constructor(tokens: readonly Token[]) {
    this.tokens = tokens
  }

  parseDocument(): void {
    if (this.tokens.length === 0) throw new GraphqlParseAbort('empty_document')
    while (this.pos < this.tokens.length) {
      const tok = this.peek()
      this.spreads = new Set<string>()
      if (tok.kind === 'punct' && tok.value === '{') {
        const selections = this.parseSelectionSet()
        this.operations.push({ type: 'query', name: null, selections, spreads: this.spreads })
      } else if (tok.kind === 'name' && OPERATION_TYPES.has(tok.value)) {
        this.parseOperation()
      } else if (tok.kind === 'name' && tok.value === 'fragment') {
        this.parseFragment()
      } else {
        throw new GraphqlParseAbort('unexpected_top_level_token')
      }
    }
  }

  private peek(): Token {
    const tok = this.tokens[this.pos]
    if (tok === undefined) throw new GraphqlParseAbort('unexpected_end')
    return tok
  }

  private atPunct(value: string): boolean {
    const tok = this.tokens[this.pos]
    return tok !== undefined && tok.kind === 'punct' && tok.value === value
  }

  private atName(): boolean {
    return this.tokens[this.pos]?.kind === 'name'
  }

  private expectPunct(value: string): void {
    if (!this.atPunct(value))
      throw new GraphqlParseAbort(
        this.pos < this.tokens.length ? 'unexpected_token' : 'unexpected_end',
      )
    this.pos += 1
  }

  private expectName(): string {
    const tok = this.peek()
    if (tok.kind !== 'name') throw new GraphqlParseAbort('unexpected_token')
    this.pos += 1
    return tok.value
  }

  private enter(): void {
    this.depth += 1
    if (this.depth > GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxNestingDepth)
      throw new GraphqlParseAbort('nesting_budget_exceeded')
  }

  private leave(): void {
    this.depth -= 1
  }

  private parseOperation(): void {
    const type = this.expectName() as GraphqlOperationType
    const name = this.atName() ? this.expectName() : null
    if (this.atPunct('(')) this.parseVariableDefinitions()
    this.parseDirectives(false)
    const selections = this.parseSelectionSet()
    this.operations.push({ type, name, selections, spreads: this.spreads })
  }

  private parseFragment(): void {
    this.pos += 1
    const name = this.expectName()
    if (name === 'on' || this.expectName() !== 'on') throw new GraphqlParseAbort('unexpected_token')
    this.expectName()
    this.parseDirectives(false)
    const selections = this.parseSelectionSet()
    if (this.fragments.has(name)) throw new GraphqlParseAbort('duplicate_fragment_name')
    this.fragments.set(name, { selections, spreads: this.spreads })
  }

  private parseVariableDefinitions(): void {
    this.expectPunct('(')
    do {
      this.expectPunct('$')
      this.expectName()
      this.expectPunct(':')
      this.parseType()
      if (this.atPunct('=')) {
        this.pos += 1
        this.parseValue(true, null)
      }
      this.parseDirectives(false)
    } while (!this.atPunct(')'))
    this.pos += 1
  }

  private parseType(): void {
    if (this.atPunct('[')) {
      this.enter()
      this.pos += 1
      this.parseType()
      this.expectPunct(']')
      this.leave()
    } else {
      this.expectName()
    }
    if (this.atPunct('!')) this.pos += 1
  }

  /** `record`: directives inside a selection set contribute literal spans; operation/fragment-level ones do not. */
  private parseDirectives(record: boolean): void {
    while (this.atPunct('@')) {
      this.pos += 1
      this.expectName()
      if (this.atPunct('(')) this.parseArguments(record)
    }
  }

  private parseArguments(record: boolean): void {
    this.expectPunct('(')
    do {
      const arg = this.expectName()
      this.expectPunct(':')
      this.parseValue(false, record ? [arg] : null)
    } while (!this.atPunct(')'))
    this.pos += 1
  }

  private recordLiteral(
    keyPath: readonly string[] | null,
    tok: Token,
    value: GraphqlLiteralSpan['value'],
  ): void {
    if (keyPath === null) return
    const valueKind =
      typeof value === 'string'
        ? tok.kind === 'string'
          ? 'string'
          : 'number'
        : value === null
          ? 'null'
          : typeof value === 'number'
            ? 'number'
            : 'boolean'
    this.literalSpans.push({ keyPath, start: tok.start, end: tok.end, value, valueKind })
  }

  private parseValue(isConst: boolean, keyPath: readonly string[] | null): void {
    const tok = this.peek()
    this.pos += 1
    if (tok.kind === 'string') return this.recordLiteral(keyPath, tok, tok.value)
    if (tok.kind === 'int' || tok.kind === 'float')
      return this.recordLiteral(keyPath, tok, numberLiteralValue(tok))
    if (tok.kind === 'name') {
      if (tok.value === 'true' || tok.value === 'false')
        this.recordLiteral(keyPath, tok, tok.value === 'true')
      else if (tok.value === 'null') this.recordLiteral(keyPath, tok, null)
      return
    }
    if (tok.value === '$' && !isConst) {
      this.expectName()
      return
    }
    if (tok.value === '[') return this.parseListValue(isConst, keyPath)
    if (tok.value === '{') return this.parseObjectValue(isConst, keyPath)
    throw new GraphqlParseAbort('unexpected_token')
  }

  private parseListValue(isConst: boolean, keyPath: readonly string[] | null): void {
    this.enter()
    let index = 0
    while (!this.atPunct(']')) {
      this.parseValue(isConst, keyPath === null ? null : [...keyPath, String(index)])
      index += 1
    }
    this.pos += 1
    this.leave()
  }

  private parseObjectValue(isConst: boolean, keyPath: readonly string[] | null): void {
    this.enter()
    while (!this.atPunct('}')) {
      const field = this.expectName()
      this.expectPunct(':')
      this.parseValue(isConst, keyPath === null ? null : [...keyPath, field])
    }
    this.pos += 1
    this.leave()
  }

  private parseSelectionSet(): RawSelection[] {
    this.enter()
    this.expectPunct('{')
    const selections: RawSelection[] = []
    do selections.push(this.parseSelection())
    while (!this.atPunct('}'))
    this.pos += 1
    this.leave()
    return selections
  }

  private parseSelection(): RawSelection {
    if (this.atPunct('...')) {
      this.pos += 1
      if (this.atName() && this.peek().value !== 'on') {
        const name = this.expectName()
        this.spreads.add(name)
        this.parseDirectives(true)
        return { kind: 'spread', name }
      }
      if (this.atName()) {
        this.pos += 1
        this.expectName()
      }
      this.parseDirectives(true)
      return { kind: 'inline', selections: this.parseSelectionSet() }
    }
    const responseKey = this.expectName()
    let field = responseKey
    if (this.atPunct(':')) {
      this.pos += 1
      field = this.expectName()
    }
    if (this.atPunct('(')) this.parseArguments(true)
    this.parseDirectives(true)
    if (this.atPunct('{')) this.parseSelectionSet()
    return { kind: 'field', field, responseKey }
  }
}

/** Spec structural rules beyond the grammar: LoneAnonymousOperation, unique names, KnownFragmentNames, NoFragmentCycles. */
function validateDefinitions(parser: ExecutableDocumentParser): GraphqlParseFailure | null {
  const { operations, fragments } = parser
  if (operations.length === 0) return 'no_operation'
  if (operations.length > 1 && operations.some(op => op.name === null))
    return 'anonymous_operation_not_alone'
  if (new Set(operations.map(op => op.name)).size !== operations.length)
    return 'duplicate_operation_name'
  const definitions: readonly RawDefinition[] = [...operations, ...fragments.values()]
  if (definitions.some(def => [...def.spreads].some(name => !fragments.has(name))))
    return 'unknown_fragment'
  const state = new Map<string, 'visiting' | 'done'>()
  const cyclic = (name: string): boolean => {
    const seen = state.get(name)
    if (seen !== undefined) return seen === 'visiting'
    state.set(name, 'visiting')
    for (const next of fragments.get(name)?.spreads ?? []) if (cyclic(next)) return true
    state.set(name, 'done')
    return false
  }
  return [...fragments.keys()].some(cyclic) ? 'fragment_cycle' : null
}

/** Root fields with inline fragments flattened and (acyclic) fragment spreads resolved, within the expansion budget. */
function flattenRootSelections(
  raw: readonly RawSelection[],
  fragments: ReadonlyMap<string, RawDefinition>,
  budget: { remaining: number },
  out: GraphqlRootSelection[] = [],
): GraphqlRootSelection[] {
  for (const sel of raw) {
    budget.remaining -= 1
    if (budget.remaining < 0) throw new GraphqlParseAbort('fragment_expansion_budget_exceeded')
    if (sel.kind === 'field') out.push({ field: sel.field, responseKey: sel.responseKey })
    else if (sel.kind === 'inline') flattenRootSelections(sel.selections, fragments, budget, out)
    else flattenRootSelections(fragments.get(sel.name)?.selections ?? [], fragments, budget, out)
  }
  return out
}

/**
 * Lex + parse one GraphQL executable document and select the operation to run. `operationName` is the request's
 * `operationName` exactly as sent (`null` when absent): a multi-operation document without it, or a name matching no
 * operation, selects `{ kind: 'ambiguous' }`. `anyMutation` covers EVERY operation in the document, not just the
 * selected one. Malformed, non-executable, or over-budget documents return `{ ok: false }` (callers fail closed).
 */
export function parseGraphqlExecutableDocument(
  source: string,
  operationName: string | null,
): GraphqlDocumentParseResult {
  const lexed = lexDocument(source)
  if (!lexed.ok) return lexed
  const parser = new ExecutableDocumentParser(lexed.tokens)
  let operations: GraphqlOpSummary[]
  try {
    parser.parseDocument()
    const invalid = validateDefinitions(parser)
    if (invalid !== null) return failWith(invalid)
    const budget = { remaining: GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxFragmentExpansions }
    operations = parser.operations.map(op => ({
      type: op.type,
      name: op.name,
      rootSelections: flattenRootSelections(op.selections, parser.fragments, budget),
    }))
  } catch (err) {
    if (err instanceof GraphqlParseAbort) return err.failure
    throw err
  }
  const index =
    operationName === null
      ? operations.length === 1
        ? 0
        : -1
      : operations.findIndex(op => op.name === operationName)
  const chosen = operations[index]
  const selected: GraphqlSelectedOp | GraphqlAmbiguousOp =
    chosen !== undefined
      ? { kind: chosen.type, index }
      : {
          kind: 'ambiguous',
          cause:
            operationName === null
              ? 'multiple_operations_without_name'
              : 'operation_name_not_found',
        }
  return {
    ok: true,
    operations,
    selected,
    anyMutation: operations.some(op => op.type === 'mutation'),
    literalSpans: parser.literalSpans,
  }
}

const NOT_JSON: unique symbol = Symbol('not-json')
const RESPONSE_ENVELOPE_KEYS: ReadonlySet<string> = new Set(['data', 'errors', 'extensions'])
const GRAPHQL_RESPONSE_MEDIA_TYPES: ReadonlySet<string> = new Set([
  'application/graphql-response+json',
  'application/json',
])

const isPlainRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const isPositiveInt = (value: unknown): boolean =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 1

/** Spec "Errors": a map with a string `message`; `locations` / `path`, when present, are well-formed. */
function isGraphqlErrorEntry(entry: unknown): boolean {
  if (!isPlainRecord(entry) || typeof entry.message !== 'string') return false
  const { locations, path } = entry
  if (
    locations !== undefined &&
    !(
      Array.isArray(locations) &&
      locations.every(
        loc => isPlainRecord(loc) && isPositiveInt(loc.line) && isPositiveInt(loc.column),
      )
    )
  ) {
    return false
  }
  return (
    path === undefined ||
    (Array.isArray(path) && path.every(seg => typeof seg === 'string' || Number.isSafeInteger(seg)))
  )
}

/** Spec "Response Format": only `data` / `errors` / `extensions`; `data` is a map or null; `errors` non-empty when present. */
function isGraphqlResponseEnvelope(value: unknown): boolean {
  if (!isPlainRecord(value) || Object.keys(value).some(key => !RESPONSE_ENVELOPE_KEYS.has(key)))
    return false
  const hasData = Object.hasOwn(value, 'data')
  const { data, errors, extensions } = value
  if (hasData && data !== null && !isPlainRecord(data)) return false
  if (extensions !== undefined && !isPlainRecord(extensions)) return false
  if (errors === undefined) return hasData && data !== null
  return Array.isArray(errors) && errors.length > 0 && errors.every(isGraphqlErrorEntry)
}

/**
 * Wire confirmation that a response came from a GraphQL execution: a JSON media type (`application/graphql-response+json`
 * or legacy `application/json`) AND a body that is a spec-shaped response envelope (or a non-empty batch of them).
 * Media type alone never confirms; neither does a path. Callers pair it with a parsed request document.
 */
export function isWireConfirmedGraphqlResponse(contentType: string, body: string): boolean {
  const essence = (contentType.split(';', 1)[0] ?? '').trim().toLowerCase()
  if (!GRAPHQL_RESPONSE_MEDIA_TYPES.has(essence)) return false
  const parsed = safeJsonParse<unknown>(body, NOT_JSON)
  if (Array.isArray(parsed)) return parsed.length > 0 && parsed.every(isGraphqlResponseEnvelope)
  return isGraphqlResponseEnvelope(parsed)
}
