/**
 * C81 W0-B: host white-box witness for `signed_url_upload_policy`. One language-agnostic charCode scanner (comments,
 * strings, brackets, indentation: grammar only, no SDK / keyword vocabulary) locates the cited handler declaration and
 * attests the wire-minted bucket ONLY when that exact string is a static, non-interpolated, non-composed literal in the
 * handler body (or a standalone reference to a single-bound same-file constant holding it). Feeds the untouched kernel
 * oracle; never decides a verdict itself.
 */
import { readFileSync, realpathSync, statSync } from 'node:fs'
import { join, sep } from 'node:path'
import { isSafeRepoRelativePath } from '../../kernel/support/modern-saas-custody-bind.ts'
import type { SignedUrlHandlerWitness } from '../../kernel/oracles/signed-url-upload-policy.ts'
import {
  canonicalizeStoragePathname,
  classifyCloudStorageHost,
  extractBucketAndKey,
  type SignedCloudStorageProvider,
} from '../../kernel/support/signed-url-parse.ts'

// kovo-cap: physical:SIGNED_URL_HANDLER_READ_OOM_GUARD — largest handler source file scanned for the witness.
const MAX_HANDLER_SOURCE_BYTES = 512 * 1024

export type SignedUrlHandlerAttestation =
  | { readonly attested: true; readonly witness: SignedUrlHandlerWitness }
  /** No witness could be established (repo, handler ref / file / symbol / span / call, minted URL). */
  | { readonly attested: false; readonly gap: 'custody'; readonly reason: string }
  /** The handler was located, but the wire-minted bucket is not one of its static literals. */
  | {
      readonly attested: false
      readonly gap: 'bucket'
      readonly reason: 'minted_bucket_not_static_in_handler'
    }

export type MintedStorageBucket =
  | {
      readonly kind: 'derived'
      readonly provider: SignedCloudStorageProvider
      readonly bucket: string
      /** Empty for a bare bucket URL (a POST form's action). */
      readonly objectKey: string
    }
  | { readonly kind: 'underivable'; readonly reason: string }

/**
 * The storage bucket the kernel will read off `mintedUrl` (`parseUploadTarget`: clean https URL, cloud-storage host,
 * canonical pathname, `extractBucketAndKey`); POST-form fields bind only the object key, never the bucket.
 */
export function mintedStorageBucketOf(mintedUrl: string): MintedStorageBucket {
  const no = (reason: string): MintedStorageBucket => ({ kind: 'underivable', reason })
  let parsed: URL
  try {
    parsed = new URL(mintedUrl.trim())
  } catch {
    return no('minted_url_unparseable')
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port)
    return no('minted_url_unsafe_components')
  const host = parsed.hostname.toLowerCase(),
    provider = classifyCloudStorageHost(host)
  if (!provider) return no('minted_url_non_cloud_storage_host')
  const { bucket, objectKey } = extractBucketAndKey(
    provider,
    host,
    canonicalizeStoragePathname(parsed.pathname),
  )
  return bucket
    ? { kind: 'derived', provider, bucket, objectKey }
    : no('minted_url_bucket_missing')
}

// ---- charCode lexer: language grammar only ----

interface Tok {
  readonly kind: 'word' | 'str' | 'num' | 'punct'
  /** Word / punctuation text; a string token's raw content between its delimiters. */
  readonly text: string
  readonly line: number
  /** A string literal with an interpolating prefix or `${` / `#{` / `$name` holes: never a static value. */
  readonly interpolated: boolean
}
interface Span {
  readonly from: number
  readonly to: number
}
interface HandlerDecl {
  /** Tokens between the symbol and its body (generics, parameters, signature tail). */
  readonly header: Span
  readonly body: Span
}
type DeclAt = HandlerDecl | 'unbalanced' | null

const NL = 10,
  TAB = 9,
  SPACE = 32,
  BANG = 33,
  DQUOTE = 34,
  HASH = 35,
  DOLLAR = 36,
  AMP = 38,
  TICK = 39,
  STAR = 42,
  DOT = 46,
  SLASH = 47,
  LT = 60,
  LBRACKET = 91,
  BACKSLASH = 92,
  BACKTICK = 96,
  LBRACE = 123

const isDigit = (c: number): boolean => c >= 48 && c <= 57
const isIdentStart = (c: number): boolean =>
  (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === DOLLAR || c > 127
const isIdentPart = (c: number): boolean => isIdentStart(c) || isDigit(c)
const isQuote = (c: number): boolean => c === DQUOTE || c === TICK || c === BACKTICK

function isIdentifier(s: string): boolean {
  if (!s || !isIdentStart(s.charCodeAt(0))) return false
  for (let k = 1; k < s.length; k += 1) if (!isIdentPart(s.charCodeAt(k))) return false
  return true
}

/** Up to two string-prefix letters (`r` raw, `b` / `u` plain, `f` / `$` interpolating), else `null`. */
function stringPrefixOf(w: string): { raw: boolean; interpolating: boolean } | null {
  if (w.length > 2) return null
  let raw = false,
    interpolating = false
  for (const ch of w.toLowerCase()) {
    if (ch === 'f' || ch === '$') interpolating = true
    else if (ch === 'r') raw = true
    else if (ch !== 'b' && ch !== 'u') return null
  }
  return { raw, interpolating }
}

function hasInterpolation(s: string): boolean {
  for (let k = 0; k < s.length - 1; k += 1) {
    const c = s.charCodeAt(k),
      d = s.charCodeAt(k + 1)
    if ((c === DOLLAR || c === HASH) && d === LBRACE) return true
    if (c === DOLLAR && isIdentStart(d)) return true
  }
  return false
}

/** Length of the operator at `i`: `===` / `??=` style triples, `::` `->` `=>` `?.` `..` `&&` and `x=` pairs, else 1. */
function opLength(text: string, i: number): number {
  const a = text[i]!,
    b = text[i + 1],
    c = text[i + 2]
  if (c === '=' && ((a === b && '?|&*<>='.includes(a)) || (a === '!' && b === '='))) return 3
  if (b === '=' && '=!<>+-*/%|&^.:?~'.includes(a)) return 2
  if ((a === b && ':.&|?'.includes(a)) || (b === '>' && (a === '-' || a === '='))) return 2
  return a === '?' && b === '.' ? 2 : 1
}

function lexSource(text: string): Tok[] {
  const toks: Tok[] = []
  const n = text.length
  let i = 0,
    line = 1
  const push = (kind: Tok['kind'], t: string, interpolated = false): void => {
    toks.push({ kind, text: t, line, interpolated })
  }
  const advanceTo = (end: number): void => {
    for (; i < end; i += 1) if (text.charCodeAt(i) === NL) line += 1
  }
  /** One literal opening at `at`; `false` for a lone tick (lifetime / unterminated `'` on its line). */
  const lexString = (at: number, raw: boolean, interpolating: boolean): boolean => {
    const q = text.charCodeAt(at)
    const triple = q !== BACKTICK && text.charCodeAt(at + 1) === q && text.charCodeAt(at + 2) === q
    const width = triple ? 3 : 1
    let j = at + width
    for (; j < n; j += 1) {
      const c = text.charCodeAt(j)
      if (c === BACKSLASH && !raw) j += 1
      else if (c === NL && q === TICK && !triple) return false
      else if (
        c === q &&
        (!triple || (text.charCodeAt(j + 1) === q && text.charCodeAt(j + 2) === q))
      )
        break
    }
    if (j >= n && q === TICK && !triple) return false
    const content = text.slice(at + width, Math.min(j, n))
    push('str', content, interpolating || hasInterpolation(content))
    advanceTo(Math.min(j + width, n))
    return true
  }
  while (i < n) {
    const c = text.charCodeAt(i),
      d = text.charCodeAt(i + 1)
    const rustAttr = d === LBRACKET || (d === BANG && text.charCodeAt(i + 2) === LBRACKET)
    if (c === NL) {
      line += 1
      i += 1
    } else if (c <= SPACE) {
      i += 1
    } else if (
      (c === HASH && !rustAttr && text.charCodeAt(i - 1) !== DOT) ||
      (c === SLASH && d === SLASH)
    ) {
      const e = text.indexOf('\n', i)
      i = e < 0 ? n : e
    } else if (c === SLASH && d === STAR) {
      const e = text.indexOf('*/', i + 2)
      advanceTo(e < 0 ? n : e + 2)
    } else if (isQuote(c)) {
      const p = text.charCodeAt(i - 1)
      const tick = c === TICK && (isIdentPart(p) || p === AMP || p === LT)
      if (tick || !lexString(i, false, false)) {
        push('punct', "'")
        i += 1
      }
    } else if (isIdentStart(c)) {
      let j = i + 1
      while (j < n && isIdentPart(text.charCodeAt(j))) j += 1
      const w = text.slice(i, j)
      const prefix = isQuote(text.charCodeAt(j)) ? stringPrefixOf(w) : null
      if (!prefix || !lexString(j, prefix.raw, prefix.interpolating)) {
        push('word', w)
        i = j
      }
    } else if (isDigit(c)) {
      let j = i + 1
      while (j < n && (isIdentPart(text.charCodeAt(j)) || text.charCodeAt(j) === DOT)) j += 1
      push('num', text.slice(i, j))
      i = j
    } else {
      const len = opLength(text, i)
      push('punct', text.slice(i, i + len))
      i += len
    }
  }
  return toks
}

function lineIndents(text: string): number[] {
  return text.split('\n').map(l => {
    let k = 0
    while (k < l.length && (l.charCodeAt(k) === SPACE || l.charCodeAt(k) === TAB)) k += 1
    return k
  })
}

// ---- token grammar ----

const isOpener = (t: Tok): boolean =>
  t.kind === 'punct' && (t.text === '(' || t.text === '[' || t.text === '{')
const isCloser = (t: Tok): boolean =>
  t.kind === 'punct' && (t.text === ')' || t.text === ']' || t.text === '}')
const isValueCloser = (t: Tok): boolean => isCloser(t) || t.text === ',' || t.text === ';'
const isMemberAccess = (x: string): boolean => x === '.' || x === '::' || x === '->' || x === '?.'
const isComparison = (x: string): boolean =>
  x === '==' || x === '!=' || x === '<=' || x === '>=' || x === '===' || x === '!=='
const isAssignOp = (t: Tok): boolean =>
  t.kind === 'punct' &&
  (t.text === '=' || (t.text.length > 1 && t.text.endsWith('=') && !isComparison(t.text)))
/** Tokens a signature may hold between its parameters and its body (`throws E`, `: T`, `-> T`, Go result tuples). */
const isSignatureTail = (t: Tok): boolean =>
  t.kind === 'word' ||
  (t.kind === 'punct' &&
    (t.text.length === 1 ? ".,:?<>[]&*()'".includes(t.text) : t.text === '->' || t.text === '::'))

function closerOf(open: string): string {
  if (open === '(') return ')'
  if (open === '[') return ']'
  return open === '{' ? '}' : '>'
}

/** Index of the bracket closing the one at `open`, else `-1` (unbalanced). */
function matchingClose(toks: readonly Tok[], open: number): number {
  const o = toks[open]!.text,
    c = closerOf(o)
  let depth = 0
  for (let k = open; k < toks.length; k += 1) {
    const t = toks[k]!
    if (t.kind !== 'punct') continue
    if (t.text === o) depth += 1
    else if (t.text === c && --depth === 0) return k
  }
  return -1
}

/** Index of the bracket opening the closer at `close`, else `-1`. */
function matchingOpen(toks: readonly Tok[], close: number): number {
  let depth = 0
  for (let k = close; k >= 0; k -= 1) {
    const t = toks[k]!
    if (isCloser(t)) depth += 1
    else if (isOpener(t) && --depth === 0) return k
  }
  return -1
}

/** A parenthesised group is a parameter list unless an element opens with a literal or a call (argument list). */
function isParameterList(toks: readonly Tok[], open: number, close: number): boolean {
  let depth = 0,
    head = true
  for (let m = open + 1; m < close; m += 1) {
    const t = toks[m]!
    if (head) {
      if (t.kind === 'str' || t.kind === 'num') return false
      if (t.kind === 'word' && toks[m + 1]?.text === '(') return false
      head = false
    }
    if (isOpener(t)) depth += 1
    else if (isCloser(t)) depth -= 1
    else if (depth === 0 && t.text === ',') head = true
  }
  return true
}

/** The token at `p` (same line, before the symbol) can lead a declaration: keyword / type / modifier / receiver. */
function declaresAfter(toks: readonly Tok[], p: number): boolean {
  const t = toks[p]!
  if (t.kind === 'word') return true
  if (t.text === ')') {
    const open = matchingOpen(toks, p)
    return open > 0 && toks[open - 1]!.kind === 'word' && toks[open - 1]!.line === t.line
  }
  return t.text === '>' || t.text === ']' || t.text === '?' || t.text === '*' || t.text === '&'
}

/** End (exclusive) of the expression starting at `from`: depth-0 `;` / `,` / closer, or an uncontinued line break. */
function statementEnd(toks: readonly Tok[], from: number): number {
  let depth = 0
  for (let m = from; m < toks.length; m += 1) {
    const t = toks[m]!
    if (isOpener(t)) depth += 1
    else if (isCloser(t)) {
      if (depth === 0) return m
      depth -= 1
    } else if (depth === 0 && (t.text === ';' || t.text === ',')) return m
    const nx = toks[m + 1]
    const continued = nx && ((t.kind === 'punct' && !isCloser(t)) || isMemberAccess(nx.text))
    if (depth === 0 && nx && nx.line !== t.line && !continued) return m + 1
  }
  return toks.length
}

function braceBody(toks: readonly Tok[], open: number, header: Span): DeclAt {
  // `{ |x| ... }` is a block argument of a call, never a declaration body.
  if (toks[open + 1]?.text === '|') return null
  const close = matchingClose(toks, open)
  return close < 0 ? 'unbalanced' : { header, body: { from: open + 1, to: close } }
}

/** Indentation block deeper than the declaration line (`:`-opened, or an EOL header with a statement below). */
function indentBody(
  toks: readonly Tok[],
  k: number,
  from: number,
  header: Span,
  indent: readonly number[],
  colon: boolean,
): DeclAt {
  const base = indent[toks[k]!.line - 1] ?? 0,
    first = toks[from]
  if (!first || (indent[first.line - 1] ?? 0) <= base || (!colon && first.kind === 'punct'))
    return null
  let to = from
  while (to < toks.length && (indent[toks[to]!.line - 1] ?? 0) > base) to += 1
  return { header, body: { from, to } }
}

/** `name = value` / `name := value` / `{ name: value }` / `const name: Type = value`: the body is the value. */
function bindingDeclAt(toks: readonly Tok[], k: number, prev: Tok | undefined): DeclAt {
  const op = toks[k + 1]!
  if (prev && prev.kind !== 'word' && prev.text !== '{' && prev.text !== ',') return null
  let m = k + 2
  if (op.text === ':' && prev?.kind === 'word') {
    while (m < toks.length && toks[m]!.line === op.line && toks[m]!.text !== '=') m += 1
    if (toks[m]?.text !== '=') return null
    m += 1
  }
  return { header: { from: k + 1, to: m }, body: { from: m, to: statementEnd(toks, m) } }
}

/** Header `[<generics>] [(params)] [tail]` then a `{` / `:` / `=` / `=>` / indentation body. */
function declarationAt(toks: readonly Tok[], k: number, indent: readonly number[]): DeclAt {
  const sym = toks[k]!
  const prev = toks[k - 1]?.line === sym.line ? toks[k - 1] : undefined
  if (prev && isMemberAccess(prev.text)) return null
  const next = toks[k + 1]
  if (next?.line === sym.line && (next.text === '=' || next.text === ':=' || next.text === ':'))
    return bindingDeclAt(toks, k, prev)
  let j = k + 1
  if (
    next?.line === sym.line &&
    (next.text === '<' || (next.text === '[' && prev?.kind === 'word'))
  ) {
    const close = matchingClose(toks, j)
    if (close < 0) return null
    j = close + 1
  }
  let params = false
  if (toks[j]?.text === '(' && toks[j]!.line === sym.line) {
    const close = matchingClose(toks, j)
    if (close < 0 || !isParameterList(toks, j, close)) return null
    params = true
    j = close + 1
  }
  if (prev ? !declaresAfter(toks, k - 1) : !params) return null
  const last = toks[j - 1]!.line
  let m = j
  for (; m < toks.length && toks[m]!.line === last; m += 1) {
    const t = toks[m]!
    if (t.text === '{' || (params && (t.text === '=' || t.text === '=>'))) break
    if (t.text === ':' && toks[m + 1]?.line !== last) break
    if (!isSignatureTail(t)) return null
  }
  const header = { from: k + 1, to: m },
    opener = toks[m]
  if (!opener) return null
  if (opener.line === last) {
    if (opener.text === '{') return braceBody(toks, m, header)
    if (opener.text === ':') return indentBody(toks, k, m + 1, header, indent, true)
    return { header, body: { from: m + 1, to: statementEnd(toks, m + 1) } }
  }
  if (opener.text === '{' && opener.line === last + 1) return braceBody(toks, m, header)
  return indentBody(toks, k, m, header, indent, false)
}

/** Call sites and member dereferences in `span`. */
function callsIn(toks: readonly Tok[], span: Span): number {
  let calls = 0
  for (let m = span.from; m < span.to; m += 1) {
    const t = toks[m]!,
      nx = toks[m + 1]
    const member = isMemberAccess(toks[m - 1]?.text ?? '')
    if (t.kind === 'word' && (member || (nx?.text === '(' && nx.line === t.line))) calls += 1
  }
  return calls
}

// ---- static-value census ----

/** The `:` at `colon` closes a ternary (`c ? a : b`), never a key / annotation separator. */
function ternaryElse(toks: readonly Tok[], colon: number): boolean {
  let depth = 0
  for (let m = colon - 1; m >= 0; m -= 1) {
    const t = toks[m]!
    if (isCloser(t)) depth += 1
    else if (isOpener(t)) {
      if (depth === 0) return false
      depth -= 1
    } else if (depth === 0) {
      if (t.text === '?') return true
      if (t.text === ',' || t.text === ';' || isAssignOp(t)) return false
    }
  }
  return false
}

/** The value at `k` stands alone: opened by `( [ { , = := => :` and closed by `, ) ] } ;` or end of line. */
function standaloneValue(toks: readonly Tok[], k: number): boolean {
  const t = toks[k]!,
    p = toks[k - 1],
    q = toks[k + 1]
  if (q && !isValueCloser(q) && (q.line === t.line || q.kind === 'punct')) return false
  if (!p) return true
  if (p.text === '[') {
    const pp = toks[k - 2]
    return !pp || !(pp.kind === 'word' || pp.kind === 'str' || pp.text === ')' || pp.text === ']')
  }
  if (p.text === ':') return !ternaryElse(toks, k - 1)
  const x = p.text
  return x === '(' || x === '{' || x === ',' || x === '=' || x === ':=' || x === '=>'
}

/** Names an assignment at `e` binds: `[index, primary]` (annotated, multi-target, and destructured targets too). */
function assignTargets(toks: readonly Tok[], e: number): Array<readonly [number, boolean]> {
  const p = e - 1,
    before = toks[p]
  if (!before) return []
  if (isCloser(before)) {
    const out: Array<readonly [number, boolean]> = []
    for (let m = matchingOpen(toks, p) + 1; m > 0 && m < p; m += 1)
      if (toks[m]!.kind === 'word') out.push([m, false])
    return out
  }
  let primary = p
  for (let m = p; m >= 0 && toks[m]!.line === toks[e]!.line; m -= 1) {
    const x = toks[m]!
    if (x.text === ':') {
      primary = m - 1
      break
    }
    if (isOpener(x) || x.text === ',' || x.text === ';') break
  }
  const out: Array<readonly [number, boolean]> = [[primary, true]]
  if (primary !== p) out.push([p, false])
  for (let m = primary; toks[m - 1]?.text === ',' && toks[m - 2]?.kind === 'word'; m -= 2)
    out.push([m - 2, false])
  return out
}

interface Census {
  /** Name -> binding sites; `value` is the static literal of a sole `name = "literal"` binding. */
  readonly bindings: ReadonlyMap<string, { readonly count: number; readonly value: string | null }>
  /** Assignment-operator token indices that bind a name (keyword arguments / defaults inside `(...)` excluded). */
  readonly bindingOps: ReadonlySet<number>
}

function bindingCensus(toks: readonly Tok[]): Census {
  const bindings = new Map<string, { count: number; value: string | null }>()
  const bindingOps = new Set<number>()
  const open: string[] = []
  for (let e = 0; e < toks.length; e += 1) {
    const t = toks[e]!
    if (isOpener(t)) open.push(t.text)
    else if (isCloser(t)) open.pop()
    else if (isAssignOp(t) && open.at(-1) !== '(') {
      bindingOps.add(e)
      const v = toks[e + 1]
      const plain = t.text === '=' || t.text === ':='
      const literal =
        plain && v?.kind === 'str' && !v.interpolated && standaloneValue(toks, e + 1)
          ? v.text
          : null
      for (const [at, primary] of assignTargets(toks, e)) {
        const name = toks[at]
        if (name?.kind !== 'word') continue
        const was = bindings.get(name.text)
        bindings.set(name.text, {
          count: (was?.count ?? 0) + 1,
          value: was || !primary ? null : literal,
        })
      }
    }
  }
  return { bindings, bindingOps }
}

/** `bucket` is a static literal of the handler body, or a standalone use of a single-bound constant holding it. */
function holdsStaticBucket(toks: readonly Tok[], decl: HandlerDecl, bucket: string): boolean {
  const { bindings, bindingOps } = bindingCensus(toks)
  const shadowed = (name: string): boolean => {
    for (let m = decl.header.from; m < decl.header.to; m += 1)
      if (toks[m]!.kind === 'word' && toks[m]!.text === name) return true
    return false
  }
  for (let m = decl.body.from; m < decl.body.to; m += 1) {
    const t = toks[m]!
    if (!standaloneValue(toks, m)) continue
    if (t.kind === 'str' && !t.interpolated && t.text === bucket) {
      if (!bindingOps.has(m - 1)) return true
      const [primary] = assignTargets(toks, m - 1)
      if (primary && bindings.get(toks[primary[0]]!.text)?.count === 1) return true
    } else if (t.kind === 'word' && !shadowed(t.text)) {
      const b = bindings.get(t.text)
      if (b?.count === 1 && b.value === bucket) return true
    }
  }
  return false
}

/** The sole minting declaration of `symbol` (a declaration with call sites), else a fail-closed reason. */
function locateHandler(
  text: string,
  symbol: string,
): { readonly toks: readonly Tok[]; readonly decl: HandlerDecl } | string {
  if (!isIdentifier(symbol)) return 'handler_symbol_not_found'
  const toks = lexSource(text),
    indent = lineIndents(text)
  const decls: HandlerDecl[] = []
  for (let k = 0; k < toks.length; k += 1) {
    if (toks[k]!.kind !== 'word' || toks[k]!.text !== symbol) continue
    const d = declarationAt(toks, k, indent)
    if (d === 'unbalanced') return 'handler_span_unbalanced'
    if (d) decls.push(d)
  }
  const minting = decls.filter(d => callsIn(toks, d.body) > 0)
  if (minting.length > 1) return 'handler_symbol_ambiguous'
  const decl = minting[0] ?? decls[0]
  return decl ? { toks, decl } : 'handler_symbol_not_found'
}

/** Read a repo-relative handler file whose real path stays inside the mounted repository (symlinks resolved). */
function readRepoHandlerSource(repoRoot: string, file: string): string | { reason: string } {
  try {
    const root = realpathSync(repoRoot),
      abs = realpathSync(join(repoRoot, file))
    if (abs !== root && !abs.startsWith(`${root}${sep}`))
      return { reason: 'handler_file_outside_repo' }
    if (statSync(abs).size > MAX_HANDLER_SOURCE_BYTES) return { reason: 'handler_source_too_large' }
    return readFileSync(abs, 'utf8')
  } catch {
    return { reason: 'handler_file_unreadable' }
  }
}

/**
 * Host white-box witness for `signed_url_upload_policy`: anchors the handler symbol in the mounted repo and attests
 * `allowedBuckets: [mintedBucket]` only when the host-derived wire bucket is a static literal of that handler.
 * Presign + size enforcement are wire custody facts, never source vocabulary: the kernel parses the minted URL
 * signature, SignedHeaders, query bounds, minted headers and POST-policy conditions, and rejects any size bound.
 */
export function attestSignedUrlHandler(
  repoRoot: string,
  handlerRef: string,
  mintedBucket: string,
): SignedUrlHandlerAttestation {
  const gap = (reason: string): SignedUrlHandlerAttestation => ({
    attested: false,
    gap: 'custody',
    reason,
  })
  const ref = handlerRef.trim(),
    cut = Math.max(ref.lastIndexOf('#'), ref.lastIndexOf(':'))
  const file = cut > 0 ? ref.slice(0, cut) : '',
    symbol = cut > 0 ? ref.slice(cut + 1).trim() : ''
  if (!isSafeRepoRelativePath(file) || !symbol) return gap('handler_ref_invalid')
  if (!mintedBucket.trim()) return gap('minted_bucket_missing')
  const text = readRepoHandlerSource(repoRoot, file)
  if (typeof text !== 'string') return gap(text.reason)
  const located = locateHandler(text, symbol)
  if (typeof located === 'string') return gap(located)
  if (callsIn(located.toks, located.decl.body) === 0) return gap('handler_mint_call_not_found')
  if (!holdsStaticBucket(located.toks, located.decl, mintedBucket))
    return { attested: false, gap: 'bucket', reason: 'minted_bucket_not_static_in_handler' }
  const witness = {
    handlerFile: file,
    handlerSymbol: symbol,
    // Source vocabulary cannot bound a presigned upload: storage enforces only what the wire signs.
    missingSizeBoundInSource: true,
    allowedBuckets: [mintedBucket],
  }
  return { attested: true, witness }
}
