/**
 * `$0` language-agnostic source-module frontier (C39-W0-B): when every framework-specific route extractor returns
 * zero routes (unsupported framework / custom router), white-box scans still get a ranked module frontier instead
 * of aborting early.
 *
 * The walk is the shared bounded, symlink-free, secret-free repo walker (`buildRepoSourceIndex` in
 * `discovery/repo-walk.ts`), injected as a structural port because `core` cannot import
 * `discovery`. It already skips `node_modules` / `.git` / build output / tests / fixtures and test-named files;
 * this module widens the extension set to every mainstream server language and skips extra toolchain dirs.
 *
 * Ranking is structural only (no semantic word lists): route-registration call shapes (an HTTP method token
 * immediately applied to a path literal: `app.get("/x"`, `#[get("/x")]`, `@GetMapping("/x")`, `Route::post('/x'`,
 * `get '/x'`), bare path-literal call arguments (`HandleFunc("/x"`) (no directory-name vocabulary).
 */
import { isHttpOperationMethodKey } from '../http/openapi-document.ts'
import { resolveDataAccessObligationScanBudgets } from '../../run-safety-budgets.ts'
import type { DataAccessObligationScanBudgets } from '../../run-safety-budgets.ts'

/** Structural mirror of `RepoSourceFile` (discovery layer). */
export interface SourceWalkFile {
  readonly rel: string
  readonly ext: string
  readonly text: string
}

export interface SourceWalkResult {
  readonly files: readonly SourceWalkFile[]
  readonly truncated: boolean
  readonly oversizeSkipped: number
}

/** Structural port satisfied by `buildRepoSourceIndex`. */
export type SourceWalkPort = (
  repoRoot: string,
  budgets: DataAccessObligationScanBudgets,
  opts: { readonly exts: ReadonlySet<string>; readonly extraSkipDirs: ReadonlySet<string> },
) => SourceWalkResult

export interface SourceModuleRank {
  readonly rel: string
  readonly ext: string
  readonly score: number
  /** HTTP-method tokens applied directly to a path literal. */
  readonly routeRegistrations: number
  /** Call arguments that are path literals (`fn("/x"`), including route registrations. */
  readonly pathLiteralCalls: number
}

export interface SourceModuleIndex {
  /** Every indexed module, best-ranked first (ties: repo-relative path). */
  readonly modules: readonly SourceModuleRank[]
  readonly filesScanned: number
  /** Indexed file count per extension (language mix evidence). */
  readonly languages: Readonly<Record<string, number>>
  /** Walk hit a `maxFiles` / `maxTotalBytes` ceiling (truncation telemetry). */
  readonly truncated: boolean
  readonly oversizeSkipped: number
}

/**
 * Server-side executable template / XML / query / schema extensions: request handling lives in these files as much as
 * in code (view templates bound to controllers, XML handler/route/config descriptors, SQL and GraphQL / protobuf
 * operation schemas), so the frontier and the repo topology digest never treat them as inert data.
 */
const SERVER_TEMPLATE_EXT_TABLE: Readonly<Record<string, true>> = {
  '.xml': true,
  '.vm': true,
  '.ftl': true,
  '.erb': true,
  '.ejs': true,
  '.hbs': true,
  '.jinja': true,
  '.j2': true,
  '.twig': true,
  '.jsp': true,
  '.gsp': true,
  '.liquid': true,
  '.graphql': true,
  '.proto': true,
  '.sql': true,
}
export const SERVER_TEMPLATE_SOURCE_EXTS: ReadonlySet<string> = new Set(
  Object.keys(SERVER_TEMPLATE_EXT_TABLE),
)

/** Server-side source extensions across mainstream languages plus executable templates / schemas (lockfiles never match). */
const POLYGLOT_CODE_EXT_TABLE: Readonly<Record<string, true>> = {
  '.ts': true,
  '.tsx': true,
  '.mts': true,
  '.cts': true,
  '.js': true,
  '.jsx': true,
  '.mjs': true,
  '.cjs': true,
  '.py': true,
  '.rb': true,
  '.go': true,
  '.java': true,
  '.kt': true,
  '.kts': true,
  '.scala': true,
  '.groovy': true,
  '.php': true,
  '.rs': true,
  '.cs': true,
  '.fs': true,
  '.vb': true,
  '.ex': true,
  '.exs': true,
  '.erl': true,
  '.clj': true,
  '.swift': true,
  '.dart': true,
  '.cr': true,
  '.nim': true,
  '.lua': true,
  '.pl': true,
  '.pm': true,
  '.hs': true,
  '.ml': true,
  '.c': true,
  '.cc': true,
  '.cpp': true,
  '.h': true,
  '.hpp': true,
  '.zig': true,
}
export const POLYGLOT_SOURCE_EXTS: ReadonlySet<string> = new Set([
  ...SERVER_TEMPLATE_SOURCE_EXTS,
  ...Object.keys(POLYGLOT_CODE_EXT_TABLE),
])

/** Toolchain output / dependency trees beyond the shared walker's skip set (incl. exported framework build assets). */
const POLYGLOT_EXTRA_SKIP_DIR_TABLE: Readonly<Record<string, true>> = {
  _next: true,
  _build: true,
  deps: true,
  '.gradle': true,
  bower_components: true,
  Pods: true,
  '.dart_tool': true,
  'zig-cache': true,
  'zig-out': true,
  Debug: true,
  Release: true,
}
const POLYGLOT_EXTRA_SKIP_DIRS: ReadonlySet<string> = new Set(
  Object.keys(POLYGLOT_EXTRA_SKIP_DIR_TABLE),
)

/**
 * Route registration words (case-insensitive, optionally `*Mapping`): every HTTP operation method of the shared
 * `isHttpOperationMethodKey` table (incl. `trace` / `query`) plus the every-method wildcards `any` / `all`.
 */
const ROUTE_WILDCARD_METHOD_TOKENS: Readonly<Record<string, true>> = { any: true, all: true }
const isRouteMethodToken = (word: string): boolean =>
  isHttpOperationMethodKey(word) || Object.hasOwn(ROUTE_WILDCARD_METHOD_TOKENS, word)
const MAPPING_SUFFIX = 'mapping'

const isSpace = (ch: string): boolean => ch !== '' && ch.trim() === ''
const isAsciiLetter = (ch: string): boolean => (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
const isAsciiDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
const isIdentStart = (ch: string): boolean => isAsciiLetter(ch) || ch === '_'
const isWordChar = (ch: string): boolean => isIdentStart(ch) || isAsciiDigit(ch)
const isQuote = (ch: string): boolean => ch === '"' || ch === "'" || ch === '`'
/**
 * Path-literal body characters: the RFC 3986 path / query characters (unreserved, sub-delims,
 * `:` `@` `/` `%` `?` `#`) plus the route-template punctuation routers carry (`{}` `<>` `[]` `|` `^` `\\`), so an
 * optional parameter (`/users/{id?}`, `/users/:id?`), a constrained one (`/:id(\\d+)`) or an interpolated one
 * (`/users/#{id}`) is never dropped from the frontier. Whitespace and quotes still end the literal.
 */
const PATH_LITERAL_PUNCTUATION = '-._~!$&()*+,;=:@/%?#{}<>[]|^\\'
const isPathLiteralChar = (ch: string): boolean =>
  isWordChar(ch) || PATH_LITERAL_PUNCTUATION.includes(ch)

interface PathLiteral {
  /** Index of the opening quote. */
  readonly open: number
  /** Index just past the closing quote. */
  readonly end: number
}

/** Route-parameter openers a relative route template may start with (`':id'`, `"{id}"`, `'<int:pk>'`). */
const ROUTE_PARAM_OPENERS = ':{<'
const isRelativeRouteStart = (ch: string): boolean =>
  isWordChar(ch) || ROUTE_PARAM_OPENERS.includes(ch)

/**
 * Index just past the closing quote of a path literal whose body starts at `from`, or `-1`: the body is a maximal run of
 * path-literal characters that the matching shape closes with a quote. A leading-slash body (`"/x"`) always qualifies;
 * a slashless relative body (`'api/users/<int:pk>/'`, `':id'`, `"{id}"`) qualifies only when it carries route-template
 * structure, a `/` segment separator or a leading route-parameter opener, so a plain word (`get('id')`) never does.
 */
function pathLiteralEnd(text: string, from: number): number {
  const first = text[from]
  if (first === undefined || !(first === '/' || isRelativeRouteStart(first))) return -1
  let j = from + 1
  let segmented = first === '/'
  while (j < text.length && isPathLiteralChar(text[j]!)) {
    if (text[j] === '/') segmented = true
    j += 1
  }
  if (j >= text.length || !isQuote(text[j]!)) return -1
  return segmented || ROUTE_PARAM_OPENERS.includes(first) ? j + 1 : -1
}

/**
 * Every quoted path literal (`"/x"`, `'/x/:id'`, `` `/x` ``, relative `'x/:id'` / `':id'`; open and close quote may
 * differ), in source order; a matched literal's closing quote never reopens another literal.
 */
function pathLiterals(text: string): PathLiteral[] {
  const out: PathLiteral[] = []
  for (let i = 0; i + 1 < text.length; i += 1) {
    if (!isQuote(text[i]!)) continue
    const end = pathLiteralEnd(text, i + 1)
    if (end < 0) continue
    out.push({ open: i, end })
    i = end - 1
  }
  return out
}

const skipSpaceBack = (text: string, at: number): number => {
  let i = at
  while (i >= 0 && isSpace(text[i]!)) i -= 1
  return i
}
/** Start index of the maximal run of `pred` characters ending at `at` (inclusive); `at + 1` when the run is empty. */
const runStartBack = (text: string, at: number, pred: (ch: string) => boolean): number => {
  let i = at
  while (i >= 0 && pred(text[i]!)) i -= 1
  return i + 1
}

/**
 * Start of a call whose first argument is the literal opening at `open` (`HandleFunc("/x"`, `.route("/x"`): the first
 * identifier-start character of the word run directly before `(`; `-1` when the literal is no call argument.
 */
function pathLiteralCallStart(text: string, open: number): number {
  const paren = skipSpaceBack(text, open - 1)
  if (paren < 0 || text[paren] !== '(') return -1
  const wordEnd = skipSpaceBack(text, paren - 1)
  for (let i = runStartBack(text, wordEnd, isWordChar); i <= wordEnd; i += 1)
    if (isIdentStart(text[i]!)) return i
  return -1
}

/**
 * Start of an HTTP-method registration applied to the literal opening at `open`: a whole method word (optionally
 * `*Mapping`), then optional whitespace, an optional `(` / `!`, and an optional `name =` keyword argument
 * (`app.get("/x"`, `@GetMapping(value = "/x"`, `get!("/x"`, `get '/x'`); `-1` otherwise.
 */
function routeRegistrationStart(text: string, open: number): number {
  let i = skipSpaceBack(text, open - 1)
  if (i >= 0 && text[i] === '=') {
    const nameEnd = skipSpaceBack(text, i - 1)
    const nameStart = runStartBack(text, nameEnd, isIdentStart)
    if (nameStart > nameEnd) return -1
    i = nameStart - 1
    // The method word's trailing word boundary needs whitespace or `(` / `!` before the keyword name.
    if (i < 0 || !(isSpace(text[i]!) || text[i] === '(' || text[i] === '!')) return -1
    i = skipSpaceBack(text, i)
  }
  if (i >= 0 && (text[i] === '(' || text[i] === '!')) i = skipSpaceBack(text, i - 1)
  const wordStart = runStartBack(text, i, isWordChar)
  if (wordStart > i) return -1
  const word = text.slice(wordStart, i + 1).toLowerCase()
  const method = word.endsWith(MAPPING_SUFFIX) ? word.slice(0, -MAPPING_SUFFIX.length) : ''
  return isRouteMethodToken(word) || (method !== '' && isRouteMethodToken(method)) ? wordStart : -1
}

/** Non-overlapping, leftmost-first count of literals whose `startOf` shape matches (a later match never reuses text). */
function countShapes(
  text: string,
  literals: readonly PathLiteral[],
  startOf: (text: string, open: number) => number,
): number {
  let n = 0
  let lastEnd = 0
  for (const lit of literals) {
    const start = startOf(text, lit.open)
    if (start < 0 || start < lastEnd) continue
    n += 1
    lastEnd = lit.end
  }
  return n
}

/**
 * Index and rank every source module in `repoDir`, independent of framework. Walk ceilings come from the shared
 * repo-walk budget (`resolveDataAccessObligationScanBudgets`); truncation is reported, never silent.
 */
export function indexSourceModules(
  repoDir: string,
  walk: SourceWalkPort,
  budgets: DataAccessObligationScanBudgets = resolveDataAccessObligationScanBudgets(),
): SourceModuleIndex {
  const result = walk(repoDir, budgets, {
    exts: POLYGLOT_SOURCE_EXTS,
    extraSkipDirs: POLYGLOT_EXTRA_SKIP_DIRS,
  })
  const languages: Record<string, number> = {}
  const modules: SourceModuleRank[] = result.files.map(file => {
    languages[file.ext] = (languages[file.ext] ?? 0) + 1
    const literals = pathLiterals(file.text)
    const routeRegistrations = countShapes(file.text, literals, routeRegistrationStart)
    const pathLiteralCalls = countShapes(file.text, literals, pathLiteralCallStart)
    const score = routeRegistrations * 4 + pathLiteralCalls
    return { rel: file.rel, ext: file.ext, score, routeRegistrations, pathLiteralCalls }
  })
  modules.sort((a, b) => b.score - a.score || (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0))
  return {
    modules,
    filesScanned: result.files.length,
    languages,
    truncated: result.truncated,
    oversizeSkipped: result.oversizeSkipped,
  }
}
