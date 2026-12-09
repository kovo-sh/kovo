/**
 * `$0` language-agnostic source-module frontier (C39-W0-B): when every framework-specific route extractor returns
 * zero routes (unsupported framework / custom router), white-box scans still get a ranked module frontier instead
 * of aborting early.
 *
 * The walk is the shared bounded, symlink-free, secret-free repo walker (`buildRepoSourceIndex` in
 * `discovery/audit/data-access-obligations.ts`), injected as a structural port because `core` cannot import
 * `discovery`. It already skips `node_modules` / `.git` / build output / tests / fixtures and test-named files;
 * this module widens the extension set to every mainstream server language and skips extra toolchain dirs.
 *
 * Ranking is structural only (no semantic word lists): route-registration call shapes (an HTTP method token
 * immediately applied to a path literal: `app.get("/x"`, `#[get("/x")]`, `@GetMapping("/x")`, `Route::post('/x'`,
 * `get '/x'`), bare path-literal call arguments (`HandleFunc("/x"`), and the shared server-first walk tier.
 */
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

/** Structural mirror of `repoWalkPriority` (0 = server tier, 1 = neutral, 2 = client/docs tier). */
export type WalkTierPort = (name: string) => 0 | 1 | 2

export interface SourceModuleRank {
  readonly rel: string
  readonly ext: string
  readonly score: number
  /** HTTP-method tokens applied directly to a path literal. */
  readonly routeRegistrations: number
  /** Call arguments that are path literals (`fn("/x"`), including route registrations. */
  readonly pathLiteralCalls: number
  /** Best (lowest) walk tier over the module's directory segments and file stem. */
  readonly walkTier: 0 | 1 | 2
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
export const SERVER_TEMPLATE_SOURCE_EXTS: ReadonlySet<string> = new Set([
  '.xml',
  '.vm',
  '.ftl',
  '.erb',
  '.ejs',
  '.hbs',
  '.jinja',
  '.j2',
  '.twig',
  '.jsp',
  '.gsp',
  '.liquid',
  '.graphql',
  '.proto',
  '.sql',
])

/** Server-side source extensions across mainstream languages plus executable templates / schemas (lockfiles never match). */
export const POLYGLOT_SOURCE_EXTS: ReadonlySet<string> = new Set([
  ...SERVER_TEMPLATE_SOURCE_EXTS,
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.rb',
  '.go',
  '.java',
  '.kt',
  '.kts',
  '.scala',
  '.groovy',
  '.php',
  '.rs',
  '.cs',
  '.fs',
  '.vb',
  '.ex',
  '.exs',
  '.erl',
  '.clj',
  '.swift',
  '.dart',
  '.cr',
  '.nim',
  '.lua',
  '.pl',
  '.pm',
  '.hs',
  '.ml',
  '.c',
  '.cc',
  '.cpp',
  '.h',
  '.hpp',
  '.zig',
])

/** Toolchain output / dependency trees beyond the shared walker's skip set (incl. exported framework build assets). */
const POLYGLOT_EXTRA_SKIP_DIRS: ReadonlySet<string> = new Set([
  '_next',
  '_build',
  'deps',
  '.gradle',
  'bower_components',
  'Pods',
  '.dart_tool',
  'zig-cache',
  'zig-out',
  'Debug',
  'Release',
])

/** HTTP-method token (optionally `*Mapping`) applied directly to a path literal. */
const ROUTE_REGISTRATION_RE =
  /\b(?:get|post|put|patch|delete|head|options|any|all)(?:Mapping)?\b\s*[(!]?\s*(?:[A-Za-z_]+\s*=\s*)?["'`]\/[\w\-.:{}<>[\]*/]*["'`]/gi
/** Any call whose first argument is a path literal (`HandleFunc("/x"`, `.route("/x"`). */
const PATH_LITERAL_CALL_RE = /[A-Za-z_]\w*\s*\(\s*["'`]\/[\w\-.:{}<>[\]*/]*["'`]/g

const countMatches = (re: RegExp, text: string): number => {
  let n = 0
  for (const _ of text.matchAll(re)) n += 1
  return n
}

function bestWalkTier(rel: string, tierOf: WalkTierPort): 0 | 1 | 2 {
  const parts = rel.split('/')
  const stem = parts[parts.length - 1]!.replace(/\.[^.]+$/, '')
  const tiers = [...parts.slice(0, -1), stem].map(tierOf)
  return tiers.includes(0) ? 0 : tiers.includes(1) ? 1 : 2
}

/**
 * Index and rank every source module in `repoDir`, independent of framework. Walk ceilings come from the shared
 * repo-walk budget (`resolveDataAccessObligationScanBudgets`); truncation is reported, never silent.
 */
export function indexSourceModules(
  repoDir: string,
  walk: SourceWalkPort,
  tierOf: WalkTierPort,
  budgets: DataAccessObligationScanBudgets = resolveDataAccessObligationScanBudgets(),
): SourceModuleIndex {
  const result = walk(repoDir, budgets, {
    exts: POLYGLOT_SOURCE_EXTS,
    extraSkipDirs: POLYGLOT_EXTRA_SKIP_DIRS,
  })
  const languages: Record<string, number> = {}
  const modules: SourceModuleRank[] = result.files.map(file => {
    languages[file.ext] = (languages[file.ext] ?? 0) + 1
    const routeRegistrations = countMatches(ROUTE_REGISTRATION_RE, file.text)
    const pathLiteralCalls = countMatches(PATH_LITERAL_CALL_RE, file.text)
    const walkTier = bestWalkTier(file.rel, tierOf)
    const score = routeRegistrations * 4 + pathLiteralCalls + (2 - walkTier) * 2
    return { rel: file.rel, ext: file.ext, score, routeRegistrations, pathLiteralCalls, walkTier }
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
