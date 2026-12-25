/**
 * `$0` language-agnostic source-module frontier (C39-W0-B): when every framework-specific route extractor returns
 * zero routes (unsupported framework / custom router), white-box scans still get the complete module list instead
 * of aborting early.
 *
 * The walk is the shared bounded, symlink-free, secret-free repo walker (`buildRepoSourceIndex` in
 * `discovery/repo-walk.ts`), injected as a structural port because `core` cannot import
 * `discovery`. It already skips `node_modules` / `.git` / build output / tests / fixtures and test-named files;
 * this module widens the extension set to every mainstream server language and skips extra toolchain dirs.
 *
 * Modules are listed by repo-relative path and never ranked: the model reads the source and decides what matters.
 */
import { resolveDataAccessObligationScanBudgets } from '../../run-safety-budgets.ts'
import type { DataAccessObligationScanBudgets } from '../../run-safety-budgets.ts'
import { byString } from './obligation-priority.ts'

/** Structural mirror of `RepoSourceFile` (discovery layer). */
export interface SourceWalkFile {
  readonly rel: string
  readonly ext: string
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

export interface SourceModule {
  readonly rel: string
  readonly ext: string
}

export interface SourceModuleIndex {
  /** Every indexed module, sorted by repo-relative path. */
  readonly modules: readonly SourceModule[]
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
 * Index every source module in `repoDir`, independent of framework. Walk ceilings come from the shared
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
  const modules: SourceModule[] = result.files.map(file => {
    languages[file.ext] = (languages[file.ext] ?? 0) + 1
    return { rel: file.rel, ext: file.ext }
  })
  modules.sort((a, b) => byString(a.rel, b.rel))
  return {
    modules,
    filesScanned: result.files.length,
    languages,
    truncated: result.truncated,
    oversizeSkipped: result.oversizeSkipped,
  }
}
