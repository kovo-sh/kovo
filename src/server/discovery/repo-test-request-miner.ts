/**
 * Polyglot static integration-test request miner + safe phased replayer (`$0`, zero LLM).
 *
 * Existing repo integration tests already encode the app's working wire shapes. `mineRepoTestRequests` walks the repo
 * (bounded by the registered white-box scan budgets; truncation is reported, never silent), selects test sources
 * structurally (test file-name conventions or a test directory segment), and extracts `METHOD /path` templates from:
 *   - Ruby (RSpec request specs / Minitest integration tests, rack-test `get "/x"`);
 *   - TS/JS (Supertest / Playwright / Vitest, including multi-line chained `request(app)\n  .post('/x')`, `fetch`);
 *   - Go (`httptest.NewRequest`, `http.Method*`, table-driven `{method: .., path: ..}` / positional rows);
 *   - Python (Django / FastAPI test clients, f-strings);
 *   - Java / Kotlin (MockMvc builders, RestAssured, `HttpMethod.*`).
 * Interpolations (`#{..}`, `${..}`, `{..}`, `%d`, `:id`) normalize to `{name}` placeholders; query strings are dropped.
 *
 * An unreadable repository root fails fast; unreadable subdirectories / files are counted (`unreadableDirs` /
 * `unreadableFiles`), never silently dropped.
 *
 * `replayMinedTemplates` replays only concrete (placeholder-free) templates in a safe, non-destructive phase order
 * (`GET/HEAD/OPTIONS` -> `POST` -> `PUT/PATCH`), never sends `DELETE`, and never touches session-destructive routes
 * (`isLogoutPath` + `isSessionDestructiveText`). It owns no transport: every request goes through a persona-bound
 * discovery-SPI `ScopedHttpClient` (scope, dedupe, and the request budget live in the client; the host binds its send
 * port to the run broker, so exchanges are recorded and role-denial pairing stays with the host's ledger).
 */
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { isSessionDestructiveText } from '../boundary/browser/scoped-browser-request-policy.ts'
import { isLogoutPath } from '../boundary/transport/session-destructive-path.ts'
import type { DiscoverySkipped, ScopedHttpClient } from './spi.ts'
import {
  resolveDataAccessObligationScanBudgets,
  type DataAccessObligationScanBudgets,
} from '../run-safety-budgets.ts'

export type MinedHttpMethod = 'GET' | 'HEAD' | 'OPTIONS' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
export type MinedTestLanguage = 'ruby' | 'js' | 'go' | 'python' | 'java'

export interface MinedRequestTemplate {
  readonly method: MinedHttpMethod
  /** Origin-free path; interpolations normalized to `{name}` placeholders, query / fragment dropped. */
  readonly path: string
  readonly lang: MinedTestLanguage
  /** Repo-relative test file of the first occurrence. */
  readonly file: string
  readonly line: number
  /** Number of test call sites exercising this `METHOD path`. */
  readonly occurrences: number
}

export interface RepoTestMiningResult {
  readonly templates: MinedRequestTemplate[]
  readonly testFilesScanned: number
  readonly bytesRead: number
  /**
   * Walk hit a registered scan budget: `maxFiles` / `maxTotalBytes` (the remaining tree was not mined) or `maxDepth`
   * (the subtrees counted in `depthTruncatedDirs` were not mined). Never silent.
   */
  readonly truncated: boolean
  /** Directories skipped because they sit below the registered `maxDepth` ceiling (subtree not mined). */
  readonly depthTruncatedDirs: number
  readonly oversizeSkipped: number
  /** Subdirectories whose listing failed (subtree not mined). */
  readonly unreadableDirs: number
  /** Test sources whose read failed (not mined). */
  readonly unreadableFiles: number
  /** Test files with at least one mined request, per language. */
  readonly byLanguage: Readonly<Record<MinedTestLanguage, number>>
}

const LANG_BY_EXT: Readonly<Record<string, MinedTestLanguage>> = {
  '.rb': 'ruby',
  '.ts': 'js',
  '.tsx': 'js',
  '.mts': 'js',
  '.cts': 'js',
  '.js': 'js',
  '.jsx': 'js',
  '.mjs': 'js',
  '.cjs': 'js',
  '.go': 'go',
  '.py': 'python',
  '.java': 'java',
  '.kt': 'java',
}
const MINER_SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  'vendor',
  'dist',
  'build',
  'coverage',
  'target',
  '__pycache__',
  'venv',
])
const TEST_DIR_SEGMENTS: ReadonlySet<string> = new Set([
  'spec',
  'specs',
  'test',
  'tests',
  '__tests__',
  'e2e',
])
const TEST_FILE_NAME_RE =
  /(?:[._-](?:test|spec|e2e)\.[cm]?[jt]sx?$|_spec\.rb$|_test\.(?:rb|go|py)$|^test_\w*\.py$|^tests\.py$|(?:Tests?|IT)\.(?:java|kt)$)/

const extOf = (name: string): string => {
  const dot = name.lastIndexOf('.')
  return dot > 0 ? name.substring(dot).toLowerCase() : ''
}

function isTestSource(rel: string, name: string): boolean {
  if (TEST_FILE_NAME_RE.test(name)) return true
  return dirname(rel)
    .split('/')
    .some(seg => TEST_DIR_SEGMENTS.has(seg))
}

// ---- extraction ------------------------------------------------------------------------------------------------

interface RawHit {
  readonly method: string
  readonly rawPath: string
  readonly index: number
}

/** `.get('/x')` / `.post(\`${base}/x\`)` / python `.get(f"/x/{id}")` — whitespace-agnostic, so chained calls match. */
const DOT_CALL_RE =
  /\.(get|post|put|patch|delete|head|options)\(\s*f?(['"`])((?:https?:\/\/[^/'"`\s]+|\$?\{[\w.]+\})?\/[^'"`\s]*)\2/gi
/** Ruby rack-test `get "/x"` / Java MockMvc `perform(get("/x"))` (bare builder call, never preceded by a dot). */
const BARE_CALL_RE =
  /(?:^|[\s(;,=])(get|post|put|patch|delete|head|options)[ \t]*\(?[ \t]*(['"])((?:https?:\/\/[^/'"\s]+)?\/[^'"\s]*)\2/gim
/** `request("GET", "/x")` / Go `NewRequest("GET", srv.URL+"/x", nil)` / positional table rows `{"GET", "/x"}`. */
const QUOTED_METHOD_RE =
  /(['"])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*(?:[\w.]+\s*\+\s*)?f?(['"`])((?:https?:\/\/[^/'"`\s]+)?\/[^'"`\s]*)\3/g
/** Go `http.MethodPost, "/x"` and Java `HttpMethod.POST, "/x"`. */
const METHOD_CONST_RE =
  /(?:\bhttp\.Method|\bHttpMethod\.)(get|post|put|patch|delete|head|options)\s*,\s*(?:[\w.]+\s*\+\s*)?(['"])((?:https?:\/\/[^/'"\s]+)?\/[^'"\s]*)\2/gi
/** Go table-driven struct rows: `method: "GET", <field>: "/x"` (any path field label). */
const METHOD_FIELD_RE =
  /\b[Mm]ethod:\s*(?:"([A-Za-z]+)"|http\.Method([A-Za-z]+))\s*,\s*(?:\w+:\s*)?"(\/[^"\s]*)"/g
/** JS `fetch('/x', { method: 'POST' })` (method defaults to GET). */
const FETCH_RE =
  /\bfetch\(\s*(['"`])((?:https?:\/\/[^/'"`\s]+|\$\{[\w.]+\})?\/[^'"`\s]*)\1\s*(?:,\s*\{[^}]*?\bmethod:\s*['"](\w+)['"])?/g

function extractHits(text: string, lang: MinedTestLanguage): RawHit[] {
  const hits: RawHit[] = []
  const push = (method: string | undefined, rawPath: string | undefined, index: number): void => {
    if (method && rawPath) hits.push({ method, rawPath, index })
  }
  for (const m of text.matchAll(DOT_CALL_RE)) push(m[1], m[3], m.index)
  if (lang === 'ruby' || lang === 'java') {
    for (const m of text.matchAll(BARE_CALL_RE)) push(m[1], m[3], m.index)
  }
  for (const m of text.matchAll(QUOTED_METHOD_RE)) push(m[2], m[4], m.index)
  for (const m of text.matchAll(METHOD_CONST_RE)) push(m[1], m[3], m.index)
  if (lang === 'go') {
    for (const m of text.matchAll(METHOD_FIELD_RE)) push(m[1] ?? m[2], m[3], m.index)
  }
  if (lang === 'js') {
    for (const m of text.matchAll(FETCH_RE)) push(m[3] ?? 'GET', m[2], m.index)
  }
  return hits
}

const METHODS: ReadonlySet<string> = new Set([
  'GET',
  'HEAD',
  'OPTIONS',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
])

/** Last identifier of an interpolated expression (`account.id` -> `id`), `param` when none. */
function placeholderName(expr: string): string {
  const ids = expr.match(/[A-Za-z_]\w*/g)
  return ids?.[ids.length - 1] ?? 'param'
}

/** Origin-free, query-free path with every interpolation normalized to `{name}`; `null` when not a usable path. */
function normalizeMinedPath(rawPath: string): string | null {
  let p = rawPath.replace(/^(?:https?:\/\/[^/]+|\$?\{[\w.]+\})/, '')
  p = p.replace(/#\{([^}]*)\}|\$\{([^}]*)\}|\{([^}]*)\}/g, (_m, a, b, c) => {
    return `{${placeholderName(String(a ?? b ?? c ?? ''))}}`
  })
  p = p.replace(/%[sdvq]/g, '{param}')
  p = p.split(/[?#]/, 1)[0] ?? ''
  p = p.replace(/\/{2,}/g, '/')
  p = p.replace(/\/:([A-Za-z_]\w*)/g, '/{$1}')
  if (!p.startsWith('/') || /[\s'"`\\]/.test(p)) return null
  return p
}

function lineIndex(text: string): number[] {
  const starts = [0]
  for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1)
  return starts
}

function lineOf(starts: readonly number[], index: number): number {
  let lo = 0
  let hi = starts.length - 1
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1
    if (starts[mid]! <= index) lo = mid
    else hi = mid - 1
  }
  return lo + 1
}

/** Mine request templates from in-memory test sources (pure; shared by the repo walk and hermetic callers). */
function mineTestSourceText(
  rel: string,
  text: string,
  into: Map<string, MinedRequestTemplate>,
): number {
  const lang = LANG_BY_EXT[extOf(rel)]
  if (!lang) return 0
  let starts: number[] | null = null
  let found = 0
  for (const hit of extractHits(text, lang)) {
    const method = hit.method.toUpperCase()
    const path = normalizeMinedPath(hit.rawPath)
    if (!METHODS.has(method) || path === null) continue
    const key = `${method} ${path}`
    const prev = into.get(key)
    found += 1
    if (prev) {
      into.set(key, { ...prev, occurrences: prev.occurrences + 1 })
      continue
    }
    starts ??= lineIndex(text)
    into.set(key, {
      method: method as MinedHttpMethod,
      path,
      lang,
      file: rel,
      line: lineOf(starts, hit.index),
      occurrences: 1,
    })
  }
  return found
}

/**
 * Bounded, symlink-free walk of `repoDir` mining every test source. Budgets come from the registered white-box scan
 * ceilings (`resolveDataAccessObligationScanBudgets`); hitting one sets `truncated`. Throws when `repoDir` itself
 * cannot be resolved (a mounted-but-unreadable repo is a misconfiguration, never "no tests").
 */
export function mineRepoTestRequests(
  repoDir: string,
  budgets: DataAccessObligationScanBudgets = resolveDataAccessObligationScanBudgets(),
): RepoTestMiningResult {
  const byLanguage: Record<MinedTestLanguage, number> = {
    ruby: 0,
    js: 0,
    go: 0,
    python: 0,
    java: 0,
  }
  const found = new Map<string, MinedRequestTemplate>()
  let testFilesScanned = 0
  let bytesRead = 0
  let truncated = false
  let depthTruncatedDirs = 0
  let oversizeSkipped = 0
  let unreadableDirs = 0
  let unreadableFiles = 0
  let root: string
  try {
    root = realpathSync(repoDir)
  } catch (err) {
    throw new Error(
      `repo-test miner: repository root is not readable (${(err as NodeJS.ErrnoException).code ?? 'error'})`,
      {
        cause: err,
      },
    )
  }
  const walk = (abs: string, rel: string, depth: number): void => {
    let names: string[]
    try {
      names = readdirSync(abs).sort()
    } catch {
      unreadableDirs += 1 // counted + reported in the result; the walk continues with sibling subtrees
      return
    }
    for (const name of names) {
      if (truncated) return
      if (name.startsWith('.') || MINER_SKIP_DIRS.has(name)) continue
      const childAbs = join(abs, name)
      const childRel = rel ? `${rel}/${name}` : name
      const st = lstatSync(childAbs, { throwIfNoEntry: false })
      if (!st || st.isSymbolicLink()) continue
      if (st.isDirectory()) {
        if (depth < budgets.maxDepth) walk(childAbs, childRel, depth + 1)
        else depthTruncatedDirs += 1 // depth ceiling: subtree not mined, reported (sibling files still mined)
        continue
      }
      const lang = LANG_BY_EXT[extOf(name)]
      if (!st.isFile() || !lang || !isTestSource(childRel, name)) continue
      if (st.size > budgets.maxFileBytes) {
        oversizeSkipped += 1
        continue
      }
      if (testFilesScanned >= budgets.maxFiles || bytesRead + st.size > budgets.maxTotalBytes) {
        truncated = true
        return
      }
      let text: string
      try {
        text = readFileSync(childAbs, 'utf8')
      } catch {
        unreadableFiles += 1 // counted + reported in the result
        continue
      }
      testFilesScanned += 1
      bytesRead += st.size
      byLanguage[lang] += mineTestSourceText(childRel, text, found) > 0 ? 1 : 0
    }
  }
  walk(root, '', 0)
  const templates = [...found.values()].sort(
    (a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method),
  )
  return {
    templates,
    testFilesScanned,
    bytesRead,
    truncated: truncated || depthTruncatedDirs > 0,
    depthTruncatedDirs,
    oversizeSkipped,
    unreadableDirs,
    unreadableFiles,
    byLanguage,
  }
}

// ---- safe phased replay ----------------------------------------------------------------------------------------

/** One persona's discovery client: the host binds persona credentials, scope, and the request budget into `http`. */
export interface ReplayPersonaClient {
  readonly persona: string
  readonly http: ScopedHttpClient
}

export interface WorkingWireTemplate {
  readonly method: MinedHttpMethod
  readonly path: string
  /** Personas that received a `2xx`, in client order. */
  readonly personas: string[]
}

export interface ReplaySkipCounts {
  readonly destructiveMethod: number
  readonly sessionDestructive: number
  readonly unresolvedParam: number
  /** Per-persona requests the scoped client refused (`DiscoverySkipped`). */
  readonly budgetExhausted: number
  readonly duplicate: number
  readonly offScope: number
}

export type ReplayPhase = 'read' | 'create' | 'update'

export interface ReplayMinedTemplatesResult {
  /** Phase order actually executed (`read` -> `create` -> `update`). */
  readonly phases: ReadonlyArray<{ readonly phase: ReplayPhase; readonly templates: number }>
  /** Requests the scoped clients dispatched (exchanges returned). */
  readonly requestsSent: number
  /** Dispatches whose transport rejected (counted, never retried). */
  readonly transportErrors: number
  readonly working: WorkingWireTemplate[]
  readonly skipped: ReplaySkipCounts
}

export interface ReplayMinedTemplatesInput {
  /** In-scope origin every template path is resolved against (the clients still enforce scope). */
  readonly origin: string
  readonly templates: readonly Pick<MinedRequestTemplate, 'method' | 'path'>[]
  readonly clients: readonly ReplayPersonaClient[]
}

const PHASE_OF: Readonly<Record<MinedHttpMethod, ReplayPhase | null>> = {
  GET: 'read',
  HEAD: 'read',
  OPTIONS: 'read',
  POST: 'create',
  PUT: 'update',
  PATCH: 'update',
  DELETE: null,
}
const PHASE_ORDER: readonly ReplayPhase[] = ['read', 'create', 'update']
const SKIP_COUNTER: Readonly<
  Record<DiscoverySkipped['skipped'], 'budgetExhausted' | 'duplicate' | 'offScope'>
> = {
  budget: 'budgetExhausted',
  duplicate: 'duplicate',
  scope: 'offScope',
}

/** Planned physical requests (concrete, non-destructive templates x clients) for budgeting the replay clients. */
export function plannedReplayRequests(
  templates: readonly Pick<MinedRequestTemplate, 'method' | 'path'>[],
  clients: number,
): number {
  const concrete = templates.filter(
    t =>
      PHASE_OF[t.method] !== null &&
      !t.path.includes('{') &&
      !isLogoutPath(t.path) &&
      !isSessionDestructiveText(t.path),
  )
  return concrete.length * clients
}

/** Safe, non-destructive phased replay of mined templates across persona-bound discovery clients (see module doc). */
export async function replayMinedTemplates(
  input: ReplayMinedTemplatesInput,
): Promise<ReplayMinedTemplatesResult> {
  const skipped = {
    destructiveMethod: 0,
    sessionDestructive: 0,
    unresolvedParam: 0,
    budgetExhausted: 0,
    duplicate: 0,
    offScope: 0,
  }
  const buckets: Record<ReplayPhase, Array<Pick<MinedRequestTemplate, 'method' | 'path'>>> = {
    read: [],
    create: [],
    update: [],
  }
  for (const t of input.templates) {
    const phase = PHASE_OF[t.method]
    if (phase === null) skipped.destructiveMethod += 1
    else if (isLogoutPath(t.path) || isSessionDestructiveText(t.path))
      skipped.sessionDestructive += 1
    else if (t.path.includes('{')) skipped.unresolvedParam += 1
    else buckets[phase].push(t)
  }
  const working: WorkingWireTemplate[] = []
  let requestsSent = 0
  let transportErrors = 0
  const phases: Array<{ phase: ReplayPhase; templates: number }> = []
  for (const phase of PHASE_ORDER) {
    const list = buckets[phase]
    phases.push({ phase, templates: list.length })
    const hasBody = phase !== 'read'
    for (const t of list) {
      const ok: string[] = []
      for (const client of input.clients) {
        let res: Awaited<ReturnType<ScopedHttpClient['request']>>
        try {
          res = await client.http.request({
            origin: input.origin,
            method: t.method,
            path: t.path,
            headers: hasBody
              ? { accept: 'application/json, */*', 'content-type': 'application/json' }
              : { accept: 'application/json, */*' },
            body: hasBody ? '{}' : null,
            providerId: 'repo-test-replay',
          })
        } catch {
          transportErrors += 1 // counted + reported in the result; the replay is advisory and moves on
          continue
        }
        if ('skipped' in res) {
          skipped[SKIP_COUNTER[res.skipped]] += 1
          continue
        }
        requestsSent += 1
        if (res.status >= 200 && res.status < 300) ok.push(client.persona)
      }
      if (ok.length > 0) working.push({ method: t.method, path: t.path, personas: ok })
    }
  }
  return { phases, requestsSent, transportErrors, working, skipped }
}
