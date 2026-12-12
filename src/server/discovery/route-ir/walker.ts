/**
 * Bounded, gitignore-aware source walker for the `RouteGuardIR` pass (Council 9, Wave 2A).
 *
 * One deterministic DFS (sorted entries, symlinks never followed) that honours nested `.gitignore` files
 * (anchored / unanchored globs, `**`, `!` negation, dir-only `/` suffix), always prunes vendored / build
 * output directories, and stops at physical ceilings (files, bytes, depth). Every ceiling hit is reported as
 * structured truncation telemetry; nothing is dropped silently. In-memory inputs (a `StaticWorkspaceSnapshot`
 * source map) go through the same eligibility + budget filter via `selectRouteIRFiles`.
 */
import { lstatSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../../core/budgets/run-safety-budgets-repo-topology.ts'
import type { RouteIRBudget, RouteIRSourceFile, RouteIRTruncation } from './types.ts'

// kovo-cap: physical:ROUTE_IR_WALK_OOM_GUARD
const MAX_ROUTE_IR_FILES = 100_000
const MAX_ROUTE_IR_FILE_BYTES = 512 * 1024
const MAX_ROUTE_IR_TOTAL_BYTES = 192 * 1024 * 1024
const MAX_ROUTE_IR_WALK_DEPTH = 24
// kovo-cap: physical:ROUTE_IR_WALK_OOM_GUARD
const MAX_ROUTE_IR_RECORDS = 50_000

export const DEFAULT_ROUTE_IR_BUDGET: RouteIRBudget = Object.freeze({
  maxFiles: MAX_ROUTE_IR_FILES,
  maxFileBytes: MAX_ROUTE_IR_FILE_BYTES,
  maxTotalBytes: MAX_ROUTE_IR_TOTAL_BYTES,
  maxDepth: MAX_ROUTE_IR_WALK_DEPTH,
  maxRecords: MAX_ROUTE_IR_RECORDS,
})

/** The `declared_spec` walk: the shared ceilings with the registered declared-document per-file ceiling. */
export const DECLARED_SPEC_ROUTE_IR_BUDGET: RouteIRBudget = Object.freeze({
  ...DEFAULT_ROUTE_IR_BUDGET,
  maxFileBytes: DECLARED_SPEC_MAX_FILE_BYTES,
})

/** JS/TS only: the sole `source` consumer (`'use server'` declarations) is a JS/TS-only directive. */
const SOURCE_EXTS: readonly string[] = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs']
export const PRUNED_DIRS: ReadonlySet<string> = new Set([
  'node_modules', '.git', '.next', '.turbo', '.nuxt', '.svelte-kit', '.vercel', 'dist', 'build', 'out', 'coverage',
  '.cache', 'vendor', '__pycache__', '.venv', 'venv', 'site-packages',
])
/** Doc-site build output / fixture / mock trees: pruned on the disk walk before they can consume the file budget. */
export const NOISE_DIRS: ReadonlySet<string> = new Set([
  '__fixtures__', '__mocks__', '__snapshots__', '.docusaurus', 'storybook-static', '.storybook',
])

/**
 * Why a walk retained zero files (`null` when it retained any). Kind-generic and value-free, so an empty route IR is
 * distinguishable from a repo whose files of the requested kind declared nothing:
 * - `no_eligible_files`: the walk reached no file of the requested kind (e.g. a repo written in another language, or
 *   one with no JSON / YAML documents); `ineligibleFiles` counts the other files it did reach.
 * - `no_retained_files`: files of the kind were read, but none passed the kind's content test (no spec version marker).
 * - `truncated`: files of the kind were found, but every one was dropped by a ceiling or an unreadable entry.
 */
export type RouteIRWalkEmptyReason = 'no_eligible_files' | 'no_retained_files' | 'truncated'

/** Counts-only coverage of one walk (never paths or content). */
export interface RouteIRWalkCoverage {
  /** Files of the requested kind the walk reached (before budget and content filters). */
  readonly eligibleFiles: number
  /** Non-ignored files outside pruned / noise directories that are not of the requested kind. */
  readonly ineligibleFiles: number
  readonly emptyReason: RouteIRWalkEmptyReason | null
}

export interface RouteIRWalkResult {
  readonly files: RouteIRSourceFile[]
  readonly truncated: RouteIRTruncation[]
  readonly coverage: RouteIRWalkCoverage
}

/**
 * Which files a walk admits: `source` = parseable JS/TS sources (declarations, minified bundles excluded);
 * `declared_spec` = JSON / YAML documents carrying an OpenAPI / Swagger version marker (walked under
 * {@link DECLARED_SPEC_ROUTE_IR_BUDGET}).
 */
export type RouteIRFileKind = 'source' | 'declared_spec'

const DECLARED_SPEC_EXTS: readonly string[] = ['.json', '.yaml', '.yml']
/** Version marker of an OpenAPI 3.x / Swagger 2.0 document (JSON or YAML key followed by a version literal). */
const SPEC_VERSION_MARKER_RE = /(?:^|[{,\s])["']?(?:openapi|swagger)["']?\s*:\s*["']?\d/m

/**
 * Whether a read file's content is kept: every `source` file; a `declared_spec` file only when it carries a spec
 * version marker, so non-spec JSON / YAML (lockfiles, fixtures, dashboards) never holds the total byte budget.
 */
const retainsContent = (kind: RouteIRFileKind, content: string): boolean =>
  kind === 'source' || SPEC_VERSION_MARKER_RE.test(content)

const inPrunedDir = (path: string): boolean => path.split('/').some(seg => PRUNED_DIRS.has(seg))

function isRouteIRPath(path: string, kind: RouteIRFileKind): boolean {
  if (path.includes('.min.') || inPrunedDir(path)) return false
  switch (kind) {
    case 'source':
      return !/\.d\.[mc]?ts$/.test(path) && SOURCE_EXTS.some(ext => path.endsWith(ext))
    case 'declared_spec':
      return isDeclaredSpecPath(path)
    default:
      return assertNever(kind)
  }
}

/** A route-IR record anchored in a declared API document (JSON / YAML spec) rather than in code. */
export const isDeclaredSpecPath = (path: string): boolean => DECLARED_SPEC_EXTS.some(ext => path.endsWith(ext))

function assertNever(x: never): never {
  throw new Error(`route-ir walker: unknown file kind ${String(x)}`)
}

type GlobToken =
  | { readonly t: 'lit'; readonly c: string }
  | { readonly t: 'any' | 'star' | 'globstar' | 'globstarDir' }
  | { readonly t: 'class'; readonly chars: string; readonly negated: boolean }
export interface IgnoreRule { readonly tokens: readonly GlobToken[]; readonly negate: boolean; readonly dirOnly: boolean }
export interface IgnoreScope { readonly base: string; readonly rules: readonly IgnoreRule[] }

/** Gitignore lines / paths longer than this never match (bounds the matcher's memo table). */
const MAX_GLOB_PATTERN_BYTES = 512
const MAX_GLOB_PATH_BYTES = 4096

function tokenizeGlob(glob: string): GlobToken[] {
  const out: GlobToken[] = []
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i]!
    if (ch === '*' && glob[i + 1] === '*') {
      const dir = glob[i + 2] === '/'
      out.push({ t: dir ? 'globstarDir' : 'globstar' })
      i += dir ? 2 : 1
    } else if (ch === '*') out.push({ t: 'star' })
    else if (ch === '?') out.push({ t: 'any' })
    else if (ch === '[' && glob.indexOf(']', i + 2) > 0) {
      const end = glob.indexOf(']', i + 2)
      const body = glob.slice(i + 1, end)
      const negated = body.startsWith('!') || body.startsWith('^')
      let chars = ''
      const raw = negated ? body.slice(1) : body
      for (let k = 0; k < raw.length; k++) {
        if (raw[k + 1] === '-' && k + 2 < raw.length) {
          for (let c = raw.charCodeAt(k); c <= raw.charCodeAt(k + 2) && chars.length < MAX_GLOB_PATTERN_BYTES; c++) chars += String.fromCharCode(c)
          k += 2
        } else chars += raw[k]
      }
      out.push({ t: 'class', chars, negated })
      i = end
    } else if (ch === '\\' && i + 1 < glob.length) out.push({ t: 'lit', c: glob[++i]! })
    else out.push({ t: 'lit', c: ch })
  }
  return out
}

/** Linear-state glob match (memoized `(token, char)` table; no RegExp, so a hostile `.gitignore` cannot backtrack). */
function globMatch(tokens: readonly GlobToken[], path: string): boolean {
  if (path.length > MAX_GLOB_PATH_BYTES) return false
  const width = path.length + 1
  const memo = new Int8Array((tokens.length + 1) * width)
  const match = (ti: number, si: number): boolean => {
    const slot = ti * width + si
    if (memo[slot] !== 0) return memo[slot] === 1
    let ok = false
    if (ti === tokens.length) ok = si === path.length
    else {
      const tok = tokens[ti]!
      const ch = path[si]
      if (tok.t === 'globstarDir') {
        ok = match(ti + 1, si)
        for (let k = si; !ok && k < path.length; k++) if (path[k] === '/') ok = match(ti + 1, k + 1)
      } else if (tok.t === 'globstar') ok = match(ti + 1, si) || (si < path.length && match(ti, si + 1))
      else if (tok.t === 'star') ok = match(ti + 1, si) || (ch !== undefined && ch !== '/' && match(ti, si + 1))
      else if (ch === undefined || (ch === '/' && tok.t !== 'lit')) ok = false
      else if (tok.t === 'any') ok = match(ti + 1, si + 1)
      else if (tok.t === 'class') ok = tok.chars.includes(ch) !== tok.negated && match(ti + 1, si + 1)
      else ok = tok.t === 'lit' && tok.c === ch && match(ti + 1, si + 1)
    }
    memo[slot] = ok ? 1 : -1
    return ok
  }
  return match(0, 0)
}

/** Parse one `.gitignore` body into ordered rules (last match wins, as in git). */
export function parseGitignore(text: string): IgnoreRule[] {
  const rules: IgnoreRule[] = []
  for (const raw of text.split('\n')) {
    let line = raw.trimEnd()
    if (!line || line.startsWith('#') || line.length > MAX_GLOB_PATTERN_BYTES) continue
    const negate = line.startsWith('!')
    if (negate) line = line.slice(1)
    const dirOnly = line.endsWith('/')
    if (dirOnly) line = line.slice(0, -1)
    const anchored = line.includes('/')
    if (line.startsWith('/')) line = line.slice(1)
    if (!line) continue
    rules.push({ tokens: tokenizeGlob(anchored ? line : `**/${line}`), negate, dirOnly })
  }
  return rules
}

export function isIgnored(scopes: readonly IgnoreScope[], rel: string, isDir: boolean): boolean {
  let ignored = false
  for (const scope of scopes) {
    const sub = scope.base ? rel.slice(scope.base.length + 1) : rel
    for (const rule of scope.rules) {
      if (rule.dirOnly && !isDir) continue
      if (globMatch(rule.tokens, sub)) ignored = !rule.negate
    }
  }
  return ignored
}

const fsErrorCode = (error: unknown): string => (error as NodeJS.ErrnoException | null)?.code ?? 'unknown'

class WalkBudget {
  readonly files: RouteIRSourceFile[] = []
  readonly dropped = { maxFiles: 0, maxFileBytes: 0, maxTotalBytes: 0, maxDepth: 0 }
  totalBytes = 0
  readonly budget: RouteIRBudget
  constructor(budget: RouteIRBudget) { this.budget = budget }

  /** Coverage counts: files of the walk's kind reached, and other non-ignored files reached. */
  eligible = 0
  ineligible = 0

  /** Unreadable entries by fs error code; bounded by distinct causes. */
  readonly unreadable = new Map<string, number>()
  noteUnreadable(cause: string): void { this.unreadable.set(cause, (this.unreadable.get(cause) ?? 0) + 1) }
  /** Return an admitted file's bytes when its read fails after `admit()` charged them. */
  refund(size: number): void { this.totalBytes -= size }
  /** Admit one eligible source file of `size` bytes; returns false (and counts the drop) when over budget. */
  admit(size: number): boolean {
    if (size > this.budget.maxFileBytes) { this.dropped.maxFileBytes++; return false }
    if (this.files.length >= this.budget.maxFiles) { this.dropped.maxFiles++; return false }
    if (this.totalBytes + size > this.budget.maxTotalBytes) { this.dropped.maxTotalBytes++; return false }
    this.totalBytes += size
    return true
  }

  /** The walk result: retained files, truncation telemetry, and counts-only coverage. */
  result(): RouteIRWalkResult {
    const truncated = this.truncations()
    const emptyReason: RouteIRWalkEmptyReason | null = this.files.length > 0
      ? null
      : this.eligible === 0 ? 'no_eligible_files' : truncated.length > 0 ? 'truncated' : 'no_retained_files'
    const coverage = { eligibleFiles: this.eligible, ineligibleFiles: this.ineligible, emptyReason }
    return { files: this.files, truncated, coverage }
  }

  truncations(): RouteIRTruncation[] {
    return (Object.keys(this.dropped) as Array<keyof WalkBudget['dropped']>)
      .filter(key => this.dropped[key] > 0)
      .map((key): RouteIRTruncation => ({ budget: key, limit: this.budget[key], dropped: this.dropped[key] }))
      // Unreadable entries are left out of the scanned file set: reported against `maxFiles` with a cause-coded reason.
      .concat([...this.unreadable].map(([cause, dropped]) => (
        { budget: 'maxFiles', limit: this.budget.maxFiles, dropped, reason: `unreadable:${cause}` }
      )))
  }
}

/** Walk `root` (gitignore-aware, symlinks never followed) and read eligible sources within `budget`. */
export function walkRouteIRFiles(
  root: string,
  kind: RouteIRFileKind,
  budget: RouteIRBudget = DEFAULT_ROUTE_IR_BUDGET,
  signal?: AbortSignal,
): RouteIRWalkResult {
  const acc = new WalkBudget(budget)
  const visit = (relDir: string, depth: number, scopes: readonly IgnoreScope[]): void => {
    if (signal?.aborted) throw signal.reason ?? new DOMException('route-ir walk aborted', 'AbortError')
    const abs = relDir ? join(root, relDir) : root
    let entries
    try { entries = readdirSync(abs, { withFileTypes: true }) } catch (error) { acc.noteUnreadable(fsErrorCode(error)); return }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    let local = scopes
    const ignoreFile = entries.find(e => e.isFile() && e.name === '.gitignore')
    if (ignoreFile) {
      try { local = [...scopes, { base: relDir, rules: parseGitignore(readFileSync(join(abs, '.gitignore'), 'utf8')) }] } catch (error) {
        acc.noteUnreadable(fsErrorCode(error))
      }
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name
      if (entry.isDirectory()) {
        if (PRUNED_DIRS.has(entry.name) || NOISE_DIRS.has(entry.name)) continue
        if (isIgnored(local, rel, true)) continue
        if (depth + 1 > budget.maxDepth) { acc.dropped.maxDepth++; continue }
        visit(rel, depth + 1, local)
        continue
      }
      if (!entry.isFile() || isIgnored(local, rel, false)) continue
      if (!isRouteIRPath(rel, kind)) { acc.ineligible++; continue }
      acc.eligible++
      readAdmitted(acc, join(abs, entry.name), rel, kind)
    }
  }
  visit('', 0, [])
  return acc.result()
}

/**
 * Charge one on-disk file against the budget BEFORE reading it (never follows a symlink), then keep its content only
 * when `retainsContent` holds; non-retained or unreadable files refund their bytes. The one read path of every disk walk.
 */
function readAdmitted(acc: WalkBudget, abs: string, rel: string, kind: RouteIRFileKind): void {
  let size: number
  try {
    const st = lstatSync(abs)
    if (!st.isFile()) return
    size = st.size
  } catch (error) { acc.noteUnreadable(fsErrorCode(error)); return }
  if (!acc.admit(size)) return
  let content: string
  try { content = readFileSync(abs, 'utf8') } catch (error) {
    acc.refund(size)
    acc.noteUnreadable(fsErrorCode(error))
    return
  }
  if (retainsContent(kind, content)) acc.files.push({ path: rel, content })
  else acc.refund(size)
}

/**
 * Read an already-enumerated repo-relative path list (e.g. the topology walk's `repo-files.txt`) from `root` under
 * `budget` without a second directory walk: the same eligibility, pruned / noise dirs, depth, admit-before-read, and
 * refund rules as {@link walkRouteIRFiles}, so the registered OOM guard bounds what is held in memory.
 */
export function readRouteIRPaths(
  root: string,
  paths: Iterable<string>,
  kind: RouteIRFileKind,
  budget: RouteIRBudget = DEFAULT_ROUTE_IR_BUDGET,
  signal?: AbortSignal,
): RouteIRWalkResult {
  const acc = new WalkBudget(budget)
  const rels = [...paths].map(p => p.replace(/\\/g, '/').replace(/^\.\//, '')).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
  for (const rel of rels) {
    if (signal?.aborted) throw signal.reason ?? new DOMException('route-ir path read aborted', 'AbortError')
    if (rel.length === 0) continue
    const segs = rel.split('/')
    if (segs.some(seg => seg === '' || seg === '..' || NOISE_DIRS.has(seg) || PRUNED_DIRS.has(seg))) continue
    if (!isRouteIRPath(rel, kind)) { acc.ineligible++; continue }
    acc.eligible++
    if (segs.length - 1 > budget.maxDepth) { acc.dropped.maxDepth++; continue }
    readAdmitted(acc, join(root, rel), rel, kind)
  }
  return acc.result()
}

/** Apply the walker's eligibility + budget rules to in-memory sources (deterministic path order). */
export function selectRouteIRFiles(
  input: Iterable<RouteIRSourceFile> | ReadonlyMap<string, string>,
  kind: RouteIRFileKind,
  budget: RouteIRBudget = DEFAULT_ROUTE_IR_BUDGET,
): RouteIRWalkResult {
  const all: RouteIRSourceFile[] = input instanceof Map
    ? [...(input as ReadonlyMap<string, string>).entries()].map(([path, content]) => ({ path, content }))
    : [...(input as Iterable<RouteIRSourceFile>)]
  all.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
  const acc = new WalkBudget(budget)
  for (const file of all) {
    const path = file.path.replace(/\\/g, '/').replace(/^\.\//, '')
    if (inPrunedDir(path)) continue
    if (!isRouteIRPath(path, kind)) { acc.ineligible++; continue }
    acc.eligible++
    if (path.split('/').length - 1 > budget.maxDepth) { acc.dropped.maxDepth++; continue }
    if (!retainsContent(kind, file.content)) continue
    if (acc.admit(file.content.length)) acc.files.push({ path, content: file.content })
  }
  return acc.result()
}
