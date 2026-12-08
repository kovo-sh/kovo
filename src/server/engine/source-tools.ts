/**
 * V9-B3 White-Box Jailed Source Tools — read-only, strictly `repoDir`-jailed `read_source`
 * and `grep_source` tools exposed ONLY when `repoDir` is configured (white-box mode).
 *
 * Security invariants:
 * - Resolves canonical `realpathSync(repoDir)` and rejects any `..` traversal, absolute path, control character,
 *   symlinked path component, or secret-bearing file (read targets are minted by the shared `core/fs/scoped-path.ts` jail).
 * - Enforces a strict 256KB per-file cap and a whole-file read window (C17: 800 lines / 48 KB per call, cursor-paged
 *   beyond via `nextStartLine`; a `startLine`-only read auto-extends to the end of the enclosing brace block). grep_source and directory listings are cursor-paged
 *   (`{ offset?, pageSize? }` -> `{ matches, nextCursor, hasMore, totalMatches }`): the page size only bounds one tool
 *   result (context guard), never the reachable result set — every hit stays reachable by paging. grep_source scans files in
 *   prioritized order (route / resolver / guard surfaces first, fair-shared across monorepo packages) so a large frontend
 *   package can never starve the backend (`discovery/workspace-file-budget.ts`); symlinks are never followed by the walk.
 * - App-unit awareness: a directory `path` returns a bounded sibling-file listing, and every file
 *   read reports its nearest App Unit root (closest ancestor carrying a package/repo marker).
 * - grep_source is a literal substring search by default; opt-in `regex: true` runs a bounded Pike-VM (Thompson NFA,
 *   linear time in line length x program size, step-budgeted) — never the backtracking `RegExp` engine.
 * - ZERO regex literals, ZERO dynamic `RegExp`, ZERO network calls, ZERO mutations.
 */
import { lstatSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { mintScopedRepoPath } from '../core/fs/scoped-path.ts'
import { isSecretWorkspacePath } from '../static-workspace-snapshot.ts'
import { isLikelyBinarySource as isLikelyBinary } from '../discovery/providers/phase0/untrusted-task-worker-entry.ts'

export interface ReadSourceArgs {
  readonly path?: unknown
  readonly startLine?: unknown
  readonly endLine?: unknown
  /** Opt-in read window (1..800 lines); defaults to 800 (whole file). Content is always capped at 48 KB. */
  readonly maxLines?: unknown
  /** Directory listings only: cursor page (`offset` / `cursor` from a previous `nextCursor`, `pageSize`). */
  readonly offset?: unknown
  readonly cursor?: unknown
  readonly pageSize?: unknown
}

export interface GrepSourceArgs {
  readonly query?: unknown
  /** Opt-in linear-time regex mode (case-insensitive Pike VM; no backreferences / lookaround). */
  readonly regex?: unknown
  readonly pathPrefix?: unknown
  /** Legacy alias of `pageSize`. */
  readonly maxMatches?: unknown
  /** 0-based index of the first match to return (or pass the previous result's `nextCursor` as `cursor`). */
  readonly offset?: unknown
  readonly cursor?: unknown
  /** Matches per page (default 25, max 60); paging reaches every match. */
  readonly pageSize?: unknown
}

const MAX_SOURCE_FILE_BYTES = 256 * 1024
/**
 * Hard physical ceiling on one tool result's serialized bytes, equal to the durable transcript's per-string OOM guard
 * (`MAX_TRANSCRIPT_STRING_CHARS`) so a budgeted result is never re-mangled when the transcript persists it.
 */
const TOOL_RESULT_HARD_CEILING_BYTES = 64_000
/** Smallest honoured `toolResultBytes`: one result envelope plus a usable page always fits. */
const TOOL_RESULT_FLOOR_BYTES = 1024

/** Clamp a caller-supplied tool-result byte budget into `[1 KiB, 64,000]`; non-finite / non-positive -> `fallbackBytes`. */
export function resolveToolResultBytes(raw: number | undefined, fallbackBytes: number): number {
  const v = typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : fallbackBytes
  return Math.max(TOOL_RESULT_FLOOR_BYTES, Math.min(TOOL_RESULT_HARD_CEILING_BYTES, v))
}

/** Structured byte-cap metadata: present only when trailing page items were held back (never a silent drop). */
export interface ToolResultByteTruncation {
  readonly truncated: true
  readonly totalBytes: number
  readonly shownBytes: number
}

const jsonBytes = (v: unknown): number => Buffer.byteLength(JSON.stringify(v), 'utf8')

/**
 * Fit one paged tool result into `maxBytes`: trailing page items are held back (at least one item is kept) until
 * `build(shown, meta)` serializes within budget. `meta` is set exactly when items were held back, so the caller emits
 * `truncated / totalBytes / shownBytes` and advances its cursor by `shown.length` — held-back items stay reachable.
 */
export function fitPagedToolResult<T, R>(
  items: readonly T[], maxBytes: number, build: (shown: readonly T[], meta?: ToolResultByteTruncation) => R,
): { readonly result: R; readonly shown: readonly T[] } {
  const full = build(items)
  const totalBytes = jsonBytes(full)
  if (totalBytes <= maxBytes || items.length <= 1) return { result: full, shown: items }
  // `shownBytes: totalBytes` is a same-or-wider placeholder, so the measured rebuild below never grows past budget.
  const placeholder: ToolResultByteTruncation = { truncated: true, totalBytes, shownBytes: totalBytes }
  let n = items.length - 1
  while (n > 1 && jsonBytes(build(items.slice(0, n), placeholder)) > maxBytes) n -= 1
  const shown = items.slice(0, n)
  const shownBytes = jsonBytes(build(shown, placeholder))
  return { result: build(shown, { truncated: true, totalBytes, shownBytes }), shown }
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i)
    if (code <= 0x1f || code === 0x7f) return true
  }
  return false
}

type JailResult =
  | { readonly ok: true; readonly canonicalRoot: string; readonly fullPath: string; readonly relPath: string }
  | { readonly ok: false; readonly errorCode: string; readonly message: string; readonly hint: string }

function resolveJailedPath(repoDir: string, rawPath: string, allowEmptyRoot: boolean): JailResult {
  let canonicalRoot: string
  try {
    canonicalRoot = realpathSync(repoDir)
    if (!statSync(canonicalRoot).isDirectory()) {
      return { ok: false, errorCode: 'REPO_UNAVAILABLE', message: 'Configured repoDir is not a directory.', hint: 'Proceed using live HTTP probes.' }
    }
  } catch {
    return { ok: false, errorCode: 'REPO_UNAVAILABLE', message: 'Configured repoDir does not exist or is unreadable.', hint: 'Proceed using live HTTP probes.' }
  }

  const trimmed = rawPath.trim()
  if (hasControlChar(trimmed)) {
    return { ok: false, errorCode: 'INVALID_PATH', message: 'Path contains control characters.', hint: 'Pass a clean repo-relative path like src/index.ts.' }
  }
  let normalized = trimmed.split('\\').join('/')
  while (normalized.startsWith('./')) normalized = normalized.slice(2)
  if (normalized.length === 0 || normalized === '.') {
    if (allowEmptyRoot) return { ok: true, canonicalRoot, fullPath: canonicalRoot, relPath: '' }
    return { ok: false, errorCode: 'INVALID_PATH', message: 'Path must be a non-empty repo-relative file path.', hint: 'Use grep_source to locate files, then pass a relative path to read_source.' }
  }
  if (normalized.startsWith('/') || (normalized.length >= 2 && normalized[1] === ':')) {
    return { ok: false, errorCode: 'PATH_OUTSIDE_REPO', message: `Absolute paths are not allowed: '${normalized.slice(0, 80)}'.`, hint: 'Pass a relative path inside the repository (no leading slash).' }
  }
  const segments = normalized.split('/')
  if (segments.some(seg => seg === '..')) {
    return { ok: false, errorCode: 'PATH_TRAVERSAL', message: `Path traversal ('..') is forbidden: '${normalized.slice(0, 80)}'.`, hint: 'Pass a relative path strictly inside the repository.' }
  }

  try {
    lstatSync(resolve(canonicalRoot, normalized))
  } catch {
    return { ok: false, errorCode: 'PATH_NOT_FOUND', message: `Path not found in repository: '${normalized.slice(0, 120)}'.`, hint: 'Use grep_source to discover valid file paths in the repository.' }
  }
  // The shared filesystem jail (core/fs/scoped-path.ts) mints the read target: every component is lstat-checked
  // (ANY symlink fails closed), containment is re-checked on the canonical path, and secret files are refused.
  const relPosix = segments.filter(seg => seg !== '' && seg !== '.').join('/')
  const scoped = mintScopedRepoPath(canonicalRoot, relPosix, { isSecretPath: isSecretWorkspacePath, allowSecretDirList: true })
  if (scoped === null) {
    if (isSecretWorkspacePath(relPosix)) {
      const message = `'${normalized.slice(0, 120)}' is a secret-bearing path.`
      return { ok: false, errorCode: 'SECRET_PATH', message, hint: 'Read source files only.' }
    }
    const message = `Symlinked path refused: '${normalized.slice(0, 120)}'.`
    return { ok: false, errorCode: 'SYMLINK_ESCAPE', message, hint: 'Only non-symlinked paths inside the repository may be read.' }
  }
  return { ok: true, canonicalRoot, fullPath: scoped, relPath: relPosix }
}

export type JailedSourceLines =
  | { readonly ok: true; readonly relPath: string; readonly lines: readonly string[] }
  | { readonly ok: false; readonly errorCode: string; readonly message: string; readonly hint: string }

/** Whole `rootDir`-jailed UTF-8 source file (<= 256 KB, never binary) as CRLF-normalized lines. */
export function loadJailedSourceLines(rootDir: string, rawPath: string): JailedSourceLines {
  const jailed = resolveJailedPath(rootDir, rawPath, false)
  if (!jailed.ok) return jailed
  let st: ReturnType<typeof statSync>
  try { st = statSync(jailed.fullPath) } catch {
    return { ok: false, errorCode: 'PATH_NOT_FOUND', message: `Unable to stat '${jailed.relPath}'.`, hint: 'Verify the file path with grep_source.' }
  }
  if (!st.isFile()) {
    return { ok: false, errorCode: 'NOT_A_FILE', message: `'${jailed.relPath}' is a directory, not a file.`, hint: 'Pass the directory path to read_source to list its source files.' }
  }
  if (st.size > MAX_SOURCE_FILE_BYTES) {
    return { ok: false, errorCode: 'FILE_TOO_LARGE', message: `'${jailed.relPath}' is ${st.size} bytes (limit ${MAX_SOURCE_FILE_BYTES}).`, hint: 'Inspect a smaller source file or narrow search with grep_source.' }
  }
  let buf: Buffer
  try { buf = readFileSync(jailed.fullPath) } catch (err) {
    return { ok: false, errorCode: 'READ_ERROR', message: (err instanceof Error ? err.message : String(err)).slice(0, 260), hint: 'Retry on another readable source file.' }
  }
  if (isLikelyBinary(buf)) return { ok: false, errorCode: 'BINARY_FILE', message: `'${jailed.relPath}' appears to be a binary file.`, hint: 'Read UTF-8 source files only.' }
  return { ok: true, relPath: jailed.relPath, lines: buf.toString('utf8').split('\n').map(l => (l.endsWith('\r') ? l.slice(0, -1) : l)) }
}
