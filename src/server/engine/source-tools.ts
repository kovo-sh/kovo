/**
 * White-box source jail for the coding swarm's repo port.
 *
 * - `loadJailedSourceLines` reads one `repoDir`-jailed UTF-8 source file: canonical `realpathSync(repoDir)`, rejects
 *   `..` traversal, absolute paths, control characters, symlinked path components, and secret-bearing files (the read
 *   target is minted by the shared `core/fs/scoped-path.ts` jail), with a 256 KB per-file cap and binary refusal.
 * - ZERO regex literals, ZERO dynamic `RegExp`, ZERO network calls, ZERO mutations.
 */
import { lstatSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { mintScopedRepoPath } from '../core/fs/scoped-path.ts'
import { isSecretWorkspacePath } from '../core/fs/secret-workspace-path.ts'

const MAX_SOURCE_FILE_BYTES = 256 * 1024

/** NUL byte in the first 4 KiB: treated as a binary file and never returned. */
function isLikelyBinarySource(buf: Buffer): boolean {
  const limit = Math.min(buf.length, 4096)
  for (let i = 0; i < limit; i += 1) {
    if (buf[i] === 0) return true
  }
  return false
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
  if (isLikelyBinarySource(buf)) {
    const message = `'${jailed.relPath}' appears to be a binary file.`
    return { ok: false, errorCode: 'BINARY_FILE', message, hint: 'Read UTF-8 source files only.' }
  }
  return { ok: true, relPath: jailed.relPath, lines: buf.toString('utf8').split('\n').map(l => (l.endsWith('\r') ? l.slice(0, -1) : l)) }
}
