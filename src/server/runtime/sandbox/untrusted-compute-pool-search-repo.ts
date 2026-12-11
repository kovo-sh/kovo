/**
 * Bounded off-host repository scanner backing the `search_repo` untrusted-compute task (`R4-H-15`).
 * Re-exported verbatim by `untrusted-compute-pool.ts`.
 */
import { lstatSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { readRegularFile } from '../../core/fs/read-regular-file.ts'
import { isSensitiveRepoPath } from '../../core/repo-sensitive-filter.ts'
import {
  RUN_SAFETY_BUDGET_HARD_CEILINGS,
  resolveRunSafetyBudgets,
} from '../../run-safety-budgets.ts'
import { compileSafeClaimRegex, MAX_CLAIM_REGEX_HAYSTACK } from '../../safe-regex.ts'
import { clampInt } from './untrusted-compute-pool-contract.ts'

export type SearchRepoTruncationReason =
  | 'max_matches'
  | 'max_files'
  | 'max_bytes'
  | 'deadline_exceeded'
  /** The walk finished but oversize/unreadable files or directories were skipped (`skippedFiles`). */
  | 'skipped_files'

export interface SearchRepoWorkerRequest {
  /** Canonical jailed target file or directory path resolved by the host. */
  realTarget: string
  /** Canonical POSIX path relative to repos root ('' when searching the root). */
  relPosix: string
  query: string
  regex: boolean
  caseSensitive: boolean
  maxMatches: number
  /** Per-call overrides of `searchRepoMaxFiles` / `searchRepoMaxBytes` / `searchRepoDeadlineMs` (host-resolved). */
  maxFiles?: number
  maxFileBytes?: number
  maxBytes?: number
  maxLineChars?: number
  deadlineMs?: number
}

/** Budgets the host resolves from operator env + registry before dispatch; the worker runs with `env: {}`. */
export interface SearchRepoResolvedBudgets {
  readonly deadlineMs: number
  readonly maxBytes: number
  readonly maxFiles: number
}

/** The payload that crosses the worker boundary: every scan budget is already resolved on the host. */
export type ResolvedSearchRepoWorkerRequest = Omit<
  SearchRepoWorkerRequest,
  keyof SearchRepoResolvedBudgets
> &
  SearchRepoResolvedBudgets

export interface SearchRepoWorkerResult {
  query: string
  mode: 'literal' | 'regex'
  pathPrefix: string
  filesScanned: number
  matchCount: number
  truncated: boolean
  truncationReason?: SearchRepoTruncationReason
  timedOut?: boolean
  deadlineMs: number
  maxBytes: number
  maxFiles: number
  bytesScanned: number
  /** Files over the per-file byte ceiling, and files/directories the worker could not read: never silently dropped. */
  skippedFiles: { oversize: number; unreadable: number }
  elapsedMs: number
  matches: Array<{ path: string; line: number; text: string }>
}

/** Dependency trees are noise, not secrets: skipped by name; secrets go through `isSensitiveRepoPath`. */
const WORKER_REPO_DEPENDENCY_DIR = 'node_modules'

const DEFAULT_WORKER_SEARCH_FILE_BYTES = 512 * 1024
// kovo-cap: physical:SEARCH_REPO_SCAN_OOM_GUARD — default per-match line excerpt width.
const DEFAULT_WORKER_SEARCH_LINE_CHARS = 240

// kovo-cap: physical:SEARCH_REPO_WORKER_LIVENESS_GUARD — worker spawn + result transfer slack past the scan deadline.
const SEARCH_REPO_WORKER_GRACE_MS = 5_000

/**
 * Hard wall-clock kill for a resolved `search_repo` task: always past the worker's cooperative `deadlineMs`, so an
 * overrun returns partial `deadline_exceeded` matches instead of an `UntrustedComputeTimeoutError`.
 */
export function searchRepoHardTimeoutMs(request: ResolvedSearchRepoWorkerRequest): number {
  return request.deadlineMs + SEARCH_REPO_WORKER_GRACE_MS
}

const finiteOverride = (value: unknown): number | undefined =>
  typeof value === 'number' && Number.isFinite(value) ? value : undefined

/**
 * Host-side half of the `search_repo` budget contract: resolves `searchRepoDeadlineMs` / `searchRepoMaxBytes` /
 * `searchRepoMaxFiles` against the live host env (operator `KOVO_SEARCH_REPO_*` overrides) and per-call overrides,
 * stamping the resolved numbers into the payload. Must run where `process.env` is real — never inside the worker.
 */
export function resolveSearchRepoWorkerRequest(payload: unknown): ResolvedSearchRepoWorkerRequest {
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new TypeError('search_repo payload must be a request object.')
  }
  const request = payload as SearchRepoWorkerRequest
  const deadlineMs = finiteOverride(request.deadlineMs)
  const maxBytes = finiteOverride(request.maxBytes)
  const maxFiles = finiteOverride(request.maxFiles)
  const budgets = resolveRunSafetyBudgets({
    overrides: {
      ...(deadlineMs !== undefined ? { searchRepoDeadlineMs: deadlineMs } : {}),
      ...(maxBytes !== undefined ? { searchRepoMaxBytes: maxBytes } : {}),
      ...(maxFiles !== undefined ? { searchRepoMaxFiles: maxFiles } : {}),
    },
  })
  return {
    ...request,
    deadlineMs: budgets.searchRepoDeadlineMs,
    maxBytes: budgets.searchRepoMaxBytes,
    maxFiles: budgets.searchRepoMaxFiles,
  }
}

/** Worker-side half: a missing/invalid/over-ceiling budget fails closed (the worker env cannot resolve defaults). */
function requireResolvedBudget(
  value: unknown,
  field: keyof SearchRepoResolvedBudgets,
  ceiling: number,
): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1 || value > ceiling) {
    throw new RangeError(
      `search_repo_budget_unresolved: ${field} must be a host-resolved integer in [1, ${ceiling}] (got ${String(value)}); ` +
        'dispatch through resolveSearchRepoWorkerRequest on the host.',
    )
  }
  return value
}

function isWorkerBinaryBuffer(buf: Buffer): boolean {
  const probeLen = Math.min(buf.length, 8_192)
  for (let i = 0; i < probeLen; i += 1) {
    if (buf[i] === 0) return true
  }
  return false
}

/**
 * Single authoritative bounded repository scanner run by the off-host `search_repo` worker (`R4-H-15`). Enforces the
 * host-resolved `searchRepoMaxBytes`, `searchRepoDeadlineMs` and `searchRepoMaxFiles` budgets (fail-closed when absent;
 * callers resolve them with `resolveSearchRepoWorkerRequest`), the canonical `isSensitiveRepoPath` filter,
 * `readRegularFile` descriptor reads, binary filtering, and `compileSafeClaimRegex`.
 */
export function executeSearchRepoScan(request: SearchRepoWorkerRequest): SearchRepoWorkerResult {
  const startedAt = performance.now()
  const query = typeof request.query === 'string' ? request.query : ''
  if (!query || query.length > 256) {
    throw new Error('search_repo query must be a non-empty string up to 256 characters.')
  }
  const deadlineMs = requireResolvedBudget(
    request.deadlineMs,
    'deadlineMs',
    RUN_SAFETY_BUDGET_HARD_CEILINGS.searchRepoDeadlineMs,
  )
  const maxBytes = requireResolvedBudget(
    request.maxBytes,
    'maxBytes',
    RUN_SAFETY_BUDGET_HARD_CEILINGS.searchRepoMaxBytes,
  )
  const maxFiles = requireResolvedBudget(
    request.maxFiles,
    'maxFiles',
    RUN_SAFETY_BUDGET_HARD_CEILINGS.searchRepoMaxFiles,
  )
  const maxMatches = clampInt(request.maxMatches, 50, 1, 200)
  const maxFileBytes = clampInt(
    request.maxFileBytes,
    DEFAULT_WORKER_SEARCH_FILE_BYTES,
    1024,
    4 * 1024 * 1024,
  )
  const maxLineChars = clampInt(request.maxLineChars, DEFAULT_WORKER_SEARCH_LINE_CHARS, 32, 1024)
  const useRegex = request.regex === true
  const caseSensitive = request.caseSensitive === true

  let regexMatcher: RegExp | null = null
  const literalNeedle = caseSensitive ? query : query.toLowerCase()
  if (useRegex) {
    // Compile without `i`/`u` flags so V8's linear-time fallback engine engages (R3-H-11).
    const compiled = compileSafeClaimRegex(query, { flags: '', maxLength: 256 })
    if (!compiled.ok) {
      throw new Error(
        `Unsafe or invalid search_repo regex rejected: ${compiled.reason} Use literal search (regex: false) or a simpler linear pattern.`,
      )
    }
    regexMatcher = compiled.regex
  }

  const startStat = lstatSync(request.realTarget)
  const matches: Array<{ path: string; line: number; text: string }> = []
  let filesScanned = 0
  let totalBytesScanned = 0
  let truncated = false
  let truncationReason: SearchRepoTruncationReason | undefined
  let timedOut = false
  const skippedFiles = { oversize: 0, unreadable: 0 }

  const checkDeadline = (): boolean => {
    if (performance.now() - startedAt >= deadlineMs) {
      truncated = true
      timedOut = true
      truncationReason = 'deadline_exceeded'
      return true
    }
    return false
  }

  const scanFile = (absPath: string, relPosix: string): void => {
    if (truncated) return
    if (checkDeadline()) return
    if (matches.length >= maxMatches) {
      truncated = true
      truncationReason = 'max_matches'
      return
    }
    if (filesScanned >= maxFiles) {
      truncated = true
      truncationReason = 'max_files'
      return
    }
    if (totalBytesScanned >= maxBytes) {
      truncated = true
      truncationReason = 'max_bytes'
      return
    }
    // Empty, oversize, symlinked (O_NOFOLLOW) and non-regular files are skipped; a budget denial reads 0 bytes.
    const read = readRegularFile(absPath, {
      emptyFile: 'reject',
      maxBytes: maxFileBytes,
      admit: size => {
        if (totalBytesScanned > 0 && totalBytesScanned + size > maxBytes) {
          truncated = true
          truncationReason = 'max_bytes'
          return false
        }
        return true
      },
    })
    if (!read.ok) {
      if (read.reason === 'too_large') skippedFiles.oversize += 1
      else if (read.reason === 'io_error' || read.reason === 'not_regular')
        skippedFiles.unreadable += 1
      return
    }
    const buf = read.bytes
    if (isWorkerBinaryBuffer(buf)) return
    filesScanned += 1
    totalBytesScanned += buf.length
    const lines = buf.toString('utf8').split(/\r?\n/)
    const checkMask = regexMatcher ? 3 : 31
    for (let i = 0; i < lines.length; i += 1) {
      if ((i & checkMask) === 0 && checkDeadline()) return
      const line = lines[i]!
      let matched = false
      if (regexMatcher) {
        const haystack =
          line.length > MAX_CLAIM_REGEX_HAYSTACK ? line.slice(0, MAX_CLAIM_REGEX_HAYSTACK) : line
        matched = regexMatcher.test(haystack)
      } else {
        matched = (caseSensitive ? line : line.toLowerCase()).includes(literalNeedle)
      }
      if (!matched) continue
      if (matches.length >= maxMatches) {
        truncated = true
        truncationReason = 'max_matches'
        return
      }
      matches.push({
        path: `/repos/${relPosix}`,
        line: i + 1,
        text: line.trimEnd().slice(0, maxLineChars),
      })
    }
  }

  if (startStat.isFile()) {
    if (!isSensitiveRepoPath(request.relPosix)) scanFile(request.realTarget, request.relPosix)
  } else if (startStat.isDirectory()) {
    const stack: Array<{ absDir: string; relPrefix: string }> = [
      { absDir: request.realTarget, relPrefix: request.relPosix },
    ]
    while (stack.length > 0 && !truncated) {
      if (checkDeadline()) break
      const cur = stack.pop()!
      let entries
      try {
        entries = readdirSync(cur.absDir, { withFileTypes: true }).sort((a, b) =>
          a.name.localeCompare(b.name),
        )
      } catch {
        skippedFiles.unreadable += 1
        continue
      }
      const subdirs: Array<{ absDir: string; relPrefix: string }> = []
      for (const entry of entries) {
        if (truncated) break
        if (entry.isSymbolicLink()) continue
        const isDir = entry.isDirectory()
        const isFile = entry.isFile()
        if (!isDir && !isFile) continue
        if (isDir && entry.name.toLowerCase() === WORKER_REPO_DEPENDENCY_DIR) continue
        const childAbs = join(cur.absDir, entry.name)
        const childRel = cur.relPrefix ? `${cur.relPrefix}/${entry.name}` : entry.name
        if (isSensitiveRepoPath(childRel)) continue
        if (isDir) {
          subdirs.push({ absDir: childAbs, relPrefix: childRel })
        } else {
          scanFile(childAbs, childRel)
        }
      }
      for (let i = subdirs.length - 1; i >= 0; i -= 1) {
        stack.push(subdirs[i]!)
      }
    }
  }

  if (!truncated && skippedFiles.oversize + skippedFiles.unreadable > 0) {
    truncated = true
    truncationReason = 'skipped_files'
  }
  return {
    query,
    mode: useRegex ? 'regex' : 'literal',
    pathPrefix: request.relPosix ? `/repos/${request.relPosix}` : '/repos',
    filesScanned,
    matchCount: matches.length,
    truncated,
    ...(truncationReason ? { truncationReason } : {}),
    ...(timedOut ? { timedOut: true } : {}),
    deadlineMs,
    maxBytes,
    maxFiles,
    bytesScanned: totalBytesScanned,
    skippedFiles,
    elapsedMs: Math.max(0, Math.round(performance.now() - startedAt)),
    matches,
  }
}
