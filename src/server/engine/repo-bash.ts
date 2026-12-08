/**
 * V9 sandboxed `repo_bash`: a read-only shell over the white-box repository for the sharded white-box auditor and the
 * live Option 7 investigators.
 *
 * Every command runs inside ONE lazily opened `LinuxWorkerBackend` worker session (Docker `--network none --read-only
 * --cap-drop ALL --user 10001:10001`) whose `just-bash` interpreter sees `/repos` as a read-only `OverlayFs` over the
 * `stageReadableReposTree` snapshot (`.git`, `node_modules`, symlinks, and secret files are stripped). `just-bash` runs
 * with `python: false` / `javascript: false` and has no network builtins, so `repo_bash` can map routes, guards, and
 * tenant filters with `rg` / `grep` / `find` / `jq` / `awk` / `sed` pipelines, but it cannot write to the repo, reach
 * the network, or spawn interpreters.
 *
 * Sessions form a bounded per-run pool (`KOVO_REPO_BASH_POOL_SIZE`, default 4, max 8) shared by all app shards and
 * investigators, so parallel shards no longer serialize on one session lock; each worker session still serializes its
 * own NDJSON requests. The pool is backed by a `RunScope`: every opened session is registered for LIFO teardown, the
 * scope signal is linked to the run `signal` / parent `scope` (an abort disposes the pool), and the seam owner MUST
 * still dispose the handle when the run ends (`close()` / `await using`, see `runCodingSwarmOnSeam`).
 */
import { join } from 'node:path'
import { RunScope } from '../core/fx/run-scope.ts'
import { listMountedRepos, projectReposDir } from '../remediation/github-connector.ts'
import { LinuxWorkerBackend, type WorkerBackend, type WorkerSession } from '../runtime/sandbox/worker-backend.ts'
import { REPO_BASH_POOL_HARD_CEILINGS, resolveRepoBashPoolSize } from '../run-safety-budgets.ts'
import type { Store } from '../store.ts'
import { runtimeConfigEnv } from '../core/config/index.ts'
import { resolveToolResultBytes } from './source-tools.ts'
export const REPO_BASH_MAX_OUTPUT_BYTES = 16 * 1024
export const REPO_BASH_MAX_COMMAND_CHARS = 8_000
export const REPO_BASH_MIN_TIMEOUT_MS = 1_000
export const REPO_BASH_MAX_TIMEOUT_MS = 30_000
export const REPO_BASH_DEFAULT_TIMEOUT_MS = 15_000
export const REPO_BASH_MAX_CWD_CHARS = 256
export const REPO_BASH_ASSIGNMENT_ID = 'v9-repo-bash'
export const REPO_BASH_TRUNCATION_MARKER = '\n...[output truncated at 16 KiB]'

const REPOS_ROOT = '/repos'
const INVALID_CWD_ERROR = 'invalid_cwd: must be a relative path inside /repos'
const MAX_ERROR_CHARS = 240

export interface RepoBashRequest { readonly command: string; readonly cwd?: string; readonly timeoutMs?: number }
export interface RepoBashResult {
  readonly ok: boolean; readonly exitCode: number; readonly stdout: string; readonly stderr: string
  readonly truncated: boolean; readonly timedOut: boolean; readonly error?: string
  /** Byte-cap metadata (set only when `truncated`): combined stdout+stderr bytes produced vs. bytes kept. */
  readonly totalBytes?: number; readonly shownBytes?: number
}
export type RepoBashExecutor = (req: RepoBashRequest) => Promise<RepoBashResult>
/** `close()` and `[Symbol.asyncDispose]()` share one idempotent, never-throwing disposal of every pooled session. */
export interface RepoBashHandle extends AsyncDisposable { readonly exec: RepoBashExecutor; readonly close: () => Promise<void> }

export interface WorkerRepoBashOptions {
  readonly backend: WorkerBackend; readonly reposDir: string; readonly runId: string
  /** Relative directory under `/repos` used when a request omits `cwd`. */
  readonly defaultCwd?: string
  readonly signal?: AbortSignal
  /** Parent run scope: adopts the handle for LIFO teardown and links its abort signal into the pool scope. */
  readonly scope?: RunScope
  /** Diagnostic sink for session open/exec/close failures (the failure is also returned to the caller). */
  readonly onError?: (message: string) => void
  /** Max concurrent read-only worker sessions (default 1; live runs use `resolveRepoBashPoolSize`, default 4, max 8). */
  readonly poolSize?: number
  /** Combined stdout+stderr byte budget per call (C22-W1 passes `contextBudget.toolResultBytes`); default 16 KiB. */
  readonly toolResultBytes?: number
}

const failure = (exitCode: number, error: string): RepoBashResult =>
  ({ ok: false, exitCode, stdout: '', stderr: '', truncated: false, timedOut: false, error })

const errorText = (err: unknown): string => (err instanceof Error ? err.message : String(err)).slice(0, MAX_ERROR_CHARS)

/** `repo_bash` needs real worker sessions; replay-only (`local-jq`) and fake backends never get the tool. */
export function isRepoBashSupportedBackend(backend: WorkerBackend | undefined | null): boolean {
  return backend instanceof LinuxWorkerBackend
}

/** POSIX single-quote escaping (`'` -> `'\''`). */
export function shellSingleQuote(value: string): string {
  return `'${value.split("'").join(`'\\''`)}'`
}

/** Resolve a relative `cwd` to `/repos` or `/repos/<rel>`; `null` for absolute, traversal, NUL, backslash, or overlong input. */
export function resolveRepoBashCwd(rel: string | undefined): string | null {
  if (rel === undefined) return REPOS_ROOT
  if (typeof rel !== 'string' || rel.length > REPO_BASH_MAX_CWD_CHARS) return null
  if (rel.startsWith('/') || rel.includes('\\') || rel.includes('\0')) return null
  const segments: string[] = []
  for (const seg of rel.split('/')) {
    if (seg === '..') return null
    if (seg === '' || seg === '.') continue
    segments.push(seg)
  }
  return segments.length === 0 ? REPOS_ROOT : `${REPOS_ROOT}/${segments.join('/')}`
}

/** Clamp a requested timeout to `[1s, 30s]` (default 15s; non-finite input uses the default). */
export function clampRepoBashTimeoutMs(timeoutMs: unknown): number {
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs)) return REPO_BASH_DEFAULT_TIMEOUT_MS
  return Math.max(REPO_BASH_MIN_TIMEOUT_MS, Math.min(REPO_BASH_MAX_TIMEOUT_MS, Math.trunc(timeoutMs)))
}

/** `cd` into the quoted repo path, then run the command as a brace group so `exit N` and syntax errors keep their status. */
export function buildRepoBashScript(cwdPath: string, command: string): string {
  return `cd ${shellSingleQuote(cwdPath)} && {\n${command}\n}`
}

function truncateUtf8(text: string, maxBytes: number): string {
  if (maxBytes <= 0) return ''
  const buf = Buffer.from(text, 'utf8')
  if (buf.length <= maxBytes) return text
  // A cut in the middle of a multi-byte sequence decodes to U+FFFD; drop that partial character.
  return buf.subarray(0, maxBytes).toString('utf8').replace(/�+$/u, '')
}

const truncationMarker = (maxBytes: number): string =>
  maxBytes === REPO_BASH_MAX_OUTPUT_BYTES ? REPO_BASH_TRUNCATION_MARKER : `\n...[output truncated at ${maxBytes} bytes]`

/**
 * Cap combined stdout + stderr to `maxBytes` (default `REPO_BASH_MAX_OUTPUT_BYTES`; stdout first), marking the trimmed
 * stream and reporting `totalBytes` / `shownBytes` so the cut is never silent.
 */
export function capRepoBashOutput(
  stdout: string, stderr: string, maxBytes = REPO_BASH_MAX_OUTPUT_BYTES,
): { stdout: string; stderr: string; truncated: boolean; totalBytes?: number; shownBytes?: number } {
  const outBytes = Buffer.byteLength(stdout, 'utf8'), errBytes = Buffer.byteLength(stderr, 'utf8')
  const totalBytes = outBytes + errBytes
  if (totalBytes <= maxBytes) return { stdout, stderr, truncated: false }
  const marker = truncationMarker(maxBytes)
  const kept = outBytes >= maxBytes
    ? { stdout: truncateUtf8(stdout, maxBytes), stderr: '' }
    : { stdout, stderr: truncateUtf8(stderr, maxBytes - outBytes) }
  const shownBytes = Buffer.byteLength(kept.stdout, 'utf8') + Buffer.byteLength(kept.stderr, 'utf8')
  return outBytes >= maxBytes
    ? { stdout: kept.stdout + marker, stderr: '', truncated: true, totalBytes, shownBytes }
    : { stdout, stderr: kept.stderr + marker, truncated: true, totalBytes, shownBytes }
}
const AST_GREP_COMMANDS: readonly string[] = ['ast-grep', 'sg']
const AST_GREP_WRITE_FLAGS: readonly string[] = ['-U', '--update-all', '-i', '--interactive', '-r', '--rewrite', '--fix']

/** Refuse `ast-grep` / `sg` rewrite / interactive flags (the overlay is read-only anyway; this fails fast and explains why). */
export function repoBashReadOnlyViolation(command: string): string | undefined {
  // Command position = first word of each pipeline / list segment (`a | sg ...`, `x; ast-grep ...`, `$(sg ...)`).
  for (const segment of command.split(/\|\||&&|[|;&\n]|\$\(|`/)) {
    const words = segment.trim().split(/\s+/).filter(Boolean)
    const head = words.findIndex(w => !w.includes('=') && w !== '(' && w !== '{')
    if (head < 0 || !AST_GREP_COMMANDS.includes(words[head]!)) continue
    for (const w of words.slice(head + 1)) {
      const flag = w.includes('=') ? w.slice(0, w.indexOf('=')) : w
      if (AST_GREP_WRITE_FLAGS.includes(flag)) return `readonly_violation: ${words[head]} ${flag} rewrites source; use ast-grep run --pattern / scan --json for read-only matches`
    }
  }
  return undefined
}

/**
 * Bounded pool of lazily opened, run-shared `repo_bash` worker sessions (`poolSize`, default 1 for direct callers; the
 * live seam passes {@link resolveRepoBashPoolSize}, default 4). A call takes an idle session, opens a new one while the
 * pool has room (concurrent first calls on a 1-slot pool coalesce onto one `openSession`), or waits for a release. A
 * session that fails mid-command is dropped so the next call reopens; an open failure fails every waiter (no retry
 * storm). Sessions are acquired through a `RunScope` (LIFO teardown; a session that finishes opening after disposal is
 * closed immediately); `close()` / `[Symbol.asyncDispose]()` are idempotent, never throw, and an abort of the linked
 * run signal disposes the pool so no worker container outlives the run.
 */
export function createWorkerRepoBashHandle(opts: WorkerRepoBashOptions): RepoBashHandle {
  const parentSignals = [opts.signal, opts.scope?.signal].filter((s): s is AbortSignal => s !== undefined)
  const scope = new RunScope(parentSignals.length > 1 ? AbortSignal.any(parentSignals) : parentSignals[0])
  const sessionSignal = scope.signal
  const poolSize = Math.max(1, Math.min(REPO_BASH_POOL_HARD_CEILINGS.poolSize, Math.floor(opts.poolSize ?? 1)))
  const outputBytes = resolveToolResultBytes(opts.toolResultBytes, REPO_BASH_MAX_OUTPUT_BYTES)
  const live = new Set<WorkerSession>(), idle: WorkerSession[] = [], openings = new Set<Promise<WorkerSession>>()
  let waiters: Array<{ resolve: () => void; reject: (err: unknown) => void }> = []
  let closed = false
  let closing: Promise<void> | null = null
  const report = (message: string): void => { try { opts.onError?.(message) } catch { /* diagnostics must never break the tool call */ } }
  const closedError = (): Error => new Error('repo_bash handle is closed')
  const wakeOne = (): void => { waiters.shift()?.resolve() }
  // One close per session, shared by mid-command drops and the scope's LIFO teardown (never throws).
  const sessionCloses = new WeakMap<WorkerSession, Promise<void>>()
  const closeSession = (s: WorkerSession, what: string): Promise<void> => {
    let closing = sessionCloses.get(s)
    if (!closing) {
      closing = Promise.resolve().then(() => s.close()).catch(err => report(`repo_bash ${what} failed: ${errorText(err)}`))
      sessionCloses.set(s, closing)
    }
    return closing
  }

  const openOne = (): Promise<WorkerSession> => {
    // `scope.acquire` closes a session that finishes opening after disposal started, so no worker container leaks.
    const pending: Promise<WorkerSession> = scope.acquire(
      () => opts.backend.openSession(REPO_BASH_ASSIGNMENT_ID, sessionSignal, { reposDir: opts.reposDir, runId: opts.runId }),
      s => closeSession(s, 'session close'),
    )
      .then(opened => {
        openings.delete(pending)
        if (closed) throw closedError()
        live.add(opened)
        wakeOne()
        return opened
      }, (err: unknown) => {
        openings.delete(pending)
        if (live.size === 0 && openings.size === 0) { const failed = waiters; waiters = []; for (const w of failed) w.reject(err) } else wakeOne()
        throw err
      })
    openings.add(pending)
    return pending
  }

  const acquire = async (): Promise<WorkerSession> => {
    for (;;) {
      if (closed) throw closedError()
      const ready = idle.pop()
      if (ready) return ready
      if (live.size + openings.size < poolSize) return openOne()
      await new Promise<void>((resolve, reject) => { waiters.push({ resolve, reject }) })
    }
  }
  const release = (s: WorkerSession): void => { if (live.has(s) && !closed) { idle.push(s); wakeOne() } }
  const drop = async (s: WorkerSession): Promise<void> => {
    if (!live.delete(s)) return
    await closeSession(s, 'session close after failure')
    wakeOne()
  }

  const closedFailure = (): RepoBashResult => (opts.signal?.aborted || opts.scope?.signal.aborted ? failure(130, 'aborted') : failure(1, 'repo_bash_closed'))
  const exec: RepoBashExecutor = async req => {
    if (closed) return closedFailure()
    const command = typeof req?.command === 'string' ? req.command : ''
    if (command.trim().length === 0 || command.length > REPO_BASH_MAX_COMMAND_CHARS) return failure(2, 'invalid_command')
    const readOnly = repoBashReadOnlyViolation(command)
    if (readOnly) return failure(2, readOnly)
    const cwdPath = resolveRepoBashCwd(req.cwd ?? opts.defaultCwd)
    if (cwdPath === null) return failure(2, INVALID_CWD_ERROR)
    if (sessionSignal.aborted) return failure(130, 'aborted')
    const timeoutMs = clampRepoBashTimeoutMs(req.timeoutMs)
    let active: WorkerSession
    try {
      active = await acquire()
    } catch (err) {
      if (closed) return closedFailure()
      const message = `session_open_failed: ${errorText(err)}`
      report(`repo_bash ${message}`)
      return failure(1, message)
    }
    try {
      const res = await active.exec(buildRepoBashScript(cwdPath, command), [], sessionSignal, timeoutMs)
      release(active)
      const timedOut = res.timedOut === true
      const capped = capRepoBashOutput(res.stdout, res.stderr, outputBytes)
      return { ok: res.exitCode === 0 && !timedOut, exitCode: res.exitCode, ...capped, timedOut, ...(timedOut ? { error: `timed_out after ${timeoutMs}ms` } : {}) }
    } catch (err) {
      // The worker session closes itself on host-side timeouts, aborts, and crashes: forget it so the next call reopens.
      await drop(active)
      if (sessionSignal.aborted) return closed ? closedFailure() : failure(130, 'aborted')
      const message = `session_error: ${errorText(err)}`
      report(`repo_bash ${message}`)
      return failure(1, message)
    }
  }

  const close = (): Promise<void> => {
    if (closing) return closing
    closed = true
    closing = (async () => {
      const woken = waiters; waiters = []
      for (const w of woken) w.resolve() // they observe `closed` and return `repo_bash_closed`
      live.clear(); idle.length = 0
      // Aborts the scope signal (live sessions start closing in parallel), then runs the LIFO session closes.
      await scope.dispose().catch(err => report(`repo_bash scope dispose failed: ${errorText(err)}`))
      await Promise.all([...openings].map(p => p.then(() => undefined, () => undefined))) // late sessions close themselves
    })()
    return closing
  }
  // Linked abort (run signal or parent scope) disposes the pool even if the seam owner never reaches `close()`.
  if (sessionSignal.aborted) void close()
  else sessionSignal.addEventListener('abort', () => { if (!closed) void close() }, { once: true })

  const handle: RepoBashHandle = { exec, close, [Symbol.asyncDispose]: close }
  if (opts.scope) {
    try { opts.scope.use(handle) } catch (err) { void close(); throw err }
  }
  return handle
}

/** Resolve the run's white-box repo root: the single mounted repo directly, else the multi-repo `<owner>/<repo>` parent. */
export function resolveV9RepoDir(storage: Store, projectId: string): string | null {
  try {
    const dir = projectReposDir(storage.directory, projectId)
    const mounted = listMountedRepos(dir)
    if (mounted.length === 0) return null
    if (mounted.length === 1) {
      const rel = mounted[0]!.startsWith('/repos/') ? mounted[0]!.slice('/repos/'.length) : mounted[0]!
      return join(dir, rel)
    }
    return dir
  } catch { return null }
}

/**
 * Live seam extra: `repo_bash` (white-box repo + real worker backend only). Browser discovery is Phase-0's ONE
 * `ScopedBrowser` harvester (it feeds `RunGraph.capturedWireVault`); the engine never launches its own Chromium.
 * Building the handle is free: no container starts until the first `repo_bash` call.
 */
export function buildV9LiveRepoBashSeam(input: {
  readonly backend?: WorkerBackend; readonly repoDir: string | null; readonly runId: string; readonly signal?: AbortSignal
  /** Run scope that adopts the `repo_bash` pool for LIFO teardown (in addition to the returned `closeRepoBash`). */
  readonly scope?: RunScope
  readonly onError?: (message: string) => void
  readonly env?: NodeJS.ProcessEnv
  /** C22 `SwarmContextBudget.toolResultBytes`: the `repo_bash` combined output byte budget. */
  readonly toolResultBytes?: number
}): { repoBash?: RepoBashExecutor; closeRepoBash?: () => Promise<void> } {
  if (!input.repoDir || !input.backend || !isRepoBashSupportedBackend(input.backend)) return {}
  const handle = createWorkerRepoBashHandle({
    backend: input.backend, reposDir: input.repoDir, runId: input.runId,
    poolSize: resolveRepoBashPoolSize({ env: input.env ?? runtimeConfigEnv() }), toolResultBytes: input.toolResultBytes,
    ...(input.signal ? { signal: input.signal } : {}), ...(input.scope ? { scope: input.scope } : {}), ...(input.onError ? { onError: input.onError } : {}),
  })
  return { repoBash: handle.exec, closeRepoBash: handle.close }
}
