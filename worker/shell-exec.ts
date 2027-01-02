/**
 * Session `shell_exec`: real `/bin/bash -c <command>` inside the air-gapped worker container.
 *
 * - Own process group (`detached: true`); the whole group is SIGKILLed on bash exit OR timeout, so
 *   backgrounded subshells never outlive the turn.
 * - Sanitized env: only the allowlisted path/locale keys below ever reach the shell (zero host secrets).
 * - Write-time disk spill: once combined stdout+stderr exceeds `maxInlineBytes`, the full raw output streams to
 *   `<scratch>/outputs/turn-<seq>.txt` and the response carries head + tail (cut at line boundaries),
 *   the exact `omitted` byte / line range, `outputPath` and `totalBytes`. A spill file is write-once: a runner over a
 *   scratch dir that already holds spills (a replaced container) numbers past them, never over them.
 *
 * Executables stay on the immutable rootfs (`/usr/local/bin`); `/tmp` is mounted `noexec`.
 * Runtime imports are `node:*` only and protocol imports are type-only (Node type stripping in the image).
 */
import { execFileSync, spawn } from 'node:child_process'
import { closeSync, existsSync, mkdirSync, openSync, statSync, writeSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import type {
  ShellExecRequest,
  ShellExecResult,
  ShellHostWait,
  ShellOmittedRange,
} from './protocol.ts'

export type { ShellExecRequest, ShellExecResult } from './protocol.ts'

/** The only env keys a `shell_exec` child can ever observe. */
export const SHELL_ENV_ALLOWLIST: readonly string[] = Object.freeze([
  'PATH',
  'HOME',
  'TMPDIR',
  'KOVO_REPO',
  'KOVO_SHARED',
  'KOVO_SCRATCH',
  'LANG',
])

const SHELL_BIN = '/bin/bash'
const DEFAULT_PATH =
  '/opt/kovo-venv/bin:/opt/kovo-worker/node_modules/.bin:/usr/local/bin:/usr/bin:/bin'
const DEFAULT_SCRATCH = '/tmp/kovo-scratch'
const DEFAULT_REPO = '/repos'
// kovo-cap: physical:SHELL_EXEC_BUDGETS — byte-identical mirror of the registered host table in
// `src/server/core/budgets/run-safety-budgets-shell.ts` (the image is built from `worker/` alone, so it cannot import
// it); `tests/worker-shell-cli.test.ts` fails on any drift. The host always sends explicit `timeoutMs` /
// `maxInlineBytes`; these defaults/clamps are the worker's own fail-closed bound against a malformed request.
export const SHELL_EXEC_WORKER_LIMITS = Object.freeze({
  defaultInlineBytes: 16_384,
  minInlineBytes: 1_024,
  maxInlineBytes: 32_768,
  maxSpillBytes: 64 * 1024 * 1024,
  defaultTimeoutMs: 60_000,
  minTimeoutMs: 1_000,
  maxTimeoutMs: 120_000,
  maxCommandBytes: 256 * 1024,
  maxEnvValueBytes: 4_096,
} as const)
const LIMITS = SHELL_EXEC_WORKER_LIMITS

function clampInt(value: unknown, fallback: number, min: number, max: number): number {
  const n = typeof value === 'number' && Number.isFinite(value) ? Math.trunc(value) : fallback
  return Math.max(min, Math.min(n, max))
}

/** Allowlisted env for the shell: defaults, then the bridge's own allowlisted env, then validated request overrides. */
export function buildShellEnv(
  scratchDir: string,
  overrides: Record<string, string> | undefined,
  base: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  const env: Record<string, string> = {
    PATH: DEFAULT_PATH,
    HOME: '/tmp',
    TMPDIR: scratchDir,
    KOVO_SCRATCH: scratchDir,
    LANG: 'C.UTF-8',
  }
  for (const key of SHELL_ENV_ALLOWLIST) {
    const value = base[key]
    if (typeof value === 'string' && value && key !== 'KOVO_SCRATCH' && key !== 'TMPDIR')
      env[key] = value
  }
  if (overrides !== undefined) {
    if (!overrides || typeof overrides !== 'object' || Array.isArray(overrides))
      throw new Error('shell_exec env must be an object of strings.')
    for (const [key, value] of Object.entries(overrides)) {
      if (!SHELL_ENV_ALLOWLIST.includes(key))
        throw new Error(`shell_exec env key "${key}" is not in the shell env allowlist.`)
      if (
        typeof value !== 'string' ||
        value.includes('\0') ||
        Buffer.byteLength(value) > LIMITS.maxEnvValueBytes
      ) {
        throw new Error(
          `shell_exec env value for "${key}" must be a string without NUL bytes (<= ${LIMITS.maxEnvValueBytes} bytes).`,
        )
      }
      env[key] = value
    }
  }
  return env
}

/**
 * Whether a member of process group `pgid` still runs on this Mac: `ps` marks a finished one `Z`, one on its way out `E`.
 * Each column has its own `-o`: BSD `ps` takes all that follows a `=` as the column's title.
 */
function macGroupRuns(pgid: number): boolean {
  const rows = execFileSync('ps', ['-ax', '-o', 'pgid=', '-o', 'stat='], { encoding: 'utf8' })
  return rows.split('\n').some(row => {
    const [group, state = ''] = row.trim().split(/\s+/)
    return Number(group) === pgid && !state.startsWith('Z') && !state.includes('E')
  })
}

/**
 * SIGKILL the whole process group; a group already gone is the only tolerated failure. That is ESRCH, and on macOS also
 * EPERM when all members have finished but are not collected yet; a live member that refuses the signal still throws.
 */
function killProcessGroup(pid: number | undefined): void {
  if (!pid) return
  try {
    process.kill(-pid, 'SIGKILL')
  } catch (error) {
    const { code } = error as NodeJS.ErrnoException
    if (code === 'ESRCH') return
    if (code === 'EPERM' && process.platform === 'darwin' && !macGroupRuns(pid)) return
    throw error
  }
}

const NEWLINE = 0x0a

function countNewlines(buf: Buffer): number {
  let n = 0
  for (const byte of buf) if (byte === NEWLINE) n += 1
  return n
}

const isUtf8Continuation = (byte: number | undefined): boolean =>
  byte !== undefined && (byte & 0xc0) === 0x80

/**
 * Move a cut (`buf[at]` = first byte after it) off the inside of a UTF-8 sequence, `step` bytes at a time. A sequence
 * holds at most 3 continuation bytes; a longer run is not UTF-8 text, so the cut stays.
 */
function snapToCodePoint(buf: Buffer, at: number, step: 1 | -1): number {
  for (let moved = 0; moved <= 3; moved += 1) {
    if (!isUtf8Continuation(buf[at + moved * step])) return at + moved * step
  }
  return at
}

interface SpillFile {
  readonly path: string
  readonly fd: number
}

/** Create `path` exclusively (`O_EXCL`, which never follows a symlink either); null when the name is already taken. */
function createSpillFile(path: string): SpillFile | null {
  try {
    return { path, fd: openSync(path, 'wx', 0o600) }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
    return null
  }
}

/** Interleaved stdout+stderr capture that switches to a disk spill once the inline budget is exceeded. */
class OutputCapture {
  readonly chunks: Array<{ stream: 'stdout' | 'stderr'; data: Buffer }> = []
  totalBytes = 0
  private inlineBytes = 0
  private fd: number | null = null
  private spillBytes = 0
  spillTruncated = false
  // Each window keeps one byte past its slice, so a cut can see the byte on its other side.
  private head: Buffer[] = []
  private headBytes = 0
  private tail: Buffer = Buffer.alloc(0)
  private newlines = 0
  private readonly sliceBytes: number
  private readonly maxInlineBytes: number
  private readonly openSpill: () => SpillFile
  outputPath: string | undefined

  constructor(maxInlineBytes: number, openSpill: () => SpillFile) {
    this.maxInlineBytes = maxInlineBytes
    this.sliceBytes = Math.floor(maxInlineBytes / 2)
    this.openSpill = openSpill
  }

  push(stream: 'stdout' | 'stderr', data: Buffer): void {
    this.totalBytes += data.length
    if (this.fd === null) {
      this.chunks.push({ stream, data })
      this.inlineBytes += data.length
      if (this.inlineBytes <= this.maxInlineBytes) return
      const spill = this.openSpill()
      this.outputPath = spill.path
      this.fd = spill.fd
      for (const chunk of this.chunks.splice(0)) this.spill(chunk.data)
      return
    }
    this.spill(data)
  }

  private spill(data: Buffer): void {
    this.newlines += countNewlines(data)
    const window = this.sliceBytes + 1
    if (this.headBytes < window) {
      const part = data.subarray(0, window - this.headBytes)
      this.head.push(part)
      this.headBytes += part.length
    }
    const joined = Buffer.concat([this.tail, data])
    this.tail = joined.length > window ? joined.subarray(joined.length - window) : joined
    const room = LIMITS.maxSpillBytes - this.spillBytes
    if (room <= 0) {
      this.spillTruncated = true
      return
    }
    const slice = data.length > room ? data.subarray(0, room) : data
    if (slice.length < data.length) this.spillTruncated = true
    writeSync(this.fd as number, slice)
    this.spillBytes += slice.length
  }

  close(): void {
    if (this.fd === null) return
    closeSync(this.fd)
    this.fd = null
  }

  streamText(stream: 'stdout' | 'stderr'): string {
    return Buffer.concat(this.chunks.filter(c => c.stream === stream).map(c => c.data)).toString(
      'utf8',
    )
  }

  /**
   * Head + tail of a spilled output and the exact gap between them. Each cut snaps inward to a line boundary when its
   * slice holds one, else to a code point boundary. The output is longer than both slices, so the gap is never empty.
   */
  preview(): { head: string; tail: string; omitted: ShellOmittedRange } {
    const head = Buffer.concat(this.head)
    const headNl = head.lastIndexOf(NEWLINE, this.sliceBytes - 1)
    const headEnd = headNl === -1 ? snapToCodePoint(head, this.sliceBytes, -1) : headNl + 1
    // `tail[0]` is the byte before the tail slice: a newline there means the slice already starts a line.
    const tailNl = this.tail.indexOf(NEWLINE)
    const tailAt =
      tailNl === -1 || tailNl + 1 >= this.tail.length
        ? snapToCodePoint(this.tail, 1, 1)
        : tailNl + 1
    const firstLine = countNewlines(head.subarray(0, headEnd)) + 1
    return {
      head: head.subarray(0, headEnd).toString('utf8'),
      tail: this.tail.subarray(tailAt).toString('utf8'),
      omitted: {
        firstByte: headEnd,
        lastByte: this.totalBytes - this.tail.length + tailAt - 1,
        firstLine,
        // The line holding the last omitted byte (a newline there ends that line).
        lastLine: this.newlines - countNewlines(this.tail.subarray(tailAt - 1)) + 1,
      },
    }
  }
}

/** How often a command with a `hostWait` samples the host's marker. */
const HOST_WAIT_POLL_MS = 100

/**
 * Call `expire` once the command used up `timeoutMs`; returns the cancel. With a `hostWait`, time under the host's
 * marker is not billed, up to `maxMs` in all: the run's own deadline still bounds a wait that never ends.
 */
function armShellDeadline(
  timeoutMs: number,
  hostWait: ShellHostWait | undefined,
  expire: () => void,
): () => void {
  if (hostWait === undefined) {
    const timer = setTimeout(expire, timeoutMs)
    return () => clearTimeout(timer)
  }
  let last = performance.now()
  let billedMs = 0
  let waitedMs = 0
  const timer = setInterval(() => {
    const now = performance.now()
    if (waitedMs < hostWait.maxMs && existsSync(hostWait.markerPath)) waitedMs += now - last
    else billedMs += now - last
    last = now
    if (billedMs < timeoutMs) return
    clearInterval(timer)
    expire()
  }, HOST_WAIT_POLL_MS)
  return () => clearInterval(timer)
}

export interface ShellExecRunnerOptions {
  /** Scratch root (default `$KOVO_SCRATCH` or `/tmp/kovo-scratch`); spills land in `<scratch>/outputs/`. */
  scratchDir?: string
}

/** Session-scoped runner: `seq` numbers commands and their spill files (`turn-<seq>.txt`), skipping taken names. */
export function createShellExecRunner(options: ShellExecRunnerOptions = {}) {
  const scratchDir = options.scratchDir ?? (process.env.KOVO_SCRATCH?.trim() || DEFAULT_SCRATCH)
  let seq = 0

  return function runShellExec(req: ShellExecRequest): Promise<ShellExecResult> {
    if (typeof req.command !== 'string' || !req.command.trim())
      throw new Error('shell_exec requires a non-empty command.')
    if (Buffer.byteLength(req.command) > LIMITS.maxCommandBytes)
      throw new Error('shell_exec command exceeds the worker limit.')
    mkdirSync(join(scratchDir, 'outputs'), { recursive: true, mode: 0o700 })
    const env = buildShellEnv(scratchDir, req.env)
    const cwd = resolveCwd(req.cwd, env, scratchDir)
    if (cwd.kind === 'missing') return Promise.resolve(missingCwdResult(cwd.path))
    const timeoutMs = clampInt(
      req.timeoutMs,
      LIMITS.defaultTimeoutMs,
      LIMITS.minTimeoutMs,
      LIMITS.maxTimeoutMs,
    )
    const maxInlineBytes = clampInt(
      req.maxInlineBytes,
      LIMITS.defaultInlineBytes,
      LIMITS.minInlineBytes,
      LIMITS.maxInlineBytes,
    )
    seq += 1
    let turn = seq
    const capture = new OutputCapture(maxInlineBytes, () => {
      for (;;) {
        const spill = createSpillFile(join(scratchDir, 'outputs', `turn-${turn}.txt`))
        if (spill !== null) return spill
        seq += 1
        turn = seq
      }
    })
    const startedAt = Date.now()

    return new Promise((resolve, reject) => {
      let timedOut = false
      let settled = false
      const child = spawn(SHELL_BIN, ['-c', req.command], {
        cwd: cwd.path,
        env,
        detached: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      const disarm = armShellDeadline(timeoutMs, req.hostWait, () => {
        timedOut = true
        killProcessGroup(child.pid)
        // A setsid()/daemonized descendant escapes the group yet still holds stdout/stderr, so 'close' would
        // never fire: release our pipe ends so the deadline always settles the turn.
        child.stdout.destroy()
        child.stderr.destroy()
      })
      const fail = (error: unknown) => {
        if (settled) return
        settled = true
        disarm()
        capture.close()
        reject(error instanceof Error ? error : new Error('shell_exec failed.'))
      }
      const onData = (stream: 'stdout' | 'stderr') => (chunk: Buffer) => {
        if (settled) return
        try {
          capture.push(stream, chunk)
        } catch (error) {
          killProcessGroup(child.pid)
          fail(error)
        }
      }
      child.stdout.on('data', onData('stdout'))
      child.stderr.on('data', onData('stderr'))
      // bash exiting does not close the pipes while a backgrounded descendant holds them: reap the group first.
      child.once('exit', () => killProcessGroup(child.pid))
      child.once('error', error => {
        // The cwd vanished between the check and the spawn: the same non-fatal tool error, never a dead session.
        if (settled || (error as NodeJS.ErrnoException).code !== 'ENOENT' || isDirectory(cwd.path))
          return fail(error)
        settled = true
        disarm()
        capture.close()
        resolve(missingCwdResult(cwd.path))
      })
      child.once('close', (code, signal) => {
        if (settled) return
        settled = true
        disarm()
        capture.close()
        const base = {
          exitCode: timedOut ? 124 : (code ?? 1),
          signal: signal ?? null,
          timedOut,
          durationMs: Date.now() - startedAt,
          totalBytes: capture.totalBytes,
        }
        const outputPath = capture.outputPath
        if (outputPath === undefined) {
          resolve({
            ...base,
            truncated: false,
            stdout: capture.streamText('stdout'),
            stderr: capture.streamText('stderr'),
          })
          return
        }
        resolve({
          ...base,
          truncated: true,
          stdout: '',
          stderr: '',
          ...capture.preview(),
          outputPath,
          spillTruncated: capture.spillTruncated,
        })
      })
    })
  }
}

type ResolvedCwd =
  | { readonly kind: 'dir'; readonly path: string }
  | { readonly kind: 'missing'; readonly path: string }

function isDirectory(path: string): boolean {
  return existsSync(path) && statSync(path).isDirectory()
}

/** A requested cwd that is not a directory is a model-level mistake: exit 1 + stderr, like `cd`, never an RPC fault. */
function missingCwdResult(path: string): ShellExecResult {
  const stderr = `shell_exec: cwd ${path}: No such directory\n`
  return {
    exitCode: 1,
    signal: null,
    timedOut: false,
    durationMs: 0,
    totalBytes: Buffer.byteLength(stderr),
    truncated: false,
    stdout: '',
    stderr,
  }
}

function resolveCwd(
  requested: string | undefined,
  env: Record<string, string>,
  scratchDir: string,
): ResolvedCwd {
  if (requested !== undefined) {
    if (typeof requested !== 'string' || !isAbsolute(requested) || requested.includes('\0'))
      throw new Error('shell_exec cwd must be an absolute path.')
    return { kind: isDirectory(requested) ? 'dir' : 'missing', path: requested }
  }
  const repo = env.KOVO_REPO || DEFAULT_REPO
  return { kind: 'dir', path: isDirectory(repo) ? repo : scratchDir }
}
