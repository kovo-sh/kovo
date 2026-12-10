import { spawn } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { mkdir, mkdtemp, readdir, readFile, rm, stat, unlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, extname, join, posix as posixPath } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'
import { Bash, defineCommand, InMemoryFs, MountableFs, OverlayFs, type Command } from 'just-bash'
import { createShellExecRunner } from './shell-exec.ts'
import type {
  AstVerifyRequest,
  AstVerifyResult,
  OfflineScriptRequest,
  OfflineScriptResult,
  OneShotInput,
  PtcExecRequest,
  PtcExecResult,
  SessionMessage,
  VerifyScriptRequest,
  VerifyScriptResult,
} from './protocol.ts'

// Worker <-> host wire types live in `./protocol.ts` (type-only import: the worker image copies
// `bridge.ts` + `shell-exec.ts` only, and type imports are erased under Node type stripping).
export type {
  AstVerifyRequest,
  AstVerifyResult,
  OfflineScriptRequest,
  OfflineScriptResult,
  PtcExecRequest,
  PtcExecResult,
  ShellExecRequest,
  ShellExecResult,
  VerifyScriptRequest,
  VerifyScriptResult,
} from './protocol.ts'

const maxInputBytes = 16 * 1024 * 1024
const maxOutputBytes = 256 * 1024
const maxFileBytes = 2 * 1024 * 1024
const maxScratchBytes = 16 * 1024 * 1024
const maxScriptCodeBytes = 256 * 1024
const maxToolCaptureBytes = 8 * 1024 * 1024
// Chunked IPC: an NDJSON response above this size is written to the container tmpfs and the
// host receives a file pointer instead. The host's BoundedLineDecoder kills sessions at 64 KiB,
// so the spill threshold must stay meaningfully below that.
const IPC_SPILL_THRESHOLD = 48 * 1024
const IPC_SPILL_DIR = process.env.KOVO_IPC_DIR || '/tmp/kovo-ipc'
const cleanSdkName = /^kovo_verify\.ts$/
const cleanPath = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}(?:\/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}){0,3}$/
const cleanOutputName = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/
const cleanRepoName = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}(?:\/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}){0,3}$/
const REPOS_ROOT = '/repos'
const VENV_BIN = '/opt/kovo-venv/bin'
const EVIDENCE_SYMLINK_TARGET = '/tmp/kovo-evidence'

// ============================================================================
// Secret Masking (Non-Negotiable: NEVER leak raw secrets in NDJSON or evidence)
// ============================================================================

export function maskSecretValue(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return '[masked]'
  if (trimmed.length <= 10) return `[masked:${trimmed.length}]`
  return `${trimmed.slice(0, 4)}…[masked:${trimmed.length}]…${trimmed.slice(-4)}`
}

const SECRET_TOKEN_PATTERNS: RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\n]*/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\b(?:sk|rk|pk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/g,
  /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b/g,
  /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+/g,
]

/**
 * Custody secret values registered for one runner invocation (the per-attempt RPC / PTC bearer tokens the worker holds).
 * Masking is value-based: every literal occurrence is redacted whatever key, header, or log line carries it, and benign
 * fields are never redacted by their name.
 */
export type CustodySecretNeedles = readonly string[]

/** A custody value shorter than this is not a credential (and would false-redact ordinary text), so it is not a needle. */
const MIN_CUSTODY_NEEDLE_CHARS = 8

function maskCustodyNeedles(input: string, needles: CustodySecretNeedles): string {
  let out = input
  for (const raw of needles) {
    const needle = raw.trim()
    if (needle.length < MIN_CUSTODY_NEEDLE_CHARS) continue
    for (const form of new Set([needle, encodeURIComponent(needle), Buffer.from(needle).toString('base64')])) {
      if (out.includes(form)) out = out.split(form).join(`[masked:custody:${needle.length}]`)
    }
  }
  return out
}

/** Reads the custody bearer token files a runner hands its child; an absent/unreadable file contributes no needle. */
async function readCustodyNeedles(tokenFiles: readonly string[]): Promise<CustodySecretNeedles> {
  const needles: string[] = []
  for (const file of tokenFiles) {
    try {
      needles.push((await readFile(file, 'utf8')).trim())
    } catch (error) {
      if (!['ENOENT', 'EACCES', 'ENOTDIR'].includes((error as NodeJS.ErrnoException).code ?? '')) throw error
    }
  }
  return needles.filter(Boolean)
}

/**
 * Secret-masks runner output: registered custody values first (value-based), then well-known credential value shapes
 * (provider token prefixes, PEM blocks, JWTs) and the credential slots of fixed wire grammars (URL userinfo password,
 * HTTP `Authorization` scheme token). No key/variable-name wordlist decides what is a secret.
 */
export function secretMask(input: string, needles: CustodySecretNeedles): string {
  if (!input) return input
  let out = maskCustodyNeedles(input, needles)
  for (const re of SECRET_TOKEN_PATTERNS) {
    out = out.replace(re, match => {
      if (match.startsWith('-----BEGIN')) return '[masked:private-key]'
      return maskSecretValue(match)
    })
  }
  out = out.replace(
    /((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi,
    (_m, pre: string, pw: string, at: string) => `${pre}${maskSecretValue(pw)}${at}`,
  )
  out = out.replace(
    /(\b(?:Authorization|Proxy-Authorization)\s*[:=]\s*(?:Bearer|Basic|Token)\s+)([A-Za-z0-9._~+/=-]{8,})/gi,
    (_m, pre: string, tok: string) => `${pre}${maskSecretValue(tok)}`,
  )
  return out
}

// ============================================================================
// Path Validation against /repos (blocks traversal and out-of-tree symlinks)
// ============================================================================

function resolveRepoRoot(repo: string): string {
  if (typeof repo !== 'string' || !repo.trim()) throw new Error('Invalid repo name.')
  if (repo.includes('\0') || repo.includes('\r') || repo.includes('\n')) {
    throw new Error('Invalid characters in repo name.')
  }
  if (!existsSync(REPOS_ROOT)) throw new Error('No repositories are mounted at /repos.')
  const reposReal = realpathSync(REPOS_ROOT)
  if (repo === '.') return reposReal
  if (repo.startsWith('/') || repo.split('/').includes('..') || !cleanRepoName.test(repo)) {
    throw new Error(`Invalid repo identifier: ${repo}`)
  }
  const candidate = join(reposReal, repo)
  if (!existsSync(candidate)) throw new Error(`Repository not found at /repos/${repo}`)
  const resolved = realpathSync(candidate)
  if (resolved !== reposReal && !resolved.startsWith(reposReal + '/')) {
    throw new Error('Repository path escapes /repos boundary.')
  }
  return resolved
}

function validateRelativeSubpath(rel: string): string {
  if (typeof rel !== 'string' || !rel.trim()) throw new Error('Empty path in request.')
  if (rel.includes('\0') || rel.includes('\r') || rel.includes('\n')) {
    throw new Error('Invalid characters in path.')
  }
  if (rel.startsWith('/') || rel.startsWith('\\')) {
    throw new Error(`Absolute paths are not allowed: ${rel}`)
  }
  const segments = rel.split(/[\\/]+/).filter(Boolean)
  if (!segments.length || segments.some(s => s === '..')) {
    throw new Error(`Path traversal rejected: ${rel}`)
  }
  return segments.join('/')
}

function resolveRepoFile(repoRoot: string, relFile: string): string {
  const clean = validateRelativeSubpath(relFile)
  const full = join(repoRoot, clean)
  if (!existsSync(full)) throw new Error(`File not found in repository: ${clean}`)
  const lst = lstatSync(full)
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`Target is not a regular file: ${clean}`)
  }
  const real = realpathSync(full)
  if (!real.startsWith(repoRoot + '/')) {
    throw new Error(`File escapes repository boundary: ${clean}`)
  }
  return real
}

// ============================================================================
// Safe Subprocess Runner (no shell, hard timeout, bounded capture)
// ============================================================================

/** Per-stream capture accounting: a stream beyond its inline budget is never silently cut. */
export interface ToolStreamCapture {
  /** `true` when the stream produced more than the inline budget (`stdout`/`stderr` then hold only the head). */
  truncated: boolean
  /** Bytes the child wrote to the stream, including bytes beyond every in-memory/spill ceiling. */
  totalBytes: number
  /** Secret-masked full capture (up to `maxToolCaptureBytes`) when truncated and the caller supplied a `spill`. */
  outputPath?: string
}

export interface ToolExecResult {
  exitCode: number
  stdout: string
  stderr: string
  stdoutCapture: ToolStreamCapture
  stderrCapture: ToolStreamCapture
  durationMs: number
  timedOut: boolean
}

/** Default spill dir for oversized runner output (session scratch, readable later via `shell_exec`). */
function runnerSpillDir(): string {
  return join(process.env.KOVO_SCRATCH?.trim() || '/tmp/kovo-scratch', 'outputs')
}

/** Where an over-budget stream's full capture is spilled, masked against the invocation's custody needles. */
export interface ToolSpill {
  dir: string
  secretNeedles: CustodySecretNeedles
}

/** Bounded in-memory capture of one stream (hard ceiling `maxToolCaptureBytes`) that still counts every byte. */
class ToolStream {
  private readonly chunks: Buffer[] = []
  private keptBytes = 0
  totalBytes = 0

  push(chunk: Buffer): void {
    this.totalBytes += chunk.length
    const room = maxToolCaptureBytes - this.keptBytes
    if (room <= 0) return
    const slice = chunk.length > room ? chunk.subarray(0, room) : chunk
    this.chunks.push(slice)
    this.keptBytes += slice.length
  }

  /** Inline head + capture accounting; the masked full capture is spilled to `spill.dir` when over budget. */
  settle(label: string, maxBytes: number, spill: ToolSpill | undefined): { text: string; capture: ToolStreamCapture } {
    const all = Buffer.concat(this.chunks)
    if (this.totalBytes <= maxBytes) return { text: all.toString('utf8'), capture: { truncated: false, totalBytes: this.totalBytes } }
    const text = all.subarray(0, maxBytes).toString('utf8')
    if (spill === undefined) return { text, capture: { truncated: true, totalBytes: this.totalBytes } }
    mkdirSync(spill.dir, { recursive: true, mode: 0o700 })
    const outputPath = join(spill.dir, `tool-${randomUUID()}-${label}.txt`)
    writeFileSync(outputPath, secretMask(all.toString('utf8'), spill.secretNeedles), { mode: 0o600 })
    return { text, capture: { truncated: true, totalBytes: this.totalBytes, outputPath } }
  }
}

/**
 * Inline-bounded, secret-masked stream text for a runner result. Truncation is never silent: the kept head is followed by
 * a `[kovo: ... truncated ...]` notice (shown/total bytes + spill path) and the whole string stays within `cap` chars.
 */
export function boundedStreamText(
  label: 'stdout' | 'stderr',
  text: string,
  capture: ToolStreamCapture,
  cap: number,
  needles: CustodySecretNeedles,
): string {
  const masked = secretMask(text, needles)
  if (!capture.truncated && masked.length <= cap) return masked
  const where = capture.outputPath ? `; full masked output: ${capture.outputPath}` : '; no spill file'
  const notice = (shown: number) =>
    `\n[kovo: ${label} truncated — showing ${shown} of ${capture.totalBytes} bytes${where}]\n`
  const head = masked.slice(0, Math.max(0, cap - notice(capture.totalBytes).length))
  return `${head}${notice(Buffer.byteLength(head))}`
}

function toolEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH || `${VENV_BIN}:/opt/kovo-worker/node_modules/.bin:/usr/local/bin:/usr/bin:/bin`,
    HOME: '/tmp',
    XDG_CACHE_HOME: '/tmp/.cache',
    XDG_CONFIG_HOME: '/tmp/.config',
    TRIVY_CACHE_DIR: process.env.TRIVY_CACHE_DIR || '/opt/trivy-cache',
    TRIVY_DISABLE_TELEMETRY: 'true',
    SEMGREP_SEND_METRICS: 'off',
    OPENGREP_SEND_METRICS: 'off',
    PYTHONDONTWRITEBYTECODE: '1',
    LANG: 'C.UTF-8',
    ...extra,
  }
}

function ensureRuntimeDirs() {
  for (const dir of ['/tmp/.config', '/tmp/.cache', '/tmp/.trivy-cache']) {
    try {
      mkdirSync(dir, { recursive: true, mode: 0o700 })
    } catch { /* ignore */ }
  }
}

/** Signals the whole process group led by a detached tool child; ESRCH means it is already gone. */
function killToolProcessGroup(pid: number | undefined, signal: NodeJS.Signals): void {
  if (!pid) return
  try {
    process.kill(-pid, signal)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ESRCH') throw error
  }
}

export function execTool(
  cmd: string,
  args: string[],
  opts: {
    cwd?: string; timeoutMs: number; maxBytes?: number; env?: Record<string, string>; signal?: AbortSignal
    /** Masked full capture of an over-budget stream (omit: truncation is still flagged, nothing is written). */
    spill?: ToolSpill
  },
): Promise<ToolExecResult> {
  ensureRuntimeDirs()
  const startedAt = Date.now()
  const maxBytes = Math.min(opts.maxBytes ?? maxToolCaptureBytes, maxToolCaptureBytes)
  return new Promise(resolve => {
    const out = new ToolStream()
    const err = new ToolStream()
    let timedOut = false
    let settled = false

    // detached: the tool leads its own process group so timeout/abort/exit can reap every descendant.
    const child = spawn(cmd, args, {
      cwd: opts.cwd ?? '/tmp',
      env: toolEnv(opts.env),
      detached: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    })

    const onAbort = () => killToolProcessGroup(child.pid, 'SIGKILL')
    const finish = (exitCode: number) => {
      if (settled) return
      settled = true
      opts.signal?.removeEventListener('abort', onAbort)
      clearTimeout(timer)
      if (killTimer) clearTimeout(killTimer)
      const o = out.settle('stdout', maxBytes, opts.spill)
      const e = err.settle('stderr', maxBytes, opts.spill)
      resolve({
        exitCode,
        stdout: o.text,
        stderr: e.text,
        stdoutCapture: o.capture,
        stderrCapture: e.capture,
        durationMs: Date.now() - startedAt,
        timedOut,
      })
    }

    let killTimer: NodeJS.Timeout | undefined
    const timer = setTimeout(() => {
      timedOut = true
      killToolProcessGroup(child.pid, 'SIGTERM')
      killTimer = setTimeout(() => killToolProcessGroup(child.pid, 'SIGKILL'), 1500)
      killTimer.unref()
    }, opts.timeoutMs)
    timer.unref()
    if (opts.signal?.aborted) onAbort()
    else opts.signal?.addEventListener('abort', onAbort, { once: true })

    child.stdout.on('data', (chunk: Buffer) => out.push(chunk))
    child.stderr.on('data', (chunk: Buffer) => err.push(chunk))
    child.once('error', error => {
      err.push(Buffer.from(error.message))
      finish(127)
    })
    // A backgrounded descendant inheriting stdio keeps the pipes (and 'close') open after the tool exits: reap the group.
    child.once('exit', () => killToolProcessGroup(child.pid, 'SIGKILL'))
    child.once('close', code => {
      finish(timedOut ? 124 : (code ?? 1))
    })
  })
}

// ============================================================================
// repo_bash structural search: read-only `ast-grep` / `sg` inside the just-bash sandbox
// ============================================================================

/** Names registered as just-bash commands; mirrors the host `REPO_BASH_READONLY_COMMANDS` ast-grep entries. */
export const WORKER_AST_GREP_COMMANDS: readonly string[] = Object.freeze(['ast-grep', 'sg'])
/** Rewrite / interactive flags refused defense-in-depth (the `/repos` overlay and container rootfs are read-only anyway). */
const AST_GREP_WRITE_FLAGS: ReadonlySet<string> = new Set(['-U', '--update-all', '-i', '--interactive', '-r', '--rewrite', '--fix'])
/** Subcommands that write files, start servers, or run rule tests; only `run` (default) / `scan` / help are useful here. */
const AST_GREP_DENIED_SUBCOMMANDS: ReadonlySet<string> = new Set(['new', 'lsp', 'test', 'completions'])
/** Flags whose next argument is a value (not a search path). Unknown flags fall through and any trailing path is confined. */
const AST_GREP_VALUE_FLAGS: ReadonlySet<string> = new Set([
  '-p', '--pattern', '-l', '--lang', '--selector', '--strictness', '--globs', '-j', '--threads', '--color', '-A', '--after',
  '-B', '--before', '-C', '--context', '--no-ignore', '--heading', '--inline-rules', '--filter', '--format', '--report-style',
  '--max-results',
])
/** Flags whose value is a file read by ast-grep; the value must stay inside `/repos` like any search path. */
const AST_GREP_PATH_VALUE_FLAGS: ReadonlySet<string> = new Set(['-c', '--config', '--rule'])
const AST_GREP_SHORT_VALUE_CHARS = new Set(['p', 'l', 'j', 'A', 'B', 'C', 'c'])
const AST_GREP_MAX_TIMEOUT_MS = 60_000

/**
 * Validate an `ast-grep` / `sg` argv for read-only structural search: refuses rewrite / interactive flags (including
 * clustered short flags), file-writing / server subcommands, and any search path or rule/config file outside `/repos`.
 * Returns the error message, or `undefined` when the invocation is read-only and confined. `cwd` is the virtual cwd.
 */
export function astGrepInvocationViolation(name: string, args: readonly string[], cwd: string): string | undefined {
  const confined = (raw: string): boolean => {
    const abs = posixPath.normalize(posixPath.isAbsolute(raw) ? raw : posixPath.join(cwd, raw))
    return abs === REPOS_ROOT || abs.startsWith(`${REPOS_ROOT}/`)
  }
  if (!confined(cwd)) return `${name}: structural search runs only inside ${REPOS_ROOT} (cd ${REPOS_ROOT}/<repo> first)`
  let positionalOnly = false
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!
    if (!positionalOnly && arg === '--') { positionalOnly = true; continue }
    if (!positionalOnly && arg.startsWith('--')) {
      const eq = arg.indexOf('=')
      const flag = eq >= 0 ? arg.slice(0, eq) : arg
      if (AST_GREP_WRITE_FLAGS.has(flag)) return `readonly_violation: ${name} ${flag} rewrites source; use ${name} run --pattern / scan --json for read-only matches`
      if (AST_GREP_PATH_VALUE_FLAGS.has(flag)) {
        const value = eq >= 0 ? arg.slice(eq + 1) : args[++i]
        if (value === undefined || !confined(value)) return `${name}: ${flag} must name a file inside ${REPOS_ROOT}`
      } else if (eq < 0 && AST_GREP_VALUE_FLAGS.has(flag)) i += 1
      continue
    }
    if (!positionalOnly && arg.startsWith('-') && arg.length > 1) {
      if (AST_GREP_WRITE_FLAGS.has(arg)) return `readonly_violation: ${name} ${arg} rewrites source; use ${name} run --pattern / scan --json for read-only matches`
      const head = arg[1]!
      if (AST_GREP_SHORT_VALUE_CHARS.has(head)) {
        const value = arg.length > 2 ? arg.slice(2) : args[++i]
        if (head === 'c' && (value === undefined || !confined(value))) return `${name}: -c must name a file inside ${REPOS_ROOT}`
        continue
      }
      // Clustered boolean short flags (`-Ui`): refuse when any member is a rewrite / interactive flag.
      for (const ch of arg.slice(1)) {
        if (AST_GREP_WRITE_FLAGS.has(`-${ch}`)) return `readonly_violation: ${name} -${ch} rewrites source; use ${name} run --pattern / scan --json for read-only matches`
      }
      continue
    }
    if (i === 0 && AST_GREP_DENIED_SUBCOMMANDS.has(arg)) return `${name}: subcommand '${arg}' is not available in read-only repo_bash (use run / scan)`
    if (i === 0 && (arg === 'run' || arg === 'scan' || arg === 'help')) continue
    if (!confined(arg)) return `${name}: search path '${arg.slice(0, 120)}' is outside ${REPOS_ROOT}`
  }
  return undefined
}

export interface AstGrepCommandOptions {
  /** Real directory backing the virtual `/repos` mount (the container's read-only `/repos` by default). */
  readonly reposRoot?: string
  /** Process runner seam (tests); defaults to spawning the worker image's `/usr/local/bin/<name>`. */
  readonly run?: (name: string, args: string[], opts: { cwd: string; timeoutMs: number; signal?: AbortSignal }) => Promise<ToolExecResult>
}

/**
 * just-bash commands for read-only structural search: `ast-grep` / `sg` spawn the real binary (no network: the container
 * runs `--network none --read-only`) with the virtual `/repos/...` cwd mapped onto the read-only repos mount. Arguments are
 * validated by {@link astGrepInvocationViolation} first; exit codes (1 = no match) pass through unchanged.
 */
export function createAstGrepCommands(options: AstGrepCommandOptions = {}): Command[] {
  const reposRoot = options.reposRoot ?? REPOS_ROOT
  const run = options.run ?? ((name, args, opts) => execTool(name, args, opts))
  return WORKER_AST_GREP_COMMANDS.map(name => defineCommand(name, async (args, ctx) => {
    const violation = astGrepInvocationViolation(name, args, ctx.cwd)
    if (violation) return { stdout: '', stderr: `${violation}\n`, exitCode: 2 }
    const rel = posixPath.relative(REPOS_ROOT, posixPath.normalize(ctx.cwd))
    const timeoutMs = Math.max(1_000, Math.min(AST_GREP_MAX_TIMEOUT_MS, ctx.limits?.maxExecutionTimeMs ?? AST_GREP_MAX_TIMEOUT_MS))
    const res = await run(name, [...args], { cwd: rel ? join(reposRoot, rel) : reposRoot, timeoutMs, ...(ctx.signal ? { signal: ctx.signal } : {}) })
    const cut = res.stdoutCapture.truncated
      ? `${name}: stdout truncated at ${Buffer.byteLength(res.stdout)} of ${res.stdoutCapture.totalBytes} bytes\n` : ''
    const stderr = `${res.stderr}${cut}${res.timedOut ? `${name}: timed out after ${timeoutMs}ms\n` : ''}`
    return { stdout: res.stdout, stderr, exitCode: res.exitCode }
  }))
}

// ============================================================================
// Offline Script Runner (op: 'script' — keeps /tmp noexec!)
// ============================================================================

async function runOfflineScript(req: OfflineScriptRequest, inputDirectory: string): Promise<OfflineScriptResult> {
  if (req.runtime !== 'python' && req.runtime !== 'node') {
    throw new Error(`Unsupported offline script runtime: ${String(req.runtime)}`)
  }
  if (typeof req.code !== 'string' || !req.code.trim()) {
    throw new Error('Offline script code must be non-empty.')
  }
  if (Buffer.byteLength(req.code) > maxScriptCodeBytes) {
    throw new Error('Offline script code exceeds 256 KiB limit.')
  }
  const timeoutMs = Math.max(1_000, Math.min(req.timeoutMs ?? 30_000, 60_000))
  const ext = req.runtime === 'python' ? '.py' : '.mjs'
  const scriptPath = join(tmpdir(), `kovo-script-${randomUUID()}${ext}`)
  await writeFile(scriptPath, req.code, { mode: 0o600 })
  try {
    const cmd = req.runtime === 'python'
      ? (existsSync(join(VENV_BIN, 'python3')) ? join(VENV_BIN, 'python3') : 'python3')
      : process.execPath
    const args = req.runtime === 'python'
      ? ['-s', scriptPath]
      : ['--max-old-space-size=256', scriptPath]
    const res = await execTool(cmd, args, {
      cwd: existsSync(REPOS_ROOT) ? REPOS_ROOT : tmpdir(),
      timeoutMs,
      maxBytes: maxOutputBytes,
      // The offline child holds no custody token, so there is no needle to register.
      spill: { dir: runnerSpillDir(), secretNeedles: [] },
      env: {
        KOVO_REPOS: REPOS_ROOT,
        KOVO_EVIDENCE: inputDirectory,
      },
    })
    return {
      runtime: req.runtime,
      exitCode: res.exitCode,
      stdout: boundedStreamText('stdout', res.stdout, res.stdoutCapture, maxOutputBytes, []),
      stderr: boundedStreamText('stderr', res.stderr, res.stderrCapture, maxOutputBytes, []),
      durationMs: res.durationMs,
      timedOut: res.timedOut,
    }
  } finally {
    await unlink(scriptPath).catch(() => undefined)
  }
}

// ============================================================================
// Layer-3 kovo_verify script runner (3-hook SDK, transcript-backed claims)
// ============================================================================

function resolveVerifyRpcPath(override: string | undefined, envVal: string | undefined, fallback: string): string {
  if (override === undefined) return envVal ?? fallback
  if (
    typeof override !== 'string'
    || !override.startsWith('/')
    || /[\0\r\n]/.test(override)
    || override.split(/[\\/]+/).includes('..')
  ) {
    throw new Error('Invalid verification RPC path.')
  }
  return override
}

const maxProofResultBytes = 1024 * 1024

/**
 * The script's proof document. A missing file stays `null` (the script never returned); an oversized, unreadable, or
 * non-JSON file becomes a typed code-shaped rejection (`rejectedBy`) so the host never misblames it as `claims`.
 */
async function readProofResultFile(path: string): Promise<unknown> {
  const reject = (code: 'proof_result_oversized' | 'proof_result_unreadable' | 'proof_result_unparseable', why: string) =>
    ({ error: `${code}: ${why}`, rejectedBy: code, evidence: { missingEvidence: ['parseable_proof_result'] } })
  let raw: string
  try {
    // Size is checked before the read so an oversized file is never buffered into worker memory.
    const { size } = await stat(path)
    if (size > maxProofResultBytes) {
      return reject('proof_result_oversized', `proof result is ${size} bytes (limit ${maxProofResultBytes}).`)
    }
    raw = await readFile(path, 'utf8')
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    return code === 'ENOENT' ? null : reject('proof_result_unreadable', `proof result file read failed (${code ?? 'unknown'}).`)
  }
  try {
    return JSON.parse(raw)
  } catch {
    return reject('proof_result_unparseable', `proof result (${Buffer.byteLength(raw)} bytes) is not valid JSON.`)
  }
}

export async function runVerifyScript(req: VerifyScriptRequest): Promise<VerifyScriptResult> {
  if (req.runtime !== 'ts') {
    throw new Error(`Unsupported verification runtime: ${String(req.runtime)}. kovo_verify supports TypeScript only (runtime='ts').`)
  }
  if (typeof req.code !== 'string' || !req.code.trim()) throw new Error('Verification script code must be non-empty.')
  if (Buffer.byteLength(req.code) > maxScriptCodeBytes) throw new Error('Verification script exceeds 256 KiB limit.')
  if (typeof req.nonce !== 'string' || !/^[a-f0-9]{16,128}$/i.test(req.nonce)) throw new Error('Verification nonce is invalid.')
  const timeoutMs = Math.max(1_000, Math.min(req.timeoutMs ?? 90_000, 120_000))
  const rpcSocket = resolveVerifyRpcPath(req.rpcSocket, process.env.KOVO_RPC_SOCKET, '/kovo-rpc/verify.sock')
  const rpcTokenFile = resolveVerifyRpcPath(req.rpcTokenFile, process.env.KOVO_RPC_TOKEN_FILE, '/kovo-rpc/token')
  const rpcContextFile = resolveVerifyRpcPath(req.rpcContextFile, process.env.KOVO_RPC_CONTEXT_FILE, '/kovo-rpc/context.json')
  const dir = await mkdtemp(join(tmpdir(), `kovo-attempt-${req.nonce.slice(0, 16)}-`))
  const attemptTmp = join(dir, 'tmp')
  const resultPath = join(dir, 'result.json')
  const scriptPath = join(dir, 'candidate.ts')
  try {
    await mkdir(attemptTmp, { recursive: true, mode: 0o700 })
    await writeFile(scriptPath, req.code, { mode: 0o600 })
    let sdkBytes = 0
    for (const file of req.sdkFiles ?? []) {
      if (!cleanSdkName.test(file.name)) throw new Error('Invalid verification SDK file name.')
      if (typeof file.content !== 'string') throw new Error('Verification SDK file content must be a string.')
      sdkBytes += Buffer.byteLength(file.content)
      if (sdkBytes > 512 * 1024) throw new Error('Verification SDK files exceed the size limit.')
      await writeFile(join(dir, file.name), file.content, { mode: 0o600 })
    }
    const secretNeedles = await readCustodyNeedles([rpcTokenFile])
    const res = await execTool(process.execPath, ['--max-old-space-size=256', scriptPath], {
      cwd: dir,
      timeoutMs,
      maxBytes: maxOutputBytes,
      spill: { dir: runnerSpillDir(), secretNeedles },
      env: {
        TMPDIR: attemptTmp,
        HOME: attemptTmp,
        KOVO_RPC_SOCKET: rpcSocket,
        KOVO_RPC_TOKEN_FILE: rpcTokenFile,
        KOVO_RPC_CONTEXT_FILE: rpcContextFile,
        KOVO_VERIFY_NONCE: req.nonce,
        KOVO_PROOF_RESULT_FILE: resultPath,
      },
    })
    return {
      runtime: 'ts',
      exitCode: res.exitCode,
      result: await readProofResultFile(resultPath),
      stdout: boundedStreamText('stdout', res.stdout, res.stdoutCapture, maxOutputBytes, secretNeedles),
      stderr: boundedStreamText('stderr', res.stderr, res.stderrCapture, maxOutputBytes, secretNeedles),
      durationMs: res.durationMs,
      timedOut: res.timedOut,
    }
  } finally {
    await rm(dir, { recursive: true, force: true }).catch(() => undefined)
  }
}

// ============================================================================
// Programmatic Tool Calling (PTC) runner (op: 'ptc', /kovo-ptc Unix socket)
// ============================================================================

const maxPtcResultBytes = 32 * 1024

export async function runPtcScript(
  req: PtcExecRequest,
  inputDirectory: string,
  envOverrides?: Record<string, string>,
): Promise<PtcExecResult> {
  if (typeof req.code !== 'string' || !req.code.trim()) throw new Error('PTC code must be non-empty.')
  if (Buffer.byteLength(req.code) > maxScriptCodeBytes) throw new Error('PTC code exceeds 256 KiB limit.')
  if (typeof req.clientCode !== 'string' || !req.clientCode.trim()) throw new Error('PTC client SDK code must be non-empty.')
  if (Buffer.byteLength(req.clientCode) > maxScriptCodeBytes) throw new Error('PTC client SDK exceeds 256 KiB limit.')
  const timeoutMs = Math.max(1_000, Math.min(req.timeoutMs ?? 60_000, 120_000))
  const outCap = Math.max(1_024, Math.min(req.maxOutputBytes ?? maxOutputBytes, maxOutputBytes))
  const dir = await mkdtemp(join(tmpdir(), 'kovo-ptc-'))
  const clientPath = join(dir, 'ptc_client.ts')
  const entryPath = join(dir, 'entry.ts')
  const resultPath = join(dir, 'result.json')
  try {
    await writeFile(clientPath, req.clientCode, { mode: 0o600 })
    const entrySource = [
      "import { writeFileSync } from 'node:fs'",
      "import { createKovoClient } from './ptc_client.ts'",
      'async function __ptcMain(kovo: ReturnType<typeof createKovoClient>) {',
      req.code,
      '}',
      'const __kovo = createKovoClient()',
      'const __ret = await __ptcMain(__kovo)',
      'const __outFile = process.env.KOVO_PTC_RESULT_FILE',
      'if (__outFile) writeFileSync(__outFile, JSON.stringify(__ret ?? null), { mode: 0o600 })',
      '',
    ].join('\n')
    await writeFile(entryPath, entrySource, { mode: 0o600 })
    const ptcTokenFile = envOverrides?.KOVO_PTC_TOKEN_FILE ?? process.env.KOVO_PTC_TOKEN_FILE ?? '/kovo-ptc/token'
    const secretNeedles = await readCustodyNeedles([ptcTokenFile])
    const res = await execTool(process.execPath, ['--max-old-space-size=256', entryPath], {
      cwd: existsSync(REPOS_ROOT) ? REPOS_ROOT : dir,
      timeoutMs,
      maxBytes: outCap,
      spill: { dir: runnerSpillDir(), secretNeedles },
      env: {
        KOVO_PTC_SOCKET: envOverrides?.KOVO_PTC_SOCKET ?? process.env.KOVO_PTC_SOCKET ?? '/kovo-ptc/ptc.sock',
        KOVO_PTC_TOKEN_FILE: ptcTokenFile,
        KOVO_PTC_RESULT_FILE: resultPath,
        KOVO_REPOS: REPOS_ROOT,
        KOVO_EVIDENCE: inputDirectory,
      },
    })
    const stdout = boundedStreamText('stdout', res.stdout, res.stdoutCapture, outCap, secretNeedles)
    const stderr = boundedStreamText('stderr', res.stderr, res.stderrCapture, outCap, secretNeedles)
    let result: unknown = null
    let error: string | undefined
    if (res.timedOut) {
      error = `PTC execution timed out after ${timeoutMs}ms.`
    } else if (res.exitCode !== 0) {
      const firstLine = stderr.split(/\r?\n/).map(l => l.trim()).find(Boolean)
      error = firstLine ? firstLine.slice(0, 400) : `PTC execution exited with code ${res.exitCode}.`
    } else if (existsSync(resultPath)) {
      try {
        const raw = await readFile(resultPath, 'utf8')
        if (Buffer.byteLength(raw) > maxPtcResultBytes) {
          error = `PTC result JSON exceeded ${maxPtcResultBytes}-byte limit.`
        } else {
          result = JSON.parse(raw)
        }
      } catch {
        error = 'PTC result JSON could not be parsed.'
      }
    }
    const ok = res.exitCode === 0 && !res.timedOut && !error
    return {
      ok,
      result,
      stdout,
      stderr,
      exitCode: res.exitCode,
      durationMs: res.durationMs,
      ...(res.timedOut ? { timedOut: true } : {}),
      ...(error ? { error } : {}),
    }
  } finally {
    await rm(dir, { recursive: true, force: true }).catch(() => undefined)
  }
}

// ============================================================================
// Deterministic Static AST Re-Verification (op: 'ast_verify')
// ============================================================================

function inferLanguageForFile(filePath: string, engine: 'opengrep' | 'ast-grep'): string | undefined {
  const ext = extname(filePath).toLowerCase()
  if (engine === 'ast-grep') {
    const map: Record<string, string> = {
      '.ts': 'ts', '.mts': 'ts', '.cts': 'ts',
      '.tsx': 'tsx',
      '.js': 'js', '.mjs': 'js', '.cjs': 'js', '.jsx': 'jsx',
      '.py': 'python', '.go': 'go', '.java': 'java',
      '.rb': 'ruby', '.rs': 'rust', '.php': 'php',
      '.yaml': 'yaml', '.yml': 'yaml', '.json': 'json',
      '.html': 'html', '.css': 'css', '.c': 'c', '.cpp': 'cpp',
    }
    return map[ext]
  }
  const ogMap: Record<string, string> = {
    '.ts': 'typescript', '.mts': 'typescript', '.cts': 'typescript', '.tsx': 'typescript',
    '.js': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.jsx': 'javascript',
    '.py': 'python', '.go': 'go', '.java': 'java',
    '.rb': 'ruby', '.rs': 'rust', '.php': 'php',
    '.yaml': 'yaml', '.yml': 'yaml', '.json': 'json',
    '.tf': 'hcl', '.html': 'html',
  }
  return ogMap[ext]
}

async function runAstVerify(req: AstVerifyRequest): Promise<AstVerifyResult> {
  const startedAt = Date.now()
  if (req.engine !== 'opengrep' && req.engine !== 'ast-grep') {
    throw new Error(`Unsupported AST verification engine: ${String(req.engine)}`)
  }
  if (!Number.isInteger(req.startLine) || !Number.isInteger(req.endLine) || req.startLine < 1 || req.endLine < req.startLine) {
    throw new Error('Invalid startLine/endLine range.')
  }
  if (typeof req.ruleOrPattern !== 'string' || !req.ruleOrPattern.trim() || req.ruleOrPattern.length > 32 * 1024) {
    throw new Error('ruleOrPattern must be a non-empty string under 32 KiB.')
  }

  const repoRoot = resolveRepoRoot(req.repo)
  const targetFile = resolveRepoFile(repoRoot, req.file)
  const content = await readFile(targetFile, 'utf8')
  const fileLines = content.split('\n')
  if (req.startLine > fileLines.length) {
    return {
      verified: false,
      engine: req.engine,
      repo: req.repo,
      file: req.file,
      startLine: req.startLine,
      endLine: req.endLine,
      matchedLines: [],
      codeExcerpt: '',
      matchCount: 0,
      durationMs: Date.now() - startedAt,
      reason: `startLine ${req.startLine} exceeds file length (${fileLines.length} lines).`,
    }
  }
  const clampedEnd = Math.min(req.endLine, fileLines.length)
  // Repository source excerpt: no custody token is in scope, so only value-shape masking applies.
  const codeExcerpt = secretMask(fileLines.slice(req.startLine - 1, clampedEnd).join('\n'), []).slice(0, 4096)
  const timeoutMs = Math.max(5_000, Math.min(req.timeoutMs ?? 30_000, 60_000))
  const trimmedRule = req.ruleOrPattern.trim()
  const matchedSpans: Array<{ start: number; end: number }> = []
  let engineError: string | undefined

  if (req.engine === 'ast-grep') {
    const isYamlRule = /(?:^|\n)id:\s*\S/.test(trimmedRule) && /(?:^|\n)rule:\s*/.test(trimmedRule)
    let tmpRulePath: string | undefined
    try {
      let args: string[]
      if (isYamlRule) {
        tmpRulePath = join(tmpdir(), `kovo-ast-rule-${randomUUID()}.yaml`)
        await writeFile(tmpRulePath, trimmedRule, { mode: 0o600 })
        args = ['scan', '--rule', tmpRulePath, '--json=compact', targetFile]
      } else {
        const lang = inferLanguageForFile(targetFile, 'ast-grep')
        args = ['run', '--pattern', trimmedRule, ...(lang ? ['--lang', lang] : []), '--json=compact', targetFile]
      }
      const res = await execTool('ast-grep', args, { cwd: repoRoot, timeoutMs })
      if (res.stdoutCapture.truncated) throw new Error(`ast-grep JSON output truncated (${res.stdoutCapture.totalBytes} bytes)`)
      if (res.stdout.trim()) {
        const parsed = JSON.parse(res.stdout.trim()) as Array<{ range?: { start?: { line?: number }; end?: { line?: number } } }>
        for (const m of Array.isArray(parsed) ? parsed : []) {
          const s = Number(m.range?.start?.line ?? 0) + 1
          const e = m.range?.end?.line !== undefined ? Number(m.range.end.line) + 1 : s
          matchedSpans.push({ start: s, end: e })
        }
      } else if (res.exitCode > 1) {
        engineError = res.stderr.trim().slice(0, 240) || `ast-grep exited ${res.exitCode}`
      }
    } catch (err) {
      engineError = err instanceof Error ? err.message : 'ast-grep execution failed'
    } finally {
      if (tmpRulePath) await unlink(tmpRulePath).catch(() => undefined)
    }
  } else {
    const isYamlRule = /(?:^|\n)rules:\s*/.test(trimmedRule)
    let tmpRulePath: string | undefined
    try {
      let args: string[]
      if (isYamlRule) {
        tmpRulePath = join(tmpdir(), `kovo-og-rule-${randomUUID()}.yaml`)
        await writeFile(tmpRulePath, trimmedRule, { mode: 0o600 })
        args = ['scan', '--config', tmpRulePath, '--json', '--no-git-ignore', '--quiet', targetFile]
      } else {
        const lang = inferLanguageForFile(targetFile, 'opengrep') ?? 'generic'
        args = ['scan', '--pattern', trimmedRule, '--lang', lang, '--json', '--no-git-ignore', '--quiet', targetFile]
      }
      const res = await execTool('opengrep', args, { cwd: repoRoot, timeoutMs })
      if (res.stdoutCapture.truncated) throw new Error(`opengrep JSON output truncated (${res.stdoutCapture.totalBytes} bytes)`)
      if (res.stdout.trim()) {
        const parsed = JSON.parse(res.stdout.trim()) as {
          results?: Array<{ start?: { line?: number }; end?: { line?: number } }>
        }
        for (const r of parsed.results ?? []) {
          const s = Number(r.start?.line ?? 1)
          const e = r.end?.line ? Number(r.end.line) : s
          matchedSpans.push({ start: s, end: e })
        }
      } else if (res.exitCode !== 0) {
        engineError = res.stderr.trim().slice(0, 240) || `opengrep exited ${res.exitCode}`
      }
    } catch (err) {
      engineError = err instanceof Error ? err.message : 'opengrep execution failed'
    } finally {
      if (tmpRulePath) await unlink(tmpRulePath).catch(() => undefined)
    }
  }

  const overlapping = matchedSpans.filter(span => span.start <= req.endLine && span.end >= req.startLine)
  const matchedLines = [...new Set((overlapping.length > 0 ? overlapping : matchedSpans).map(s => s.start))].sort((a, b) => a - b)
  const verified = overlapping.length > 0
  const reason = engineError
    ? `AST verification engine error: ${engineError}`
    : verified
      ? `Verified ${overlapping.length} deterministic ${req.engine} match(es) overlapping ${req.file}:${req.startLine}-${req.endLine}.`
      : matchedSpans.length > 0
        ? `Pattern matched lines [${matchedLines.join(', ')}] in ${req.file}, outside declared range ${req.startLine}-${req.endLine}.`
        : `Zero ${req.engine} matches for rule/pattern in ${req.file}.`

  return {
    verified,
    engine: req.engine,
    repo: req.repo,
    file: req.file,
    startLine: req.startLine,
    endLine: req.endLine,
    matchedLines,
    codeExcerpt,
    matchCount: overlapping.length,
    durationMs: Date.now() - startedAt,
    reason,
  }
}

// ============================================================================
// Core Sandbox & Backwards-Compatible Staging / Exec / Session Modes
// ============================================================================

async function stageFile(root: string, name: string, content: string) {
  if (!cleanPath.test(name) || name.includes('..')) throw new Error('Invalid input path.')
  if (Buffer.byteLength(content) > maxFileBytes) throw new Error('Staged file exceeds limit.')
  const full = join(root, name)
  await mkdir(dirname(full), { recursive: true, mode: 0o700 })
  await writeFile(full, content, { mode: 0o400 })
}

function spillPayload(payload: Record<string, unknown>): { path: string; bytes: number; sha256: string } {
  mkdirSync(IPC_SPILL_DIR, { recursive: true, mode: 0o700 })
  const path = join(IPC_SPILL_DIR, `${randomUUID()}.json`)
  const text = JSON.stringify(payload)
  // 0644: the host reads every spill through the `/kovo-ipc` bind mount (never `docker exec`).
  writeFileSync(path, text, { mode: 0o644 })
  return { path, bytes: Buffer.byteLength(text), sha256: createHash('sha256').update(text).digest('hex') }
}

/**
 * Emit one NDJSON response. Oversized payloads become a tmpfs file pointer so the host's
 * 64 KiB line guard never has to terminate the session (and the full output survives).
 */
function respondNdjson(payload: Record<string, unknown>) {
  const line = JSON.stringify(payload)
  if (Buffer.byteLength(line) <= IPC_SPILL_THRESHOLD) {
    process.stdout.write(line + '\n')
    return
  }
  const resultRef = spillPayload(payload)
  process.stdout.write(JSON.stringify({ id: payload.id, ok: payload.ok, resultRef }) + '\n')
}

/** One-shot responses keep their legacy shape unless they exceed the NDJSON line budget. */
function writeOneShot(result: unknown) {
  const line = JSON.stringify(result)
  if (Buffer.byteLength(line) <= IPC_SPILL_THRESHOLD) {
    process.stdout.write(line)
    return
  }
  process.stdout.write(JSON.stringify({ resultRef: spillPayload(result as Record<string, unknown>) }))
}

const DEFAULT_EXEC_TIMEOUT_MS = 60_000
const MIN_EXEC_TIMEOUT_MS = 1_000
const MAX_EXEC_TIMEOUT_MS = 120_000

function clampExecTimeoutMs(timeoutMs?: number): number {
  const numeric = typeof timeoutMs === 'number' && Number.isFinite(timeoutMs)
    ? Math.trunc(timeoutMs)
    : DEFAULT_EXEC_TIMEOUT_MS
  return Math.max(MIN_EXEC_TIMEOUT_MS, Math.min(numeric, MAX_EXEC_TIMEOUT_MS))
}

async function execCommand(
  shell: Bash,
  scratch: InMemoryFs,
  command: string,
  outputNames: string[],
  timeoutMs = DEFAULT_EXEC_TIMEOUT_MS,
) {
  const capped = clampExecTimeoutMs(timeoutMs)
  const controller = new AbortController()
  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    // Cooperative cancellation only: the container and session stay alive. The previous
    // `process.exit(124)` killed the worker for a single slow command.
    controller.abort(new Error('Worker command exceeded its deadline.'))
  }, capped)
  timer.unref()
  try {
    const execPromise = shell.exec(command, { signal: controller.signal })
    let guard: ReturnType<typeof setTimeout> | undefined
    const timeoutPromise = new Promise<null>(resolve => {
      guard = setTimeout(() => resolve(null), capped)
      guard.unref()
    })
    execPromise.finally(() => { if (guard) clearTimeout(guard) }).catch(() => undefined)
    const result = await Promise.race([execPromise, timeoutPromise])
    if (result === null || timedOut) {
      return {
        exitCode: 124,
        stdout: '',
        stderr: 'Worker command exceeded its deadline and was cancelled.',
        outputs: {},
        timedOut: true,
      }
    }
    const outputs: Record<string, string> = {}
    for (const name of outputNames) {
      const path = '/work/' + name
      if (!cleanOutputName.test(name) || !(await scratch.exists(path))) continue
      const info = await scratch.lstat(path)
      if (info.isFile && !info.isSymbolicLink && info.size <= maxOutputBytes) {
        outputs[name] = await scratch.readFile(path)
      }
    }
    return {
      exitCode: result.exitCode,
      stdout: result.stdout.slice(0, maxOutputBytes),
      stderr: result.stderr.slice(0, maxOutputBytes),
      outputs,
      timedOut: false,
    }
  } catch (error) {
    if (timedOut || controller.signal.aborted) {
      return {
        exitCode: 124,
        stdout: '',
        stderr: 'Worker command exceeded its deadline and was cancelled.',
        outputs: {},
        timedOut: true,
      }
    }
    throw error
  } finally {
    clearTimeout(timer)
  }
}

async function createSandbox(maxExecutionTimeMs = MAX_EXEC_TIMEOUT_MS) {
  let inputDirectory: string
  try {
    const lst = lstatSync('/evidence')
    if (lst.isSymbolicLink()) {
      await mkdir(EVIDENCE_SYMLINK_TARGET, { recursive: true, mode: 0o700 })
      inputDirectory = EVIDENCE_SYMLINK_TARGET
    } else {
      inputDirectory = await mkdtemp(join(tmpdir(), 'kovo-inputs-'))
    }
  } catch {
    inputDirectory = await mkdtemp(join(tmpdir(), 'kovo-inputs-'))
  }

  const scratch = new InMemoryFs({}, { maxTotalBytes: maxScratchBytes })
  scratch.mkdirSync('/work')
  const mounts = [{
    mountPoint: '/evidence',
    filesystem: new OverlayFs({
      root: inputDirectory,
      mountPoint: '/',
      readOnly: true,
      allowSymlinks: false,
      maxFileReadSize: maxFileBytes,
    }),
  }]
  if (existsSync(REPOS_ROOT)) {
    mounts.push({
      mountPoint: '/repos',
      filesystem: new OverlayFs({
        root: REPOS_ROOT,
        mountPoint: '/',
        readOnly: true,
        allowSymlinks: false,
        maxFileReadSize: maxFileBytes,
      }),
    })
  }
  const fs = new MountableFs({
    base: scratch,
    mounts,
  })
  const boundedExecutionTimeMs = clampExecTimeoutMs(maxExecutionTimeMs)
  const shell = new Bash({
    cwd: '/work',
    fs,
    executionLimitProfile: 'hardened',
    executionLimits: {
      maxExecutionTimeMs: boundedExecutionTimeMs,
    },
    python: false,
    javascript: false,
    customCommands: createAstGrepCommands(),
  })
  return { inputDirectory, scratch, shell }
}

async function runOneShot() {
  const source = readFileSync(0, 'utf8')
  if (Buffer.byteLength(source) > maxInputBytes) throw new Error('Assignment inputs exceed the worker limit.')
  const job = JSON.parse(source) as OneShotInput
  if (job.op === 'ast_verify') {
    const result = await runAstVerify(job)
    process.stdout.write(JSON.stringify(result))
    return
  }
  const effectiveTimeoutMs = clampExecTimeoutMs(job.timeoutMs)
  const { inputDirectory, scratch, shell } = await createSandbox(effectiveTimeoutMs)
  for (const input of job.files) {
    await stageFile(inputDirectory, input.name, input.content)
  }
  const result = await execCommand(shell, scratch, job.command, job.outputs, effectiveTimeoutMs)
  writeOneShot(result)
}

/**
 * Concurrent `verify` ops multiplexed onto one session (per-run verify container). Each op already
 * forks an isolated child with its own TMPDIR/HOME. The host's DockerVerifySemaphore (ceiling 8) is
 * the primary admission control; this matching in-container bound queues any excess FIFO.
 */
const MAX_CONCURRENT_SESSION_VERIFY = 8

function createConcurrencyGate(limit: number) {
  let active = 0
  const queue: Array<() => void> = []
  return async <T>(task: () => Promise<T>): Promise<T> => {
    if (active >= limit) await new Promise<void>(resolve => queue.push(resolve))
    active += 1
    try {
      return await task()
    } finally {
      active -= 1
      queue.shift()?.()
    }
  }
}

/**
 * Root wiped by `shutdown{resetScratch}`: the container `/tmp` tmpfs only when this bridge runs from
 * the worker image (`/opt/kovo-worker`); `KOVO_SCRATCH_RESET_ROOT` lets tests point it at a temp dir.
 * A bridge run directly on a host never wipes the host's `/tmp`.
 */
function resolveScratchResetRoot(): string | null {
  const override = process.env.KOVO_SCRATCH_RESET_ROOT?.trim()
  if (override) return override.startsWith('/') && override !== '/' ? override : null
  try {
    return realpathSync(fileURLToPath(import.meta.url)).startsWith('/opt/kovo-worker/') ? '/tmp' : null
  } catch {
    return null
  }
}

/** In-band warm-recycle reset (replaces `docker exec sh -c 'rm -rf /tmp/*'`). */
async function resetSessionScratch(inputDirectory: string): Promise<void> {
  const root = resolveScratchResetRoot()
  const targets = root ? (await readdir(root)).map(name => join(root, name)) : [inputDirectory]
  await Promise.all(targets.map(target => rm(target, { recursive: true, force: true })))
}

async function runSession() {
  const { inputDirectory, scratch, shell } = await createSandbox(MAX_EXEC_TIMEOUT_MS)
  const runShellExec = createShellExecRunner()
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity })
  const respond = (payload: Record<string, unknown>) => {
    respondNdjson(payload)
  }
  const verifyGate = createConcurrencyGate(MAX_CONCURRENT_SESSION_VERIFY)
  const inflight = new Set<Promise<void>>()
  // `verify` is dispatched without blocking the readline loop; the reply is correlated by `msg.id`.
  const dispatchVerify = (msg: Extract<SessionMessage, { op: 'verify' }>) => {
    const task = (async () => {
      try {
        respond({ id: msg.id, ok: true, result: await verifyGate(() => runVerifyScript(msg)) })
      } catch (error) {
        try { respond({ id: msg.id, ok: false, error: error instanceof Error ? error.message : 'Worker operation failed.' }) } catch { /* stdout closed */ }
      }
    })()
    inflight.add(task)
    void task.finally(() => inflight.delete(task))
  }
  for await (const line of rl) {
    const trimmed = line.trim()
    if (!trimmed) continue
    let msg: SessionMessage
    try {
      msg = JSON.parse(trimmed) as SessionMessage
    } catch {
      respond({ id: 'parse', ok: false, error: 'Invalid NDJSON command.' })
      continue
    }
    if ((msg as { op?: unknown }).op === 'ping') {
      // Liveness handshake for attached sessions (an older bridge answers "unsupported", which also proves liveness).
      respond({ id: msg.id, ok: true })
      continue
    }
    try {
      if (msg.op === 'shutdown') {
        await Promise.allSettled([...inflight])
        let resetError: string | undefined
        if ((msg as { resetScratch?: unknown }).resetScratch === true) {
          resetError = await resetSessionScratch(inputDirectory).then(() => undefined, error => (error instanceof Error ? error.message : 'Scratch reset failed.'))
        }
        respond(resetError ? { id: msg.id, ok: false, error: resetError } : { id: msg.id, ok: true })
        break
      }
      if (msg.op === 'stage') {
        await stageFile(inputDirectory, msg.name, msg.content)
        respond({ id: msg.id, ok: true, path: '/evidence/' + msg.name })
      } else if (msg.op === 'exec') {
        const result = await execCommand(shell, scratch, msg.command, msg.outputs, clampExecTimeoutMs(msg.timeoutMs))
        respond({ id: msg.id, ok: true, result })
      } else if (msg.op === 'shell_exec') {
        respond({ id: msg.id, ok: true, result: await runShellExec(msg) })
      } else if (msg.op === 'script') {
        const result = await runOfflineScript(msg, inputDirectory)
        respond({ id: msg.id, ok: true, result })
      } else if (msg.op === 'verify') {
        dispatchVerify(msg)
      } else if (msg.op === 'ptc') {
        const result = await runPtcScript(msg, inputDirectory)
        respond({ id: msg.id, ok: true, result })
      } else if (msg.op === 'ast_verify') {
        const result = await runAstVerify(msg)
        respond({ id: msg.id, ok: true, result })
      } else {
        respond({ id: (msg as { id?: string }).id ?? 'unknown', ok: false, error: 'Unsupported worker operation.' })
      }
    } catch (error) {
      respond({ id: msg.id, ok: false, error: error instanceof Error ? error.message : 'Worker operation failed.' })
    }
  }
  await Promise.allSettled([...inflight])
}

function isBridgeMainModule(): boolean {
  const entry = process.argv[1]
  if (!entry) return false
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
}

if (isBridgeMainModule()) {
  // Worker-written scratch stays owner + shared-group accessible so a non-root, different-UID host can read & reclaim it.
  process.umask(0o007)
  const sessionMode = process.argv.includes('--session')
  ;(sessionMode ? runSession() : runOneShot()).catch(() => {
    process.stderr.write('The evidence worker could not execute the operation.\n')
    process.exitCode = 1
  })
}
