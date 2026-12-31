import { createHash, randomUUID } from 'node:crypto'
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'
import { Bash, InMemoryFs, MountableFs, OverlayFs } from 'just-bash'
import { createShellExecRunner } from './shell-exec.ts'
import type { OneShotInput, SessionMessage } from './protocol.ts'

// Worker <-> host wire types live in `./protocol.ts` (type-only import: the worker image copies
// `bridge.ts` + `shell-exec.ts` only, and type imports are erased under Node type stripping).
export type { ShellExecRequest, ShellExecResult } from './protocol.ts'

const maxInputBytes = 16 * 1024 * 1024
const maxOutputBytes = 256 * 1024
// kovo-cap: physical:WORKER_BRIDGE_BUDGETS — byte-identical mirror of the registered host table in
// `src/server/core/budgets/run-safety-budgets-worker-bridge.ts` (the image is built from `worker/` alone, so it cannot
// import it); `tests/worker-bridge-staged-file-limit-unit-parity.test.ts` fails on any drift. One unit (UTF-8 bytes)
// end to end: the host `jobSchema` rejects any file over this cap, so `stageFile` never fails a host-accepted job.
export const BRIDGE_WORKER_LIMITS = Object.freeze({
  maxStagedFileBytes: 2 * 1024 * 1024,
} as const)
const maxFileBytes = BRIDGE_WORKER_LIMITS.maxStagedFileBytes
const maxScratchBytes = 16 * 1024 * 1024
// Chunked IPC: an NDJSON response above this size is written to the container tmpfs and the
// host receives a file pointer instead. The host's BoundedLineDecoder kills sessions at 64 KiB,
// so the spill threshold must stay meaningfully below that.
const IPC_SPILL_THRESHOLD = 48 * 1024
const IPC_SPILL_DIR = process.env.KOVO_IPC_DIR || '/tmp/kovo-ipc'
const cleanPath = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}(?:\/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}){0,3}$/
const cleanOutputName = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/
const REPOS_ROOT = '/repos'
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

/**
 * Well-known credential value shapes. Mirrors the host `KNOWN_CREDENTIAL_TOKEN_RE` prefixes (`src/secret-redaction.ts`;
 * the worker Docker context cannot import `src/`) — tests/worker-redaction-parity.test.ts pins the coverage.
 * PEM private-key blocks are masked by the linear `maskPrivateKeyBlocks` scan, never by a lazy regex.
 */
const SECRET_TOKEN_PATTERNS: RegExp[] = [
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\b(?:sk|rk|pk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/g,
  /\bsk-(?:or-v1-|proj-|svcacct-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g,
  /\bwhsec_[0-9A-Za-z]{16,}\b/g,
  /\bglpat-[0-9A-Za-z_-]{16,}\b/g,
  /\bnpm_[0-9A-Za-z]{20,}\b/g,
  /\bpypi-[0-9A-Za-z_-]{20,}\b/g,
  /\bhf_[0-9A-Za-z]{20,}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g,
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?/g,
  /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+/g,
]

const PEM_BEGIN = '-----BEGIN '
const PEM_END = '-----END '
const PEM_PRIVATE_LABEL = 'PRIVATE KEY'
const PEM_DASHES = '-----'
const PEM_LABEL_CHAR = /^[A-Z0-9 ]$/

/** Span of the next `<prefix>[A-Z0-9 ]*PRIVATE KEY-----` marker at or after `from` (labels hold no `-`, so never rescanned). */
function findPemPrivateMarker(text: string, prefix: string, from: number): { start: number; end: number } | null {
  for (let idx = text.indexOf(prefix, from); idx >= 0; idx = text.indexOf(prefix, idx + prefix.length)) {
    let cursor = idx + prefix.length
    while (cursor < text.length && PEM_LABEL_CHAR.test(text[cursor]!)) cursor += 1
    if (text.slice(idx + prefix.length, cursor).endsWith(PEM_PRIVATE_LABEL) && text.startsWith(PEM_DASHES, cursor)) {
      return { start: idx, end: cursor + PEM_DASHES.length }
    }
  }
  return null
}

/**
 * Masks PEM private keys in one strictly linear pass: a closed `BEGIN … END` block is masked whole, an unclosed `BEGIN`
 * marker through the end of its line. Once no `END` marker remains, later `BEGIN`s never rescan the tail.
 */
function maskPrivateKeyBlocks(input: string): string {
  if (!input.includes(PEM_BEGIN)) return input
  const parts: string[] = []
  let cursor = 0
  let endsExhausted = false
  for (let begin = findPemPrivateMarker(input, PEM_BEGIN, 0); begin; begin = findPemPrivateMarker(input, PEM_BEGIN, cursor)) {
    const end = endsExhausted ? null : findPemPrivateMarker(input, PEM_END, begin.end)
    if (!end) endsExhausted = true
    const lineEnd = input.indexOf('\n', begin.end)
    const stop = end ? end.end : lineEnd < 0 ? input.length : lineEnd
    parts.push(input.slice(cursor, begin.start), '[masked:private-key]')
    cursor = stop
  }
  parts.push(input.slice(cursor))
  return parts.join('')
}

/**
 * Secret-masks worker output: well-known credential value shapes (provider token prefixes, PEM blocks, JWTs — the JWT
 * shape is the host `JWT_RE`) and the credential slots of fixed wire grammars (URL userinfo password, HTTP
 * `Authorization` scheme token). No key/variable-name wordlist decides what is a secret.
 */
export function secretMask(input: string): string {
  if (!input) return input
  let out = maskPrivateKeyBlocks(input)
  for (const re of SECRET_TOKEN_PATTERNS) out = out.replace(re, match => maskSecretValue(match))
  out = out.replace(
    // Mirrors host `URL_PASSWORD_RE`: any scheme, optional user, linear because neither class crosses the next `://`.
    /(:(?:\/\/|\\\/\\\/)(?:\[[^\]\s/@]*\])?[^\s/?#:@"'<>`[\]]*:)([^\s/?#"'<>`]+)(?=@)/g,
    (m, pre: string, pw: string) => (/^\[[^\]]*\]$/.test(pw) ? m : `${pre}${maskSecretValue(pw)}`),
  )
  out = out.replace(
    /(\b(?:Authorization|Proxy-Authorization)\s*[:=]\s*(?:Bearer|Basic|Token)\s+)([A-Za-z0-9._~+/=-]{8,})/gi,
    (_m, pre: string, tok: string) => `${pre}${maskSecretValue(tok)}`,
  )
  return out
}

/**
 * Inline-bounded, secret-masked just-bash `exec` stream text. Truncation is never silent: the kept head is followed by a
 * `[kovo: <stream> truncated — showing <n> of <total> bytes]` notice and the whole string stays within `cap` UTF-8
 * bytes (the head is cut on a code-point boundary, never mid-character).
 */
function boundedStreamText(label: 'stdout' | 'stderr', text: string, cap: number): string {
  const masked = secretMask(text)
  if (Buffer.byteLength(masked) <= cap) return masked
  const totalBytes = Buffer.byteLength(text)
  const notice = (shown: number) => `\n[kovo: ${label} truncated — showing ${shown} of ${totalBytes} bytes]\n`
  const headBudget = Math.max(0, cap - Buffer.byteLength(notice(totalBytes)))
  const { read } = new TextEncoder().encodeInto(masked, new Uint8Array(headBudget))
  const head = masked.slice(0, read)
  return `${head}${notice(Buffer.byteLength(head))}`
}

// ============================================================================
// Core Sandbox: one-shot `run` (just-bash) and the `--session` shell channel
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
  writeFileSync(path, text)
  // The host reads every spill through the `/kovo-ipc` bind mount (never `docker exec`), as a user outside this file's
  // group. Set by `chmod`: the umask below would take the read right away again. The host's own dir keeps others out.
  chmodSync(path, 0o644)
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
      stdout: boundedStreamText('stdout', result.stdout, maxOutputBytes),
      stderr: boundedStreamText('stderr', result.stderr, maxOutputBytes),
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

async function createSandbox(maxExecutionTimeMs: number) {
  // `ownedInputDirectory` is set only for a bridge-minted `mkdtemp` dir; the shared evidence symlink target is never owned.
  let inputDirectory: string
  let ownedInputDirectory: string | null = null
  let evidenceIsSymlink = false
  try {
    evidenceIsSymlink = lstatSync('/evidence').isSymbolicLink()
  } catch {
    evidenceIsSymlink = false
  }
  if (evidenceIsSymlink) {
    await mkdir(EVIDENCE_SYMLINK_TARGET, { recursive: true, mode: 0o700 })
    inputDirectory = EVIDENCE_SYMLINK_TARGET
  } else {
    inputDirectory = await mkdtemp(join(tmpdir(), 'kovo-inputs-'))
    ownedInputDirectory = inputDirectory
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
  })
  return { inputDirectory, ownedInputDirectory, scratch, shell }
}

let inputCleanupFailureLogged = false

/** Removes a bridge-minted input dir; a failure is logged once to stderr and never masks the exec result. */
async function removeOwnedInputDirectory(directory: string | null): Promise<void> {
  if (!directory) return
  try {
    await rm(directory, { recursive: true, force: true })
  } catch (error) {
    if (inputCleanupFailureLogged) return
    inputCleanupFailureLogged = true
    const reason = error instanceof Error && 'code' in error ? String(error.code) : 'unknown'
    process.stderr.write(`The evidence worker could not remove its input directory (${reason}).\n`)
  }
}

async function runOneShot() {
  const source = readFileSync(0, 'utf8')
  if (Buffer.byteLength(source) > maxInputBytes) throw new Error('Assignment inputs exceed the worker limit.')
  const job = JSON.parse(source) as OneShotInput
  const effectiveTimeoutMs = clampExecTimeoutMs(job.timeoutMs)
  const { inputDirectory, ownedInputDirectory, scratch, shell } = await createSandbox(effectiveTimeoutMs)
  try {
    for (const input of job.files) {
      await stageFile(inputDirectory, input.name, input.content)
    }
    const result = await execCommand(shell, scratch, job.command, job.outputs, effectiveTimeoutMs)
    writeOneShot(result)
  } finally {
    await removeOwnedInputDirectory(ownedInputDirectory)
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

/** In-band warm-recycle reset (replaces `docker exec sh -c 'rm -rf /tmp/*'`); a host-run bridge has nothing to wipe. */
async function resetSessionScratch(): Promise<void> {
  const root = resolveScratchResetRoot()
  if (!root) return
  const targets = (await readdir(root)).map(name => join(root, name))
  await Promise.all(targets.map(target => rm(target, { recursive: true, force: true })))
}

/** `--session` NDJSON loop: `shell_exec` (serialized), `shutdown{resetScratch?}`, and the untyped `ping` handshake. */
async function runSession() {
  const runShellExec = createShellExecRunner()
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity })
  for await (const line of rl) {
    const trimmed = line.trim()
    if (!trimmed) continue
    let msg: SessionMessage
    try {
      msg = JSON.parse(trimmed) as SessionMessage
    } catch {
      respondNdjson({ id: 'parse', ok: false, error: 'Invalid NDJSON command.' })
      continue
    }
    if ((msg as { op?: unknown }).op === 'ping') {
      // Liveness handshake for attached sessions (an older bridge answers "unsupported", which also proves liveness).
      respondNdjson({ id: msg.id, ok: true })
      continue
    }
    try {
      if (msg.op === 'shutdown') {
        let resetError: string | undefined
        if (msg.resetScratch === true) {
          resetError = await resetSessionScratch().then(
            () => undefined,
            error => (error instanceof Error ? error.message : 'Scratch reset failed.'),
          )
        }
        respondNdjson(resetError ? { id: msg.id, ok: false, error: resetError } : { id: msg.id, ok: true })
        break
      }
      if (msg.op === 'shell_exec') {
        respondNdjson({ id: msg.id, ok: true, result: await runShellExec(msg) })
      } else {
        const { id } = msg as { id?: unknown }
        respondNdjson({ id: typeof id === 'string' ? id : 'unknown', ok: false, error: 'Unsupported worker operation.' })
      }
    } catch (error) {
      respondNdjson({ id: msg.id, ok: false, error: error instanceof Error ? error.message : 'Worker operation failed.' })
    }
  }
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