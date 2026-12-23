/**
 * Builtin sandbox relay (c56 M6a): a per-worker Unix domain socket at `/kovo-scratch/.kovo-relay.sock` plus tiny
 * `kovo-run` / `kovo-board` shims on the sticky container's `PATH`, so the container's REAL `bash` parses quoting,
 * heredocs, `2>&1`, `|`, `||`, `;`, `>` and only the builtin's argv + stdin cross back to the host builtin dispatch.
 *
 *   - Zero network: a filesystem socket inside the DooD-mounted scratch (`--network none` / `--cap-drop=ALL` intact);
 *     the host never runs `sh -c` and no credential enters the container (host builtins keep host auth custody).
 *   - Capability token: every lease (`rotateToken`) mints a fresh 256-bit token at `.kovo-relay/token`; a frame
 *     carrying any other token is refused (`workspace.relay.token_rejected`), so a replaced container's leftovers and
 *     anything else that can reach the socket file without the current lease's token are inert.
 *   - Hostile scratch: the container can rename / plant entries anywhere under the scratch, so every host write there
 *     is anchored on a `O_NOFOLLOW` directory fd (`/proc/self/fd/<fd>/...`), creates its file `O_EXCL|O_NOFOLLOW` and
 *     sets mode / owner on that fd; a planted symlink or leftover fails the write closed, never redirects it.
 *   - Wire: one HTTP `POST` over the socket (the shared `listenDisposable` listener: tracked sockets, bounded close)
 *     with a JSON body `{"v":1,"token","builtin","argv","stdin"?}` answered by `{"exitCode","text"}`. A body over the
 *     registered command ceiling (`MAX_SHELL_COMMAND_BYTES`) is refused with `workspace.relay.frame_over_ceiling`,
 *     never sliced.
 *   - Host wait: `.kovo-relay/waiting` exists while the host serves at least one accepted frame; the worker shell does
 *     not bill that time to the command's timeout. A marker that cannot be written is counted and the time is billed.
 *   - Telemetry at execution time: each served frame bumps `workspace.relay.dispatch.<DispatchOutcome>`, persisted in
 *     the run's `engineCounters` and read back by `scripts/lib/bench-trajectory-dispatch.mts`.
 *
 * `close()` (workspace release) disposes the listener scope (every open connection destroyed) and removes the socket,
 * token and shims (deterministic, idempotent); cleanup failures are counted (`workspace.relay.cleanup_failed`), never silent.
 */
import { randomBytes, timingSafeEqual } from 'node:crypto'
import {
  chmodSync,
  chownSync,
  closeSync,
  constants as fsc,
  fchmodSync,
  fchownSync,
  mkdirSync,
  openSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { join } from 'node:path'
import { MAX_SHELL_COMMAND_BYTES } from '../../core/budgets/run-safety-budgets-shell.ts'
import { RunScope } from '../../core/fx/run-scope.ts'
import { listenDisposable } from '../../runtime/disposable-handles.ts'
import { WORKER_UID } from '../../runtime/sandbox/mount-manifest.ts'
import {
  CODING_SWARM_HOST_BUILTINS,
  type CodingSwarmHostBuiltin,
  isCodingSwarmHostBuiltin,
} from './builtin-command-parser.ts'

/**
 * How one `bash` / builtin call was dispatched: served host-side from the tool call (`host_builtin`), run by the sandbox
 * shell (`sandbox_shell`), served host-side through this relay from inside the sandbox shell (`relay_builtin`), or
 * refused as a usage error before any builtin ran (`usage_refused`).
 */
export const DISPATCH_OUTCOMES = [
  'host_builtin',
  'sandbox_shell',
  'relay_builtin',
  'usage_refused',
] as const
export type DispatchOutcome = (typeof DISPATCH_OUTCOMES)[number]
/** Run counter prefix the relay bumps once per served frame (`workspace.relay.dispatch.<DispatchOutcome>`). */
export const RELAY_DISPATCH_COUNTER_PREFIX = 'workspace.relay.dispatch.'

/** Socket file name directly under the worker scratch (`/kovo-scratch/.kovo-relay.sock`). */
export const RELAY_SOCKET_NAME = '.kovo-relay.sock'
/** Host-written relay dir under the scratch: the capability `token` and the `bin/` shims. */
export const RELAY_DIRNAME = '.kovo-relay'
const RELAY_WAIT_MARKER = 'waiting'

// kovo-cap: physical: Linux `sockaddr_un.sun_path` is 108 bytes including the trailing NUL.
const UNIX_SOCKET_PATH_MAX_BYTES = 107
// Byte-identical mirror of the worker image's shell `PATH` (`worker/shell-exec.ts` `DEFAULT_PATH`; the image is built
// from `worker/` alone): `tests/builtin-sandbox-relay.test.ts` pins it against the real `buildShellEnv`.
const WORKER_IMAGE_SHELL_PATH =
  '/opt/kovo-venv/bin:/opt/kovo-worker/node_modules/.bin:/usr/local/bin:/usr/bin:/bin'

/** One builtin invocation the container shell handed to the relay (argv after the builtin name). */
export interface RelayBuiltinCall {
  /** Narrowed at the frame trust boundary (`isCodingSwarmHostBuiltin`): the shim's claim is never dispatched raw. */
  readonly builtin: CodingSwarmHostBuiltin
  readonly argv: readonly string[]
  /** Non-empty stdin of the shim (heredoc / pipe); `undefined` when the shell gave it none. */
  readonly stdin: string | undefined
}

export interface RelayDispatchResult {
  readonly outcome: Extract<DispatchOutcome, 'relay_builtin' | 'usage_refused'>
  readonly exitCode: number
  readonly text: string
}

/** Host builtin dispatch behind the relay; `signal` aborts when the relay closes. */
export type RelayDispatch = (
  call: RelayBuiltinCall,
  signal: AbortSignal,
) => Promise<RelayDispatchResult>

/**
 * The relay's dispatch until the builtin cutover routes container-side calls to the worker's host builtins: an
 * in-container builtin (script, subshell, loop, `bash -c`) is refused with the runnable bash-tool form instead of the
 * shell's opaque `command not found`, and counted as `usage_refused`.
 */
export const refuseInContainerBuiltin: RelayDispatch = async call => ({
  outcome: 'usage_refused',
  exitCode: 2,
  text:
    `${call.builtin}: host builtin; not served from inside the sandbox shell (scripts, subshells, loops, ` +
    `bash -c): run it as its own bash tool command (\`${call.builtin} ...\` with an optional heredoc and one ` +
    'stdin-only jq / rg filter)',
})

export interface BuiltinSandboxRelayOptions {
  /** Host path of the worker scratch the container mounts read/write at `mountedAt`. */
  readonly scratchDir: string
  /** Container path of that scratch (`/kovo-scratch`); the shims address the socket and token through it. */
  readonly mountedAt: string
  readonly dispatch: RelayDispatch
  readonly bump: (name: string, delta?: number) => void
}

export interface BuiltinSandboxRelay {
  /** Container `PATH` with the builtin shims first, then the worker image's own `PATH`. */
  readonly shellPath: string
  /** Container path of the marker present while the host serves a frame (`shell_exec` `hostWait.markerPath`). */
  readonly waitMarkerPath: string
  /** Mint a fresh capability token for a newly opened lease; every earlier token is refused from now on. */
  rotateToken(): void
  /** Destroy open connections, close the server, remove socket + token + shims; idempotent. */
  close(): Promise<void>
}

interface RelayReply {
  readonly exitCode: number
  readonly text: string
}

/** The container UID reads (and, for shims, executes) a host-written relay file: root hands it to `10001`. */
function grantWorker(path: string, mode: number): void {
  chmodSync(path, mode)
  if (process.getuid?.() === 0) chownSync(path, WORKER_UID, WORKER_UID)
}

function grantWorkerFd(fd: number, mode: number): void {
  fchmodSync(fd, mode)
  if (process.getuid?.() === 0) fchownSync(fd, WORKER_UID, WORKER_UID)
}

/**
 * Run `use` against a container-writable directory pinned by a `O_NOFOLLOW` fd: `use` gets `/proc/self/fd/<fd>`, so a
 * symlink planted at `path` (or a rename racing the write) can never point the host's write anywhere else.
 */
function withAnchoredDir<T>(path: string, use: (dir: string, fd: number) => T): T {
  const fd = openSync(path, fsc.O_RDONLY | fsc.O_DIRECTORY | fsc.O_NOFOLLOW)
  try {
    return use(`/proc/self/fd/${fd}`, fd)
  } finally {
    closeSync(fd)
  }
}

/** Create a fresh worker-readable file: `O_EXCL|O_NOFOLLOW` (a planted entry fails closed), mode/owner set on the fd. */
function writeWorkerFile(path: string, text: string, mode: number): void {
  const flags = fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | fsc.O_NOFOLLOW
  const fd = openSync(path, flags, 0o600)
  try {
    writeFileSync(fd, text)
    grantWorkerFd(fd, mode)
  } finally {
    closeSync(fd)
  }
}

/** The in-container shim: reads the lease token, sends one request frame, prints the reply, exits with its code. */
function shimSource(builtin: string, socketPath: string, tokenPath: string): string {
  const q = (s: string): string => JSON.stringify(s)
  return `#!/usr/bin/env node
'use strict'
const fs = require('node:fs')
const http = require('node:http')
const BUILTIN = ${q(builtin)}
const fail = (code, why) => {
  process.stderr.write(BUILTIN + ': kovo relay ' + why + '\\n')
  process.exit(code)
}
const codeOf = e => (e && (e.code || e.message)) || 'error'
let token
try {
  token = fs.readFileSync(${q(tokenPath)}, 'utf8').trim()
} catch (e) {
  fail(127, 'unavailable (' + codeOf(e) + ')')
}
const stdinChunks = []
const send = () => {
  const stdin = Buffer.concat(stdinChunks).toString('utf8')
  const frame = { v: 1, token, builtin: BUILTIN, argv: process.argv.slice(2) }
  if (stdin.length > 0) frame.stdin = stdin
  const opts = { socketPath: ${q(socketPath)}, path: '/relay', method: 'POST' }
  const req = http.request(opts, res => {
    const chunks = []
    res.on('data', c => chunks.push(c))
    res.on('end', () => reply(chunks))
  })
  req.on('error', e => fail(127, 'unavailable (' + codeOf(e) + ')'))
  req.end(JSON.stringify(frame))
}
const reply = chunks => {
  let r = null
  try {
    r = JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch (e) {
    fail(1, 'returned a malformed reply (' + codeOf(e) + ')')
  }
  if (!r || typeof r.exitCode !== 'number' || typeof r.text !== 'string') fail(1, 'returned a malformed reply')
  const out = r.text === '' || r.text.endsWith('\\n') ? r.text : r.text + '\\n'
  process.stdout.write(out, () => process.exit(r.exitCode))
}
if (process.stdin.isTTY) send()
else
  process.stdin
    .on('data', c => stdinChunks.push(c))
    .on('end', send)
    .on('error', e => fail(2, 'stdin unreadable (' + codeOf(e) + ')'))
`
}

type ParsedFrame =
  | { readonly kind: 'call'; readonly token: string; readonly call: RelayBuiltinCall }
  | { readonly kind: 'malformed'; readonly why: string }

const isStringArray = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(x => typeof x === 'string')

function parseFrame(body: Buffer): ParsedFrame {
  let raw: unknown
  try {
    raw = JSON.parse(body.toString('utf8'))
  } catch (err) {
    return { kind: 'malformed', why: `request is not JSON (${(err as Error).message})` }
  }
  if (typeof raw !== 'object' || raw === null)
    return { kind: 'malformed', why: 'request is not an object' }
  const f = raw as Record<string, unknown>
  if (f.v !== 1) return { kind: 'malformed', why: 'unsupported request version' }
  if (typeof f.token !== 'string') return { kind: 'malformed', why: 'request carries no token' }
  if (typeof f.builtin !== 'string' || !isCodingSwarmHostBuiltin(f.builtin))
    return { kind: 'malformed', why: 'request names no host builtin' }
  if (!isStringArray(f.argv)) return { kind: 'malformed', why: 'argv must be an array of strings' }
  if (f.stdin !== undefined && typeof f.stdin !== 'string')
    return { kind: 'malformed', why: 'stdin must be a string' }
  const stdin = typeof f.stdin === 'string' && f.stdin.length > 0 ? f.stdin : undefined
  return { kind: 'call', token: f.token, call: { builtin: f.builtin, argv: f.argv, stdin } }
}

/**
 * Bind path for the socket: the real path when it fits `sun_path`, else the same directory addressed through a
 * short `/proc/self/fd/<dirfd>` link (Linux) so a deep run scratch root never disables the relay.
 */
async function withBindPath<T>(
  dir: string,
  name: string,
  use: (path: string) => Promise<T>,
): Promise<T> {
  const direct = join(dir, name)
  if (Buffer.byteLength(direct) <= UNIX_SOCKET_PATH_MAX_BYTES) return use(direct)
  const fd = openSync(dir, 'r')
  try {
    return await use(`/proc/self/fd/${fd}/${name}`)
  } finally {
    closeSync(fd)
  }
}

export async function openBuiltinSandboxRelay(
  o: BuiltinSandboxRelayOptions,
): Promise<BuiltinSandboxRelay> {
  const { bump } = o
  const relayDir = join(o.scratchDir, RELAY_DIRNAME)
  const socketFile = join(o.scratchDir, RELAY_SOCKET_NAME)
  const shown = `${o.mountedAt}/${RELAY_DIRNAME}`
  const controller = new AbortController()
  let token = Buffer.alloc(0)

  const tokenMatches = (presented: string): boolean => {
    const got = Buffer.from(presented, 'utf8')
    return token.length > 0 && got.length === token.length && timingSafeEqual(got, token)
  }
  let serving = 0
  const markWait = (write: (marker: string) => void): void => {
    try {
      withAnchoredDir(relayDir, dir => write(join(dir, RELAY_WAIT_MARKER)))
    } catch {
      bump('workspace.relay.wait_marker_failed')
    }
  }
  const beginWait = (): void => {
    serving += 1
    if (serving === 1) markWait(marker => writeWorkerFile(marker, '', 0o640))
  }
  const endWait = (): void => {
    serving -= 1
    if (serving === 0 && !controller.signal.aborted) markWait(unlinkSync)
  }
  const serve = async (body: Buffer): Promise<RelayReply> => {
    const frame = parseFrame(body)
    if (frame.kind === 'malformed') {
      bump(`${RELAY_DISPATCH_COUNTER_PREFIX}usage_refused`)
      return { exitCode: 2, text: `kovo relay: malformed request: ${frame.why}` }
    }
    if (!tokenMatches(frame.token)) {
      bump('workspace.relay.token_rejected')
      return {
        exitCode: 126,
        text: 'kovo relay: capability token rejected (stale or foreign lease)',
      }
    }
    let r: RelayDispatchResult
    beginWait()
    try {
      r = await o.dispatch(frame.call, controller.signal)
    } catch (err) {
      bump('workspace.relay.dispatch_error')
      const detail = err instanceof Error ? err.message : String(err)
      return { exitCode: 1, text: `${frame.call.builtin}: kovo relay dispatch failed: ${detail}` }
    } finally {
      endWait()
    }
    bump(`${RELAY_DISPATCH_COUNTER_PREFIX}${r.outcome}`)
    return { exitCode: r.exitCode, text: r.text }
  }
  const send = (res: ServerResponse, r: RelayReply): void => {
    if (res.headersSent) return
    res.writeHead(200, { 'content-type': 'application/json', connection: 'close' })
    res.end(JSON.stringify(r))
  }
  const onRequest = (req: IncomingMessage, res: ServerResponse): void => {
    const chunks: Buffer[] = []
    let size = 0
    let over = false
    req.on('error', () => bump('workspace.relay.socket_error'))
    req.on('data', (chunk: Buffer) => {
      if (over) return
      size += chunk.length
      if (size <= MAX_SHELL_COMMAND_BYTES) return void chunks.push(chunk)
      over = true
      bump('workspace.relay.frame_over_ceiling')
      send(res, {
        exitCode: 2,
        text: `kovo relay: request exceeds the ${MAX_SHELL_COMMAND_BYTES}-byte command ceiling (refused, not sliced)`,
      })
    })
    req.on('end', () => {
      if (!over) void serve(Buffer.concat(chunks)).then(r => send(res, r))
    })
  }

  const removeFiles = (): void => {
    try {
      rmSync(socketFile, { force: true })
      rmSync(relayDir, { recursive: true, force: true })
    } catch {
      // A foreign-owned leftover: counted; the scratch's own retention (orphan sweep) reclaims it.
      bump('workspace.relay.cleanup_failed')
    }
  }
  // The listener scope owns the socket handles: `close()` disposes it (tracked sockets destroyed, bounded close).
  const scope = new RunScope()
  try {
    // Non-recursive: a pre-existing (possibly planted) relay dir fails the open closed.
    mkdirSync(relayDir, { mode: 0o750 })
    withAnchoredDir(relayDir, (relay, relayFd) => {
      grantWorkerFd(relayFd, 0o750)
      mkdirSync(join(relay, 'bin'), { mode: 0o750 })
      withAnchoredDir(join(relay, 'bin'), (bin, binFd) => {
        grantWorkerFd(binFd, 0o750)
        for (const builtin of CODING_SWARM_HOST_BUILTINS) {
          const src = shimSource(builtin, `${o.mountedAt}/${RELAY_SOCKET_NAME}`, `${shown}/token`)
          writeWorkerFile(join(bin, builtin), src, 0o750)
        }
      })
    })
    rmSync(socketFile, { force: true })
    await withBindPath(o.scratchDir, RELAY_SOCKET_NAME, async socketPath => {
      await listenDisposable(scope, onRequest, { socketPath })
      grantWorker(socketPath, 0o660)
    })
  } catch (err) {
    await scope.dispose()
    removeFiles()
    throw err
  }
  bump('workspace.relay.opened')

  let closing: Promise<void> | null = null
  return {
    shellPath: `${shown}/bin:${WORKER_IMAGE_SHELL_PATH}`,
    waitMarkerPath: `${shown}/${RELAY_WAIT_MARKER}`,
    rotateToken() {
      if (controller.signal.aborted) throw new Error('kovo relay is closed.')
      // Revoke first: a rotation that fails (hostile leftovers in the scratch) leaves no live token behind.
      token = Buffer.alloc(0)
      const next = randomBytes(32).toString('hex')
      // The previous container could have planted anything under the scratch: anchor on the relay dir fd, create an
      // unpredictable temp `O_EXCL|O_NOFOLLOW`, rename inside that same directory (rename never follows a symlink).
      withAnchoredDir(relayDir, dir => {
        const tmp = join(dir, `token.${randomBytes(16).toString('hex')}.tmp`)
        writeWorkerFile(tmp, `${next}\n`, 0o640)
        renameSync(tmp, join(dir, 'token'))
      })
      token = Buffer.from(next, 'utf8')
      bump('workspace.relay.token_rotated')
    },
    close() {
      closing ??= (async () => {
        controller.abort(new Error('kovo relay closed.'))
        token = Buffer.alloc(0)
        try {
          await scope.dispose()
        } catch {
          // A listener that missed its bounded close deadline: counted, then the files still go.
          bump('workspace.relay.close_failed')
        } finally {
          removeFiles()
        }
      })()
      return closing
    },
  }
}
