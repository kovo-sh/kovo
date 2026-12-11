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
 *   - Wire: ONE request line `{"v":1,"token","builtin","argv","stdin"?}` and ONE reply line `{"exitCode","text"}`
 *     per connection. A request over the registered command ceiling (`MAX_SHELL_COMMAND_BYTES`) is refused with
 *     `workspace.relay.frame_over_ceiling`, never sliced.
 *   - Telemetry at execution time: each served frame bumps `workspace.relay.dispatch.<DispatchOutcome>`, persisted in
 *     the run's `engineCounters` and read back by `scripts/lib/bench-trajectory-dispatch.mts`.
 *
 * `close()` (workspace release) destroys every open connection, closes the server and removes the socket, token and
 * shims (deterministic, idempotent); cleanup failures are counted (`workspace.relay.cleanup_failed`), never silent.
 */
import { randomBytes, timingSafeEqual } from 'node:crypto'
import {
  chmodSync,
  chownSync,
  closeSync,
  mkdirSync,
  openSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type Socket } from 'node:net'
import { join } from 'node:path'
import { MAX_SHELL_COMMAND_BYTES } from '../../core/budgets/run-safety-budgets-shell.ts'
import { WORKER_UID } from '../../runtime/sandbox/mount-manifest.ts'
import { CODING_SWARM_HOST_BUILTINS } from './builtin-command-parser.ts'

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

// kovo-cap: physical: Linux `sockaddr_un.sun_path` is 108 bytes including the trailing NUL.
const UNIX_SOCKET_PATH_MAX_BYTES = 107
// Byte-identical mirror of the worker image's shell `PATH` (`worker/shell-exec.ts` `DEFAULT_PATH`; the image is built
// from `worker/` alone): `tests/builtin-sandbox-relay.test.ts` pins it against the real `buildShellEnv`.
const WORKER_IMAGE_SHELL_PATH =
  '/opt/kovo-venv/bin:/opt/kovo-worker/node_modules/.bin:/usr/local/bin:/usr/bin:/bin'

/** One builtin invocation the container shell handed to the relay (argv after the builtin name). */
export interface RelayBuiltinCall {
  readonly builtin: string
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

/** The in-container shim: reads the lease token, sends one request frame, prints the reply, exits with its code. */
function shimSource(builtin: string, socketPath: string, tokenPath: string): string {
  const q = (s: string): string => JSON.stringify(s)
  return `#!/usr/bin/env node
'use strict'
const fs = require('node:fs')
const net = require('node:net')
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
  const sock = net.connect(${q(socketPath)}, () => sock.end(JSON.stringify(frame) + '\\n'))
  const chunks = []
  sock.on('data', c => chunks.push(c))
  sock.on('error', e => fail(127, 'unavailable (' + codeOf(e) + ')'))
  sock.on('end', () => reply(chunks))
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

function parseFrame(line: Buffer): ParsedFrame {
  let raw: unknown
  try {
    raw = JSON.parse(line.toString('utf8'))
  } catch (err) {
    return { kind: 'malformed', why: `request is not JSON (${(err as Error).message})` }
  }
  if (typeof raw !== 'object' || raw === null)
    return { kind: 'malformed', why: 'request is not an object' }
  const f = raw as Record<string, unknown>
  if (f.v !== 1) return { kind: 'malformed', why: 'unsupported request version' }
  if (typeof f.token !== 'string') return { kind: 'malformed', why: 'request carries no token' }
  if (typeof f.builtin !== 'string' || !CODING_SWARM_HOST_BUILTINS.has(f.builtin))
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
  const binDir = join(relayDir, 'bin')
  const tokenFile = join(relayDir, 'token')
  const socketFile = join(o.scratchDir, RELAY_SOCKET_NAME)
  const shown = `${o.mountedAt}/${RELAY_DIRNAME}`
  const controller = new AbortController()
  const conns = new Set<Socket>()
  let token = Buffer.alloc(0)

  const tokenMatches = (presented: string): boolean => {
    const got = Buffer.from(presented, 'utf8')
    return token.length > 0 && got.length === token.length && timingSafeEqual(got, token)
  }
  const serve = async (line: Buffer): Promise<RelayReply> => {
    const frame = parseFrame(line)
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
    try {
      r = await o.dispatch(frame.call, controller.signal)
    } catch (err) {
      bump('workspace.relay.dispatch_error')
      const detail = err instanceof Error ? err.message : String(err)
      return { exitCode: 1, text: `${frame.call.builtin}: kovo relay dispatch failed: ${detail}` }
    }
    bump(`${RELAY_DISPATCH_COUNTER_PREFIX}${r.outcome}`)
    return { exitCode: r.exitCode, text: r.text }
  }
  const reply = (sock: Socket, r: RelayReply): void => {
    if (!sock.destroyed) sock.end(`${JSON.stringify(r)}\n`)
  }
  const onConnection = (sock: Socket): void => {
    if (controller.signal.aborted) return void sock.destroy()
    conns.add(sock)
    sock.on('close', () => conns.delete(sock))
    sock.on('error', () => bump('workspace.relay.socket_error'))
    const chunks: Buffer[] = []
    let size = 0
    let done = false
    sock.on('data', (chunk: Buffer) => {
      if (done) return
      const nl = chunk.indexOf(0x0a)
      const lineEnd = nl === -1 ? size + chunk.length : size + nl
      chunks.push(chunk)
      size += chunk.length
      if (lineEnd > MAX_SHELL_COMMAND_BYTES) {
        done = true
        bump('workspace.relay.frame_over_ceiling')
        return reply(sock, {
          exitCode: 2,
          text: `kovo relay: request exceeds the ${MAX_SHELL_COMMAND_BYTES}-byte command ceiling (refused, not sliced)`,
        })
      }
      if (nl === -1) return
      done = true
      void serve(Buffer.concat(chunks).subarray(0, lineEnd)).then(r => reply(sock, r))
    })
    sock.on('end', () => {
      if (done) return
      done = true
      bump(`${RELAY_DISPATCH_COUNTER_PREFIX}usage_refused`)
      reply(sock, { exitCode: 2, text: 'kovo relay: malformed request: unterminated frame' })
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
  // Half-open: the shim ends its side after the request line; the reply is written after the async dispatch.
  const server = createServer({ allowHalfOpen: true }, onConnection)
  try {
    mkdirSync(binDir, { recursive: true, mode: 0o750 })
    grantWorker(relayDir, 0o750)
    grantWorker(binDir, 0o750)
    for (const builtin of CODING_SWARM_HOST_BUILTINS) {
      const shim = join(binDir, builtin)
      writeFileSync(
        shim,
        shimSource(builtin, `${o.mountedAt}/${RELAY_SOCKET_NAME}`, `${shown}/token`),
      )
      grantWorker(shim, 0o750)
    }
    rmSync(socketFile, { force: true })
    await withBindPath(
      o.scratchDir,
      RELAY_SOCKET_NAME,
      path =>
        new Promise<void>((resolve, reject) => {
          server.once('error', reject)
          server.listen(path, () => {
            server.off('error', reject)
            try {
              grantWorker(path, 0o660)
              resolve()
            } catch (err) {
              reject(err)
            }
          })
        }),
    )
  } catch (err) {
    server.close()
    removeFiles()
    throw err
  }
  server.on('error', () => bump('workspace.relay.server_error'))
  bump('workspace.relay.opened')

  let closing: Promise<void> | null = null
  return {
    shellPath: `${shown}/bin:${WORKER_IMAGE_SHELL_PATH}`,
    rotateToken() {
      if (controller.signal.aborted) throw new Error('kovo relay is closed.')
      const next = randomBytes(32)
      const tmp = `${tokenFile}.${process.pid}.tmp`
      writeFileSync(tmp, `${next.toString('hex')}\n`, { mode: 0o600 })
      grantWorker(tmp, 0o640)
      renameSync(tmp, tokenFile)
      token = Buffer.from(next.toString('hex'), 'utf8')
      bump('workspace.relay.token_rotated')
    },
    close() {
      closing ??= (async () => {
        controller.abort(new Error('kovo relay closed.'))
        token = Buffer.alloc(0)
        for (const sock of conns) sock.destroy()
        await new Promise<void>(resolve => server.close(() => resolve()))
        removeFiles()
      })()
      return closing
    },
  }
}
