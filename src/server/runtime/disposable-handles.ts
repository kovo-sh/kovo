/**
 * Disposable OS handles bound to a {@link TeardownHost} (a `RunScope`, or a test context via `t.after`).
 *
 * - `listenDisposable`: loopback HTTP (or host Unix-socket) listener with `keepAliveTimeout = 0`; every raw socket (including ones
 *   detached by an `upgrade`, which `closeAllConnections()` never sees) is tracked and destroyed at teardown,
 *   and `close()` must finish inside a short unref'd deadline or teardown fails loudly.
 * - `listenDisposableStream`: the same contract for a raw (non-HTTP) TCP or Unix-socket stream server, e.g. a lab
 *   sensor's host stream: live streams are destroyed at teardown before `close()` (which unlinks a socket path).
 * - `spawnDisposable`: child spawned as its own process-group leader (`detached: true`); teardown signals the
 *   whole group (`SIGTERM`, grace, then `SIGKILL`) so grandchildren are reaped too. `ESRCH` means clean.
 */
import { spawn, type ChildProcess, type SpawnOptions } from 'node:child_process'
import { createServer, Server, type RequestListener } from 'node:http'
import { createServer as createStreamServer } from 'node:net'
import type { AddressInfo, Socket } from 'node:net'
import { setTimeout as delay } from 'node:timers/promises'
import type { TeardownHost } from '../core/fx/run-scope.ts'

const LISTENER_CLOSE_DEADLINE_MS = 1_000
const GROUP_KILL_GRACE_MS = 2_000
const GROUP_EXIT_POLL_MS = 20

export interface DisposableListener {
  readonly server: Server
  readonly port: number
  readonly origin: string
  /** Idempotent: destroy tracked sockets, `closeAllConnections()`, await `close()` within the deadline. */
  close(): Promise<void>
}

/** A listener bound to a host Unix socket path (no TCP port/origin). */
export interface DisposableUnixListener {
  readonly server: Server
  readonly socketPath: string
  /** Idempotent: same teardown contract as {@link DisposableListener.close}. */
  close(): Promise<void>
}

export interface ListenDisposableOptions {
  readonly host?: string
  /** Defaults to `0` (ephemeral). */
  readonly port?: number
  readonly closeDeadlineMs?: number
}

export interface ListenDisposableUnixOptions {
  readonly socketPath: string
  readonly closeDeadlineMs?: number
}

export function listenDisposable(
  host: TeardownHost,
  handlerOrServer: RequestListener | Server,
  opts?: ListenDisposableOptions,
): Promise<DisposableListener>
export function listenDisposable(
  host: TeardownHost,
  handlerOrServer: RequestListener | Server,
  opts: ListenDisposableUnixOptions,
): Promise<DisposableUnixListener>
export async function listenDisposable(
  host: TeardownHost,
  handlerOrServer: RequestListener | Server,
  opts: ListenDisposableOptions | ListenDisposableUnixOptions = {},
): Promise<DisposableListener | DisposableUnixListener> {
  const server = handlerOrServer instanceof Server ? handlerOrServer : createServer(handlerOrServer)
  const deadlineMs = opts.closeDeadlineMs ?? LISTENER_CLOSE_DEADLINE_MS
  server.keepAliveTimeout = 0
  const sockets = new Set<Socket>()
  server.on('connection', (socket: Socket) => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
  })
  const bind = (listen: (onListening: () => void) => void): Promise<void> =>
    new Promise<void>((resolve, reject) => {
      server.once('error', reject)
      listen(() => {
        server.off('error', reject)
        resolve()
      })
    })
  let closing: Promise<void> | null = null
  const closeAs = (label: string) => (): Promise<void> =>
    (closing ??= closeWithin(server, sockets, deadlineMs, label))
  if ('socketPath' in opts) {
    const { socketPath } = opts
    await bind(onListening => server.listen(socketPath, onListening))
    const close = closeAs(socketPath)
    host.defer(close)
    return { server, socketPath, close }
  }
  const bindHost = opts.host ?? '127.0.0.1'
  await bind(onListening => server.listen(opts.port ?? 0, bindHost, onListening))
  const port = portOf(server)
  const close = closeAs(`${bindHost}:${port}`)
  host.defer(close)
  return { server, port, origin: `http://${bindHost}:${port}`, close }
}

/** A raw stream listener: `port` for TCP, `socketPath` for a Unix socket. */
export type DisposableStreamListener =
  | { readonly kind: 'tcp'; readonly port: number; close(): Promise<void> }
  | { readonly kind: 'unix'; readonly socketPath: string; close(): Promise<void> }

export type ListenDisposableStreamOptions = (
  | ListenDisposableOptions
  | ListenDisposableUnixOptions
) & {
  /** `true`: a peer that ended its side can still be written to, and `onConnection` ends the stream (default `false`). */
  readonly allowHalfOpen?: boolean
}

/** Bind a raw stream server (TCP on `host`/`port`, or a Unix `socketPath`); `onConnection` owns each stream. */
export async function listenDisposableStream(
  host: TeardownHost,
  onConnection: (socket: Socket) => void,
  opts: ListenDisposableStreamOptions,
): Promise<DisposableStreamListener> {
  const server = createStreamServer({ allowHalfOpen: opts.allowHalfOpen ?? false }, onConnection)
  const deadlineMs = opts.closeDeadlineMs ?? LISTENER_CLOSE_DEADLINE_MS
  const sockets = new Set<Socket>()
  server.on('connection', (socket: Socket) => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    const onListening = (): void => {
      server.off('error', reject)
      resolve()
    }
    if ('socketPath' in opts) server.listen(opts.socketPath, onListening)
    else server.listen(opts.port ?? 0, opts.host ?? '127.0.0.1', onListening)
  })
  const label =
    'socketPath' in opts ? opts.socketPath : `${opts.host ?? '127.0.0.1'}:${portOf(server)}`
  let closing: Promise<void> | null = null
  const close = (): Promise<void> =>
    (closing ??= (async () => {
      for (const socket of sockets) socket.destroy()
      sockets.clear()
      if (!server.listening) return
      const closed = new Promise<void>((resolve, reject) =>
        server.close(e => (e ? reject(e) : resolve())),
      )
      const timedOut = await Promise.race([
        closed.then(() => false),
        delay(deadlineMs, true, { ref: false }),
      ])
      if (timedOut)
        throw new Error(`listenDisposableStream: ${label} did not close within ${deadlineMs}ms`)
    })())
  host.defer(close)
  return 'socketPath' in opts
    ? { kind: 'unix', socketPath: opts.socketPath, close }
    : { kind: 'tcp', port: portOf(server), close }
}

function portOf(server: { address(): AddressInfo | string | null }): number {
  return (server.address() as AddressInfo).port
}

async function closeWithin(
  server: Server,
  sockets: Set<Socket>,
  deadlineMs: number,
  label: string,
): Promise<void> {
  for (const socket of sockets) socket.destroy()
  sockets.clear()
  server.closeAllConnections()
  if (!server.listening) return
  const closed = new Promise<void>((resolve, reject) =>
    server.close(e => (e ? reject(e) : resolve())),
  )
  const timedOut = await Promise.race([
    closed.then(() => false),
    delay(deadlineMs, true, { ref: false }),
  ])
  if (timedOut) throw new Error(`listenDisposable: ${label} did not close within ${deadlineMs}ms`)
}

export interface SpawnDisposableOptions extends Omit<SpawnOptions, 'detached'> {
  /** Wait between `SIGTERM` and `SIGKILL` to the process group (default 2000ms). */
  readonly graceMs?: number
}

export interface DisposableChild {
  readonly child: ChildProcess
  /**
   * Signal the whole process group (`signal`, default `SIGTERM`), wait up to `graceMs` for it to vanish, then
   * `SIGKILL` it. Idempotent once the group is gone; throws if the group survives `SIGKILL`.
   */
  killGroup(signal?: NodeJS.Signals): Promise<void>
}

export function spawnDisposable(
  host: TeardownHost,
  cmd: string,
  args: readonly string[],
  opts: SpawnDisposableOptions = {},
): DisposableChild {
  const { graceMs = GROUP_KILL_GRACE_MS, ...spawnOpts } = opts
  const child = spawn(cmd, args, { ...spawnOpts, detached: true })
  let gone = child.pid === undefined
  const killGroup = async (signal: NodeJS.Signals = 'SIGTERM'): Promise<void> => {
    const pid = child.pid
    if (gone || pid === undefined) return
    if (!signalGroup(pid, signal) || (await groupExited(pid, graceMs))) return void (gone = true)
    if (!signalGroup(pid, 'SIGKILL') || (await groupExited(pid, graceMs))) return void (gone = true)
    throw new Error(`spawnDisposable: process group ${pid} survived SIGKILL for ${graceMs}ms`)
  }
  host.defer(() => killGroup())
  return { child, killGroup }
}

/**
 * `false` once the group no longer exists (`ESRCH`); any other errno is surfaced. macOS answers `EPERM` while a group
 * holds only finished processes that nobody has collected yet: gone too.
 */
function signalGroup(pid: number, signal: NodeJS.Signals | 0): boolean {
  try {
    process.kill(-pid, signal)
    return true
  } catch (error) {
    const { code } = error as NodeJS.ErrnoException
    if (code === 'ESRCH' || (code === 'EPERM' && process.platform === 'darwin')) return false
    throw error
  }
}

async function groupExited(pid: number, waitMs: number): Promise<boolean> {
  const deadline = Date.now() + waitMs
  while (signalGroup(pid, 0)) {
    if (Date.now() >= deadline) return false
    await delay(GROUP_EXIT_POLL_MS)
  }
  return true
}
