/**
 * Short AF_UNIX socket directories for lab sidecars and a kernel-held lab-network liveness lock.
 *
 * `sockaddr_un.sun_path` holds 108 bytes on Linux (104 on macOS) including the trailing NUL, so a socket
 * under a deep run scratch root fails `bind()` with `EINVAL`/`ENAMETOOLONG`. Every lab socket dir is kept
 * under {@link LAB_SOCKET_DIR_MAX_BYTES} so any `<dir>/<name>.sock` child stays within the limit.
 *
 * DooD (Docker-outside-of-Docker) semantics: a bind-mount `source` is resolved by the daemon on the host, so
 * `baseDir` MUST be a path that is identical inside the Kovo process and on the Docker host (the operator's
 * shared scratch mount), and short. AF_UNIX sockets only cross a bind mount when both peers share the same
 * kernel (Linux Docker); Docker Desktop's VM file sharing does not carry socket inodes.
 *
 * Peer access: `connect()` on a path socket needs search (`x`) permission on every directory of the path and
 * write permission on the socket inode. A `:ro` bind mount does NOT block `connect()` (it only blocks creating
 * new inodes such as `bind()`), so a non-root sidecar (e.g. `65534:65534`) reaches a host-owned socket through
 * a read-only mount when the dir grants others search-only (`0711`, no listing) and the socket is `0666`. An
 * `owner_only` dir (`0700`) is reachable only by the creating uid (or root).
 */
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, rmSync, unlinkSync } from 'node:fs'
import { connect } from 'node:net'
import { basename, dirname, join } from 'node:path'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import { listenDisposable } from '../disposable-handles.ts'

// kovo-cap: physical: Linux `sockaddr_un.sun_path` is 108 bytes including the trailing NUL.
const UNIX_SOCKET_PATH_MAX_BYTES = 107
// kovo-cap: physical: dir budget leaving >= 43 bytes of `sun_path` for `/<name>.sock` (macOS allows 103).
const LAB_SOCKET_DIR_MAX_BYTES = 63
const LAB_SOCKET_DIR_PREFIX = 'kl-'
const SOCKET_NAME = /^[a-z0-9][a-z0-9._-]*\.sock$/

/** Who connects to sockets in the dir: only the creating uid, or a different (non-root) container uid. */
export type LabSocketDirAccess = { kind: 'owner_only' } | { kind: 'foreign_uid_peer' }

const DIR_MODE: Record<LabSocketDirAccess['kind'], number> = {
  owner_only: 0o700,
  foreign_uid_peer: 0o711,
}

export interface LabSocketDir {
  readonly dir: string
  readonly access: LabSocketDirAccess
  /** Child socket path; throws when `name` is unsafe or the path would exceed `sun_path`. */
  socketPath(name: string): string
  /** Remove the dir and every socket in it (idempotent). */
  remove(): void
}

/** Validate a child socket path against the `sun_path` limit. */
function labSocketPath(dir: string, name: string): string {
  if (!SOCKET_NAME.test(name)) throw new Error(`Unsafe lab socket name "${name}" rejected.`)
  const path = join(dir, name)
  const bytes = Buffer.byteLength(path)
  if (bytes > UNIX_SOCKET_PATH_MAX_BYTES) {
    throw new Error(
      `Lab socket path ${path} is ${bytes}B; AF_UNIX sun_path allows ${UNIX_SOCKET_PATH_MAX_BYTES}B.`,
    )
  }
  return path
}

/**
 * Create a fresh short socket dir `<baseDir>/kl-XXXXXX` (mode per `access`). Fails closed when `baseDir`
 * is too long for the dir to stay under {@link LAB_SOCKET_DIR_MAX_BYTES}: pass a shorter DooD-shared base.
 */
export function createLabSocketDir(input: {
  baseDir: string
  access: LabSocketDirAccess
}): LabSocketDir {
  const projected = Buffer.byteLength(join(input.baseDir, `${LAB_SOCKET_DIR_PREFIX}XXXXXX`))
  if (projected > LAB_SOCKET_DIR_MAX_BYTES) {
    throw new Error(
      `Lab socket base dir ${input.baseDir} yields ${projected}B socket dirs (max ${LAB_SOCKET_DIR_MAX_BYTES}B); ` +
        'use a shorter host-shared base so child sockets fit AF_UNIX sun_path.',
    )
  }
  mkdirSync(input.baseDir, { recursive: true, mode: 0o755 })
  const dir = mkdtempSync(join(input.baseDir, LAB_SOCKET_DIR_PREFIX))
  chmodSync(dir, DIR_MODE[input.access.kind])
  return {
    dir,
    access: input.access,
    socketPath: name => labSocketPath(dir, name),
    remove: () => rmSync(dir, { recursive: true, force: true }),
  }
}

export type StaleUnixSocketProbe =
  | { kind: 'absent' }
  | { kind: 'live' }
  | { kind: 'stale_removed'; inode: number }

function lstatOrNull(path: string): ReturnType<typeof lstatSync> | null {
  try {
    return lstatSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/** Connect once: `true` when a listener accepts, `false` on `ECONNREFUSED`/`ENOENT`; other errors propagate. */
function unixSocketAccepts(path: string): Promise<boolean> {
  return new Promise((resolve, reject) => {
    const probe = connect({ path })
    probe.once('connect', () => {
      probe.destroy()
      resolve(true)
    })
    probe.once('error', (err: NodeJS.ErrnoException) => {
      probe.destroy()
      if (err.code === 'ECONNREFUSED' || err.code === 'ENOENT') resolve(false)
      else
        reject(
          new Error(`AF_UNIX probe of ${path} failed (${err.code ?? 'unknown'}): ${err.message}`),
        )
    })
  })
}

/**
 * Probe the AF_UNIX socket at `socketPath`: `live` when a listener accepts, `absent` when nothing is there,
 * `stale_removed` after unlinking a socket inode whose holder died (`ECONNREFUSED`). Never follows symlinks
 * and never removes a non-socket (fails closed). The unlink re-checks the probed inode, so a racer that
 * re-bound the path in between keeps its fresh socket.
 */
export async function probeAndCleanupStaleUnixSocket(
  socketPath: string,
): Promise<StaleUnixSocketProbe> {
  const before = lstatOrNull(socketPath)
  if (!before) return { kind: 'absent' }
  if (!before.isSocket()) {
    throw new Error(
      `Refusing to treat ${socketPath} as a socket: it is not an AF_UNIX socket inode.`,
    )
  }
  if (await unixSocketAccepts(socketPath)) return { kind: 'live' }
  const after = lstatOrNull(socketPath)
  if (!after) return { kind: 'absent' }
  if (after.ino !== before.ino || after.dev !== before.dev) return { kind: 'live' }
  unlinkSync(socketPath)
  return { kind: 'stale_removed', inode: Number(before.ino) }
}

export const LAB_NETWORK_LOCK_HELD = 'LAB_NETWORK_LOCK_HELD'

export class LabNetworkLockHeldError extends Error {
  readonly code = LAB_NETWORK_LOCK_HELD
  readonly lockSocketPath: string
  constructor(lockSocketPath: string) {
    super(`${LAB_NETWORK_LOCK_HELD}: a live holder is listening on ${lockSocketPath}.`)
    this.name = 'LabNetworkLockHeldError'
    this.lockSocketPath = lockSocketPath
  }
}

export interface LabNetworkLivenessLock {
  readonly lockSocketPath: string
  /** Stale holder sockets unlinked on the way to this acquisition. */
  readonly staleRecovered: number
  /** Close the listener; the kernel releases the address and the socket file is unlinked. Idempotent. */
  release(): Promise<void>
}

/**
 * Acquire the lab-network liveness lock by binding a listening AF_UNIX socket at `lockSocketPath`. The kernel
 * holds it exactly as long as the listener lives (no PID file, immune to PID reuse). On `EADDRINUSE` the path
 * is probed: a live listener means another holder owns it ({@link LabNetworkLockHeldError}); a refused
 * connection means the holder died, so its stale socket is unlinked and the bind retried. Each retry follows
 * the removal of a distinct dead inode. Release is also deferred onto `host`.
 */
export async function acquireLabNetworkLivenessLock(
  lockSocketPath: string,
  host: TeardownHost,
): Promise<LabNetworkLivenessLock> {
  labSocketPath(dirname(lockSocketPath), basename(lockSocketPath))
  let staleRecovered = 0
  for (;;) {
    try {
      const listener = await listenDisposable(host, (_req, res) => res.end(), {
        socketPath: lockSocketPath,
      })
      chmodSync(lockSocketPath, 0o600)
      return { lockSocketPath, staleRecovered, release: listener.close }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EADDRINUSE') throw err
    }
    const probe = await probeAndCleanupStaleUnixSocket(lockSocketPath)
    if (probe.kind === 'live') throw new LabNetworkLockHeldError(lockSocketPath)
    if (probe.kind === 'stale_removed') staleRecovered += 1
  }
}
