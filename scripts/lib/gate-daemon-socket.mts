/**
 * The gate daemon's ONE socket-file identity primitive, shared by the client (wedged-socket release, QA f25ef5ceb) and
 * the server (retire / stale-socket reclaim, QA 36471066e). A socket path is acted on only as a compare-and-swap on
 * the exact file (dev/ino) observed earlier, never a check-then-unlink: a successor daemon that rebound the path in
 * between keeps its socket.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { chmodSync, linkSync, lstatSync, renameSync, unlinkSync } from 'node:fs'
import { createConnection, type Server } from 'node:net'
import { dirname, join } from 'node:path'

/** The exact socket file a path named when it was observed (null: nothing there). */
export interface SocketIdentity {
  readonly dev: number
  readonly ino: number
}

const isErrno = (err: unknown, code: string): boolean =>
  (err as NodeJS.ErrnoException | null)?.code === code

export function observeSocket(socketPath: string): SocketIdentity | null {
  try {
    const st = lstatSync(socketPath)
    return { dev: st.dev, ino: st.ino }
  } catch (err) {
    if (isErrno(err, 'ENOENT')) return null
    throw err
  }
}

export function sameSocket(a: SocketIdentity | null, b: SocketIdentity | null): boolean {
  return a !== null && b !== null && a.dev === b.dev && a.ino === b.ino
}

export type ObservedSocketRelease = 'released' | 'successor_kept' | 'absent' | 'unobserved'

/**
 * Remove `socketPath` iff it still is the `observed` file: the path is atomically renamed to a private tomb, and only
 * when the tomb IS that file is it removed. A successor that rebound the path in between is linked back (no-clobber:
 * a still newer successor wins) and survives.
 */
export function releaseObservedSocket(
  socketPath: string,
  observed: SocketIdentity | null,
): ObservedSocketRelease {
  if (observed === null) return 'unobserved'
  const tomb = `${socketPath}.tomb-${process.pid}-${randomUUID()}`
  try {
    renameSync(socketPath, tomb)
  } catch (err) {
    if (isErrno(err, 'ENOENT')) return 'absent'
    throw err
  }
  if (sameSocket(observeSocket(tomb), observed)) {
    unlinkSync(tomb)
    return 'released'
  }
  try {
    linkSync(tomb, socketPath)
  } catch (err) {
    if (!isErrno(err, 'EEXIST')) throw err
  } finally {
    unlinkSync(tomb)
  }
  return 'successor_kept'
}

/** `true` when a live daemon answers on `socketPath`; `false` on ENOENT/ECONNREFUSED (a stale socket file). */
function socketIsLive(socketPath: string): Promise<boolean> {
  return new Promise((done, fail) => {
    const probe = createConnection(socketPath)
    probe.once('connect', () => {
      probe.destroy()
      done(true)
    })
    probe.once('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'ECONNREFUSED' || err.code === 'ENOENT') done(false)
      else fail(err)
    })
  })
}

function listen(server: Server, socketPath: string): Promise<void> {
  return new Promise((done, fail) => {
    server.once('error', fail)
    server.listen(socketPath, () => {
      server.off('error', fail)
      done()
    })
  })
}

/** Publish the bound socket under `socketPath` without clobbering (link fails EEXIST when anything is there). */
function linkNoClobber(boundPath: string, socketPath: string): boolean {
  try {
    linkSync(boundPath, socketPath)
    return true
  } catch (err) {
    if (isErrno(err, 'EEXIST')) return false
    throw err
  }
}

/**
 * Bind the socket (0600) and return the identity of the file it published at `socketPath`; `null` when another live
 * daemon (or a successor that won the path meanwhile) owns it. The server listens on a private path that is then
 * hard-linked into place and unlinked, so Node's close-time unlink (by NAME, not by file) never removes whatever a
 * successor bound at `socketPath`: the public path is only ever removed by `releaseObservedSocket` (QA 36471066e).
 */
export async function bindSocket(
  server: Server,
  socketPath: string,
): Promise<SocketIdentity | null> {
  // Same private dir (hard-linkable), and no longer than the public name: a unix socket path is capped at ~108 bytes.
  const boundPath = join(dirname(socketPath), `.b${randomBytes(4).toString('hex')}`)
  await listen(server, boundPath)
  try {
    chmodSync(boundPath, 0o600)
    const own = observeSocket(boundPath)
    if (own === null)
      throw new Error(`gate-daemon: bound socket ${boundPath} vanished before publish`)
    if (!linkNoClobber(boundPath, socketPath)) {
      // Reclaim only the exact stale file probed dead: a daemon that rebinds the path meanwhile keeps its socket.
      const stale = observeSocket(socketPath)
      if (stale !== null && (await socketIsLive(socketPath))) return null
      if (releaseObservedSocket(socketPath, stale) === 'successor_kept') return null
      if (!linkNoClobber(boundPath, socketPath)) return null
    }
    return own
  } finally {
    unlinkSync(boundPath)
  }
}
