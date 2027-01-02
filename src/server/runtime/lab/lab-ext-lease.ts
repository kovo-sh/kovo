/**
 * A scan borrowing a booted lab's own mail catcher and sign-in provider (`lab-ext-service.ts`) for as long as it runs. The
 * records the lab wrote before (seeding, `kovo persona test`) are the ones the scan reads, and what the scan causes stays
 * in the lab afterwards. The scan never starts fakes of its own.
 */
import { realpath } from 'node:fs/promises'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { z } from 'zod'
import { isErr, tryResultAsync } from '../../core/fx/result.ts'
import { labExtServicesBinding } from './lab-ext-binding.ts'
import { LabExternalServicesHost } from './lab-external-host.ts'
import type { LabRunExtServicesBinding } from './lab-run-ext-services.ts'

/** The files of a lab's folder both sides use (`lab-ext-service.ts`). */
export const LAB_EXT_STATE_FILE = 'ext-host-state.json'
export const LAB_EXT_LEASE_SOCKET = 'lease.sock'
/** The one line the service answers a lease connection with. */
const leaseAnswerSchema = z.strictObject({ kind: z.enum(['granted', 'busy']) })
export type LabExtLeaseAnswer = z.infer<typeof leaseAnswerSchema>

/** `none`: no booted lab keeps fakes for this project; `stopped`: its service is down; `busy`: another scan has them. */
export type LabExtLease =
  | { readonly kind: 'leased'; readonly binding: LabRunExtServicesBinding }
  | { readonly kind: 'none' }
  | { readonly kind: 'stopped' }
  | { readonly kind: 'busy' }

/** Who has the records: this scan, this scan while it gives them back, or the lab's own service again. */
type Borrowed =
  | { readonly kind: 'held' }
  | { readonly kind: 'returning'; readonly ended: Promise<void> }
  | { readonly kind: 'returned' }

const errnoOf = (err: unknown): string | undefined => (err as NodeJS.ErrnoException).code

/** The lab's folder `kovo lab boot` linked to the project (`packages/cli/src/lab-ext-state.mjs`); null when none. */
export async function labExtDir(dataDir: string, projectId: string): Promise<string | null> {
  const root = join(dataDir, 'lab-ext')
  try {
    const dir = await realpath(join(root, 'by-project', projectId))
    if (dirname(dir) !== (await realpath(root)))
      throw new Error(
        `lab external services: the folder of project ${projectId} is outside ${root}`,
      )
    return dir
  } catch (err) {
    if (errnoOf(err) === 'ENOENT') return null
    throw err
  }
}

/** Ask the service at `path` for the records: its answer and the open lease connection; null when nothing listens. */
function askForLease(
  path: string,
  signal: AbortSignal,
): Promise<{ readonly socket: Socket; readonly answer: LabExtLeaseAnswer } | null> {
  return new Promise((resolve, reject) => {
    signal.throwIfAborted()
    const socket = connect({ path })
    let line = ''
    const onAbort = (): void => void socket.destroy(signal.reason as Error)
    signal.addEventListener('abort', onAbort, { once: true })
    const settled = (): void => signal.removeEventListener('abort', onAbort)
    // After the answer an error is only the reason of the `close` that follows it.
    socket.on('error', err => {
      settled()
      const code = errnoOf(err)
      if (code === 'ENOENT' || code === 'ECONNREFUSED') resolve(null)
      else reject(err)
    })
    socket.once('close', () => {
      settled()
      reject(new Error('lab external services: the service ended the lease without an answer'))
    })
    // The service writes nothing after its answer; reading on is what notices the end of the connection.
    socket.on('data', chunk => {
      line += String(chunk)
      if (!line.endsWith('\n')) return
      settled()
      try {
        resolve({ socket, answer: leaseAnswerSchema.parse(JSON.parse(line)) })
      } catch (err) {
        socket.destroy()
        reject(err as Error)
      }
    })
  })
}

/** Hand the records back and wait until the service serves them again and ends the lease, at most `timeoutMs`. */
async function handBack(socket: Socket, timeoutMs: number): Promise<void> {
  if (socket.closed) return
  const waited = new AbortController()
  const closed = new Promise<void>(resolve => socket.once('close', () => resolve()))
  socket.write('returned\n')
  try {
    await Promise.race([
      closed,
      delay(timeoutMs, undefined, { signal: waited.signal }).catch(() => undefined),
    ])
  } finally {
    waited.abort()
    socket.destroy()
  }
}

/**
 * Borrow the project's lab records. `timeoutMs` bounds each answer of the service (lending, taking back); `signal` is the
 * run's. `onFailure` hears a failed save, and the service ending the lease early (the lab stopped): the scan then stops
 * writing to the lab's records.
 */
export async function leaseLabExtServices(input: {
  readonly dataDir: string
  readonly projectId: string
  readonly nowMs: () => number
  readonly timeoutMs: number
  readonly signal: AbortSignal
  readonly onFailure: (err: unknown) => void
}): Promise<LabExtLease> {
  const dir = await labExtDir(input.dataDir, input.projectId)
  if (dir === null) return { kind: 'none' }
  const asked = await askForLease(
    join(dir, LAB_EXT_LEASE_SOCKET),
    AbortSignal.any([input.signal, AbortSignal.timeout(input.timeoutMs)]),
  )
  if (asked === null) return { kind: 'stopped' }
  const { socket, answer } = asked
  if (answer.kind === 'busy') {
    socket.destroy()
    return { kind: 'busy' }
  }
  const loaded = await tryResultAsync(
    () =>
      LabExternalServicesHost.load({
        statePath: join(dir, LAB_EXT_STATE_FILE),
        socketDir: dir,
        loopback: 'enabled',
        nowMs: input.nowMs,
      }),
    error => error,
  )
  if (isErr(loaded)) {
    await handBack(socket, input.timeoutMs)
    throw loaded.error
  }
  const host = loaded.value
  let lease: Borrowed = { kind: 'held' }
  // The records are saved and the sockets gone before the lease ends: only then does the service take them back. From then
  // on they are the service's, so nothing is saved a second time, even if the first save failed.
  const close = (): Promise<void> => {
    if (lease.kind === 'returned') return Promise.resolve()
    if (lease.kind === 'returning') return lease.ended
    const ended = host
      .close()
      .finally(() => handBack(socket, input.timeoutMs))
      .finally(() => (lease = { kind: 'returned' }))
    lease = { kind: 'returning', ended }
    return ended
  }
  try {
    const lost = (): void => {
      if (lease.kind !== 'held') return
      host.disown()
      input.onFailure(new Error('the lab ended the lease of its mail and sign-in records'))
    }
    if (socket.closed)
      throw new Error('lab external services: the lab stopped while lending its records')
    socket.once('close', lost)
    const endpoints = await host.start()
    host.persistOnChange(input.onFailure)
    return {
      kind: 'leased',
      binding: labExtServicesBinding({ host, endpoints, signal: input.signal, close }),
    }
  } catch (err) {
    await close()
    throw err
  }
}
