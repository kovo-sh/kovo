/**
 * Typestate QMP session of a snapshot-fork VM over the shared line client (`packages/cli/src/runtime/qmp.mjs`).
 *
 * - `QmpLiveSession` runs the closed {@link QmpLiveCommands} table and one `migrateOnce`. A second `migrate` on a VM that
 *   already migrated corrupts the snapshot, so `migrate` is no `execute` command, `migrateOnce` works once, and its
 *   success hands over a `QmpPostMigrateSession` that has no migrate at all; the live session answers nothing after it.
 * - Correlation: every request carries an `id` the reply must echo. The line client alone pairs replies by order, so an
 *   answer that arrives after its timeout would pass for the next command's. A missed, foreign or malformed reply poisons
 *   the session (`poisoned: true`): it is closed and never answers `ok` again. Its `cause` says whether the wire was lost
 *   or lied: only after a lost one ({@link qmpConnectionLost}) may a new connection to the same VM be asked again.
 * - Every session opens with `events` and `x-ignore-shared` on, so a capture and its restore always agree on them.
 */
import { channel } from 'node:diagnostics_channel'
import { StringDecoder } from 'node:string_decoder'
import { openQmpSession } from '../../../../../packages/cli/src/runtime/qmp.mjs'
import type { QmpSession, QmpStream } from '../../../../../packages/cli/src/runtime/qmp.mjs'
import { assertVmFileMigrationUri } from '../sandbox-rule-vm.ts'
import type { VmFileMigrationUri } from '../sandbox-rule-vm.ts'

const migrateCompleted = channel('lab.vm.qmp_migrate_completed')

/** Why a session is over. */
type QmpPoisonCause =
  /** The peer or the kernel ended the connection. */
  | 'disconnected'
  /** No greeting or reply in time: a command may still take effect. */
  | 'unanswered'
  /** What arrived is no QMP, or answers another request: nothing the peer says counts. */
  | 'protocol'
  /** The snapshot migration went out of sight: the VM's state is unknown. */
  | 'migration'
  /** This side closed it. */
  | 'closed'

/** A failed step. `poisoned`: request and reply can no longer be paired (or the VM's state is unknown); start over. */
export type QmpFailure = { readonly kind: 'error'; readonly reason: string } & (
  | { readonly poisoned: false }
  | { readonly poisoned: true; readonly cause: QmpPoisonCause }
)

/** Whether the connection was lost with the VM possibly intact, and nothing it said was wrong. */
export function qmpConnectionLost(failure: QmpFailure): boolean {
  if (!failure.poisoned) return false
  switch (failure.cause) {
    case 'disconnected':
    case 'unanswered':
      return true
    case 'protocol':
    case 'migration':
    case 'closed':
      return false
    default:
      return assertNever(failure.cause)
  }
}

export type QmpResult = { readonly kind: 'ok'; readonly value: unknown } | QmpFailure

export interface QmpEvent {
  readonly event: string
  readonly data: Readonly<Record<string, unknown>>
}
export type QmpEventResult = { readonly kind: 'ok'; readonly event: QmpEvent } | QmpFailure

type QmpLiveCommand =
  | 'query-status'
  | 'query-migrate'
  | 'stop'
  | 'cont'
  | 'quit'
  | 'migrate-incoming'
/** Every command a live session runs, with its exact arguments. */
export type QmpLiveCommands = {
  readonly [K in QmpLiveCommand]: K extends 'migrate-incoming'
    ? { readonly uri: VmFileMigrationUri }
    : Record<string, never>
}
const LIVE_COMMANDS: ReadonlySet<string> = new Set<QmpLiveCommand>([
  'query-status',
  'query-migrate',
  'stop',
  'cont',
  'quit',
  'migrate-incoming',
])

export interface QmpLiveSession {
  readonly state: 'live'
  execute<K extends keyof QmpLiveCommands>(command: K, args: QmpLiveCommands[K]): Promise<QmpResult>
  /** Write the whole VM state to `uri`; resolves once QEMU reports the migration completed. Works once. */
  migrateOnce(uri: VmFileMigrationUri, signal: AbortSignal): Promise<QmpMigrateResult>
  /** The next `name` event received after this call (call it before the command that causes the event). */
  waitForEvent(name: string, signal: AbortSignal): Promise<QmpEventResult>
  close(): void
}

/** The only session left after a completed migration. */
export interface QmpPostMigrateSession {
  readonly state: 'post_migrate'
  queryStatus(): Promise<QmpResult>
  quit(): Promise<QmpResult>
  close(): void
}

export type QmpMigrateResult =
  | { readonly kind: 'ok'; readonly session: QmpPostMigrateSession }
  | QmpFailure

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** The first thing that ended a connection. */
interface QmpEnd {
  readonly cause: QmpPoisonCause
  readonly reason: string
}
type EventWaiter = { accept(event: QmpEvent): boolean; closed(end: QmpEnd): void }

const poisoned = ({ cause, reason }: QmpEnd): QmpFailure => ({
  ...{ kind: 'error', reason },
  ...{ poisoned: true, cause },
})

/** The stream the line client sees: requests gain an `id`, replies must echo it, events are taken out. */
class CorrelatedStream implements QmpStream {
  readonly #raw: QmpStream
  readonly #decoder = new StringDecoder('utf8')
  readonly #data = new Set<(chunk: Buffer | string) => void>()
  readonly #waiters = new Set<EventWaiter>()
  #buffer = ''
  #issued = 0
  #answered = 0
  #dead: QmpEnd | null = null

  constructor(raw: QmpStream) {
    this.#raw = raw
    raw.on('data', chunk => this.#read(chunk))
    raw.on('error', err => this.kill('disconnected', `QMP connection error: ${err.message}`))
    raw.on('close', () => this.kill('disconnected', 'QMP connection closed'))
  }

  /** Why no later reply can be trusted, or `null`. */
  get dead(): QmpEnd | null {
    return this.#dead
  }

  /** The latest request got no reply. */
  get unanswered(): boolean {
    return this.#answered !== this.#issued
  }

  /** End the session for good; every event waiter hears why. Answers what ended it first. */
  kill(cause: QmpPoisonCause, reason: string): QmpEnd {
    if (this.#dead !== null) return this.#dead
    const end: QmpEnd = { cause, reason }
    this.#dead = end
    for (const waiter of this.#waiters) waiter.closed(end)
    this.#waiters.clear()
    this.#raw.destroy()
    return end
  }

  addWaiter(waiter: EventWaiter): () => void {
    this.#waiters.add(waiter)
    return () => this.#waiters.delete(waiter)
  }

  write(text: string): unknown {
    const request = JSON.parse(text) as Record<string, unknown>
    this.#issued += 1
    return this.#raw.write(`${JSON.stringify({ ...request, id: this.#issued })}\n`)
  }

  on(event: 'data', cb: (chunk: Buffer | string) => void): unknown
  on(event: 'error', cb: (err: Error) => void): unknown
  on(event: 'close', cb: () => void): unknown
  on(
    ...[event, cb]:
      | [event: 'data', cb: (chunk: Buffer | string) => void]
      | [event: 'error', cb: (err: Error) => void]
      | [event: 'close', cb: () => void]
  ): unknown {
    switch (event) {
      case 'data':
        return this.#data.add(cb)
      case 'error':
        return this.#raw.on('error', cb)
      case 'close':
        return this.#raw.on('close', cb)
      default:
        return assertNever(event)
    }
  }

  /** The line client gives up on its own only over a missing reply; {@link CorrelatedQmp.close} is this side's close. */
  destroy(): unknown {
    return this.#issued === 0 || this.unanswered
      ? this.kill('unanswered', `QMP sent no reply to request ${this.#issued} in time`)
      : this.kill('closed', 'QMP session closed')
  }

  #read(chunk: Buffer | string): void {
    this.#buffer += typeof chunk === 'string' ? chunk : this.#decoder.write(chunk)
    for (;;) {
      const nl = this.#buffer.indexOf('\n')
      if (nl < 0 || this.#dead !== null) return
      const line = this.#buffer.slice(0, nl).trim()
      this.#buffer = this.#buffer.slice(nl + 1)
      if (line.length > 0) this.#line(line)
    }
  }

  #garbled(reason: string): void {
    this.kill('protocol', reason)
  }

  #line(line: string): void {
    let message: unknown
    try {
      message = JSON.parse(line)
    } catch (err) {
      return this.#garbled(`QMP sent malformed JSON: ${err instanceof Error ? err.message : err}`)
    }
    if (!isRecord(message)) return this.#garbled('QMP sent a message that is no object')
    if (typeof message.event === 'string') {
      const event = { event: message.event, data: isRecord(message.data) ? message.data : {} }
      for (const waiter of [...this.#waiters])
        if (waiter.accept(event)) this.#waiters.delete(waiter)
      return
    }
    if (!('QMP' in message)) {
      if (message.id !== this.#issued || !this.unanswered)
        return this.#garbled(
          `QMP reply id ${JSON.stringify(message.id)} does not answer request ${this.#issued}`,
        )
      this.#answered = this.#issued
    }
    for (const listener of this.#data) listener(`${line}\n`)
  }
}

/** The commands of one connection, strictly one at a time, with the poison verdict of each. */
class CorrelatedQmp {
  readonly #wire: CorrelatedStream
  readonly #inner: QmpSession
  #tail: Promise<unknown> = Promise.resolve()

  constructor(wire: CorrelatedStream, inner: QmpSession) {
    this.#wire = wire
    this.#inner = inner
  }

  run(command: string, args: Record<string, unknown>): Promise<QmpResult> {
    const step = async (): Promise<QmpResult> => {
      if (this.#wire.dead !== null) return poisoned(this.#wire.dead)
      const bare = Object.keys(args).length === 0
      const reply = await this.#inner.execute(command, bare ? undefined : args)
      if (reply.kind === 'ok') return reply
      // An answered request that failed is QEMU's own refusal: the session is still in step.
      if (!this.#wire.unanswered) return { ...reply, poisoned: false }
      const end = this.#wire.kill('unanswered', reply.reason)
      // The line client knows which command was not answered, and for how long.
      return poisoned(end.cause === 'unanswered' ? { ...end, reason: reply.reason } : end)
    }
    const result = this.#tail.then(step)
    this.#tail = result
    return result
  }

  /** The next event `match` accepts; an abort leaves the session usable. */
  waitFor(match: (event: QmpEvent) => boolean, signal: AbortSignal): Promise<QmpEventResult> {
    return new Promise(resolve => {
      if (this.#wire.dead !== null) return resolve(poisoned(this.#wire.dead))
      if (signal.aborted) return resolve(aborted(signal))
      const settle = (result: QmpEventResult): void => {
        signal.removeEventListener('abort', onAbort)
        resolve(result)
      }
      const onAbort = (): void => {
        remove()
        settle(aborted(signal))
      }
      const remove = this.#wire.addWaiter({
        accept: event => {
          if (!match(event)) return false
          settle({ kind: 'ok', event })
          return true
        },
        closed: end => settle(poisoned(end)),
      })
      signal.addEventListener('abort', onAbort, { once: true })
    })
  }

  poison(cause: QmpPoisonCause, reason: string): QmpFailure {
    this.#wire.kill(cause, reason)
    return poisoned({ cause, reason })
  }

  close(): void {
    this.#wire.kill('closed', 'QMP session closed')
    this.#inner.close()
  }
}

function aborted(signal: AbortSignal): QmpFailure {
  const { reason } = signal as { reason: unknown }
  const detail = reason instanceof Error ? reason.message : String(reason)
  return { kind: 'error', reason: `QMP wait aborted: ${detail}`, poisoned: false }
}

type MigrationEnd = 'completed' | 'failed' | 'cancelled'
const MIGRATION_ENDS: ReadonlySet<unknown> = new Set<MigrationEnd>([
  'completed',
  'failed',
  'cancelled',
])

async function migrate(
  qmp: CorrelatedQmp,
  uri: VmFileMigrationUri,
  signal: AbortSignal,
): Promise<QmpMigrateResult> {
  // Listen before asking: a small VM completes before the command's own reply is read.
  const waiting = new AbortController()
  const ended = qmp.waitFor(
    e => e.event === 'MIGRATION' && MIGRATION_ENDS.has(e.data.status),
    AbortSignal.any([signal, waiting.signal]),
  )
  const started = await qmp.run('migrate', { uri })
  if (started.kind === 'error') {
    waiting.abort(new Error('migrate was refused'))
    await ended
    return started
  }
  const end = await ended
  // QEMU is still writing the snapshot: nothing may follow on this session.
  if (end.kind === 'error') return qmp.poison('migration', end.reason)
  const { status } = end.event.data
  if (status !== 'completed')
    return { kind: 'error', reason: `migration ${String(status)}`, poisoned: false }
  migrateCompleted.publish({ by: 1 })
  return {
    kind: 'ok',
    session: {
      state: 'post_migrate',
      queryStatus: () => qmp.run('query-status', {}),
      quit: () => qmp.run('quit', {}),
      close: () => qmp.close(),
    },
  }
}

function liveSession(qmp: CorrelatedQmp): QmpLiveSession {
  let migrated = false
  const spent = (what: string): QmpFailure => ({
    kind: 'error',
    reason: `${what} refused: this session already ran its one migrate`,
    poisoned: false,
  })
  return {
    state: 'live',
    execute: async (command, args) => {
      if (migrated) return spent(command)
      if (!LIVE_COMMANDS.has(command))
        return { kind: 'error', reason: `QMP command ${command} is not allowed`, poisoned: false }
      if ('uri' in args) assertVmFileMigrationUri(String(args.uri))
      return qmp.run(command, args)
    },
    migrateOnce: async (uri, signal) => {
      if (migrated) return spent('migrate')
      assertVmFileMigrationUri(uri)
      if (signal.aborted) return aborted(signal)
      migrated = true
      return migrate(qmp, uri, signal)
    },
    waitForEvent: (name, signal) => qmp.waitFor(e => e.event === name, signal),
    close: () => qmp.close(),
  }
}

/** Negotiate QMP on a connected stream and turn on the capabilities every snapshot needs. */
export async function openCorrelatedQmpSession(
  stream: QmpStream,
  opts: { readonly replyTimeoutMs: number },
): Promise<{ readonly kind: 'ok'; readonly session: QmpLiveSession } | QmpFailure> {
  const wire = new CorrelatedStream(stream)
  const opened = await openQmpSession(wire, { timeoutMs: opts.replyTimeoutMs })
  if (opened.kind === 'error') {
    const { cause } = wire.kill('unanswered', opened.reason)
    return poisoned({ cause, reason: opened.reason })
  }
  const qmp = new CorrelatedQmp(wire, opened.session)
  const enabled = await qmp.run('migrate-set-capabilities', {
    capabilities: ['events', 'x-ignore-shared'].map(capability => ({ capability, state: true })),
  })
  if (enabled.kind === 'error') {
    qmp.close()
    return enabled
  }
  return { kind: 'ok', session: liveSession(qmp) }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled QMP case ${JSON.stringify(value)}`)
}
