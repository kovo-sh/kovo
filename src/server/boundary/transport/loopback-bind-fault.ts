/**
 * A loopback bind the kernel refused, and the one retry loop every host listener binds through (`layer: boundary`). On
 * port 0 an `EADDRINUSE` says nothing about the caller: the host had no free ephemeral port at that instant (or another
 * socket won the race to `listen`), so it passes on its own.
 */
import { randomInt } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { LAB_LOOPBACK_BIND_RETRY_BACKOFF_MS } from '../../core/budgets/run-safety-budgets-lab.ts'

export type LoopbackBindFaultCode = 'EADDRINUSE' | 'EADDRNOTAVAIL'

/** The raw fields Node puts on a refused bind; one it left out reads `undefined`. */
export interface LoopbackBindFault {
  readonly code: LoopbackBindFaultCode
  readonly errno: number | undefined
  readonly syscall: string | undefined
  readonly address: string | undefined
  readonly port: number | undefined
}

/** The first fault of `codes` in `error`, its causes and its aggregated members; `null` when none of them is one. */
export function loopbackBindFaultOf(
  error: unknown,
  codes: readonly LoopbackBindFaultCode[] = ['EADDRINUSE'],
  seen: Set<unknown> = new Set(),
): LoopbackBindFault | null {
  if (!(error instanceof Error) || seen.has(error)) return null
  seen.add(error)
  const { code, errno, syscall, address, port } = error as NodeJS.ErrnoException & {
    readonly address?: string
    readonly port?: number
  }
  const refused = codes.find(candidate => candidate === code)
  if (refused !== undefined) return { code: refused, errno, syscall, address, port }
  const members: readonly unknown[] = error instanceof AggregateError ? error.errors : []
  for (const inner of [error.cause, ...members]) {
    const fault = loopbackBindFaultOf(inner, codes, seen)
    if (fault !== null) return fault
  }
  return null
}

/** The fault's raw fields as one log token list. */
export const bindFaultText = ({ code, errno, syscall, address, port }: LoopbackBindFault): string =>
  `code=${code} errno=${errno} syscall=${syscall} address=${address} port=${port}`

/** Between half of `baseMs` and all of it, so callers refused together do not come back together. */
export const jitteredBackoffMs = (baseMs: number): number =>
  randomInt(Math.ceil(baseMs / 2), baseMs + 1)

/** Linux's TCP states in kernel enum order, from code 1 (`include/net/tcp_states.h`). */
const TCP_STATES = [
  'ESTABLISHED',
  'SYN_SENT',
  'SYN_RECV',
  'FIN_WAIT1',
  'FIN_WAIT2',
  'TIME_WAIT',
  'CLOSE',
  'CLOSE_WAIT',
  'LAST_ACK',
  'LISTEN',
  'CLOSING',
  'NEW_SYN_RECV',
] as const

/**
 * Sockets per TCP state in the text of `/proc/net/tcp` or `tcp6`, from the hex `st` column of each `<slot>:` row. A
 * code the enum above lacks counts as `UNKNOWN_<code>`.
 */
export function parseProcNetTcpStates(content: string): Record<string, number> {
  const counts = new Map<string, number>()
  for (const line of content.split('\n')) {
    const [slot, , , code] = line.trim().split(/\s+/, 4)
    if (!slot?.endsWith(':') || code === undefined) continue // the header, or no whole socket row
    const state = TCP_STATES[Number.parseInt(code, 16) - 1] ?? `UNKNOWN_${code}`
    counts.set(state, (counts.get(state) ?? 0) + 1)
  }
  return Object.fromEntries(counts)
}

/**
 * This network namespace's IPv4 and IPv6 TCP sockets by state, most first, as one log token. It never throws: where the
 * tables cannot be read (no Linux `/proc`) it says `unavailable`. A host without IPv6 has no `tcp6`.
 */
export function readHostTcpSocketStates(procNetDir = '/proc/net'): string {
  try {
    const tcp6 = join(procNetDir, 'tcp6')
    const tables = [readFileSync(join(procNetDir, 'tcp'), 'utf8')]
    if (existsSync(tcp6)) tables.push(readFileSync(tcp6, 'utf8'))
    const counts = Object.entries(parseProcNetTcpStates(tables.join('\n')))
    const states = counts.sort(([, a], [, b]) => b - a).map(([state, count]) => `${state}:${count}`)
    return `tcp_states=${states.join(',') || 'none'}`
  } catch {
    return 'tcp_states=unavailable'
  }
}

/** How one listener retries a refused bind and names itself in the diagnostics. */
export interface LoopbackBindRetry {
  readonly tag: 'lab' | 'canary'
  readonly subject: string
  /** The refusals that may pass on their own for this listener; any other error rejects at once, unchanged. */
  readonly transient: readonly LoopbackBindFaultCode[]
  /** Ends the retries and their waits; `null` for a listener nothing aborts. */
  readonly signal: AbortSignal | null
  /** The caller's own log tokens, read at each refusal. */
  readonly held: () => readonly string[]
}

/**
 * Run `bind` until it binds. A transient refusal is tried again after a jittered backoff; the last one rejects with its
 * raw fields and the host's TCP sockets by state, the refusal as its `cause`. Each `bind` opens its own socket and
 * leaves none behind when it rejects.
 */
export async function bindWithLoopbackRetry<T>(
  bind: () => Promise<T>,
  { tag, subject, transient, signal, held }: LoopbackBindRetry,
): Promise<T> {
  for (let binds = 1; ; binds += 1) {
    try {
      return await bind()
    } catch (error) {
      const fault = loopbackBindFaultOf(error, transient)
      if (signal?.aborted || fault === null) throw error
      const facts = [bindFaultText(fault), ...held(), readHostTcpSocketStates()].join(' ')
      const text = `${subject}: bind ${binds} refused (${facts})`
      const backoffMs = LAB_LOOPBACK_BIND_RETRY_BACKOFF_MS[binds - 1]
      if (backoffMs === undefined) throw new Error(text, { cause: error })
      console.warn(`[${tag}] ${text}; binding again`)
      await delay(jitteredBackoffMs(backoffMs), undefined, signal ? { signal } : {})
    }
  }
}
