/**
 * A loopback bind the kernel refused as `EADDRINUSE` (`layer: runtime`). On port 0 it says nothing about the caller: the
 * host had no free ephemeral port at that instant (or another socket won the race to `listen`), so it passes on its own.
 */
import { randomInt } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

/** The raw fields Node puts on a refused bind; one it left out reads `undefined`. */
export interface LoopbackBindFault {
  readonly code: 'EADDRINUSE'
  readonly errno: number | undefined
  readonly syscall: string | undefined
  readonly address: string | undefined
  readonly port: number | undefined
}

/** The first `EADDRINUSE` in `error`, its causes and its aggregated members; `null` when none of them is one. */
export function loopbackBindFaultOf(
  error: unknown,
  seen: Set<unknown> = new Set(),
): LoopbackBindFault | null {
  if (!(error instanceof Error) || seen.has(error)) return null
  seen.add(error)
  const { code, errno, syscall, address, port } = error as NodeJS.ErrnoException & {
    readonly address?: string
    readonly port?: number
  }
  if (code === 'EADDRINUSE') return { code, errno, syscall, address, port }
  const members: readonly unknown[] = error instanceof AggregateError ? error.errors : []
  for (const inner of [error.cause, ...members]) {
    const fault = loopbackBindFaultOf(inner, seen)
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

/** Linux's TCP states by the hex code in the `st` column of `/proc/net/tcp` (`include/net/tcp_states.h`). */
const TCP_STATE_BY_CODE: ReadonlyMap<string, string> = new Map([
  ['01', 'ESTABLISHED'],
  ['02', 'SYN_SENT'],
  ['03', 'SYN_RECV'],
  ['04', 'FIN_WAIT1'],
  ['05', 'FIN_WAIT2'],
  ['06', 'TIME_WAIT'],
  ['07', 'CLOSE'],
  ['08', 'CLOSE_WAIT'],
  ['09', 'LAST_ACK'],
  ['0A', 'LISTEN'],
  ['0B', 'CLOSING'],
  ['0C', 'NEW_SYN_RECV'],
])

/** Sockets per TCP state in the text of `/proc/net/tcp` or `tcp6`; a code this table lacks counts as `UNKNOWN_<code>`. */
export function parseProcNetTcpStates(content: string): Record<string, number> {
  const counts: Record<string, number> = {}
  for (const line of content.split('\n')) {
    const code = line.trim().split(/\s+/, 4)[3]?.toUpperCase()
    if (code === undefined || !/^[0-9A-F]{2}$/.test(code)) continue // the header, or no socket row
    const state = TCP_STATE_BY_CODE.get(code) ?? `UNKNOWN_${code}`
    counts[state] = (counts[state] ?? 0) + 1
  }
  return counts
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
