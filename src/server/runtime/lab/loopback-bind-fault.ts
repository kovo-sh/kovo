/**
 * A loopback bind the kernel refused as `EADDRINUSE` (`layer: runtime`). On port 0 it says nothing about the caller: the
 * host had no free ephemeral port at that instant (or another socket won the race to `listen`), so it passes on its own.
 */
import { randomInt } from 'node:crypto'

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
