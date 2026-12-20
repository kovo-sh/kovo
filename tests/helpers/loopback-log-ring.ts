/**
 * Test-only zero-Docker target log reader: an in-process loopback target appends its own raw server / SQL lines, read
 * back sanitized through the production reader's exact filtering / windowing / cursor semantics (`assemble`). Until a
 * line is appended it is `no_lab_target`, never an empty success. Production never builds one: a run without a lab or
 * an attachable loopback target is the unbound `no_lab_target` port (`sessionTargetLogs`).
 */
import type {
  LogSanitizerPort,
  TargetLogReaderPort,
} from '../../src/server/core/ports/kovo-scan-runtime-logs.ts'
import { TARGET_LOG_SPILL_MAX_BYTES } from '../../src/server/core/budgets/run-safety-budgets-lab.ts'
import {
  assemble,
  decodeCursor,
  type CursorState,
  type SqlStatus,
  type TargetLogChannel,
} from '../../src/server/runtime/lab/target-log-reader.ts'

const NS_PER_MS = 1_000_000n

export interface LoopbackLogRing extends TargetLogReaderPort {
  append(channel: TargetLogChannel, rawLine: string, atEpochMs: number): void
}

export function createLoopbackLogRing(sanitizer: LogSanitizerPort | undefined): LoopbackLogRing {
  const rings: Record<
    TargetLogChannel,
    { lines: { ns: bigint; raw: string }[]; bytes: number; evicted: boolean }
  > = {
    server: { lines: [], bytes: 0, evicted: false },
    sql: { lines: [], bytes: 0, evicted: false },
  }
  let attached = false
  let seq = 0n
  return {
    append: (channel, rawLine, atEpochMs) => {
      attached = true
      const ring = rings[channel]
      // Sub-ms sequence keeps equal-ms lines strictly ordered for the cursor.
      seq = (seq + 1n) % NS_PER_MS
      ring.lines.push({ ns: BigInt(Math.floor(atEpochMs)) * NS_PER_MS + seq, raw: rawLine })
      ring.bytes += Buffer.byteLength(rawLine, 'utf8')
      while (ring.bytes > TARGET_LOG_SPILL_MAX_BYTES && ring.lines.length > 0) {
        ring.bytes -= Buffer.byteLength(ring.lines.shift()!.raw, 'utf8')
        ring.evicted = true
      }
    },
    read: async query => {
      const source = query.source ?? 'server'
      if (sanitizer === undefined)
        return { available: false, source, reason: 'sanitizer_unavailable' }
      if (!attached) return { available: false, source, reason: 'no_lab_target' }
      let cursor: CursorState
      try {
        cursor = decodeCursor(query.cursor)
      } catch {
        return { available: false, source, reason: 'read_error' }
      }
      const channels: TargetLogChannel[] = source === 'all' ? ['server', 'sql'] : [source]
      const lines = channels.flatMap(channel =>
        rings[channel].lines.map(({ ns, raw }) => ({
          channel,
          ns,
          text:
            channel === 'sql'
              ? sanitizer.sanitizeSqlStatement(raw)
              : sanitizer.sanitizeServerChunk(raw),
        })),
      )
      const truncated = channels.some(c => rings[c].evicted)
      const sql: SqlStatus | null =
        source === 'server' ? null : { status: 'live', lines: [], truncated: false }
      return assemble({ source, query, cursor, lines, truncated, sql })
    },
    dispose: async () => {
      for (const ring of Object.values(rings)) {
        ring.lines.length = 0
        ring.bytes = 0
      }
    },
  }
}
