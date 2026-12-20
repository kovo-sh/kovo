/**
 * Read-only reader of one worker's durable session DB (`<dataDir>/agent-sessions/<sessionId>.sqlite`, pi-durable
 * `entries(id, commit_seq, record)` with `record.model[]` pi-ai messages; v9 rows carry the served turn's usage,
 * model and latency on `record.data.usage`).
 *
 * Returns every assistant turn UNCLIPPED (thinking / text / tool-call arguments / tool-result content verbatim, plus
 * timing, model, usage and cost). Opening never writes: see {@link openReadOnlySqlite}.
 */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { pathToFileURL } from 'node:url'
import type { SessionId } from '../../shared/brands.ts'
import { safeJsonParse } from '../core/ports/store-primitives.ts'
import { type Option7TurnUsage, readTurnUsage } from '../core/usage/turn-usage.ts'
import type {
  SessionRead,
  SessionToolCall,
  SessionToolResult,
  SessionTurn,
  SessionUsage,
} from './types.ts'

/**
 * Open a SQLite file strictly read-only, without creating `-wal` / `-shm` sidecars or touching its mtime.
 *
 * A plain read-only open of a WAL-mode file creates and leaves both sidecars behind. When neither exists, no writer
 * holds the file and no un-checkpointed frame exists, so it opens `immutable=1` (no locks, no sidecars). When a
 * sidecar exists a writer may be live: it opens a normal read-only connection over the existing WAL.
 */
export function openReadOnlySqlite(path: string): DatabaseSync {
  if (existsSync(`${path}-wal`) || existsSync(`${path}-shm`))
    return new DatabaseSync(path, { readOnly: true })
  const url = pathToFileURL(path)
  url.searchParams.set('mode', 'ro')
  url.searchParams.set('immutable', '1')
  return new DatabaseSync(url, { readOnly: true })
}

/** The session DB failed mid-read (locked / corrupt). Carries the cause and the turns read before it failed. */
export class SessionDbUnreadableError extends Error {
  readonly turnsRead: number
  constructor(cause: unknown, turnsRead: number) {
    super('Worker session DB is unreadable.', { cause })
    this.name = 'SessionDbUnreadableError'
    this.turnsRead = turnsRead
  }
}

/** Host path of a session's durable DB. */
export const sessionDbPath = (dataDir: string, sessionId: SessionId): string =>
  join(dataDir, 'agent-sessions', `${sessionId}.sqlite`)

type Rec = Record<string, unknown>
const isRec = (v: unknown): v is Rec => v !== null && typeof v === 'object' && !Array.isArray(v)
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null)
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)

/** Every text part of a tool-result `content` value, newline-joined (unclipped). */
export function joinResultContent(content: unknown): string {
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  return content
    .map(part =>
      typeof part === 'string'
        ? part
        : isRec(part) && typeof part.text === 'string'
          ? part.text
          : '',
    )
    .filter(Boolean)
    .join('\n')
}

function usageOf(v: unknown): SessionUsage | null {
  if (!isRec(v)) return null
  const cost = isRec(v.cost) ? num(v.cost.total) : null
  return {
    inputTokens: num(v.input) ?? 0,
    outputTokens: num(v.output) ?? 0,
    cacheReadTokens: num(v.cacheRead) ?? 0,
    cacheWriteTokens: num(v.cacheWrite) ?? 0,
    reasoningTokens: num(v.reasoning),
    totalTokens: num(v.totalTokens) ?? 0,
    costUsd: cost ?? 0,
  }
}

/**
 * The v9 writer's row-level `data.usage` in the pi-ai `Usage` shape: its `inputTokens` includes the cached prefix,
 * pi-ai `input` excludes it (`cacheRead` carries it), so the uncached remainder becomes `inputTokens`.
 */
function rowUsageOf(u: Option7TurnUsage): SessionUsage {
  return {
    inputTokens: Math.max(0, u.inputTokens - u.cachedInputTokens),
    outputTokens: u.outputTokens,
    cacheReadTokens: u.cachedInputTokens,
    cacheWriteTokens: 0,
    reasoningTokens: null,
    totalTokens: Math.max(u.inputTokens, u.cachedInputTokens) + u.outputTokens,
    costUsd: u.costUsd,
  }
}

/** Mutable build state of one tool call: its result arrives in a later `toolResult` message. */
interface CallSlot {
  readonly id: string
  readonly name: string
  readonly arguments: unknown
  result: SessionToolResult
}

function assistantTurn(
  msg: Rec,
  turn: number,
  entryId: string,
  commitSeq: number,
  calls: Map<string, CallSlot>,
  rowUsage: Option7TurnUsage | undefined,
) {
  const thinking: string[] = []
  const text: string[] = []
  const slots: CallSlot[] = []
  for (const block of Array.isArray(msg.content) ? msg.content : []) {
    if (!isRec(block)) continue
    if (block.type === 'thinking' && typeof block.thinking === 'string')
      thinking.push(block.thinking)
    else if (block.type === 'text' && typeof block.text === 'string') text.push(block.text)
    else if (block.type === 'toolCall' && typeof block.name === 'string') {
      const slot: CallSlot = {
        id: typeof block.id === 'string' ? block.id : `tc-${turn}-${slots.length}`,
        name: block.name,
        arguments: block.arguments,
        result: { kind: 'pending' },
      }
      slots.push(slot)
      calls.set(slot.id, slot)
    }
  }
  return {
    turn,
    entryId,
    commitSeq,
    timestamp: num(msg.timestamp),
    durationMs: num(msg.durationMs) ?? rowUsage?.durationMs ?? null,
    model: str(msg.model) ?? rowUsage?.model ?? null,
    provider: str(msg.provider),
    stopReason: str(msg.stopReason),
    usage: usageOf(msg.usage) ?? (rowUsage === undefined ? null : rowUsageOf(rowUsage)),
    thinking,
    text,
    slots,
  }
}

/**
 * Read one session DB in commit order. `absent` when the file does not exist; throws {@link SessionDbUnreadableError}
 * when SQLite fails mid-read (never a partial transcript).
 */
export function readSessionDb(dataDir: string, sessionId: SessionId): SessionRead {
  const path = sessionDbPath(dataDir, sessionId)
  if (!existsSync(path)) return { kind: 'absent', path }
  const built: Array<ReturnType<typeof assistantTurn>> = []
  const calls = new Map<string, CallSlot>()
  let unreadableRows = 0
  let orphanToolResults = 0
  let db: DatabaseSync | undefined
  try {
    db = openReadOnlySqlite(path)
    for (const row of db
      .prepare('SELECT id, commit_seq, record FROM entries ORDER BY commit_seq ASC')
      .iterate()) {
      const record =
        typeof row.record === 'string' ? safeJsonParse<unknown>(row.record, null) : null
      if (!isRec(record) || ('model' in record && !Array.isArray(record.model))) {
        unreadableRows += 1
        continue
      }
      const entryId = String(row.id)
      const commitSeq = Number(row.commit_seq)
      // v9 coding-swarm rows carry the served turn's usage on the entry (`data.usage`), one assistant message per row.
      let rowUsage = readTurnUsage(isRec(record.data) ? record.data : undefined)
      for (const msg of Array.isArray(record.model) ? record.model : []) {
        if (!isRec(msg)) continue
        if (msg.role === 'assistant') {
          built.push(assistantTurn(msg, built.length + 1, entryId, commitSeq, calls, rowUsage))
          rowUsage = undefined
        } else if (msg.role === 'toolResult') {
          const slot = calls.get(typeof msg.toolCallId === 'string' ? msg.toolCallId : '')
          if (slot === undefined) {
            orphanToolResults += 1
            continue
          }
          slot.result = {
            kind: 'returned',
            text: joinResultContent(msg.content),
            content: msg.content,
            isError: Boolean(msg.isError),
            durationMs: num(msg.durationMs),
            timestamp: num(msg.timestamp),
          }
        }
      }
    }
  } catch (err) {
    throw new SessionDbUnreadableError(err, built.length)
  } finally {
    db?.close()
  }
  const turns = built.map(({ slots, ...t }): SessionTurn => ({
    ...t,
    toolCalls: slots.map((s): SessionToolCall => ({
      id: s.id,
      name: s.name,
      arguments: s.arguments,
      result: s.result,
    })),
  }))
  return { kind: 'read', path, turns, unreadableRows, orphanToolResults }
}
