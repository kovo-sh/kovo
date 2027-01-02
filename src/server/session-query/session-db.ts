/**
 * Read-only reader of one worker's durable session DB (`<dataDir>/agent-sessions/<sessionId>.sqlite`, pi-durable
 * `entries(id, commit_seq, record)` with `record.model[]` pi-ai messages; v9 rows carry the served turn's usage,
 * model and latency on `record.data.usage`).
 *
 * Returns every assistant turn UNCLIPPED (thinking / text / tool-call arguments / tool-result content verbatim, plus
 * timing, model, usage and cost). Opening never writes: see {@link openReadOnlySqlite}.
 */
import { statSync } from 'node:fs'
import { join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import type { SessionId } from '../../shared/brands.ts'
import { err, mapResult, ok, type Result } from '../core/fx/result.ts'
import { safeJsonParse } from '../core/ports/store-primitives.ts'
import { type Option7TurnUsage, readTurnUsage } from '../core/usage/turn-usage.ts'
import { openReadOnlySqlite } from '../storage/sqlite-read-only.ts'
import type {
  SessionRead,
  SessionToolCall,
  SessionToolResult,
  SessionTurn,
  SessionUsage,
} from './types.ts'

/** The session DB is there, or may be, and cannot be read: locked, corrupt, or in a folder that may not be opened. */
export interface SessionDbUnreadable {
  readonly kind: 'session_db_unreadable'
  /** What the file system or SQLite threw. */
  readonly cause: Error
  /** The turns read before it failed. */
  readonly turnsRead: number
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
    reasoningTokens: u.reasoningTokens ?? null,
    totalTokens: Math.max(u.inputTokens, u.cachedInputTokens) + u.outputTokens,
    costUsd: u.costUsd,
    ...(u.costSource ? { costSource: u.costSource } : {}),
    ...(u.upstreamProvider ? { upstreamProvider: u.upstreamProvider } : {}),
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
  rowData: Rec,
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
    branchId: str(rowData.branchId),
    branchTurn: num(rowData.turn),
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

/** One transcript row: the agent session it belongs to (`data.branchId`) and its index there (`data.turn`). */
export interface SessionTurnRef {
  readonly branchId: string
  readonly branchTurn: number
}

/** Names one turn; the same for every row of it. */
const turnKey = (branchId: unknown, branchTurn: unknown): string =>
  JSON.stringify([branchId, branchTurn])

/** Builds turns from rows given in commit order. */
class TurnBuilder {
  private readonly built: Array<ReturnType<typeof assistantTurn>> = []
  private readonly calls = new Map<string, CallSlot>()
  private unreadableRows = 0
  private orphanToolResults = 0

  get turnsRead(): number {
    return this.built.length
  }

  add(row: Rec, record: unknown): void {
    if (!isRec(record) || ('model' in record && !Array.isArray(record.model))) {
      this.unreadableRows += 1
      return
    }
    const entryId = String(row.id)
    const commitSeq = Number(row.commit_seq)
    // v9 coding-swarm rows carry the served turn's branch, turn and usage on the entry (`data`), one assistant
    // message per row.
    const rowData = isRec(record.data) ? record.data : {}
    let rowUsage = readTurnUsage(isRec(record.data) ? record.data : undefined)
    const { built, calls } = this
    for (const msg of Array.isArray(record.model) ? record.model : []) {
      if (!isRec(msg)) continue
      if (msg.role === 'assistant') {
        built.push(
          assistantTurn(msg, built.length + 1, entryId, commitSeq, rowData, calls, rowUsage),
        )
        rowUsage = undefined
      } else if (msg.role === 'toolResult') {
        const slot = calls.get(typeof msg.toolCallId === 'string' ? msg.toolCallId : '')
        if (slot === undefined) {
          this.orphanToolResults += 1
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

  read(path: string): Extract<SessionRead, { kind: 'read' }> {
    const turns = this.built.map(({ slots, ...t }): SessionTurn => ({
      ...t,
      toolCalls: slots.map((s): SessionToolCall => ({
        id: s.id,
        name: s.name,
        arguments: s.arguments,
        result: s.result,
      })),
    }))
    const { unreadableRows, orphanToolResults } = this
    return { kind: 'read', path, turns, unreadableRows, orphanToolResults }
  }
}

const recordOf = (row: Rec): unknown =>
  typeof row.record === 'string' ? safeJsonParse<unknown>(row.record, null) : null

/**
 * Opens the file for one `scan` and answers whether there is such a file; `turnsRead` says how far the scan came when it
 * failed. Node, SQLite and the file system give each of their errors a `code`; one without is a bug of ours and is thrown.
 */
function scanEntries(
  path: string,
  turnsRead: () => number,
  scan: (db: DatabaseSync) => void,
): Result<boolean, SessionDbUnreadable> {
  let db: DatabaseSync | undefined
  try {
    if (statSync(path, { throwIfNoEntry: false }) === undefined) return ok(false)
    db = openReadOnlySqlite(path)
    scan(db)
    return ok(true)
  } catch (cause) {
    if (!(cause instanceof Error && 'code' in cause)) throw cause
    return err({ kind: 'session_db_unreadable', cause, turnsRead: turnsRead() })
  } finally {
    db?.close()
  }
}

/** Read one session DB in commit order: `absent` when there is no such file, and never a partial transcript. */
export function readSessionDb(
  dataDir: string,
  sessionId: SessionId,
): Result<SessionRead, SessionDbUnreadable> {
  const path = sessionDbPath(dataDir, sessionId)
  const builder = new TurnBuilder()
  const scanned = scanEntries(
    path,
    () => builder.turnsRead,
    db => {
      for (const row of db
        .prepare('SELECT id, commit_seq, record FROM entries ORDER BY commit_seq ASC')
        .iterate())
        builder.add(row, recordOf(row))
    },
  )
  return mapResult(scanned, found => (found ? builder.read(path) : { kind: 'absent', path }))
}

/**
 * The rows of each of `refs`, one result per ref in the same order, from one pass over the file. Each turn is read as if
 * alone: a call ID that two turns share never mixes their results.
 */
export function readSessionTurns(
  dataDir: string,
  sessionId: SessionId,
  refs: readonly SessionTurnRef[],
): Result<SessionRead[], SessionDbUnreadable> {
  const path = sessionDbPath(dataDir, sessionId)
  const keys = refs.map(({ branchId, branchTurn }) => turnKey(branchId, branchTurn))
  const builders = new Map(keys.map(key => [key, new TurnBuilder()]))
  const scanned = scanEntries(
    path,
    () => [...builders.values()].reduce((sum, { turnsRead }) => sum + turnsRead, 0),
    db => {
      const rows = db.prepare(
        `SELECT id, commit_seq, record FROM entries
         WHERE CASE WHEN json_valid(record) THEN
           (json_extract(record, '$.data.branchId'), json_extract(record, '$.data.turn'))
             IN (SELECT value ->> 0, value ->> 1 FROM json_each(?)) END
         ORDER BY commit_seq ASC`,
      )
      for (const row of rows.iterate(`[${[...builders.keys()].join(',')}]`)) {
        const record = recordOf(row)
        const data = isRec(record) && isRec(record.data) ? record.data : {}
        builders.get(turnKey(data.branchId, data.turn))?.add(row, record)
      }
    },
  )
  return mapResult(scanned, found =>
    keys.map(key => (found ? builders.get(key)!.read(path) : { kind: 'absent', path })),
  )
}
