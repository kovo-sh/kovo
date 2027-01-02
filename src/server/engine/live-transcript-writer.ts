/**
 * V9 durable transcripts — the Option 7 per-turn record contract plus the writer that persists each
 * investigator turn into the worker's `<directory>/agent-sessions/<sessionId>.sqlite`, the same durable
 * session DB that `readWorkerSession()` (`src/server/worker-session-reader.ts`) renders in the Workflow UI.
 *
 * Writes go through pi-durable's own `SqliteStorage` (the storage v8 agent sessions use), so the schema
 * (`entries.id / commit_seq / record`, `record.model[]`) is identical by construction — no hand-rolled SQL.
 * One turn = one entry whose `model` holds the assistant message (`thinking` / `text` / `toolCall`
 * blocks) followed by one `toolResult` per executed action, so read order never depends on seq ties.
 *
 * Every string is redacted (named secrets + credential header/key heuristics) and bounded before it reaches
 * disk. Writes are best-effort and serialized: a failure is reported once and never disrupts the scan loop.
 *
 * Batched WAL commits (C26): queued turns flush as ONE `storage.commit` (a single `BEGIN IMMEDIATE ... COMMIT`, one
 * commit seq per turn) every `TRANSCRIPT_BATCH_FLUSH_MS` or `TRANSCRIPT_BATCH_MAX_ROWS` rows, so 24–32 concurrent
 * workers never contend on single-row write transactions. `flush()` / `close()` drain the pending batch at once, and
 * the window timer stays referenced so a worker exiting with queued turns still commits them first
 * (`turnsUsed > 0 => durableTranscriptTurns > 0`).
 *
 * Commit-acked durability: `turnsWritten()` counts only rows SQLite acknowledged, and `durability()` / `flush()` report
 * every row that will never commit (refused or failed batch, rows recorded after the writer degraded) so a health check
 * can demand `committed === recorded` instead of trusting an earlier committed row.
 */
import { writeFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import type { Message } from '@earendil-works/pi-ai'
import { BACKGROUND_CONTEXT } from '@earendil-works/chord/context'
import type { ConversationId, EntryId, StorageWrite } from '@earendil-works/pi-durable'
import { openNodeSqliteStorage } from '@earendil-works/pi-durable/storage/sqlite/node'
import { type HostRuntime, type HostTimer, liveHostRuntime } from '../core/fx/host-runtime.ts'
import { type Option7TurnUsage } from '../core/usage/turn-usage.ts'
import { clipHidden, hiddenText, type HiddenText, hideSecrets } from '../core/redact/hidden-text.ts'
import { compileSecretMatcher, redactJsonValue, redactWithMatcher, type NamedSecret, type SecretMatcher } from '../redact.ts'
import { assertNever } from '../../shared/run-status.ts'
import { SQLITE_DEFAULT_BUSY_TIMEOUT_MS } from '../storage/store-session.ts'
import type { AssistantReasoning } from './engine-contracts.ts'

/** One executed tool action inside a completed investigator turn. */
export interface Option7TurnEntry {
  callId: string
  tool: string
  arguments: Record<string, unknown>
  result: string
  isError?: boolean
}

/** Live per-turn record emitted through the live seam's `onTurn` (durable transcripts, UI streaming). */
export interface Option7TurnRecord {
  assetId: string
  branchId: string
  turn: number
  turnsExecuted: number
  thinking?: string
  text?: string
  entries: Option7TurnEntry[]
  /** The served LLM turn's billed usage (absent for orphan tool-result rows and pre-usage producers). */
  usage?: Option7TurnUsage
}

/** The provider response fields a turn's usage is read from (`SwarmLlmResponse` structurally). */
interface ServedTurn {
  readonly model: string
  readonly usage: Omit<Option7TurnUsage, 'model' | 'durationMs'>
}

/**
 * Assistant-turn transcript metadata for one served LLM turn: the flat `model` / `cachedInputTokens` keys existing
 * readers consume, plus the full `usage` record `readTurnUsage` lifts onto the durable turn row.
 */
export function turnUsageMetadata(res: ServedTurn, durationMs: number) {
  const { inputTokens, cachedInputTokens, outputTokens, reasoningTokens, costUsd } = res.usage
  const { costSource, upstreamProvider } = res.usage
  const usage: Option7TurnUsage = {
    model: res.model,
    durationMs,
    inputTokens,
    cachedInputTokens,
    outputTokens,
    ...(reasoningTokens ? { reasoningTokens } : {}),
    costUsd,
    ...(costSource ? { costSource } : {}),
    ...(upstreamProvider ? { upstreamProvider } : {}),
  }
  return { model: res.model, cachedInputTokens, usage }
}

/**
 * Assistant reasoning/prose returned alongside a turn's actions: `thinking` / `text` are the clipped durable-transcript
 * views; `reasoning` is the verbatim provider blocks a worker conversation replays onto the wire that produced them.
 */
export interface Option7AssistantOutput {
  readonly thinking?: string
  readonly text?: string
  readonly reasoning?: AssistantReasoning
}

const ASSISTANT_OUTPUTS = new WeakMap<readonly object[], Option7AssistantOutput>()

/** Attach assistant thinking/prose to a turn driver's action list without changing the `InvestigatorAction[]` contract. */
export function attachAssistantOutput<T extends readonly object[]>(actions: T, out: Option7AssistantOutput): T {
  if (out.thinking?.trim() || out.text?.trim() || out.reasoning) ASSISTANT_OUTPUTS.set(actions, out)
  return actions
}

/** Consumer side of `attachAssistantOutput`: the thinking/prose a turn driver attached to `actions`, if any. */
export function readAssistantOutput(actions: readonly object[]): Option7AssistantOutput | undefined {
  return ASSISTANT_OUTPUTS.get(actions)
}

const TEXT_ONLY_SETTLES = new WeakSet<object>()

/**
 * Driver -> consumer brand for the synthetic `complete` a turn driver substitutes for a zero-tool-call assistant turn.
 * Consumers detect text-only turns by this brand, never by action shape (scripted drivers issue call-id-less completes).
 */
export function markTextOnlySettle<T extends object>(action: T): T {
  TEXT_ONLY_SETTLES.add(action)
  return action
}

/** True for the synthetic settle a turn driver substituted for a zero-tool-call assistant turn. */
export function isTextOnlySettle(action: object): boolean {
  return TEXT_ONLY_SETTLES.has(action)
}

/** Build a turn entry; structured `{"ok":false,...}` tool summaries are flagged as errors. */
export function toTurnEntry(callId: string, tool: string, args: Record<string, unknown>, result: string): Option7TurnEntry {
  let isError = false
  if (result.startsWith('{')) { try { isError = (JSON.parse(result) as { ok?: unknown }).ok === false } catch { /* non-JSON summary */ } }
  return { callId, tool, arguments: args, result, ...(isError ? { isError: true } : {}) }
}

/**
 * Per-string physical OOM guard so a single huge response body or reasoning dump cannot bloat the session DB. Sized
 * so ordinary tool outputs (repo_search pages, code_graph slices, HTTP bodies) persist intact instead of being
 * mangled at 16 KB; anything larger is cut with an explicit `[truncated N chars]` marker (never silently).
 */
export const MAX_TRANSCRIPT_STRING_CHARS = 64_000 // kovo-cap: physical:TRANSCRIPT_STRING_OOM_GUARD
const MAX_ARG_DEPTH = 8
// kovo-cap: batched WAL commit window (ms) and rows per transaction; a full batch commits at once, never dropped
export const TRANSCRIPT_BATCH_FLUSH_MS = 50
export const TRANSCRIPT_BATCH_MAX_ROWS = 16
const SAFE_SESSION_ID_RE = /^[A-Za-z0-9._-]{1,160}$/

export interface V9DurableTranscriptWriterOptions {
  /** Kovo data directory (`Store.directory`); the DB lives under `<directory>/agent-sessions/`. */
  readonly directory: string
  /** Worker assignment `sessionId` (the reader resolves `<sessionId>.sqlite`). */
  readonly sessionId: string
  /** Named run secrets (persona tokens, vaulted keys) scrubbed from every persisted string. */
  readonly secrets?: readonly NamedSecret[]
  /** Called at most once with a concise diagnostic, `secrets` hidden, when opening or writing the transcript fails. */
  readonly onError?: (message: HiddenText) => void
  /** Clock + timer source of the batch window, the busy backoff and row stamps (default: `liveHostRuntime`). */
  readonly runtime?: HostRuntime
}

/** Commit acknowledgment state of one durable transcript (`committed + dropped + pending === recorded`). */
export interface TranscriptDurability {
  /** Turn rows owed to the transcript: every non-empty turn handed to `recordTurn` (including after degradation). */
  readonly recorded: number
  /** Rows SQLite acknowledged as committed. */
  readonly committed: number
  /** Rows that will never commit (encode failure, refused/failed batch, recorded after the writer degraded or closed). */
  readonly dropped: number
  /** First failure diagnostic (`null` while nothing failed). */
  readonly error: string | null
}

export interface V9DurableTranscriptWriter {
  readonly sessionPath: string
  /** Queue one completed investigator turn (assistant message + one toolResult per executed action). */
  recordTurn(record: Option7TurnRecord): void
  /** Resolves once queued writes settle with the commit acknowledgment state (never rejects; failures also go to `onError`). */
  flush(): Promise<TranscriptDurability>
  /** Number of turn rows SQLite acknowledged as committed so far. */
  turnsWritten(): number
  /** Current commit acknowledgment state (pending rows are neither committed nor dropped yet). */
  durability(): TranscriptDurability
  /** Flush and close the durable storage (idempotent; never rejects). */
  close(): Promise<void>
}

function capString(value: string): string {
  return value.length > MAX_TRANSCRIPT_STRING_CHARS
    ? `${value.slice(0, MAX_TRANSCRIPT_STRING_CHARS)}…[truncated ${value.length - MAX_TRANSCRIPT_STRING_CHARS} chars]`
    : value
}

function capJson(value: unknown, depth: number): unknown {
  if (typeof value === 'string') return capString(value)
  if (value === null || typeof value !== 'object') return value
  if (depth >= MAX_ARG_DEPTH) return '[nested value elided]'
  if (Array.isArray(value)) return value.map(item => capJson(item, depth + 1))
  const out = Object.create(null) as Record<string, unknown>
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = capJson(v, depth + 1)
  return out
}

/** The busy backoff is bounded by its own deadline, never cancelled. */
const NEVER_ABORTED = new AbortController().signal

async function retryTranscriptBusy<T>(runtime: HostRuntime, write: () => Promise<T>): Promise<T> {
  const deadline = runtime.monotonicNow() + SQLITE_DEFAULT_BUSY_TIMEOUT_MS
  let backoff = TRANSCRIPT_BATCH_FLUSH_MS
  for (;;) {
    try {
      return await write()
    } catch (err) {
      // Node SQLite exposes SQLite's result code in `errcode`. The low byte includes all BUSY variants.
      const busy = err instanceof Error && 'errcode' in err && typeof err.errcode === 'number' && (err.errcode & 0xff) === 5
      const remaining = deadline - runtime.monotonicNow()
      if (!busy || remaining <= 0) throw err
      await runtime.sleep(Math.min(backoff, remaining), NEVER_ABORTED)
      backoff *= 2
    }
  }
}

type TurnData = { assetId: string; branchId: string; turn: number; turnsExecuted: number; usage?: Option7TurnUsage }
type PendingTurn = { model: Array<Record<string, unknown>>; data: TurnData; turnsExecuted: number }

/**
 * The one state of a writer. `failure` is the first diagnostic (`null` while nothing failed) and is independent of the
 * phase: opening, committing and closing can each fail in any phase, and a failed writer still drains what waits.
 */
type WriterState = { readonly failure: string | null } & (
  | { readonly phase: 'idle' }
  /** Turns wait for the batch window; `timer` ends it. */
  | { readonly phase: 'batching'; readonly rows: PendingTurn[]; readonly timer: HostTimer }
  /** No turn is accepted any more; `done` settles once the last batch and the storage are finished. */
  | { readonly phase: 'closed'; readonly done: Promise<void> }
)

/** Open (or create) the durable v9 transcript for one worker session. Never throws; degrades to a no-op writer. */
export function createV9DurableTranscriptWriter(options: V9DurableTranscriptWriterOptions): V9DurableTranscriptWriter {
  const sessionsDir = join(options.directory, 'agent-sessions')
  const sessionPath = join(sessionsDir, `${options.sessionId}.sqlite`)
  const runtime = options.runtime ?? liveHostRuntime
  const secrets = options.secrets ?? []
  // Compiled per use (cached while the list is unchanged): a login made during the run adds its secrets to the list.
  const matcher = (): SecretMatcher | undefined => secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  /** Hidden before it is cut: a secret cut in two is no longer recognized. Without a list only what looks like one is hidden. */
  const errorMessage = (err: unknown): HiddenText =>
    clipHidden(hideSecrets(err instanceof Error ? err.message : String(err), secrets), 240)
  let written = 0
  let recorded = 0
  let dropped = 0
  let state: WriterState = { phase: 'idle', failure: null }
  const fail = (message: HiddenText): void => {
    if (state.failure !== null) return
    state = { ...state, failure: message }
    try {
      if (options.onError) options.onError(message)
      else console.warn(`[kovo] v9 transcript: ${message}`)
    } catch { /* diagnostics must never throw into the scan loop */ }
  }

  type Opened = { storage: Awaited<ReturnType<typeof openNodeSqliteStorage>>; conversationId: ConversationId }
  const open = async (): Promise<Opened> => {
    if (!SAFE_SESSION_ID_RE.test(options.sessionId)) throw new Error('unsafe transcript session id')
    mkdirSync(sessionsDir, { recursive: true, mode: 0o700 })
    try { writeFileSync(sessionPath, '', { flag: 'wx', mode: 0o600 }) } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
    }
    // A synchronous SQLite busy wait would block other transcripts and timers on this event loop.
    const storage = await retryTranscriptBusy(runtime, () => openNodeSqliteStorage(sessionPath, { busyTimeoutMs: 0 }))
    try {
      const conversationId = await storage.mintId<ConversationId>()
      await retryTranscriptBusy(runtime, () =>
        storage.commit([[{ type: 'conversation', value: { id: conversationId } }]], () => undefined, BACKGROUND_CONTEXT))
      return { storage, conversationId }
    } catch (err) {
      await storage.close(BACKGROUND_CONTEXT).catch(() => undefined)
      throw err
    }
  }
  const opened: Promise<Opened | null> = open().catch(err => {
    fail(hiddenText`could not open durable transcript: ${errorMessage(err)}`)
    return null
  })
  let queue: Promise<unknown> = opened

  const clean = (value: string): string => capString(redactWithMatcher(value, matcher()))
  const cleanArgs = (args: Record<string, unknown>): Record<string, unknown> => {
    const capped = capJson(redactJsonValue(args, secrets), 0)
    return capped && typeof capped === 'object' && !Array.isArray(capped) ? capped as Record<string, unknown> : {}
  }

  const cleanUsage = (usage: Option7TurnUsage): Option7TurnUsage => ({
    ...usage,
    model: clean(usage.model),
    ...(usage.upstreamProvider ? { upstreamProvider: clean(usage.upstreamProvider) } : {}),
  })

  const buildMessages = (record: Option7TurnRecord): Array<Record<string, unknown>> | null => {
    const timestamp = runtime.wallNow()
    const content: Array<Record<string, unknown>> = []
    const thinking = record.thinking?.trim()
    const text = record.text?.trim()
    if (thinking) content.push({ type: 'thinking', thinking: clean(thinking) })
    if (text) content.push({ type: 'text', text: clean(text) })
    for (const entry of record.entries) content.push({ type: 'toolCall', id: entry.callId, name: entry.tool, arguments: cleanArgs(entry.arguments) })
    if (content.length === 0) return null
    return [
      { role: 'assistant', content, timestamp },
      ...record.entries.map(entry => ({
        role: 'toolResult', toolCallId: entry.callId, toolName: entry.tool, isError: Boolean(entry.isError),
        content: [{ type: 'text', text: clean(entry.result) }], timestamp,
      })),
    ]
  }

  /** Commit every pending turn in ONE transaction (one commit seq per turn, so read order never depends on ties). */
  const drain = (): void => {
    if (state.phase !== 'batching') return
    const { rows, timer, failure } = state
    timer.dispose()
    state = { phase: 'idle', failure }
    let stored = 0
    queue = queue.then(async () => {
      const handle = await opened
      // A degraded writer never commits again: the queued rows are counted as dropped, never silently discarded.
      if (!handle || state.failure !== null) return void (dropped += rows.length)
      const batches: StorageWrite[][] = []
      for (const row of rows) {
        const id = await handle.storage.mintId<EntryId>()
        const model = row.model as unknown as Message[]
        batches.push([{
          type: 'entry',
          value: { id, conversationId: handle.conversationId, kind: 'v9.option7.turn', model, data: row.data },
        }])
      }
      // pi-durable rolls back rejected SQLite transactions, so retry the same batch with the same entry IDs.
      const res = await retryTranscriptBusy(runtime, () => handle.storage.commit(batches, () => undefined, BACKGROUND_CONTEXT))
      written += res.stored
      stored = res.stored
      if (res.stored < rows.length) throw new Error(`commit refused ${rows.length - res.stored} of ${rows.length} turns`)
    }).catch(err => {
      dropped += rows.length - stored
      const span = hiddenText`${rows[0]!.turnsExecuted}..${rows[rows.length - 1]!.turnsExecuted}`
      fail(hiddenText`could not persist turns ${span}: ${errorMessage(err)}`)
    })
  }

  /** Same emptiness rule as `buildMessages`: a turn with no prose and no actions owes no row. */
  const owesRow = (r: Option7TurnRecord): boolean => Boolean(r.thinking?.trim() || r.text?.trim() || r.entries.length > 0)
  const recordTurn = (record: Option7TurnRecord): void => {
    // A degraded or closed writer still counts the row it owes as dropped (never silently discarded).
    if (state.phase === 'closed' || state.failure !== null) {
      if (owesRow(record)) { recorded += 1; dropped += 1 }
      return
    }
    let model: Array<Record<string, unknown>> | null
    try { model = buildMessages(record) } catch (err) {
      recorded += 1
      dropped += 1
      fail(hiddenText`could not encode turn ${record.turnsExecuted}: ${errorMessage(err)}`)
      return
    }
    if (!model) return
    recorded += 1
    const data: TurnData = {
      assetId: record.assetId, branchId: record.branchId, turn: record.turn, turnsExecuted: record.turnsExecuted,
      ...(record.usage ? { usage: cleanUsage(record.usage) } : {}),
    }
    const row: PendingTurn = { model, data, turnsExecuted: record.turnsExecuted }
    switch (state.phase) {
      case 'idle':
        // Referenced timer: a process with queued turns stays alive until the window commits them.
        state = { ...state, phase: 'batching', rows: [row], timer: runtime.schedule(TRANSCRIPT_BATCH_FLUSH_MS, drain, 'ref') }
        return
      case 'batching':
        state.rows.push(row)
        if (state.rows.length >= TRANSCRIPT_BATCH_MAX_ROWS) drain()
        return
      default: assertNever(state)
    }
  }

  const durability = (): TranscriptDurability => ({ recorded, committed: written, dropped, error: state.failure })
  const flush = (): Promise<TranscriptDurability> => {
    drain()
    return queue.then(durability, durability)
  }
  return {
    sessionPath,
    recordTurn,
    flush,
    turnsWritten: () => written,
    durability,
    close: () => {
      if (state.phase === 'closed') return state.done
      const done = flush().then(async () => {
        const handle = await opened
        await handle?.storage.close(BACKGROUND_CONTEXT)
      }).catch(err => fail(hiddenText`could not close durable transcript: ${errorMessage(err)}`))
      state = { phase: 'closed', failure: state.failure, done }
      return done
    },
  }
}
