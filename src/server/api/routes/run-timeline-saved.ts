/**
 * What the run timeline reads from saved transcripts, redacted with the run's current keyring: one turn a record points to,
 * and every agent of a run (or of a part of one) that has no loop records.
 */
import { createHash } from 'node:crypto'
import type { SessionId } from '../../../shared/brands.ts'
import { loadRunPersonaKeyring } from '../../boundary/custody/vault.ts'
import { parseSessionId } from '../../core/ids/custody-ids.ts'
import { requireRedactionKeyring } from '../../core/result/stage-result.ts'
import { isRootConversationId } from '../../engine/coding-swarm/types.ts'
import type { AgentRef } from '../../observability/loop-span.ts'
import {
  SHARED_CALL_ID,
  type LoopReader,
  type SavedTranscript,
  type SavedTurn,
  type TurnStepDetail,
} from '../../observability/loop-timeline-reader.ts'
import type { ServedModelCall, TranscriptRef } from '../../observability/loop-timeline.ts'
import type { RunTimeline as RecordedTimeline } from '../../observability/run-timeline-tracer.ts'
import { redact, redactJsonValue, type NamedSecret } from '../../redact.ts'
import {
  createSessionQuery,
  SessionDbUnreadableError,
  type SessionToolCall,
  type SessionTurn,
} from '../../session-query/index.ts'
import type { Store } from '../../store.ts'
import type {
  AgentChat,
  ChatStep,
  ChatTurn,
  LoopStepPage,
  RunTimeline,
  SavedStepRow,
} from './run-timeline.ts'

export type TurnRange = readonly [start: number | undefined, end: number | undefined]

export function chatStepOf(row: ChatStep['row'], detail: TurnStepDetail): ChatStep {
  if (detail.kind === 'relayed_tool_called') {
    const { kind, argv, parent } = detail
    return { row, detail: { kind, argv, parentStepId: parent?.stepId ?? null } }
  }
  if (detail.kind !== 'tool_called') return { row, detail }
  const { kind, startedAgent, saved } = detail
  if (saved.kind !== 'saved') return { row, detail: { kind, startedAgent, saved } }
  const value = { arguments: saved.value.arguments }
  return { row, detail: { kind, startedAgent, saved: { kind: 'saved', value } } }
}

export const unavailable = (reason: string) => ({ kind: 'unavailable', reason }) as const

export const available = <T>(value: T): SavedTranscript<T> => ({ kind: 'saved', value })
export const WITHHELD = unavailable('Withheld: the run’s secrets could not be loaded to redact it.')

/** The run's current secrets, loaded once and only when needed. Null: they could not be, so nothing may be shown. */
export type SecretsOf = () => NamedSecret[] | null
export function secretsReader(
  store: Store,
  run: { readonly id: string; readonly projectId: string },
): SecretsOf {
  let secrets: NamedSecret[] | null | undefined
  return () => {
    if (secrets !== undefined) return secrets
    try {
      secrets = requireRedactionKeyring([loadRunPersonaKeyring(store, run)], 'run timeline')
    } catch {
      secrets = null
    }
    return secrets
  }
}

export type ReadTurn = (ref: TranscriptRef) => SavedTranscript<SavedTurn>

const refKey = ({ file, branch, index }: TranscriptRef): string =>
  JSON.stringify([file, branch, index])

/**
 * Runs `build` with the model turns it asks for, redacted again with the run's current keyring. It runs twice: first only to
 * learn which turns those are, so that each transcript file is then read once however many of its turns are wanted.
 */
export function withSavedTurns<T>(
  directory: string,
  secretsOf: SecretsOf,
  build: (readTurn: ReadTurn) => T,
): T {
  const wanted = new Map<string, TranscriptRef>()
  const unread = build(ref => {
    wanted.set(refKey(ref), ref)
    return WITHHELD // a stand-in: this first answer is thrown away
  })
  if (!wanted.size) return unread // nothing was asked for, so nothing stands in
  const secrets = secretsOf()
  if (secrets === null) return build(() => WITHHELD)
  const read = new Map<string, SavedTranscript<SavedTurn>>()
  for (const [file, refs] of Map.groupBy(wanted.values(), ({ file }) => file)) {
    const turns = readSavedTurns(directory, file, refs, secrets)
    for (const [at, ref] of refs.entries()) read.set(refKey(ref), turns[at]!)
  }
  return build(ref => read.get(refKey(ref)) ?? WITHHELD)
}

/** One answer per ref, in the same order. */
function readSavedTurns(
  directory: string,
  file: string,
  refs: readonly TranscriptRef[],
  secrets: NamedSecret[],
): SavedTranscript<SavedTurn>[] {
  const sessionId = parseSessionId(file)
  if (sessionId === null)
    return refs.map(() => unavailable('The record names no valid transcript.'))
  let sessions
  try {
    const at = refs.map(({ branch, index }) => ({ branchId: branch, branchTurn: index }))
    sessions = createSessionQuery(directory).turns(sessionId, at)
  } catch {
    return refs.map(() => unavailable('The saved transcript could not be read.'))
  }
  return sessions.map(session => {
    const turn = session.kind === 'read' ? session.turns[0] : undefined
    return turn
      ? available(redactedTurn(turn, secrets))
      : unavailable(
          'This turn is not in the saved transcript. A running turn is saved when the next one starts.',
        )
  })
}

function redactedTurn(turn: SessionTurn, secrets: NamedSecret[]): SavedTurn {
  const clean = (text: string): string => redact(text, secrets)
  const argumentsOf = (value: unknown): string => {
    const redacted = redactJsonValue(value, secrets)
    return clean(typeof redacted === 'string' ? redacted : JSON.stringify(redacted, null, 2))
  }
  return {
    reasoning: clean(turn.thinking.join('\n')),
    reply: clean(turn.text.join('\n')),
    toolCalls: turn.toolCalls.map(({ id: callId, arguments: args, result }) => ({
      id: callId,
      arguments: argumentsOf(args),
      output: result.kind === 'returned' ? clean(result.text) : null,
    })),
  }
}

// --- Runs without loop records: every agent from the saved transcript ------------------------------------------------

/** One turn and the transcript file it is in. */
export interface SavedAgentTurn {
  readonly file: SessionId
  readonly turn: SessionTurn
}
interface SavedAgent extends AgentRef {
  /** Oldest first. */
  readonly turns: readonly SavedAgentTurn[]
}
export interface SavedAgents {
  /** The Root, then the sub-workers in the order the host numbered them: nothing says when one started. */
  readonly agents: readonly SavedAgent[]
  /** Transcripts and transcript rows that could not be read: turns may be missing. */
  readonly unreadable: number
}

/** `files`: the transcripts to read; every one of the run by default. */
export function readSavedAgents(
  store: Store,
  runId: string,
  files: readonly string[] = store.session.collectRunCleanupFiles(runId).sessionIds,
): SavedAgents {
  const sessions: SavedAgentTurn[][] = []
  let unreadable = 0
  for (const name of files) {
    const file = parseSessionId(name)
    if (file === null) {
      unreadable += 1
      continue
    }
    try {
      const session = createSessionQuery(store.directory).session(file)
      if (session.kind === 'absent') continue
      unreadable += session.unreadableRows
      // One file holds every agent of the run, each under `<runId>:<conversation ID>`.
      const own = session.turns.filter(({ branchId }) => branchId?.startsWith(`${runId}:`))
      if (own.length) sessions.push(own.map(turn => ({ file, turn })))
    } catch (error) {
      if (!(error instanceof SessionDbUnreadableError)) throw error
      unreadable += 1
    }
  }
  const savedAt = ([first]: SavedAgentTurn[]) => first?.turn.timestamp ?? 0
  sessions.sort((a, b) => savedAt(a) - savedAt(b))
  const root: SavedAgentTurn[] = []
  /** Per sub-worker ID, one list per file: a resumed run names its sub-workers from `w1` again. */
  const workers = new Map<string, SavedAgentTurn[][]>()
  for (const session of sessions) {
    const byAgent = Map.groupBy(session, ({ turn }) => {
      // A fresh-context restart adds `.r<n>` to the agent's conversation ID.
      const conversation = turn.branchId!.slice(runId.length + 1)
      return isRootConversationId(conversation) ? null : conversation.split('.', 1)[0]!
    })
    for (const [workerId, turns] of byAgent) {
      if (workerId === null) root.push(...turns)
      else workers.set(workerId, [...(workers.get(workerId) ?? []), turns])
    }
  }
  const named = (agentId: string, label: string, turns: SavedAgentTurn[]): SavedAgent => {
    const { length } = turns
    return { id: agentId, name: `${label} (${length} ${length === 1 ? 'turn' : 'turns'})`, turns }
  }
  const byNumber = new Intl.Collator('en', { numeric: true })
  const agents = [
    ...(root.length ? [named('root', 'Root', root)] : []),
    ...[...workers]
      .sort(([a], [b]) => byNumber.compare(a, b))
      .flatMap(([workerId, lists]) =>
        lists.map((turns, index) =>
          index === 0
            ? named(workerId, workerId, turns)
            : named(`${workerId}~${index + 1}`, `${workerId}, again`, turns),
        ),
      ),
  ]
  return { agents, unreadable }
}

/**
 * The sub-workers of the attempts whose records name the Root alone (sub-workers were recorded later than the Root was),
 * under the IDs a record would have given them.
 */
export function readUnrecordedAgents(store: Store, runId: string, loop: LoopReader): SavedAgents {
  const attempts = loop.rootOnlyAttempts().map(({ attempt, isOnly, file }) => {
    const { agents, unreadable } = readSavedAgents(store, runId, [file])
    const workers = agents
      .filter(agent => agent.id !== 'root')
      .map(agent => ({
        ...agent,
        id: attempt === 1 ? agent.id : `${agent.id}~${attempt}`,
        name: isOnly ? agent.name : `${agent.name} (attempt ${attempt})`,
      }))
    return { agents: workers, unreadable }
  })
  return {
    agents: attempts.flatMap(({ agents }) => agents),
    unreadable: attempts.reduce((sum, { unreadable }) => sum + unreadable, 0),
  }
}

/** `timeline` with those agents after the ones it has. A phase with records keeps its own times. */
export function withSavedAgents(
  timeline: RecordedTimeline,
  { agents, unreadable }: SavedAgents,
): RunTimeline {
  const rows = agents.map(({ id: agentId, name }) => ({
    ...{ id: agentId, name, state: FROM_TRANSCRIPT },
    ...{ stop: null, finished: false, confirmed: null, died: false, failedTurns: [] },
  }))
  return {
    ...timeline,
    unreadableRecords: timeline.unreadableRecords + unreadable,
    phases: timeline.phases.map(phase =>
      phase.kind === 'loop' && rows.length
        ? {
            ...phase,
            state: phase.state.kind === 'recorded' ? phase.state : FROM_TRANSCRIPT,
            agents: [...phase.agents, ...rows],
          }
        : phase,
    ),
  }
}

const FROM_TRANSCRIPT = { kind: 'from_transcript', label: 'times not recorded' } as const
export type FromTranscript = typeof FROM_TRANSCRIPT

const savedTurnName = (index: number): string => `Turn ${index + 1}`

export function savedAgentChat(
  { agents }: SavedAgents,
  agentId: string,
  range: TurnRange,
  secretsOf: SecretsOf,
): AgentChat | null {
  const agent = agents.find(candidate => candidate.id === agentId)
  if (!agent) return null
  const turns = agent.turns
    .map((saved, index) => ({ saved, index }))
    .slice(...range)
    .map(({ saved, index }): ChatTurn => {
      const { timestamp, durationMs } = saved.turn
      return {
        position: index + 1,
        name: savedTurnName(index),
        state: { kind: 'from_transcript', savedAt: timestamp, durationMs },
        steps: savedSteps(saved, secretsOf()).map(({ row, detail }) => chatStepOf(row, detail)),
      }
    })
  return { turnCount: agent.turns.length, turns, opening: [], closing: [], review: null }
}

export function savedStepPage(
  { agents }: SavedAgents,
  stepId: string,
  secretsOf: SecretsOf,
): LoopStepPage | null {
  for (const { id: agentId, name, turns } of agents) {
    const index = turns.findIndex(saved =>
      [null, ...saved.turn.toolCalls.keys()].some(call => savedStepId(saved, call) === stepId),
    )
    const saved = turns[index]
    const step = saved && savedSteps(saved, secretsOf()).find(({ row }) => row.stepId === stepId)
    if (!step) continue
    return {
      ...step,
      agent: { id: agentId, name },
      turn: { id: `saved-turn-${index + 1}`, name: savedTurnName(index) },
      systemPrompt: null,
      requestMs: {},
    }
  }
  return null
}

/** The same for every read of a transcript. A digest, because call IDs may hold characters a URL path cannot. */
function savedStepId({ file, turn }: SavedAgentTurn, callIndex: number | null): string {
  const call = callIndex === null ? null : [callIndex, turn.toolCalls[callIndex]?.id]
  const key = JSON.stringify([file, turn.entryId, turn.turn, call])
  return `saved-${createHash('sha256').update(key).digest('hex')}`
}

/** A turn's reply, then its tool calls in the order the model gave them. `secrets` null withholds every text. */
export function savedSteps(
  saved: SavedAgentTurn,
  secrets: NamedSecret[] | null,
): { readonly row: SavedStepRow; readonly detail: TurnStepDetail }[] {
  const { turn } = saved
  const clean = (text: string): string => (secrets ? redact(text, secrets) : '(withheld)')
  const texts = secrets && redactedTurn(turn, secrets)
  const reply = {
    row: {
      stepId: savedStepId(saved, null),
      kind: 'model_asked',
      name: 'ask the model',
      startedAt: null,
      result: null,
      state: {
        kind: 'from_transcript',
        outcome: 'returned',
        savedAt: turn.timestamp,
        durationMs: turn.durationMs,
      },
    },
    detail: {
      kind: 'model_asked',
      served: servedOf(turn, clean),
      saved: texts ? available({ reasoning: texts.reasoning, reply: texts.reply }) : WITHHELD,
    },
  } as const
  const calls = turn.toolCalls.map((call, index) => {
    const twin = turn.toolCalls.some((other, at) => at !== index && other.id === call.id)
    const text = texts?.toolCalls[index]
    return {
      row: {
        stepId: savedStepId(saved, index),
        kind: 'tool_called',
        name: clean(call.name),
        startedAt: null,
        result: null,
        state: savedCallState(call),
      },
      detail: {
        kind: 'tool_called',
        toolCallId: clean(call.id),
        startedAgent: null,
        ...{ facts: null, leads: [], relayed: [] },
        saved: twin ? SHARED_CALL_ID : text ? available(text) : WITHHELD,
      },
    } as const
  })
  return [reply, ...calls]
}

function savedCallState({ result }: SessionToolCall): SavedStepRow['state'] {
  const kind = 'from_transcript'
  if (result.kind === 'pending')
    return { kind, outcome: 'no_result', savedAt: null, durationMs: null }
  const { isError, timestamp: savedAt, durationMs } = result
  return { kind, outcome: isError ? 'returned_error' : 'returned', savedAt, durationMs }
}

/** Null when the transcript does not say which model answered or what it used. */
function servedOf(
  { model, usage, stopReason, toolCalls }: SessionTurn,
  clean: (text: string) => string,
): ServedModelCall | null {
  if (model === null || usage === null) return null
  return {
    model: clean(model),
    finishReason: stopReason,
    toolCallCount: toolCalls.length,
    // The record counts the cached prefix as input; the transcript reader keeps it apart.
    inputTokens: usage.inputTokens + usage.cacheReadTokens + usage.cacheWriteTokens,
    cachedInputTokens: usage.cacheReadTokens,
    outputTokens: usage.outputTokens,
    costUsd: usage.costUsd,
  }
}
