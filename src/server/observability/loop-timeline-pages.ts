/** The rows, pages and step details `loop-timeline-reader.ts` builds from the continuous loop's records. */
import type {
  CallDetail,
  HeldLead,
  LeadMove,
  LoopStepResult,
  SavedFile,
} from './loop-call-facts.ts'
import type { LoopEndRow, LoopEndStepRow } from './loop-end-reader.ts'
import type { LoopEndDetail } from './loop-end.ts'
import type { AgentRef, LoopSpan } from './loop-span.ts'
import type {
  AgentStart,
  AgentStop,
  LoopStep,
  RestartReason,
  ServedModelCall,
  StopReason,
} from './loop-timeline.ts'
import type { AtomicState, NotRecorded } from './step-record.ts'

type LoopStepState =
  | AtomicState
  | { readonly kind: 'stopped'; readonly durationMs: number; readonly reason: StopReason }

export interface LoopStepRow {
  readonly stepId: string
  readonly kind: LoopStep['kind']
  readonly name: string
  readonly startedAt: number
  /** Whether Kovo managed to run it. */
  readonly state: LoopStepState
  /** What came out of a tool call; null for every other step, and when it was not recorded. */
  readonly result: LoopStepResult | null
}

export interface LoopTurnRow {
  readonly id: string
  readonly name: string
  readonly state: LoopSpan
}

/** A step of a turn that failed. */
export interface FailedStep {
  readonly stepId: string
  /** The error's code, or its name when it has none. */
  readonly code: string
  /** Its first line; the step's own page has the rest. */
  readonly message: string
}
export interface FailedTurn {
  /** 1-based place among all of the agent's turns, as in its chat. */
  readonly position: number
  readonly name: string
  readonly startedAt: number
  /** By start time. A failed shell command is left out when a call inside it failed too. */
  readonly failures: readonly FailedStep[]
}

/** One agent's summary. Its turns, and their steps, are read on their own. */
export interface LoopAgentRow extends AgentRef {
  readonly state: LoopSpan
  /** What cut it off; null when it was not. */
  readonly stop: StopReason | null
  /** Ended by itself: a sub-worker's last reply, or the Root's accepted `finish_scan`. */
  readonly finished: boolean
  /** Confirmations it scored; null when a call's result was not recorded. */
  readonly confirmed: number | null
  /** It ended by an error of its own, or was lost with its host. A failed turn it went on from is no death. */
  readonly died: boolean
  /** Oldest first. */
  readonly failedTurns: readonly FailedTurn[]
}

export interface LoopPhase {
  readonly kind: 'loop'
  readonly key: 'continuous_loop'
  readonly name: 'Continuous loop'
  readonly state: LoopSpan | NotRecorded
  /** The Root, then every sub-worker by start time. */
  readonly agents: readonly LoopAgentRow[]
  /** "End the loop", one per attempt that recorded its end. */
  readonly ends: readonly LoopEndRow[]
}

type DetailOf<K extends LoopEndDetail['kind']> = Extract<LoopEndDetail, { kind: K }>
type Proof = DetailOf<'open_proofs_settled'>['proofs'][number]
/** An agent that was still working when the loop stopped. The rest is null when its start was not recorded. */
export interface RemainingAgent {
  readonly agentId: string
  readonly row: LoopAgentRow | null
  readonly work: Pick<AgentStart, 'role' | 'area' | 'route' | 'lead'> | null
}
/** One atomic step of "End the loop". */
export interface LoopEndPage {
  readonly phase: 'end_the_loop'
  readonly row: LoopEndStepRow
  readonly parent: Pick<LoopEndRow, 'key' | 'name'>
  /** Null until it ended. */
  readonly detail:
    | DetailOf<'stop_reason_recorded'>
    | {
        readonly kind: 'remaining_agents_stopped'
        readonly agents: readonly RemainingAgent[]
      }
    | {
        readonly kind: 'open_proofs_settled'
        readonly proofs: readonly (Omit<Proof, 'agentId'> & { readonly agent: string })[]
      }
    | {
        readonly kind: 'results_saved'
        readonly unsettled: readonly HeldLead[] | null
        readonly untestedCount: number | null
        /** A later attempt of the run saved its own list over this one's. */
        readonly replaced: boolean
      }
    | null
}

/** A part of the durable transcript a step points to, or why it cannot be shown. */
export type SavedTranscript<T> =
  | { readonly kind: 'saved'; readonly value: T }
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface SavedToolCall {
  readonly id: string
  readonly arguments: string
  /** Null when the transcript holds no result for the call. */
  readonly output: string | null
}
/** One model turn as the transcript holds it, with secrets removed. */
export interface SavedTurn {
  readonly reasoning: string
  readonly reply: string
  readonly toolCalls: readonly SavedToolCall[]
}

/** One thing that happened to a lead, and the step it happened in. */
export interface LeadEvent {
  readonly kind: LeadMove['kind'] | 'worker_started' | 'left_unsettled'
  /** When the lead moved, not when the step started. */
  readonly at: number
  readonly stepId: string
  readonly agent: AgentRef
}
/** A lead a call moved, and everything recorded about it afterwards. */
export interface LeadHistory extends LeadMove {
  readonly later: readonly LeadEvent[]
}
/** What the pages of a tool call and of a relayed one share. */
interface CallPage {
  /** Null when it was not recorded. */
  readonly facts: CallDetail | null
  readonly leads: readonly LeadHistory[]
}

export type TurnStepDetail =
  | { readonly kind: 'updates_read'; readonly texts: readonly string[] }
  | {
      readonly kind: 'model_asked'
      /** Null when the call returned no response. */
      readonly served: ServedModelCall | null
      readonly saved: SavedTranscript<Pick<SavedTurn, 'reasoning' | 'reply'>>
    }
  | {
      readonly kind: 'context_restarted'
      readonly reason: RestartReason
      /** Null when the restart did not succeed. */
      readonly carriedOver: string | null
    }
  | (CallPage & {
      readonly kind: 'tool_called'
      readonly toolCallId: string
      /** The sub-worker this call started, if any. */
      readonly startedAgent: AgentRef | null
      readonly saved: SavedTranscript<SavedToolCall>
      /** The host builtins this shell command called, by start time. */
      readonly relayed: readonly LoopStepRow[]
    })
  | (CallPage & {
      readonly kind: 'relayed_tool_called'
      readonly toolName: string
      readonly argv: readonly string[]
      /** The shell command it ran in; null when nothing says which one. */
      readonly parent: Pick<LoopStepRow, 'stepId' | 'name'> | null
      readonly stdin: SavedFile | null
      readonly output: SavedFile | null
    })

/** A sub-worker's step outside its turns. */
export type AgentLifeDetail =
  | (Pick<AgentStart, 'role' | 'area' | 'brief'> & {
      readonly kind: 'agent_started'
      readonly startedBy: AgentStart['start']['by']
      readonly lead: {
        readonly seq: number
        readonly route: string | null
        /** `agent` is null when this run recorded no such agent. */
        readonly postedBy: { readonly workerId: string; readonly agent: AgentRef | null }
      } | null
    })
  /** Null when it did not open. */
  | { readonly kind: 'workspace_opened'; readonly folder: string | null }
  | AgentStop

export interface AgentLifeStep {
  readonly row: LoopStepRow
  readonly detail: AgentLifeDetail
}

export type SavedPrompt =
  | { readonly kind: 'saved'; readonly file: SavedFile }
  | { readonly kind: 'unavailable'; readonly reason: string }

export interface LoopStepPage {
  readonly row: LoopStepRow
  readonly agent: AgentRef
  /** Null for a step outside the agent's turns. */
  readonly turn: Pick<LoopTurnRow, 'id' | 'name'> | null
  readonly detail: TurnStepDetail | AgentLifeDetail
  /** Of a sub-worker's start step, the system prompt it shares with every other one; else null. */
  readonly systemPrompt: SavedPrompt | null
}
