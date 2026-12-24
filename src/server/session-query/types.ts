/**
 * Read-only DTOs of the `kovo inspect` query core (`src/server/session-query/`).
 *
 * Every string is returned exactly as persisted: no clipping, no reshaping, no re-redaction (writers redact before a
 * byte reaches disk; a UI projection such as `readWorkerSession()` applies its own preview clip + run keyring).
 * Genuine absence is modelled as a tagged union, never as an optional field with a silent fallback.
 */
import type {
  CounterfactualStats,
  CounterfactualUnlockSummary,
  KisRejectTuple,
} from '../verify/diagnostics/counterfactual-diff.ts'

/** Lookup of one keyed row: found, or not found under that id. */
export type Lookup<T> =
  | { readonly kind: 'found'; readonly value: T }
  | { readonly kind: 'not_found'; readonly id: string }

/** A JSON-text SQLite column: parsed JSON, or the verbatim text when it does not parse. */
export type JsonColumn =
  | { readonly kind: 'json'; readonly value: unknown }
  | { readonly kind: 'raw'; readonly text: string }

// ------------------------------------------------------------------------------------------------
// Worker session DB (`agent-sessions/<sessionId>.sqlite`)
// ------------------------------------------------------------------------------------------------

/** Provider-reported usage of one assistant turn (pi-ai `Usage`). */
export interface SessionUsage {
  readonly inputTokens: number
  readonly outputTokens: number
  readonly cacheReadTokens: number
  readonly cacheWriteTokens: number
  /** Reasoning subset of `outputTokens`; `null` when the provider reports no breakdown. */
  readonly reasoningTokens: number | null
  readonly totalTokens: number
  readonly costUsd: number
}

/** The `toolResult` message answering one tool call, or `pending` when none was persisted. */
export type SessionToolResult =
  | { readonly kind: 'pending' }
  | {
      readonly kind: 'returned'
      /** Every text part of `content`, newline-joined (unclipped). */
      readonly text: string
      /** The verbatim persisted `content` value. */
      readonly content: unknown
      readonly isError: boolean
      readonly durationMs: number | null
      readonly timestamp: number | null
    }

export interface SessionToolCall {
  /** Provider call id; `tc-<turn>-<index>` when the persisted block carries none. */
  readonly id: string
  readonly name: string
  /** The verbatim persisted `arguments` value. */
  readonly arguments: unknown
  readonly result: SessionToolResult
}

/** One assistant message (one model turn), 1-based in commit order. */
export interface SessionTurn {
  readonly turn: number
  readonly entryId: string
  readonly commitSeq: number
  /** The entry row's `data.branchId` (the conversation it belongs to), `null` when the row carries none. */
  readonly branchId: string | null
  /** The entry row's `data.turn` (the branch's own turn counter), `null` when the row carries none. */
  readonly branchTurn: number | null
  readonly timestamp: number | null
  readonly durationMs: number | null
  readonly model: string | null
  readonly provider: string | null
  readonly stopReason: string | null
  readonly usage: SessionUsage | null
  /** Verbatim `thinking` blocks in order (untrimmed, unclipped). */
  readonly thinking: readonly string[]
  /** Verbatim `text` blocks in order (untrimmed, unclipped). */
  readonly text: readonly string[]
  readonly toolCalls: readonly SessionToolCall[]
}

export type SessionRead =
  | { readonly kind: 'absent'; readonly path: string }
  | {
      readonly kind: 'read'
      readonly path: string
      readonly turns: readonly SessionTurn[]
      /** Entry rows whose record is not a JSON object with a `model[]` array. */
      readonly unreadableRows: number
      /** `toolResult` messages whose `toolCallId` matches no earlier tool call. */
      readonly orphanToolResults: number
    }

// ------------------------------------------------------------------------------------------------
// Run DB (`kovo.sqlite`)
// ------------------------------------------------------------------------------------------------

export interface RunWorker {
  readonly workerId: string
  readonly sessionId: string
  readonly title: string
  readonly phase: string
  readonly status: string
  readonly turnsUsed: number
  readonly requestsUsed: number
  readonly createdAt: number
}

export interface RunCounts {
  readonly events: number
  readonly exchanges: number
  readonly findingsByStatus: Readonly<Record<string, number>>
  readonly kisByOutcome: Readonly<Record<string, number>>
}

export interface RunSummary {
  readonly runId: string
  readonly status: string
  readonly phase: string
  readonly goal: string
  readonly createdAt: number
  readonly spentUsd: number
  readonly spentTokens: number
  readonly spentRequests: number
  readonly turnsUsed: number
  readonly workers: readonly RunWorker[]
  readonly counts: RunCounts
}

/** One `runs` row of a data dir (`kovo inspect runs`, `GET /api/inspect/runs`), listed newest first. */
export interface RunListing {
  readonly runId: string
  readonly status: string
  readonly phase: string
  readonly goal: string
  readonly createdAt: number
}

/** Operator timeline filter, applied in SQL; `null` = no constraint. `afterId` is exclusive (`events.id > afterId`). */
export interface TimelineFilter {
  readonly kind: string | null
  readonly afterId: number | null
  readonly limit: number | null
}

export interface TimelineEvent {
  readonly id: number
  readonly kind: string
  readonly message: string
  readonly detail: JsonColumn
  readonly createdAt: number
}

/** One HTTP target an operator overlay expects the run to reach; its path may hold `:param` segments. */
export interface ExpectedTarget {
  readonly method: string
  readonly pathAndQuery: string
  /** `null` = any origin. */
  readonly origin: string | null
  readonly note: string | null
}

/** What the whole run DB records on one or more expected routes; a row on several of them counts once. */
export interface RouteEvidence {
  /** Matching `broker_exchanges` rows. */
  readonly hits: number
  /** Distinct observed status codes, ascending. */
  readonly statuses: readonly number[]
  /** Distinct personas in first-seen order; `null` = an exchange sent without one. */
  readonly personas: readonly (string | null)[]
  /** The first matching exchange of every distinct (status, persona) pair, oldest first. */
  readonly sampleExchangeIds: readonly string[]
  readonly leadIds: readonly string[]
  /**
   * Rejected kernel-input snapshots whose `op_id` is this method + path. A snapshot row records no origin, so an
   * origin-bound target counts them on method + path alone.
   */
  readonly rejects: {
    readonly count: number
    readonly operations: readonly { readonly opId: string; readonly count: number }[]
  }
}

/** What the whole run DB records about one expected target. */
export interface TargetCoverage extends RouteEvidence {
  readonly target: ExpectedTarget
}

/** One vulnerability an operator overlay expects the run to confirm; `null` = the overlay names none. */
export interface ExpectedVulnerability {
  readonly id: string
  readonly title: string
  readonly severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | null
  readonly category: string | null
  readonly routes: readonly ExpectedTarget[]
  /** Source files (`path[:line]` or `path[#fragment]`) that hold the flaw. */
  readonly sourceAnchors: readonly string[]
  /** Finding ids the operator matched to this vulnerability. */
  readonly matchedFindingIds: readonly string[]
  readonly note: string | null
}

/**
 * How far the run got on one expected vulnerability; the first that holds wins, in this order:
 * `confirmed` (a confirming finding) > `proof_rejected` (a rejected snapshot or lead on its routes) > `wire_hit` (an
 * exchange on its routes) > `source_read` (a session turn names one of its anchor files) > `missed`.
 */
export type VulnerabilityStage =
  | 'confirmed'
  | 'proof_rejected'
  | 'wire_hit'
  | 'source_read'
  | 'missed'

/** The first turn of one worker session that names a source anchor's file. */
export interface SourceRead {
  readonly anchor: string
  readonly workerId: string
  readonly turn: number
  /** The tool call whose arguments or result name the file; `null` when only the turn's own prose does. */
  readonly toolCallId: string | null
}

/** One expected vulnerability over the whole run DB. Vulnerabilities on the same route are each covered in full. */
export interface VulnerabilityCoverage extends RouteEvidence {
  readonly vulnerability: ExpectedVulnerability
  readonly stage: VulnerabilityStage
  /** The same evidence split by route, in overlay order. */
  readonly routes: readonly TargetCoverage[]
  /**
   * Current findings that confirm it: matched by id (unless labelled a false positive), or labelled a true positive,
   * citing an exchange on its routes, and not matched by id to another expected vulnerability instead.
   */
  readonly confirmedFindingIds: readonly string[]
  /** `matchedFindingIds` that are no current finding of this run: they confirm nothing. */
  readonly absentFindingIds: readonly string[]
  readonly sourceReads: readonly SourceRead[]
}

/** What one worker contributed to one expected vulnerability. */
export interface WorkerVulnerability {
  /** Position in the coverage's `vulnerabilities`. */
  readonly vulnerabilityIndex: number
  readonly id: string
  /** Never `proof_rejected`: a rejected snapshot records no worker. */
  readonly stage: Extract<VulnerabilityStage, 'confirmed' | 'wire_hit' | 'source_read'>
  /** This worker's matching `broker_exchanges` rows. */
  readonly hits: number
}

/** The operator's overlay label of one finding. */
export type FindingVerdict = 'true_positive' | 'false_positive' | 'needs_review'

/** Everything an overlay expects of a run. */
export interface OverlayExpectations {
  readonly targets: readonly ExpectedTarget[]
  readonly vulnerabilities: readonly ExpectedVulnerability[]
  readonly verdicts: ReadonlyMap<string, FindingVerdict>
}

/** What one worker (its `::w:` sub-workers included) contributed to the overlay's targets and labelled findings. */
export interface WorkerOverlayCoverage {
  /** Targets this worker's exchanges reached, in overlay order. */
  readonly reachedTargets: readonly {
    /** Position in the coverage's `targets`. */
    readonly targetIndex: number
    readonly target: ExpectedTarget
    /** This worker's matching `broker_exchanges` rows. */
    readonly hits: number
  }[]
  /** Expected vulnerabilities this worker confirmed, reached or read the source of, in overlay order. */
  readonly vulnerabilities: readonly WorkerVulnerability[]
  /**
   * Current findings whose cited evidence or exchanges this worker recorded, by overlay label. A finding several workers
   * contributed to counts once for each of them.
   */
  readonly findings: {
    readonly truePositive: number
    readonly falsePositive: number
    readonly needsReview: number
    readonly unlabeled: number
  }
}

/** Overlay targets matched over every row of a run, in overlay order (`none` = no overlay is loaded). */
export type OverlayCoverage =
  | { readonly kind: 'none' }
  | { readonly kind: 'not_found'; readonly id: string }
  | {
      readonly kind: 'coverage'
      readonly targets: readonly TargetCoverage[]
      readonly vulnerabilities: readonly VulnerabilityCoverage[]
      /** Rejected snapshots whose `op_id` is absent or not `METHOD path`: no target can count them. */
      readonly unattributedRejects: number
      /** Every worker of the run, keyed by its assignment id (sub-workers fold into their session's assignment). */
      readonly workers: Readonly<Record<string, WorkerOverlayCoverage>>
    }

/** One `broker_exchanges` row, verbatim. */
export interface ExchangeRecord {
  readonly exchangeId: string
  readonly runId: string
  readonly workerId: string
  readonly origin: string
  readonly finalOrigin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly mediaType: string
  readonly requestHeaders: JsonColumn
  readonly responseHeaders: JsonColumn
  readonly bodyPreview: string
  readonly bodyArtifactId: string | null
  readonly bodySha256: string
  readonly durationMs: number
  readonly createdAt: number
}

/** Field-level differential between two recorded exchanges (`a` -> `b`). */
export interface ExchangeDiff {
  readonly a: string
  readonly b: string
  readonly status: { readonly a: number; readonly b: number; readonly same: boolean }
  readonly persona: { readonly a: string | null; readonly b: string | null; readonly same: boolean }
  readonly target: { readonly same: boolean }
  readonly bodySame: boolean
  readonly responseHeaders: {
    readonly added: readonly string[]
    readonly removed: readonly string[]
    readonly changed: readonly string[]
  }
}

// ------------------------------------------------------------------------------------------------
// Scratch sidecars + cross-artifact joins
// ------------------------------------------------------------------------------------------------

/**
 * Worker scratch roots a join reads sidecars from (each root holds its own `exchanges/` + `browser/`), or none (DB-only
 * query). Every round / visit a join returns names the `scratchRoot` it was read from, so `r1` of two workspaces never
 * collide.
 */
export type ScratchScope =
  | { readonly kind: 'scratch'; readonly roots: readonly string[] }
  | { readonly kind: 'db_only' }

/**
 * `exchanges/r<N>.call.json` exactly as its only producer (`WorkerScratch.stageExploreScript`) writes it: the tool call
 * that ran explore round `N` (`null` for a round relayed from inside a compound command) in session `sessionId`. The
 * round comes from the file name; the sidecar carries none.
 */
export interface RoundCallSidecar {
  readonly toolCallId: string | null
  readonly sessionId: string
}

/**
 * The join fields of `browser/<visitId>.meta.json` (`HarVisitMeta`, written by `har-scratch-sink.ts`): the exchanges
 * one browser visit produced. It names no tool call; `joinToolCall` derives that through the shared exchange ids.
 */
export interface VisitMetaSidecar {
  readonly visitId: string
  readonly exchangeIds: readonly string[]
}

/** Explore round `N` with its archived exchanges (`r<N>-e<M>.meta.json`), joined to its tool call when recorded. */
export type RoundLink =
  | {
      readonly kind: 'linked'
      readonly scratchRoot: string
      readonly round: number
      readonly toolCallId: string
      readonly exchangeIds: readonly string[]
    }
  | {
      /** The round was relayed from inside a compound command: no provider tool call id reached the host. */
      readonly kind: 'relayed'
      readonly scratchRoot: string
      readonly round: number
      readonly exchangeIds: readonly string[]
    }
  | {
      readonly kind: 'call_sidecar_absent'
      readonly scratchRoot: string
      readonly round: number
      readonly exchangeIds: readonly string[]
    }
  | {
      readonly kind: 'call_sidecar_invalid'
      readonly scratchRoot: string
      readonly round: number
      readonly exchangeIds: readonly string[]
      readonly reason: string
    }

/** One browser visit (`browser/<visitId>.jsonl`), joined to its exchanges when its meta sidecar is recorded. */
export type VisitLink =
  | {
      readonly kind: 'linked'
      readonly scratchRoot: string
      readonly visitId: string
      readonly frames: number
      readonly exchangeIds: readonly string[]
    }
  | {
      readonly kind: 'meta_sidecar_absent'
      readonly scratchRoot: string
      readonly visitId: string
      readonly frames: number
    }
  | {
      readonly kind: 'meta_sidecar_invalid'
      readonly scratchRoot: string
      readonly visitId: string
      readonly frames: number
      readonly reason: string
    }

export interface ScratchJoins {
  readonly rounds: readonly RoundLink[]
  readonly visits: readonly VisitLink[]
  /** `r<N>-e<M>.meta.json` archives that are malformed or cite no `exchangeId` (counted, never dropped silently). */
  readonly malformedArchiveMetas: number
}

/** An exchange id resolved across the run DB and the worker scratch sidecars. */
export interface ExchangeJoin {
  readonly record: Lookup<ExchangeRecord>
  readonly rounds: readonly RoundLink[]
  readonly visits: readonly VisitLink[]
}

/** Turn `N` of a session, or why it is unavailable. */
export type TurnLookup =
  | { readonly kind: 'found'; readonly value: SessionTurn }
  | { readonly kind: 'session_absent'; readonly path: string }
  | { readonly kind: 'not_found'; readonly id: string }

/**
 * A tool call resolved to its turn, its explore rounds (`r<N>.call.json`), and every browser visit sharing an exchange
 * id with one of those rounds.
 */
export interface ToolCallJoin {
  readonly toolCallId: string
  readonly turn: Lookup<SessionTurn>
  readonly rounds: readonly RoundLink[]
  readonly visits: readonly VisitLink[]
}

// ------------------------------------------------------------------------------------------------
// Counterfactual `why` (same semantics as `scripts/kovo-why.ts` native KIS mode)
// ------------------------------------------------------------------------------------------------

/**
 * Operator `why` filter, applied in SQL over `kernel_input_snapshots.oracle` / `op_id` BEFORE any snapshot is decoded or
 * counterfactually evaluated; `null` = no constraint. `limit` keeps the first `n` matching rows in attempt order.
 */
export interface WhyFilter {
  readonly oracle: string | null
  readonly opSubstring: string | null
  readonly limit: number | null
}

export interface WhyResult {
  readonly runId: string
  readonly filter: WhyFilter
  /** Rows matching `oracle` / `opSubstring` before `limit` (truncation telemetry: `> snapshots + invalid` = clipped). */
  readonly matchedRows: number
  readonly snapshots: number
  /** Rows `readKernelInputSnapshot` refused (malformed / unknown codec / exchange integrity). */
  readonly invalidSnapshots: number
  readonly analysis: CounterfactualStats
  readonly unlocks: readonly CounterfactualUnlockSummary[]
  readonly rejectTuples: readonly KisRejectTuple[]
}
