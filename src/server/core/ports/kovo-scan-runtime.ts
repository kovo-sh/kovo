/**
 * KovoScanRuntime port (EXPERIMENT-HARNESS-ARCH b): the six host-owned capability ports an engine — the
 * default production engine or a quarantined `src/server/experiments/<id>/` engine — may drive. Pure
 * `core/ports` shapes (zero upward imports): the host binds the real broker / kernel / vault / surface /
 * repo / telemetry implementations; an engine never reaches past these ports. `kernel.runProofScript` is the ONLY
 * path to `confirmed: true` — engines report counts from proven receipts, never self-assert a verdict.
 */
import type { RunSurfaceLedger } from '../coverage/run-surface-ledger.ts'
import type { FixedOrHidden } from '../redact/hidden-text.ts'
import type { HostRuntime } from '../fx/host-runtime.ts'
import type { MainPartMoney } from './llm-spend.ts'
import type { RuntimeConcreteGet } from './runtime-concrete-get.ts'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeSurfaceSnapshot,
  RuntimeWireTemplate,
} from './kovo-scan-runtime-http.ts'
import type {
  ExploreScriptInput,
  ExploreScriptOutcome,
  ProofScriptInput,
  ProofScriptOutcome,
  RbacPremiseQuery,
  RbacPremiseQueryResult,
} from './kovo-scan-runtime-proof.ts'
import type { RuntimeSourceLead } from './kovo-scan-runtime-browser.ts'

export * from './kovo-scan-runtime-http.ts'
export * from './kovo-scan-runtime-proof.ts'
export * from './kovo-scan-runtime-browser.ts'

/** The gap between a spill's `head` and `tail`: 0-based inclusive bytes, 1-based inclusive lines of the raw output. */
export interface RuntimeSandboxOmittedRange {
  readonly firstByte: number
  readonly lastByte: number
  readonly firstLine: number
  readonly lastLine: number
}

export interface RuntimeSandboxExecRequest {
  readonly command: string
  readonly cwd?: string
  readonly env?: Readonly<Record<string, string>>
  readonly timeoutMs?: number
  /** Host-served time not billed to `timeoutMs`, at most (a workspace shell whose command relays host builtins). */
  readonly hostWaitMs?: number
  /** Combined output bytes returned inline before the sandbox spills to disk (absent = the registered default). */
  readonly maxInlineBytes?: number
}

interface RuntimeSandboxExecFacts {
  readonly exitCode: number
  /** Terminating signal of the shell itself (`null` on a normal exit). */
  readonly signal: string | null
  readonly timedOut: boolean
  readonly durationMs: number
  /** Combined stdout+stderr bytes produced (including bytes past the spill ceiling). */
  readonly totalBytes: number
}

/**
 * One sandbox shell result (the worker `shellExecResultSchema` shape): inline streams XOR a spill pointer, never both,
 * never neither. `truncated` = the combined output exceeded the inline budget and spilled to `outputPath`.
 */
export type RuntimeSandboxExecOutcome =
  | (RuntimeSandboxExecFacts & {
      readonly truncated: false
      readonly stdout: string
      readonly stderr: string
      readonly outputPath?: never
    })
  | (RuntimeSandboxExecFacts & {
      readonly truncated: true
      readonly stdout: ''
      readonly stderr: ''
      /** Leading / trailing slices of the interleaved combined output, cut at line boundaries. */
      readonly head: string
      readonly tail: string
      /** What `head` and `tail` leave out of `outputPath`. */
      readonly omitted: RuntimeSandboxOmittedRange
      /** Absolute path of the full raw output inside the sandbox scratch dir. */
      readonly outputPath: string
      /** The on-disk spill itself hit the sandbox disk ceiling. */
      readonly spillTruncated: boolean
    })

export interface RuntimeSandboxPort {
  execBash(req: RuntimeSandboxExecRequest): Promise<RuntimeSandboxExecOutcome>
}

export interface RuntimeTranscriptTurn {
  readonly sessionId: string
  readonly turnIndex: number
  readonly role: 'system' | 'user' | 'assistant' | 'tool'
  readonly content: string
  readonly toolName?: string
  readonly metadata?: Readonly<Record<string, unknown>>
  readonly timestampMs?: number
}

export interface RuntimeTranscriptPort {
  recordTurn(turn: RuntimeTranscriptTurn): void | Promise<void>
  flush(): Promise<void>
}

/** How one kernel prove round settled: terminal (`confirmed` / `enforced_control` / `not_applicable`), parked, retryable or `open`. */
export type ObligationOutcome =
  | 'confirmed'
  | 'enforced_control'
  | 'not_applicable'
  | 'blocked_missing_prereq'
  | 'transient_error'
  | 'open'

export interface KovoScanRuntime {
  /** The run's ONE clock + timer source (`RunGraph.runtime`): every engine deadline, wait and stamp. */
  readonly hostRuntime: HostRuntime
  /** The run's ONE surface ledger: raw operations, answers, prove verdicts and mounts (never a rank or a verdict). */
  readonly surfaceLedger: RunSurfaceLedger
  /** Approved in-scope origins (the host resolves the `[new URL(target).origin]` default). */
  readonly allowedOrigins: readonly string[]
  readonly broker: {
    send(persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse>
    factLogCount(): number
  }
  /** The ONLY path to `confirmed: true`. */
  readonly kernel: {
    /** Dynamically registered confirmation-kernel oracle identifiers. */
    listOracles(): readonly string[]
    /** Execute an isolated 2-round verification script settled strictly by the host confirmation kernel. */
    runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome>
    /** One zero-custody explore round (`kovo.round === 0`): the round never settles and files nothing. */
    runExploreScript(input: ExploreScriptInput): Promise<ExploreScriptOutcome>
    /** Persist one worker source lead to the run's durable board (never a confirmation; never alters a verdict). */
    postSourceLead(lead: RuntimeSourceLead): void
    /** `kovo-run --premise`: the intra_tenant_rbac premise cascade on a synthetic probe (zero requests, no lease). */
    queryRbacPremise(query: RbacPremiseQuery): RbacPremiseQueryResult
    /** How long the run's latest fork checkout waited (`null`: none delivered yet); sizes the deadline settle grace. */
    observedForkBootMs(): number | null
    /** Refuse new rounds, then await every in-flight one, explore or proof: no verdict lands after it resolves. */
    drainProofs(): Promise<void>
  }
  readonly vault: {
    listTemplates(limit?: number): readonly RuntimeWireTemplate[]
    /** Vault-attested concrete GETs of the run's in-scope origins (`CapturedWireFrame.pathAndQuery`, deduped). */
    listConcreteGets(): readonly RuntimeConcreteGet[]
    roleDenialCount(): number
  }
  /** Host-projected `/surface/` directory, read back from disk; `null` until the host projects one. */
  readonly surface: { read(): RuntimeSurfaceSnapshot | null }
  readonly repo: {
    rootDir: string
    readSlice(relPath: string, startLine: number, endLine: number): Promise<string>
  } | null
  readonly sandbox?: RuntimeSandboxPort
  readonly transcript: RuntimeTranscriptPort
  readonly telemetry: {
    recordCounter(name: string, delta?: number): void
    /** Append one structured run event (`kovo.sqlite` `events` row) the host persists durably. */
    recordEvent<const M extends string>(
      kind: string,
      message: FixedOrHidden<M>,
      detail: Readonly<Record<string, unknown>>,
    ): void
    spendUsd(): number
    /** What the run's one money meter lets the main part still spend. */
    mainPartMoney(): MainPartMoney
    elapsedSec(): number
  }
}

/**
 * Run agent topology (C47-MWPI): `explicitOverride` pins the total agent count (Root + sub-workers) and wins over
 * every scaled value; `maxAgents` only bounds the budget/window-scaled count. Absent => scaled from budget + window
 * (`resolveMaxSubWorkers`); `max_children = max_agents - 1`, so `explicitOverride: 1` is a solo Root.
 */
export interface KovoConcurrencyTopology {
  readonly explicitOverride?: number
  readonly maxAgents?: number
}

/** Explicit terminal disposition the Root Agent's `finish_scan` reports (never inferred from narration). */
export type TerminalDisposition = 'verified' | 'inconclusive' | 'budget' | 'deadline'

export interface KovoEngineConfig {
  readonly target: string
  /** Hard USD budget for the run (the host enforces it through `telemetry.spendUsd()`). */
  readonly budgetUsd: number
  readonly maxTurns?: number
  /** Absolute run deadline (epoch ms) the host enforces; engines render it into worker progress status. */
  readonly deadlineMs: number | undefined
  /** Upstream run cancellation (the seam's run signal): aborting it stops every engine lane immediately. */
  readonly signal: AbortSignal | undefined
  /** Root Agent sub-worker topology; absent => budget/window-scaled (`resolveMaxSubWorkers`). */
  readonly concurrencyTopology?: KovoConcurrencyTopology
  /**
   * `--focus-report` seeded-lead micro-run over the operator report staged at `/kovo-shared/<sharedDoc>`: the
   * Root's Turn-0 brief points at it. Absent on every run without `--focus-report`.
   */
  readonly focusReport?: { readonly sharedDoc: string }
  /**
   * Dev-only `--focus-endpoint` specs (opaque operator text, non-empty when present): the Root's Turn-0 brief asks it to
   * explore and verify these endpoints first. Absent = unfocused (byte-identical brief); the boot is unchanged.
   */
  readonly focusEndpoints?: readonly string[]
}

export interface KovoEngineResult {
  engineId: string
  target: string
  confirmedCount: number
  nonAuthzConfirmedCount: number
  confirmedByOracle: Record<string, number>
  distinct2xxOps: number
  twoXxRate: number
  turnsUsed: number
  spendUsd: number
  elapsedSec: number
}

export interface KovoEngine {
  readonly id: string
  readonly experimental?: boolean
  run(rt: KovoScanRuntime, cfg: KovoEngineConfig): Promise<KovoEngineResult>
}

export type ExperimentStatus = 'active' | 'graduating' | 'retiring'

export interface ExperimentManifest {
  id: string
  owner: string
  createdAt: string
  hypothesis: string
  winMetric: string
  killCriterion: string
  status?: ExperimentStatus
}
