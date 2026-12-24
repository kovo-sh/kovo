/**
 * KovoScanRuntime port (EXPERIMENT-HARNESS-ARCH b): the six host-owned capability ports an engine — the
 * default production engine or a quarantined `src/server/experiments/<id>/` engine — may drive. Pure
 * `core/ports` shapes (zero upward imports): the host binds the real broker / kernel / vault / surface /
 * repo / telemetry implementations; an engine never reaches past these ports. `kernel.prove` is the ONLY
 * path to `confirmed: true` — engines report counts from proven receipts, never self-assert a verdict.
 */
import type { HostRuntime } from '../fx/host-runtime.ts'
import type { RuntimeConcreteGet } from './runtime-concrete-get.ts'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeProveInput,
  RuntimeProveResult,
  RuntimeSurfaceSnapshot,
  RuntimeWireTemplate,
} from './kovo-scan-runtime-http.ts'
import type {
  ExploreScriptOutcome,
  KernelExploreInput,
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

export interface RuntimeSandboxExecResult {
  readonly exitCode: number
  /** Full streams when `truncated` is false; empty when the combined output spilled to `outputPath`. */
  readonly stdout: string
  readonly stderr: string
  readonly timedOut?: boolean
  readonly durationMs?: number
  /** Terminating signal of the shell itself (`null` on a normal exit). */
  readonly signal?: string | null
  /** Combined stdout+stderr bytes produced (including bytes past the spill ceiling). */
  readonly totalBytes?: number
  /** `true` when the combined output exceeded the inline budget and spilled to `outputPath`. */
  readonly truncated?: boolean
  /** Spill-only: leading / trailing slices of the interleaved combined output, cut at line boundaries. */
  readonly head?: string
  readonly tail?: string
  /** Spill-only: what `head` and `tail` leave out of `outputPath`. */
  readonly omitted?: RuntimeSandboxOmittedRange
  /** Spill-only: absolute path of the full raw output inside the sandbox scratch dir. */
  readonly outputPath?: string
  /** Spill-only: the on-disk spill itself hit the sandbox disk ceiling. */
  readonly spillTruncated?: boolean
}

interface RuntimeSandboxExecFacts {
  readonly exitCode: number
  readonly signal: string | null
  readonly timedOut: boolean
  readonly durationMs: number
  readonly totalBytes: number
}

/**
 * `RuntimeSandboxExecResult` as an ADT (the worker `shellExecResultSchema` shape): inline streams XOR a spill pointer,
 * never both, never neither. Each arm is assignable to the legacy optional-field interface until its cutover.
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
      readonly head: string
      readonly tail: string
      readonly omitted: RuntimeSandboxOmittedRange
      readonly outputPath: string
      readonly spillTruncated: boolean
    })

export interface RuntimeSandboxPort {
  execBash(req: RuntimeSandboxExecRequest): Promise<RuntimeSandboxExecResult>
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

/**
 * Earned-completion coverage (C39). An obligation is one EXACT attempt signature; an outcome settled on one
 * signature never retires a sibling (a `GET` control never covers a `PUT` body-field or another actor role).
 * Coverage is reported as per-class counts plus the open frontier — never as a composite 0-100 score.
 */
export type ObligationTier = 0 | 1 | 2

/** Terminal (`confirmed` / `enforced_control` / `not_applicable`), parked, retryable, or still `open`. */
export type ObligationOutcome =
  | 'confirmed'
  | 'enforced_control'
  | 'not_applicable'
  | 'blocked_missing_prereq'
  | 'transient_error'
  | 'open'

export type YieldDecision =
  | 'continue'
  | 'park_quiescent'
  | 'coverage_converged'
  | 'blocked_fixed_point'

/** The exact attempt signature an obligation is keyed on (see `coverageObligationKey`). */
export interface CoverageObligationSignature {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly actorRole: string
  readonly oracleFamily: string
  /** Hash of the parameter / body-field shape the attempt exercised (never raw values). */
  readonly paramOrBodyShapeHash: string
}

export interface CoverageObligation extends CoverageObligationSignature {
  readonly key: string
  readonly tier: ObligationTier
  readonly outcome: ObligationOutcome
  readonly attempts: number
  /** Last host-minted reason code settled on this signature (`null` before the first attempt). */
  readonly lastReasonCode: string | null
  /** Host-minted receipt id; non-null only when `outcome === 'confirmed'`. */
  readonly receiptId: string | null
}

export interface OpenFrontierSnapshot {
  /** `open` and `transient_error` obligations, still owed an attempt. */
  readonly pending: readonly CoverageObligation[]
  /** `blocked_missing_prereq` obligations, parked until a host prerequisite appears. */
  readonly blocked: readonly CoverageObligation[]
}

export interface RuntimeCoverageSummary {
  readonly obligations: number
  readonly byOutcome: Readonly<Record<ObligationOutcome, number>>
  readonly byTier: Readonly<Record<ObligationTier, Readonly<Record<ObligationOutcome, number>>>>
  readonly yieldDecision: YieldDecision
  readonly frontier: OpenFrontierSnapshot
}

/**
 * State a resumed (`--resume-run` / `budget_paused`) obligation carries over from its prior session: owed work stays
 * owed with its retry history, settled work stays settled (a `confirmed` witness keeps its host receipt id).
 */
export type ResumedObligationState =
  | {
      readonly outcome: 'open' | 'transient_error' | 'blocked_missing_prereq'
      readonly attempts: number
    }
  | { readonly outcome: 'enforced_control' | 'not_applicable'; readonly attempts: number }
  | { readonly outcome: 'confirmed'; readonly attempts: number; readonly receiptId: string }

export interface RuntimeCoveragePort {
  /**
   * Idempotent by exact signature key: re-registering returns the existing obligation. `resumed` seeds a NEWLY minted
   * obligation with its prior session's outcome + attempt count (ignored when the key already exists).
   */
  register(
    signature: CoverageObligationSignature,
    tier: ObligationTier,
    resumed?: ResumedObligationState,
  ): CoverageObligation
  /** Settle one classified attempt (`classifyProveOutcome`) against exactly one obligation key. */
  settle(
    key: string,
    outcome: ObligationOutcome,
    reasonCode: string | null,
    receiptId: string | null,
  ): CoverageObligation
  frontier(): OpenFrontierSnapshot
  yieldDecision(): YieldDecision
}

export interface KovoScanRuntime {
  /** The run's ONE clock + timer source (`RunGraph.runtime`): every engine deadline, wait and stamp. */
  readonly hostRuntime: HostRuntime
  /** Host-owned earned-completion ledger (C39); every host tracks coverage obligations. */
  readonly coverage: RuntimeCoveragePort
  getCoverageSummary(): RuntimeCoverageSummary
  /** Approved in-scope origins (the host resolves the `[new URL(target).origin]` default). */
  readonly allowedOrigins: readonly string[]
  readonly broker: {
    send(persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse>
    factLogCount(): number
  }
  /** The ONLY path to `confirmed: true`. */
  readonly kernel: {
    prove(input: RuntimeProveInput): Promise<RuntimeProveResult>
    /** Dynamically registered confirmation-kernel oracle identifiers. */
    listOracles(): readonly string[]
    /** Execute an isolated 2-round verification script settled strictly by the host confirmation kernel. */
    runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome>
    /**
     * One zero-custody explore round (`kovo.round === 0`): the round never settles; its admitted auto-matrix rows
     * settle as tracked two-round proofs (`autoMatrix` admission), returned as settled `autoMatrix` rows.
     */
    runExploreScript(input: KernelExploreInput): Promise<ExploreScriptOutcome>
    /** Persist one worker source lead to the run's durable board (never a confirmation; never alters a verdict). */
    postSourceLead(lead: RuntimeSourceLead): void
    /** `kovo-run --premise`: the intra_tenant_rbac premise cascade on a synthetic probe (zero requests, no lease). */
    queryRbacPremise(query: RbacPremiseQuery): RbacPremiseQueryResult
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
    recordEvent(kind: string, message: string, detail: Readonly<Record<string, unknown>>): void
    spendUsd(): number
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
  readonly deadlineMs?: number
  /** Upstream run cancellation (the seam's run signal): aborting it stops every engine lane immediately. */
  readonly signal?: AbortSignal
  /** Root Agent sub-worker topology; absent => budget/window-scaled (`resolveMaxSubWorkers`). */
  readonly concurrencyTopology?: KovoConcurrencyTopology
  /**
   * `--focus-report` seeded-lead micro-run over the operator report staged at `/kovo-shared/<sharedDoc>`: the engine
   * skips the full floor crawl and the depth-0 browser seed, keeping the 1-GET/persona auth preflight. Absent = the
   * full boot (every run without `--focus-report`).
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

/**
 * Provider-level failures where the next profile in the pool may still serve the same request: transport (`0`),
 * account exhaustion (402), a per-request provider policy rejection (403, e.g. a content filter), rate limiting
 * (429, after the per-profile `Retry-After` ladder), and 5xx. HTTP 400 stays a request-level rejection.
 */
export function isProfileFailoverStatus(status: number): boolean {
  return (
    status === 0 ||
    status === 402 ||
    status === 403 ||
    status === 429 ||
    (status >= 500 && status <= 599)
  )
}
