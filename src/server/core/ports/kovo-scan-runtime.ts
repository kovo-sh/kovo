/**
 * KovoScanRuntime port (EXPERIMENT-HARNESS-ARCH b): the six host-owned capability ports an engine — the
 * default production engine or a quarantined `src/server/experiments/<id>/` engine — may drive. Pure
 * `core/ports` shapes (zero upward imports): the host binds the real broker / kernel / vault / browser /
 * repo / telemetry implementations; an engine never reaches past these ports. `kernel.prove` is the ONLY
 * path to `confirmed: true` — engines report counts from proven receipts, never self-assert a verdict.
 */

export interface RuntimeHttpRequest {
  readonly method: string
  readonly url: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  /** When true, suppresses automatic same-origin `Origin` header injection on cookie-authenticated non-GET calls. */
  readonly skipOrigin?: boolean
}

export interface RuntimeHttpResponse {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
}

/** A broker-observed wire template (method + path template); never carries credential values. */
export interface RuntimeWireTemplate {
  readonly method: string
  readonly pathTemplate: string
  readonly opId?: string
}

export interface RuntimeProveInput {
  readonly oracle: string
  readonly hypothesis: string
  readonly opId?: string
  readonly evidenceRefs: readonly string[]
}

export interface RuntimeProveResult {
  readonly confirmed: boolean
  readonly oracle: string
  readonly reasonCode: string
  readonly receiptId?: string
}

export type ProofScriptErrorClass = 'sandbox_timeout' | 'http_error' | 'script_error'

export interface ProofScriptInput {
  readonly oracle: string
  readonly script: string
  readonly hypothesis?: string
  readonly opId?: string
  readonly targetPath?: string
  readonly mode?: string
  /** Host-supplied role premise for `intra_tenant_rbac` (never forged by untrusted proof scripts). */
  readonly rolePremise?: Readonly<Record<string, unknown>> | null
  /** Per-round wall-clock timeout in ms (defaults to >= 30_000 ms). */
  readonly timeoutMs?: number
  /** Optional read-only arguments injected into `kovo.args`. */
  readonly args?: Readonly<Record<string, unknown>>
}

export interface ProofScriptOutcome {
  readonly confirmed: boolean
  readonly oracle: string
  readonly round: 1 | 2
  readonly pathTemplate?: string
  readonly failedStage?: string
  readonly reasonCode?: string
  readonly errorClass?: ProofScriptErrorClass
  readonly hint?: string
  readonly receipt?: Readonly<Record<string, unknown>>
}

export type ProofScriptVerdict = ProofScriptOutcome

export interface RuntimeSandboxExecRequest {
  readonly command: string
  readonly cwd?: string
  readonly env?: Readonly<Record<string, string>>
  readonly timeoutMs?: number
}

export interface RuntimeSandboxExecResult {
  readonly exitCode: number
  readonly stdout: string
  readonly stderr: string
  readonly timedOut?: boolean
  readonly durationMs?: number
}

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

export interface KovoScanRuntime {
  /** Approved in-scope origins (defaults to `[new URL(target).origin]`). */
  readonly allowedOrigins?: readonly string[]
  readonly broker: {
    send(persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse>
    factLogCount(): number
  }
  /** The ONLY path to `confirmed: true`. */
  readonly kernel: {
    prove(input: RuntimeProveInput): Promise<RuntimeProveResult>
    /** Dynamically registered confirmation-kernel oracle identifiers. */
    listOracles?(): readonly string[]
    /** Execute an isolated 2-round verification script settled strictly by the host confirmation kernel. */
    runProofScript?(input: ProofScriptInput): Promise<ProofScriptOutcome>
  }
  readonly vault: {
    listTemplates(limit?: number): readonly RuntimeWireTemplate[]
    roleDenialCount(): number
  }
  readonly browser: {
    navigate(persona: string, url: string): Promise<{ status: number; title?: string }>
  }
  readonly repo: {
    rootDir: string
    readSlice(relPath: string, startLine: number, endLine: number): Promise<string>
  } | null
  readonly sandbox?: RuntimeSandboxPort
  readonly surfaceDir?: string | null
  readonly transcript?: RuntimeTranscriptPort
  readonly telemetry: {
    recordCounter(name: string, delta?: number): void
    spendUsd(): number
    elapsedSec(): number
  }
}

export interface KovoEngineConfig {
  readonly target: string
  /** Hard USD budget for the run (the host enforces it through `telemetry.spendUsd()`). */
  readonly budgetUsd: number
  readonly maxTurns?: number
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
