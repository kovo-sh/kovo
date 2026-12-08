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

/** A live role-denial pair from the host's authoritative ledger, as projected into `/surface/role-denials.json`. */
export interface RuntimeSurfaceRoleDenial {
  readonly method: string
  /** Query-stripped, secret-redacted path. */
  readonly path: string
  readonly allowedPersona: string
  readonly deniedPersona: string
  readonly deniedStatus: number
}

/** Where a projected template came from: host-captured, repo-test mined, or confirmed by a safe 2xx replay. */
export type RuntimeSurfaceTemplateSource = 'captured' | 'repo_test' | 'replay_2xx'

/** A projected wire template (`/surface/wire-templates.json`) with its provenance and live 2xx personas. */
export interface RuntimeSurfaceTemplate extends RuntimeWireTemplate {
  readonly sources: readonly RuntimeSurfaceTemplateSource[]
  /** Personas whose safe replay of this template returned 2xx (empty when never replay-confirmed). */
  readonly personas2xx: readonly string[]
}

/** Where a repo integration test exercises a route (`/surface/route-sink-map.json`, accelerated white-box only). */
export interface RuntimeSurfaceTestRoute {
  readonly method: string
  readonly path: string
  readonly testFile: string
  readonly line: number
  /** Request sites in repo tests that mined this route. */
  readonly occurrences: number
  /** Personas whose safe replay of this route returned 2xx. */
  readonly live2xxPersonas: readonly string[]
}

/** Repo-test mining coverage (`/surface/route-sink-map.json`): what the registered scan ceilings left unmined. */
export interface RuntimeSurfaceMiningCoverage {
  /** Test files with at least one mined request, per language. */
  readonly stacks: Readonly<Record<string, number>>
  /** A registered `maxFiles` / `maxTotalBytes` / `maxDepth` ceiling stopped the walk. */
  readonly truncated: boolean
  readonly depthTruncatedDirs: number
  /** Test files skipped for exceeding the registered `maxFileBytes` ceiling. */
  readonly oversizeSkipped: number
  readonly unreadableDirs: number
  readonly unreadableFiles: number
}

/** Parsed secret-free `/surface/` projection the host wrote for this run. */
export interface RuntimeSurfaceSnapshot {
  readonly templates: readonly RuntimeSurfaceTemplate[]
  readonly roleDenials: readonly RuntimeSurfaceRoleDenial[]
  readonly testRoutes: readonly RuntimeSurfaceTestRoute[]
  /** `null` unless the projection mined a mounted repository (accelerated white-box). */
  readonly miningCoverage: RuntimeSurfaceMiningCoverage | null
}

export interface KovoScanRuntime {
  readonly broker: {
    send(persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse>
    factLogCount(): number
  }
  /** The ONLY path to `confirmed: true`. */
  readonly kernel: { prove(input: RuntimeProveInput): Promise<RuntimeProveResult> }
  readonly vault: {
    listTemplates(limit?: number): readonly RuntimeWireTemplate[]
    roleDenialCount(): number
  }
  readonly browser: {
    navigate(persona: string, url: string): Promise<{ status: number; title?: string }>
  }
  /** Host-projected `/surface/` directory, read back from disk; `null` until the host projects one. */
  readonly surface: { read(): RuntimeSurfaceSnapshot | null }
  readonly repo: {
    rootDir: string
    readSlice(relPath: string, startLine: number, endLine: number): Promise<string>
  } | null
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
