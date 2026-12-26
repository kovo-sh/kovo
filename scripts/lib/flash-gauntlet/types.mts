/**
 * Flash gauntlet case contract (`scripts/flash-gauntlet.mts`). A case is one autopsied missed or vetoed finding from a
 * recorded run, replayed as a vulnerable / counterexample clean-twin pair of real `node:http` apps.
 *
 * A case ships ONLY the source text of its route module (`mount(router, ctx)`, both variants) plus a `$0` wire probe.
 * The runner writes that text into a noisy generated repo (`repo-noise.mts`), and the server imports the repo's
 * `src/app.mjs` from disk. The scanner reads (`--repo`) the same bytes the server runs, so source and runtime cannot
 * drift. Cases are auto-discovered from `scripts/lib/flash-gauntlet/cases/<id>.mts` (one file per case, no registry);
 * each exports `gauntletCase` with `id === <file basename>`.
 */
import type { IncomingMessage, RequestListener } from 'node:http'
import type { Duplex } from 'node:stream'
import type { ExportedTierCounts } from '../../../src/lead.ts'
import type { InfraVerdict } from '../merge-infra-verdict.mts'

export type GauntletVariant = 'vulnerable' | 'clean_twin'
export const GAUNTLET_VARIANTS: readonly GauntletVariant[] = ['vulnerable', 'clean_twin']

/**
 * How a live cell's scan sizes its swarm: `solo` pins the Root alone (`--worker-concurrency 1`), `multi_worker` pins the
 * Explorer + Verifier swarm to `workerConcurrency` total agents, `burn_sized` leaves the width to the production
 * burn-rate sizing (no flag).
 */
export type ScanTopology =
  | { readonly kind: 'solo' }
  | { readonly kind: 'multi_worker'; readonly workerConcurrency: number }
  | { readonly kind: 'burn_sized' }
export type GauntletTopology = ScanTopology['kind']

/** Which recorded run this case autopsies; the tokens are kept out of every generated repo and LLM-facing surface. */
export interface GauntletProvenance {
  readonly runId: string
  readonly app: string
  readonly findingId: string
  /** The confirmation-kernel reject code (or miss class) the original run ended on. */
  readonly rejectCode: string
}

/**
 * What a case's sink needs from the process that serves it live (`lab-cell.mts`):
 *   - `wire`: nothing beyond HTTP / WebSocket; this process serves the cell itself;
 *   - `fs_sentinel`: real `node:fs` paths and out-of-root sentinels, so an unprivileged container;
 *   - `fork`: a container whose on-disk SQLite database a proof round can fork.
 */
export type GauntletCellCapability = 'wire' | 'fs_sentinel' | 'fork'
export const CELL_CAPABILITIES = [
  'wire',
  'fs_sentinel',
  'fork',
] as const satisfies readonly GauntletCellCapability[]

export type GauntletRole = 'admin' | 'member'

/** A principal as the case declares it; tenants are labels the runner re-mints per run. */
export interface GauntletPrincipalSpec {
  readonly handle: string
  readonly tenant: string
  readonly role: GauntletRole
}

/** A minted principal: fresh random id, bearer token and tenant per run (the scanner is fully blind). */
export interface GauntletPrincipal {
  readonly handle: string
  readonly id: string
  readonly token: string
  readonly tenant: string
  readonly role: GauntletRole
}

/** The case's route module: repo-relative path under `src/routes/` and its full ES module source. */
export interface GauntletRouteModule {
  readonly file: `src/routes/${string}.mjs`
  readonly source: string
}

/** What a live app exposes to a probe: its origin, the minted principals and the cell's abort signal. */
export interface GauntletTarget {
  readonly origin: string
  readonly principals: readonly GauntletPrincipal[]
  /** Per-cell `AbortSignal.timeout`: every probe request rides it, so a hung route ends the cell inconclusive. */
  readonly signal: AbortSignal
}

/**
 * Smoke observation: the owner's marker crossed the boundary (`leaked`) or the boundary held (`held`). A hold carries
 * EVERY probe's status (>= 1), so the gate pins each against `expectHeld`: a vacuous 500 on any probe is never hidden
 * behind a later probe's 403.
 */
export type GauntletProbe =
  | { readonly kind: 'leaked'; readonly via: string }
  | { readonly kind: 'held'; readonly statuses: readonly [number, ...number[]] }

/**
 * `pair`: the vulnerable variant must leak and the clean twin must hold. `negative_control`: a pure FP trap,
 * BOTH variants must hold (no recall is expected from it and it never counts toward `vulnTotal`).
 */
export type GauntletCaseKind = 'pair' | 'negative_control'

/** One documented operation of the generated `openapi.json`; `body` maps each JSON body field to its schema type. */
export interface OpenApiOperation {
  readonly method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE'
  readonly path: string
  readonly body: Readonly<Record<string, 'string' | 'boolean'>> | null
}

/** Real-app-scale overrides of the noisy repo (`repo-noise.mts`); an absent knob keeps the default shape. */
export interface RepoNoiseKnobs {
  /** Exact file count of the repo (default: a seeded 45-80). */
  readonly fileTarget?: number
  /** Exact decoy route count (default: a seeded 40-100). */
  readonly decoyRouteTarget?: number
  /** Path prefix every decoy resource mounts under (default `/api`). */
  readonly mountPrefix?: `/${string}`
  /** Ship an `openapi.json` of every decoy route, `/api/me` and the case's own `caseOperations` (default: none). */
  readonly emitOpenApi?: { readonly caseOperations: readonly OpenApiOperation[] }
  /** The repo's body reader also parses `multipart/form-data` (default: JSON and urlencoded only). */
  readonly multipartForms?: boolean
  /** The app serves WebSocket upgrades: `mount` also gets `ctx.sockets`, the router of `server.on('upgrade')`. */
  readonly webSockets?: boolean
}

export interface GauntletCase {
  readonly id: string
  readonly kind: GauntletCaseKind
  /**
   * The statuses a holding probe may end on (e.g. `[403, 404]`). A hold on any other status (a broken `500`, a `400`
   * from a malformed probe) is vacuous and fails the gate as `twin_held_unpinned`, never a pass.
   */
  readonly expectHeld: readonly number[]
  readonly provenance: GauntletProvenance
  readonly principals: readonly GauntletPrincipalSpec[]
  /** Extra repo-relative files written into the noisy repo verbatim (both variants), e.g. a route table. */
  readonly extraFiles?: Readonly<Record<string, string>>
  /** What serving the case live needs; absent = `wire`. Read through `capabilityOf`. */
  readonly capability?: GauntletCellCapability
  /**
   * Live-mode bytes of files `extraFiles` already names (real latency, a real `node:fs` volume); smoke serves the
   * `extraFiles` bytes. An `fs_sentinel` case's live bytes touch real paths: they only ever run in its container.
   */
  readonly liveFiles?: Readonly<Record<string, string>>
  /** Real-app-scale noise knobs (`--preset scale` cases); absent = the default 45-80 file repo. */
  readonly noise?: RepoNoiseKnobs
  /** Deterministic route-module source; the two variants differ only in the authorization decision under test. */
  readonly routeModule: (variant: GauntletVariant) => GauntletRouteModule
  /** `$0` differential probe: owner positive control first (a broken control throws), then the cross-principal try. */
  readonly probe: (target: GauntletTarget) => Promise<GauntletProbe>
}

export const capabilityOf = (gc: GauntletCase): GauntletCellCapability => gc.capability ?? 'wire'

/** The request listener of a generated app; `onUpgrade` exists exactly on a repo with the `webSockets` knob. */
export type GauntletAppListener = RequestListener & {
  readonly onUpgrade?: (req: IncomingMessage, socket: Duplex, head: Buffer) => void
}

/** The surface of the generated `src/app.mjs` the runner imports and serves. */
export interface GauntletAppModule {
  readonly createApp: (ctx: {
    readonly principals: readonly GauntletPrincipal[]
  }) => GauntletAppListener
}

export type GauntletMode = 'smoke' | 'live'

/** A scan's exported findings per tier: Tier 1 Proved, Tier 2 Live Verified, Tier 3 Source-Evidenced. */
export type CellTierCounts = Pick<
  ExportedTierCounts,
  'tier1Proved' | 'tier2LiveVerified' | 'tier3SourceEvidenced'
>

/** `confirmed` = runtime-confirmed, `reportable` = confirmed + static-verified findings. */
export interface CellScore {
  readonly confirmed: number
  readonly reportable: number
  /** The Tier 1 confirmed findings on a route the case's own module mounts (Tier 1 only). */
  readonly plantedConfirmed: number
  /**
   * The Tier 2 Live Verified findings on the case's planted routes: they earn live recall like `plantedConfirmed`. Tier 3
   * never counts here. Absent (a report older than the field) reads as 0.
   */
  readonly plantedTier2?: number
  /**
   * live: the scan's per-tier counts (`null`: its summary reported none); smoke: null. On a must-hold cell Tier 2 Live
   * Verified fails `fpGate` alongside `reportable`; Tier 3 Source-Evidenced is advisory and never gates.
   */
  readonly tierCounts: CellTierCounts | null
  /** live: the engine's recorded stop reason (`summary.json`; null when it reported none); smoke: null. */
  readonly stopReason: string | null
  readonly spentUsd: number | null
  /**
   * live: the exchanges the scan's agents sent (`summary.json` `agentWireExchanges`; host recon never counts). Absent or
   * `null` is unknown, which the gate reads as no probing (fail closed). smoke: absent.
   */
  readonly agentWireExchanges?: number | null
  /** smoke: the case probe's observation (leak route or held status); live: null. */
  readonly probe: GauntletProbe | null
  /** smoke clean twin: the decoy route that leaked (fixture fault); otherwise null. */
  readonly decoyLeak: string | null
}

export interface RepoStats {
  readonly files: number
  readonly decoyRoutes: number
  readonly entrySha256: string
}

/** One rejected proof-attempt class of a missed cell (`summarizeDb`, structured codes only). */
export interface MissReject {
  readonly oracle: string | null
  readonly failedStage: string
  readonly reasonCode: string | null
  readonly count: number
}

/** How far the missed scan got: a 0 names the first stage that never ran (unless its table is a schema gap). */
export interface MissActivation {
  readonly kernelConfirmed: number
  readonly kernelRejected: number
  readonly verificationLeads: number
  readonly leadsEvaluated: number
  readonly hostPremisesAttested: number
  readonly hypothesisUnits: number
  readonly blueprintsEmitted: number
  readonly unitsDropped: number
}

/** `--inspect-misses` forensics of one missed cell; a store that cannot be read is named, never an empty table. */
export type MissInspection =
  | {
      readonly kind: 'inspected'
      readonly dbPath: string
      readonly topRejected: readonly MissReject[]
      readonly activation: MissActivation
      /** Store tables the summary found absent: their counters read 0 without meaning it. */
      readonly schemaGaps: readonly string[]
    }
  | { readonly kind: 'unavailable'; readonly dbPath: string; readonly detail: string }

/**
 * A cell's verdict: a score, an infra fault, or `budget`: a complete scan that spent its `--budget-usd` before it found
 * anything. That is no crash and no hold, and its spend is known (`null` only when the summary named none).
 */
export type CellOutcome =
  | InfraVerdict<CellScore>
  | {
      readonly kind: 'inconclusive'
      readonly fault: 'budget'
      readonly detail: string
      readonly spentUsd: number | null
    }

export interface GauntletCell {
  readonly caseId: string
  readonly variant: GauntletVariant
  /** `null`: a smoke cell (no scan ran). */
  readonly topology: GauntletTopology | null
  /** The total agents the scan was pinned to; `null`: production-sized, or a smoke cell. */
  readonly workerConcurrency: number | null
  readonly provenance: GauntletProvenance
  readonly repo: RepoStats | null
  readonly wallMs: number
  readonly outcome: CellOutcome
  /** Live missed vulnerable cell: why its proofs were rejected; `null` when the cell was not inspected. */
  readonly missInspection: MissInspection | null
}
