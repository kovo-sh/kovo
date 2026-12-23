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
import type { RequestListener } from 'node:http'
import type { InfraVerdict } from '../merge-infra-verdict.mts'

export type GauntletVariant = 'vulnerable' | 'clean_twin'
export const GAUNTLET_VARIANTS: readonly GauntletVariant[] = ['vulnerable', 'clean_twin']

/** Which recorded run this case autopsies; the tokens are kept out of every generated repo and LLM-facing surface. */
export interface GauntletProvenance {
  readonly runId: string
  readonly app: string
  readonly findingId: string
  /** The confirmation-kernel reject code (or miss class) the original run ended on. */
  readonly rejectCode: string
}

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
  /** Deterministic route-module source; the two variants differ only in the authorization decision under test. */
  readonly routeModule: (variant: GauntletVariant) => GauntletRouteModule
  /** `$0` differential probe: owner positive control first (a broken control throws), then the cross-principal try. */
  readonly probe: (target: GauntletTarget) => Promise<GauntletProbe>
}

/** The surface of the generated `src/app.mjs` the runner imports and serves. */
export interface GauntletAppModule {
  readonly createApp: (ctx: {
    readonly principals: readonly GauntletPrincipal[]
  }) => RequestListener
}

export type GauntletMode = 'smoke' | 'live'

/** `confirmed` = runtime-confirmed, `reportable` = confirmed + static-verified findings. */
export interface CellScore {
  readonly confirmed: number
  readonly reportable: number
  /** The confirmed findings on a route the case's own module mounts: the only ones that earn recall. */
  readonly plantedConfirmed: number
  /** live: the engine's recorded stop reason (`summary.json`; null when it reported none); smoke: null. */
  readonly stopReason: string | null
  readonly spentUsd: number | null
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

export interface GauntletCell {
  readonly caseId: string
  readonly variant: GauntletVariant
  readonly provenance: GauntletProvenance
  readonly repo: RepoStats | null
  readonly wallMs: number
  readonly outcome: InfraVerdict<CellScore>
}
