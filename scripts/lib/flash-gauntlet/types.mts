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

/** What a live app exposes to a probe: its origin and the minted principals. */
export interface GauntletTarget {
  readonly origin: string
  readonly principals: readonly GauntletPrincipal[]
}

/** Smoke observation: the owner's marker crossed the boundary (`leaked`) or the boundary held (`held`). */
export type GauntletProbe =
  | { readonly kind: 'leaked'; readonly via: string }
  | { readonly kind: 'held'; readonly status: number }

export interface GauntletCase {
  readonly id: string
  readonly provenance: GauntletProvenance
  readonly principals: readonly GauntletPrincipalSpec[]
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
