/**
 * Turn-0 Repo-Map & AuthZ Audit (`kovo-repo-map/v1`): the shapes of the ONE language-agnostic LLM recon artifact a
 * white-box run publishes on the run-shared plane (`/kovo-shared/repo-map.json`) before the Root's first turn.
 *
 * The artifact is ADVISORY ONLY: every `RepoMapRef` was host-checked against `repo-files.txt` and the file's line count
 * (`repo-map-validator.ts`), yet nothing here ever feeds a kernel premise or a verdict; a finding still needs a
 * `kovo-run --prove` kernel confirmation.
 */

export const REPO_MAP_SCHEMA = 'kovo-repo-map/v1'
/** Plane doc name (`/kovo-shared/repo-map.json`) and the recon's own scratch file (`/kovo-scratch/repo-map.json`). */
export const REPO_MAP_DOC = 'repo-map.json'

/** One host-validated source citation: a repo-relative path listed in `repo-files.txt` and a 1-based line in it. */
export interface RepoMapRef {
  readonly file: string
  readonly line: number
}

/** Who may reach a route, as the model read it (an advisory label the host never interprets). */
export type RepoMapPrincipalScope =
  | 'public'
  | 'authenticated'
  | 'role'
  | 'tenant'
  | 'owner'
  | 'unknown'

/** The closed `principalScope` set (a `Record` over the union, so `tsc` fails on a missing or extra member). */
export const REPO_MAP_PRINCIPAL_SCOPE_SET: Readonly<Record<RepoMapPrincipalScope, true>> = {
  public: true,
  authenticated: true,
  role: true,
  tenant: true,
  owner: true,
  unknown: true,
}

export interface RepoMapRoute {
  readonly method: string
  readonly path: string
  readonly handler: RepoMapRef
  readonly guards: readonly RepoMapRef[]
  readonly stateChanging: boolean
  readonly principalScope: RepoMapPrincipalScope
}

export type RepoMapTenancyModel = 'single_tenant' | 'multi_tenant' | 'unknown'

/** The closed `tenancy.model` set (a `Record` over the union, so `tsc` fails on a missing or extra member). */
export const REPO_MAP_TENANCY_MODEL_SET: Readonly<Record<RepoMapTenancyModel, true>> = {
  single_tenant: true,
  multi_tenant: true,
  unknown: true,
}

export interface RepoMapTenancy {
  readonly model: RepoMapTenancyModel
  readonly tenantKey: string | null
  readonly principalFrom: readonly RepoMapRef[]
  readonly roles: readonly string[]
}

export interface RepoMapAuthFile {
  readonly at: RepoMapRef
  readonly kind: string
  readonly note: string
}

export interface RepoMapHighValue {
  readonly route: string
  readonly why: string
  readonly at: RepoMapRef
}

export interface RepoMapArtifact {
  readonly schema: typeof REPO_MAP_SCHEMA
  readonly routes: readonly RepoMapRoute[]
  readonly authFiles: readonly RepoMapAuthFile[]
  readonly tenancy: RepoMapTenancy
  readonly highValue: readonly RepoMapHighValue[]
}

/**
 * Host-computed route-set differences (distinct `METHOD /shape` keys): repo-map routes absent from the declared
 * OpenAPI routes (`sourceOnly`), declared routes the map never names (`specOnly`), and repo-map routes the observed
 * runtime surface never carried (`unobserved`).
 */
export interface RepoMapCoverageGaps {
  readonly sourceOnly: number
  readonly specOnly: number
  readonly unobserved: number
}

export type RepoMapSkipReason = 'no_llm' | 'blackbox' | 'no_workspace' | 'focus_report' | 'stopped'
export type RepoMapFailReason =
  | 'wall_exhausted'
  | 'no_file'
  | 'malformed'
  | 'provider_error'
  | 'workspace_error'

/** How the Turn-0 recon settled (the Root's orientation card renders every arm). */
export type RepoMapOutcome =
  | {
      readonly kind: 'published'
      readonly artifact: RepoMapArtifact
      readonly gaps: RepoMapCoverageGaps
      readonly turns: number
      readonly spendUsd: number
      readonly wallMs: number
      readonly refsDropped: number
    }
  | { readonly kind: 'skipped'; readonly reason: RepoMapSkipReason }
  | { readonly kind: 'failed'; readonly reason: RepoMapFailReason; readonly detail: string }
