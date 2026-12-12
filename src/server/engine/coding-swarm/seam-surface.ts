/**
 * Live execution seam `/surface/` binding (C44-W0-02): the ONE runtime `surface` port of the production `Execution` /
 * `runCell` spine.
 *
 *   - topology: a white-box run builds the `$0` universal repo topology digest once at bind time
 *     (`buildSurfaceTopology`: ONE repo walk, `discovery/repo-topology.ts`; an unreadable repo root fails fast) and
 *     reads the repo's declared OpenAPI / Swagger documents from that walk's file list (never a second walk), then
 *     records its `surface.repo_topology.*` / `surface.openapi_routes.*` telemetry;
 *   - seed: when the seam sandbox prepares the run-shared plane (`seam-workspace.ts`, mounted read-only at
 *     `/kovo-shared` in every workspace) `seedSharedPlane` writes `repo-files.txt` + `repo-tree.md` +
 *     `openapi-routes.jsonl` into it (`writeSurfaceTopologyDocs`, the SAME writer the app projector uses), so the
 *     docs ride the ONE host-written plane beside the wire index and page bundles. Declared-spec routes are advisory
 *     leads only: they never seed coverage obligations (a spec row carries no live parameter shape, so it could never
 *     settle against a probe). Black-box runs have no repo, so nothing is written; `read().repoTree` serves the same
 *     digest to the Coordinator opening;
 *   - read: the live wire templates (the seam vault port: captured catalog + session routes) and the live role-denial
 *     ledger pairs (query-stripped paths), the same two inputs the app projector writes. Templates carry no
 *     provenance claim (`sources: []`): the seam vault mixes captured and session-discovered rows;
 *   - seed manifest: a run that carries a lab seed manifest publishes its canary-free projection to
 *     `seed-manifest.json` on the plane (`publishSeedManifest`, black- and white-box; a canary leak throws before any
 *     write). Disk only: `read()` and every session opening are byte-identical with or without it.
 *
 * The plane's lifetime (allocation, run-scratch residency, cleanup) is owned by the seam sandbox, not this binding.
 */
import { join } from 'node:path'
import type { KovoScanRuntime, RuntimeSurfaceSnapshot } from '../../core/ports/kovo-scan-runtime.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../../core/scratch/shared-plane-files.ts'
import {
  buildRepoTopologyDigest,
  bumpRepoTopology,
  REPO_TOPOLOGY_DOCS,
  writeRepoTopologyDocs,
  type RepoTopologyDigest,
} from '../../discovery/repo-topology.ts'
import {
  stageExternalReport,
  type ExternalReportIntake,
} from '../../discovery/external-report-intake.ts'
import {
  buildStage1StructuralIndex,
  bumpStage1StructuralIndex,
  writeStage1StructuralIndex,
} from '../../discovery/stage1-structural-index.ts'
import { extractDeclaredRouteIR } from '../../discovery/route-ir/declared-spec-routes.ts'
import type { RouteGuardIRRecord, RouteIRResult } from '../../discovery/route-ir/types.ts'
import type { LiveRoleDenialPair } from '../live-role-denial-ledger.ts'
import { publishSeedManifest, type SeedManifest } from './shared-plane-surface.ts'

/** Advisory declared-spec route doc: one JSON row per OpenAPI / Swagger operation (`/kovo-shared` + `/surface/`). */
export const OPENAPI_ROUTES_DOC = 'openapi-routes.jsonl'
/** Every doc `writeSurfaceTopologyDocs` writes. */
export const SURFACE_TOPOLOGY_DOCS: readonly string[] = [...REPO_TOPOLOGY_DOCS, OPENAPI_ROUTES_DOC]

/** One repo walk: the topology digest plus the declared-spec routes read from its admitted file list. */
export interface SurfaceTopology {
  readonly digest: RepoTopologyDigest
  readonly openapiRoutes: RouteIRResult
}

/** One `openapi-routes.jsonl` row (advisory location + declared shape; never a coverage obligation). */
export interface OpenapiRouteRow {
  readonly opKey: string
  readonly method: string
  readonly pathTemplate: string
  readonly sourceFile: string
  readonly line: number
  readonly guardChain: readonly string[]
  readonly paramSlots: RouteGuardIRRecord['paramSlots']
}

/** The ONE white-box surface walk shared by the live seam and the app projector (unreadable root throws). */
export function buildSurfaceTopology(repoRoot: string): SurfaceTopology {
  const digest = buildRepoTopologyDigest(repoRoot)
  // Declared OpenAPI / Swagger routes over the walk's own file list (never a second walk): the walker admits each file
  // against the registered declared-spec ceilings (per-file + total bytes, OOM guard) BEFORE reading it and drops
  // non-spec JSON / YAML content at once; every drop is a `truncated` row (never silent).
  const openapiRoutes = extractDeclaredRouteIR({
    source: { kind: 'listed', root: repoRoot, paths: digest.repoFiles.split('\n') },
    signal: null,
  })
  return { digest, openapiRoutes }
}

const openapiRouteRow = (r: RouteGuardIRRecord): OpenapiRouteRow => ({
  opKey: r.opKey,
  method: r.method,
  pathTemplate: r.pathTemplate,
  sourceFile: r.sourceFile,
  line: r.line,
  guardChain: r.guardChain,
  paramSlots: r.paramSlots,
})

/**
 * The ONE surface topology doc writer (`SURFACE_TOPOLOGY_DOCS` into `outDir`, atomic at `SHARED_FILE_MODE`; any write
 * failure throws). `projectRow` lets the app projector redact persona secrets out of each route row.
 */
export function writeSurfaceTopologyDocs(
  t: SurfaceTopology,
  outDir: string,
  projectRow: (row: OpenapiRouteRow) => unknown,
): void {
  writeRepoTopologyDocs(t.digest, outDir)
  const rows = t.openapiRoutes.records.map(
    r => `${JSON.stringify(projectRow(openapiRouteRow(r)))}\n`,
  )
  writeFileAtomic(join(outDir, OPENAPI_ROUTES_DOC), rows.join(''), SHARED_FILE_MODE)
}

/** Secret-free surface walk telemetry (topology + advisory declared-spec routes). */
export function bumpSurfaceTopology(
  bump: (name: string, delta?: number) => void,
  t: SurfaceTopology,
): void {
  bumpRepoTopology(bump, t.digest.telemetry)
  bump('surface.openapi_routes.records', t.openapiRoutes.records.length)
  const dropped = t.openapiRoutes.truncated.reduce((n, x) => n + x.dropped, 0)
  if (dropped > 0) bump('surface.openapi_routes.truncated', dropped)
  const { parseFailures } = t.openapiRoutes.diagnostics
  if (parseFailures > 0) bump('surface.openapi_routes.parse_failures', parseFailures)
  // Why an empty declared-spec walk is empty (counts-only): no spec-kind file vs non-spec JSON/YAML vs ceiling drops.
  const { eligibleFiles, ineligibleFiles, emptyReason } = t.openapiRoutes.coverage
  bump('surface.openapi_routes.eligible_files', eligibleFiles)
  bump('surface.openapi_routes.ineligible_files', ineligibleFiles)
  if (emptyReason !== null) bump(`surface.openapi_routes.empty.${emptyReason}`)
}

export interface SeamSurfaceDeps {
  /** White-box repository root; `null` => black-box (no topology, nothing seeded). */
  readonly repoRoot: string | null
  readonly listTemplates: KovoScanRuntime['vault']['listTemplates']
  readonly rolePairs: () => readonly LiveRoleDenialPair[]
  readonly bump: (name: string, delta?: number) => void
  /** The run's stamped operator `--report` intake (`null` = none): staged onto the plane for black- and white-box. */
  readonly externalReport: ExternalReportIntake | null
  /** The run's lab seed manifest (host-side shape; absent / `null` = the run was not lab-seeded). */
  readonly seedManifest?: SeedManifest | null
}

export interface SeamSurfaceBinding {
  readonly port: KovoScanRuntime['surface']
  /**
   * Write the topology docs (white-box only), the stamped external report and the seed manifest (any mode) into the
   * run-shared plane's host dir; write failures and seed-manifest refusals throw.
   */
  seedSharedPlane(sharedDir: string): void
}

export function createSeamSurface(deps: SeamSurfaceDeps): SeamSurfaceBinding {
  const topology = deps.repoRoot === null ? null : buildSurfaceTopology(deps.repoRoot)
  // Stage-1 structural index: a pure projection of the same walk (no second walk, no framework extractor).
  const index =
    topology &&
    buildStage1StructuralIndex({
      repoFiles: topology.digest.repoFiles.split('\n'),
      declaredRoutes: topology.openapiRoutes.records,
    })
  if (topology && index) {
    bumpSurfaceTopology(deps.bump, topology)
    bumpStage1StructuralIndex(deps.bump, index)
  }
  const read = (): RuntimeSurfaceSnapshot => ({
    templates: deps.listTemplates().map(t => ({ ...t, sources: [] })),
    roleDenials: deps.rolePairs().map(p => ({
      method: p.method,
      path: p.pathAndQuery.split(/[?#]/, 1)[0] ?? '',
      allowedPersona: p.ownerCredKey,
      deniedPersona: p.memberCredKey,
      deniedStatus: p.memberStatus,
    })),
    priorityHints: { variantLeads: [] },
    repoTree: topology?.digest.repoTree ?? null,
  })
  return {
    port: { read },
    seedSharedPlane(sharedDir) {
      if (deps.externalReport !== null) {
        stageExternalReport(deps.externalReport, sharedDir)
        deps.bump('surface.external_report.staged')
      }
      if (deps.seedManifest) {
        publishSeedManifest(sharedDir, deps.seedManifest)
        deps.bump('seam.shared_plane.seed_manifest_published')
      }
      if (topology === null || index === null) return
      writeSurfaceTopologyDocs(topology, sharedDir, row => row)
      writeStage1StructuralIndex(index, sharedDir)
      deps.bump('surface.mounted')
    },
  }
}
