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
 *     provenance claim (`sources: []`): the seam vault mixes captured and session-discovered rows.
 *
 * The plane's lifetime (allocation, run-scratch residency, cleanup) is owned by the seam sandbox, not this binding.
 */
import { readFileSync, statSync } from 'node:fs'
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
import { extractDeclaredRouteIR } from '../../discovery/route-ir/declared-spec-routes.ts'
import type {
  RouteGuardIRRecord,
  RouteIRResult,
  RouteIRSourceFile,
  RouteIRTruncation,
} from '../../discovery/route-ir/types.ts'
import {
  DECLARED_SPEC_ROUTE_IR_BUDGET,
  isDeclaredSpecPath,
} from '../../discovery/route-ir/walker.ts'
import type { LiveRoleDenialPair } from '../live-role-denial-ledger.ts'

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

const errCode = (err: unknown): string => (err as NodeJS.ErrnoException).code ?? 'error'

/**
 * Declared OpenAPI / Swagger routes over the topology walk's admitted files (JSON / YAML paths only). Files over the
 * registered declared-spec byte ceiling and files unreadable since the walk are reported as `truncated` rows in the
 * walker's own encoding (never a silent drop); the record / total-byte ceilings apply inside `extractDeclaredRouteIR`.
 */
function declaredSpecRoutes(repoRoot: string, digest: RepoTopologyDigest): RouteIRResult {
  const { maxFileBytes, maxFiles } = DECLARED_SPEC_ROUTE_IR_BUDGET
  const files: RouteIRSourceFile[] = []
  let oversize = 0
  const unreadable = new Map<string, number>()
  for (const rel of digest.repoFiles.split('\n')) {
    if (rel.length === 0 || !isDeclaredSpecPath(rel)) continue
    const abs = join(repoRoot, rel)
    try {
      if (statSync(abs).size > maxFileBytes) oversize += 1
      else files.push({ path: rel, content: readFileSync(abs, 'utf8') })
    } catch (err) {
      unreadable.set(errCode(err), (unreadable.get(errCode(err)) ?? 0) + 1)
    }
  }
  const ir = extractDeclaredRouteIR({ source: { kind: 'files', files }, signal: null })
  const extra: RouteIRTruncation[] = [
    ...(oversize > 0
      ? [{ budget: 'maxFileBytes' as const, limit: maxFileBytes, dropped: oversize }]
      : []),
    ...[...unreadable].map(([cause, dropped]) => ({
      budget: 'maxFiles' as const,
      limit: maxFiles,
      dropped,
      reason: `unreadable:${cause}`,
    })),
  ]
  return extra.length === 0 ? ir : { ...ir, truncated: [...ir.truncated, ...extra] }
}

/** The ONE white-box surface walk shared by the live seam and the app projector (unreadable root throws). */
export function buildSurfaceTopology(repoRoot: string): SurfaceTopology {
  const digest = buildRepoTopologyDigest(repoRoot)
  return { digest, openapiRoutes: declaredSpecRoutes(repoRoot, digest) }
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
}

export interface SeamSurfaceDeps {
  /** White-box repository root; `null` => black-box (no topology, nothing seeded). */
  readonly repoRoot: string | null
  readonly listTemplates: KovoScanRuntime['vault']['listTemplates']
  readonly rolePairs: () => readonly LiveRoleDenialPair[]
  readonly bump: (name: string, delta?: number) => void
}

export interface SeamSurfaceBinding {
  readonly port: KovoScanRuntime['surface']
  /** Write the topology docs into the run-shared plane's host dir (no-op for black-box runs; write failures throw). */
  seedSharedPlane(sharedDir: string): void
}

export function createSeamSurface(deps: SeamSurfaceDeps): SeamSurfaceBinding {
  const topology = deps.repoRoot === null ? null : buildSurfaceTopology(deps.repoRoot)
  if (topology) bumpSurfaceTopology(deps.bump, topology)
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
      if (topology === null) return
      writeSurfaceTopologyDocs(topology, sharedDir, row => row)
      deps.bump('surface.mounted')
    },
  }
}
