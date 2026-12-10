/**
 * Runtime `/surface/` binding for `createKovoScanRuntime`: projects the secret-free coding surface for the run and
 * serves it back to engines through the `surface` port. Projection is `$0`: it dials no target exchange (framework
 * pages / chunks are the agent's to navigate with the universal `kovo.get` / `kovo.browser` primitives).
 *
 *   - role denials: `role-denials.json` is written from the ledger's pairs, never re-classified here;
 *   - telemetry: `surface.route_ir.records`, `surface.sink_hypotheses`, `surface.source_modules`,
 *     `surface.repo_topology.*` (+ per-layer truncation counters) and variant leads;
 *   - read-back: `read()` parses the written directory (`readCodingSurface`), fail-closed on malformed documents;
 *   - shared plane: `seedSharedPlane` writes the topology docs into the run-shared `/kovo-shared` plane and, once a
 *     projection ran its static layers, republishes them as `sink-hypotheses.jsonl` / `source-modules.jsonl`
 *     (`surface.shared_plane.*` line counters) and copies the projected JSON docs into `/kovo-shared/surface/`
 *     (`surface.shared_plane.surface_docs`), whichever of projection / plane seeding happens first.
 */
import type {
  RuntimeSurfaceSnapshot,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
import type { LiveRoleDenialPair } from '../engine/live-role-denial-ledger.ts'
import { publishPlaneJsonl } from '../engine/coding-swarm/shared-plane-surface.ts'
import {
  projectCodingSurface,
  publishSurfaceToSharedPlane,
  readCodingSurface,
  staticLeadJsonl,
  type ProjectCodingSurfaceResult,
  type SurfaceMode,
  type SurfacePersonaInput,
} from './coding-surface-projector.ts'
import { bumpRepoTopology, writeRepoTopologyDigest } from '../discovery/repo-topology.ts'

export interface RuntimeSurfaceSpec {
  readonly outDir: string
  readonly mode: SurfaceMode
  /** Pre-computed `ghsa-variant-leads.json`; omitted => `KOVO_VARIANT_LEADS_PATH`; neither => not projected. */
  readonly variantLeadsPath?: string
}

export interface RuntimeSurfaceDeps {
  readonly origin: string
  readonly targetUrl: string
  readonly repoDir: string | null
  readonly personas: readonly SurfacePersonaInput[]
  readonly listTemplates: () => readonly RuntimeWireTemplate[]
  readonly rolePairs: () => readonly LiveRoleDenialPair[]
  readonly bump: (name: string, delta?: number) => void
}

export interface RuntimeSurfaceBinding {
  project(spec: RuntimeSurfaceSpec): Promise<ProjectCodingSurfaceResult>
  read(): RuntimeSurfaceSnapshot | null
  /**
   * Seed the run-shared `/kovo-shared` plane host dir (parity with the live seam's `seam-surface.ts`): white-box topology
   * docs + the projected static-lead JSONL (republished on every later projection). Write failures throw.
   */
  seedSharedPlane(sharedDir: string): void
}

export function createRuntimeSurfaceBinding(deps: RuntimeSurfaceDeps): RuntimeSurfaceBinding {
  let projected: ProjectCodingSurfaceResult | null = null
  let sharedDir: string | null = null
  const publishLeads = (): void => {
    if (projected === null || sharedDir === null) return
    for (const { file, layer, records } of staticLeadJsonl(projected))
      deps.bump(`surface.shared_plane.${layer}`, publishPlaneJsonl(sharedDir, file, records))
    deps.bump(
      'surface.shared_plane.surface_docs',
      publishSurfaceToSharedPlane(projected, sharedDir),
    )
  }
  return {
    async project(spec) {
      const capturedWireTemplates = deps.listTemplates()
      const result = await projectCodingSurface({
        outDir: spec.outDir,
        targetUrl: deps.targetUrl,
        allowedOrigins: [deps.origin],
        personas: deps.personas,
        repoDir: deps.repoDir,
        mode: spec.mode,
        capturedWireTemplates,
        ...(spec.variantLeadsPath !== undefined ? { variantLeadsPath: spec.variantLeadsPath } : {}),
        readRoleDenials: () =>
          deps.rolePairs().map(p => ({
            method: p.method,
            path: p.pathAndQuery,
            allowedPersona: p.ownerCredKey,
            deniedPersona: p.memberCredKey,
            deniedStatus: p.memberStatus,
          })),
      })
      projected = result
      deps.bump('surface.projected')
      deps.bump('surface.templates_projected', result.templatesProjected)
      deps.bump('surface.role_denial_pairs', result.roleDenialPairs)
      bumpVariantLeads(deps.bump, result)
      bumpDiscoveryLayers(deps.bump, result)
      publishLeads()
      return result
    },
    read: () => (projected === null ? null : readCodingSurface(projected.dir)),
    seedSharedPlane(dir) {
      // Topology digest telemetry (`surface.repo_topology.*`) stays with the `/surface/` projection: no double count.
      if (deps.repoDir !== null) {
        writeRepoTopologyDigest(deps.repoDir, dir)
        deps.bump('surface.mounted')
      }
      sharedDir = dir
      publishLeads()
    },
  }
}

/** Secret-free variant-lead telemetry: projected lead counts (none when no leads file is configured). */
function bumpVariantLeads(
  bump: RuntimeSurfaceDeps['bump'],
  result: ProjectCodingSurfaceResult,
): void {
  if (result.variantLeads) {
    bump('surface.variant_leads.projected')
    bump('surface.variant_leads.leads', result.variantLeads.leads)
    bump('surface.variant_leads.unpatched', result.variantLeads.unpatchedLeads)
  }
}

/**
 * Secret-free discovery-layer telemetry: route-IR records / sink hypotheses (Layer 1) and source modules per extension
 * (Layer 2), each with its truncation counter so an empty denominator is explicable.
 */
function bumpDiscoveryLayers(
  bump: RuntimeSurfaceDeps['bump'],
  result: ProjectCodingSurfaceResult,
): void {
  const ir = result.routeIr
  if (ir) {
    bump('surface.route_ir.records', ir.records)
    bump('surface.route_ir.files_scanned', ir.filesScanned)
    bump('surface.route_ir.route_files', ir.routeFiles)
    bump('surface.route_ir.truncated', ir.truncations)
    bump('surface.sink_hypotheses', ir.sinkHypotheses)
    if (ir.sinkTruncated) bump('surface.sink_hypotheses.truncated')
  }
  const mods = result.sourceModules
  if (mods) {
    bump('surface.source_modules', mods.modules)
    for (const [ext, n] of Object.entries(mods.languages))
      bump(`surface.source_modules.ext${ext}`, n)
    if (mods.truncated) bump('surface.source_modules.truncated')
    bump('surface.source_modules.oversize_skipped', mods.oversizeSkipped)
  }
  if (result.repoTopology) bumpRepoTopology(bump, result.repoTopology)
}
