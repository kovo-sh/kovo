/**
 * Runtime `/surface/` binding for `createKovoScanRuntime`: projects the secret-free coding surface through the run's
 * own broker and serves it back to engines through the `surface` port.
 *
 *   - landing exchange: one anonymous `GET <targetUrl>` through the broker (no redirect following) at the start of
 *     every projection, so it lands in the fact log and captured-wire vault like any other exchange; its response
 *     feeds the Next.js action lane's gate (`kovo-scan-next-action-harvest.ts`). A transport error is counted
 *     (`surface.landing.transport_error`) and projection continues without the signal;
 *   - Next.js action lane: only on an observed Next.js signal, authenticated App Router pages + anonymous chunk
 *     fetches, all dialed through the same scope-jailed broker and fact-logged;
 *   - role denials: `role-denials.json` is written from the ledger's pairs, never re-classified here;
 *   - telemetry: `surface.landing_exchanges`, `surface.route_ir.records`, `surface.sink_hypotheses`,
 *     `surface.source_modules` (+ per-layer truncation counters), git priority hints and variant leads;
 *   - read-back: `read()` parses the written directory (`readCodingSurface`), fail-closed on malformed documents.
 */
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeSurfaceSnapshot,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
import type { LiveRoleDenialPair } from '../engine/live-role-denial-ledger.ts'
import {
  projectCodingSurface,
  readCodingSurface,
  type ProjectCodingSurfaceResult,
  type SurfaceMode,
  type SurfacePersonaInput,
} from './coding-surface-projector.ts'
import { createNextActionHarvest } from './kovo-scan-next-action-harvest.ts'
import { ANONYMOUS_PERSONA } from '../verify/coding-prove/persona-aliases.ts'

export interface RuntimeSurfaceSpec {
  readonly outDir: string
  readonly mode: SurfaceMode
  /** Release-diff base ref for `git-priority-hints.json`; omitted => the nearest tag strictly before HEAD. */
  readonly sinceRef?: string
  /** Pre-computed `ghsa-variant-leads.json`; omitted => `KOVO_VARIANT_LEADS_PATH`; neither => not projected. */
  readonly variantLeadsPath?: string
}

export interface RuntimeSurfaceDeps {
  readonly origin: string
  readonly targetUrl: string
  readonly repoDir: string | null
  readonly personas: readonly SurfacePersonaInput[]
  /** Runtime broker send with redirect following disabled (surface exchanges never chase redirects). */
  readonly sendNoRedirect: (
    persona: string,
    req: RuntimeHttpRequest,
  ) => Promise<RuntimeHttpResponse>
  readonly listTemplates: () => readonly RuntimeWireTemplate[]
  readonly rolePairs: () => readonly LiveRoleDenialPair[]
  readonly bump: (name: string, delta?: number) => void
}

export interface RuntimeSurfaceBinding {
  project(spec: RuntimeSurfaceSpec): Promise<ProjectCodingSurfaceResult>
  read(): RuntimeSurfaceSnapshot | null
}

export function createRuntimeSurfaceBinding(deps: RuntimeSurfaceDeps): RuntimeSurfaceBinding {
  let dir: string | null = null
  const nextActions = createNextActionHarvest(deps)
  /** One anonymous landing exchange: its response is the Next.js action lane's gate signal. */
  const observeLanding = async (): Promise<void> => {
    let res: RuntimeHttpResponse
    try {
      res = await deps.sendNoRedirect(ANONYMOUS_PERSONA, { method: 'GET', url: deps.targetUrl })
    } catch {
      // A transient transport failure must not kill projection; it is counted, never swallowed silently.
      deps.bump('surface.landing.transport_error')
      return
    }
    deps.bump('surface.landing_exchanges')
    nextActions.observe(deps.targetUrl, res)
  }
  return {
    async project(spec) {
      // Snapshot the vault BEFORE the landing probe: the host's own surface exchange is never projected as a target op.
      const capturedWireTemplates = deps.listTemplates()
      await observeLanding()
      const result = await projectCodingSurface({
        outDir: spec.outDir,
        targetUrl: deps.targetUrl,
        allowedOrigins: [deps.origin],
        personas: deps.personas,
        repoDir: deps.repoDir,
        mode: spec.mode,
        capturedWireTemplates,
        ...(spec.sinceRef !== undefined ? { sinceRef: spec.sinceRef } : {}),
        ...(spec.variantLeadsPath !== undefined ? { variantLeadsPath: spec.variantLeadsPath } : {}),
        harvestNextActions: nextActions.harvest,
        readRoleDenials: () =>
          deps.rolePairs().map(p => ({
            method: p.method,
            path: p.pathAndQuery,
            allowedPersona: p.ownerCredKey,
            deniedPersona: p.memberCredKey,
            deniedStatus: p.memberStatus,
          })),
      })
      dir = result.dir
      deps.bump('surface.projected')
      deps.bump('surface.templates_projected', result.templatesProjected)
      deps.bump('surface.role_denial_pairs', result.roleDenialPairs)
      bumpPriorityHints(deps.bump, result)
      bumpDiscoveryLayers(deps.bump, result)
      return result
    },
    read: () => (dir === null ? null : readCodingSurface(dir)),
  }
}

/**
 * Secret-free priority-hint telemetry: projection counts, every git-hint ceiling truncation, and each structured
 * skip reason (`surface.git_priority.<stage>_reason.<reason>`) so an unprojected release diff is never silent.
 */
function bumpPriorityHints(
  bump: RuntimeSurfaceDeps['bump'],
  result: ProjectCodingSurfaceResult,
): void {
  const git = result.gitPriority
  if (git) {
    if (git.written) bump('surface.git_priority.projected')
    bump('surface.git_priority.release_diff_files', git.releaseDiffFiles)
    bump('surface.git_priority.fix_commits', git.fixCommits)
    bump('surface.git_priority.variant_siblings', git.variantSiblings)
    bump('surface.git_priority.focus', git.focus)
    bump('surface.git_priority.truncated', git.truncated)
    if (git.releaseDiffReason !== null)
      bump(`surface.git_priority.release_diff_reason.${git.releaseDiffReason}`)
    if (git.fixVariantsReason !== null)
      bump(`surface.git_priority.fix_variants_reason.${git.fixVariantsReason}`)
  }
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
}
