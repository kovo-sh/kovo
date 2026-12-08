/**
 * Runtime `/surface/` binding for `createKovoScanRuntime`: projects the secret-free coding surface through the run's
 * own broker and serves it back to engines through the `surface` port.
 *
 *   - replay transport: one discovery-SPI `createScopedHttpClient` per persona whose send port is the runtime broker
 *     (no redirect following), so every replayed exchange lands in the fact log, the captured-wire vault, and the
 *     authoritative `LiveRoleDenialLedger` — there is no second transport stack;
 *   - replay budget: the registered workload-scaled pre-swarm hydration ceiling
 *     (`resolveStaticObligationFallbackBudget`), split evenly across persona clients;
 *   - role denials: `role-denials.json` is written from the ledger's pairs, never re-classified here;
 *   - read-back: `read()` parses the written directory (`readCodingSurface`), fail-closed on malformed documents.
 */
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeSurfaceSnapshot,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
import { resolveStaticObligationFallbackBudget } from '../core/budgets/run-safety-budgets-workload.ts'
import { createScopedHttpClient } from '../discovery/surface/http.ts'
import type { LiveRoleDenialPair } from '../engine/live-role-denial-ledger.ts'
import {
  projectCodingSurface,
  readCodingSurface,
  type ProjectCodingSurfaceResult,
  type SurfaceMode,
  type SurfacePersonaInput,
} from './coding-surface-projector.ts'
import { classifyTargetClass } from '../target-load-policy.ts'

export interface RuntimeSurfaceSpec {
  readonly outDir: string
  readonly mode: SurfaceMode
  /** Safe phased replay of mined repo-test templates through the broker (accelerated + repo only). */
  readonly replay: boolean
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
  /** Runtime broker send with redirect following disabled (the replay never chases redirects). */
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
  const clientsFor = (plannedRequests: number) => {
    const budget = resolveStaticObligationFallbackBudget({
      discoveredOps: plannedRequests,
      anyExternalOrigin: classifyTargetClass(deps.origin, { allowLocalLab: true }) === 'external',
    })
    const perPersona = Math.floor(budget.maxRequests / Math.max(1, deps.personas.length))
    if (perPersona * deps.personas.length < plannedRequests)
      deps.bump('surface.replay.budget_truncated')
    return deps.personas.map(p => ({
      persona: p.name,
      http: createScopedHttpClient({
        scope: { allowedOrigins: [deps.origin] },
        maxRequests: perPersona,
        send: async req => {
          const url = new URL(req.path, req.origin).href
          const res = await deps.sendNoRedirect(p.name, {
            method: req.method,
            url,
            ...(req.headers ? { headers: req.headers } : {}),
            ...(typeof req.body === 'string' ? { body: req.body } : {}),
          })
          return { request: req, status: res.status, headers: res.headers, body: res.body }
        },
      }),
    }))
  }
  return {
    async project(spec) {
      const result = await projectCodingSurface({
        outDir: spec.outDir,
        targetUrl: deps.targetUrl,
        allowedOrigins: [deps.origin],
        personas: deps.personas,
        repoDir: deps.repoDir,
        mode: spec.mode,
        capturedWireTemplates: deps.listTemplates(),
        ...(spec.replay ? { replayClients: clientsFor } : {}),
        ...(spec.sinceRef !== undefined ? { sinceRef: spec.sinceRef } : {}),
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
      dir = result.dir
      deps.bump('surface.projected')
      deps.bump('surface.templates_projected', result.templatesProjected)
      deps.bump('surface.role_denial_pairs', result.roleDenialPairs)
      if (result.mining) {
        deps.bump('surface.mining.test_files_scanned', result.mining.testFilesScanned)
        if (result.mining.truncated) deps.bump('surface.mining.truncated')
        deps.bump('surface.mining.depth_truncated_dirs', result.mining.depthTruncatedDirs)
        deps.bump('surface.mining.oversize_skipped', result.mining.oversizeSkipped)
        deps.bump(
          'surface.mining.unreadable',
          result.mining.unreadableDirs + result.mining.unreadableFiles,
        )
      }
      if (result.replay) {
        deps.bump('surface.replay.requests_sent', result.replay.requestsSent)
        deps.bump('surface.replay.transport_errors', result.replay.transportErrors)
        // Every skip reason surfaces as its own counter (`surface.replay.skipped.<reason>`), never only the budget.
        for (const [reason, n] of Object.entries(result.replay.skipped)) {
          deps.bump(`surface.replay.skipped.${reason}`, n)
        }
        for (const p of result.replay.phases) {
          deps.bump(`surface.replay.phase.${p.phase}.templates`, p.templates)
        }
      }
      bumpPriorityHints(deps.bump, result)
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
