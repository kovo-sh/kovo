/**
 * The Coordinator's `source_modules=<inspected>/<total>` coverage fact on the live seam (C98 W0F / M6b): READ-ONLY
 * telemetry over the run's `repo-files.txt` projection (the white-box topology walk's admitted file list).
 *
 *   - total: every admitted repo file the topology walk wrote to `repo-files.txt` (`0` on a black-box run);
 *   - inspected: the distinct admitted files a worker read, observed passively on the SAME two read seams the coverage
 *     ledger watches (`repo.readSlice` and workspace shell reads), matched by repo-relative path suffix exactly like
 *     the ledger's `recordSourceInspection`.
 *
 * Per-directory coverage rides the same reads: a directory (the parent of an admitted file, `./` for the repo root)
 * is touched once any of its direct files is read; `coding_swarm.source_modules.dirs_total` counts every directory at
 * bind and `coding_swarm.source_modules.dirs_touched` counts each first touch (raw run counters, never a gate).
 *
 * Telemetry only, never a gate: this module never seeds the coverage ledger (`seedSourceModules`), so the ledger's
 * `gatingModules()` / `remainderBlocked()` / `openWork()` stay exactly what they were. The overlay on the summary
 * replaces only the module and directory counts (and the untouched directory list), and only when the ledger itself tracks no modules (a projected `/surface/` seed, the
 * `runCell` path, keeps its own ledger-attested counts and uninspected list).
 */
import type { CoverageSummary } from '../../core/coverage/coverage-summary.ts'
import { normalizeRel, sourceDirOf, untouchedDirsOf } from '../../core/coverage/coverage-summary.ts'
import type { RuntimeSandboxExecResult } from '../../core/ports/kovo-scan-runtime.ts'
import { shellReadPaths, type SandboxPortOf } from '../runtime-coverage-binding.ts'
import type { SourceModulesProgress } from './root-orchestration.ts'

export interface SourceModulesTelemetry {
  /** A repo-relative (or workspace-absolute) file a worker read. */
  observeRead(path: string): void
  /** Wrap a sandbox port with the passive shell read-path observer (the result type passes through untouched). */
  observeSandbox<R extends RuntimeSandboxExecResult>(fields: {
    readonly sandbox?: SandboxPortOf<R>
  }): { readonly sandbox?: SandboxPortOf<R> }
  progress(): SourceModulesProgress
  /** Every directory of an admitted file no worker read a direct file of, sorted (complete, unclipped). */
  untouchedDirs(): string[]
  /** Run-scoped disposal of the per-run file, read and directory sets. */
  dispose(): void
}

/** Bind the telemetry over the `repo-files.txt` lines (empty lines ignored); bumps the bound counter when non-empty. */
export function createSourceModulesTelemetry(
  repoFiles: readonly string[],
  bump: (name: string, delta?: number) => void,
): SourceModulesTelemetry {
  const files = new Set(repoFiles.map(normalizeRel).filter(f => f.length > 0))
  const inspected = new Set<string>()
  const touchedDirs = new Set<string>()
  let dirsTotal = new Set([...files].map(sourceDirOf)).size
  if (files.size > 0) {
    bump('coding_swarm.source_modules.telemetry_bound')
    bump('coding_swarm.source_modules.dirs_total', dirsTotal)
  }
  const inspect = (rel: string): void => {
    inspected.add(rel)
    const dir = sourceDirOf(rel)
    if (touchedDirs.has(dir)) return
    touchedDirs.add(dir)
    bump('coding_swarm.source_modules.dirs_touched')
  }
  const observeRead = (path: string): void => {
    // Suffix match at every `/` boundary (a workspace-absolute `/repos/<name>/src/a.ts` names `src/a.ts`).
    let rel = normalizeRel(path)
    while (rel.length > 0) {
      if (files.has(rel)) {
        inspect(rel)
        return
      }
      const slash = rel.indexOf('/')
      if (slash < 0) return
      rel = rel.slice(slash + 1)
    }
  }
  return {
    observeRead,
    observeSandbox(fields) {
      const inner = fields.sandbox
      if (inner === undefined || files.size === 0) return fields
      return {
        sandbox: {
          async execBash(req) {
            const res = await inner.execBash(req)
            if (res.exitCode === 0 && res.timedOut !== true) {
              for (const path of shellReadPaths(req.command, req.cwd)) observeRead(path)
            }
            return res
          },
        },
      }
    },
    untouchedDirs: () => untouchedDirsOf(files, touchedDirs),
    progress: () => ({
      inspected: inspected.size,
      total: files.size,
      dirsTouched: touchedDirs.size,
      dirsTotal,
    }),
    dispose() {
      files.clear()
      inspected.clear()
      touchedDirs.clear()
      dirsTotal = 0
    },
  }
}

/**
 * The summary with the telemetry's `source_modules` counts when the ledger tracks no modules; the ledger's own
 * `uninspected` list (empty) and `gatesCompletion` are kept, so nothing downstream can dispatch or gate on telemetry.
 */
export function withSourceModulesTelemetry(
  summary: CoverageSummary,
  telemetry: SourceModulesTelemetry,
): CoverageSummary {
  if (summary.sourceModules.total > 0) return summary
  const progress = telemetry.progress()
  if (progress.total === 0) return summary
  const untouchedDirs = telemetry.untouchedDirs()
  return { ...summary, sourceModules: { ...summary.sourceModules, ...progress, untouchedDirs } }
}
