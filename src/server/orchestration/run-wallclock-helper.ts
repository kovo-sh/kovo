/**
 * C2-B run wall-clock + bounded planner-stage retry helpers.
 *
 * Extracted from `execution.ts` / `exec-recon-planner.ts` so the per-run wall-clock resolver, its
 * persisted `run.wall_clock_budget` event, and the
 * bounded `seedInvariants` retry ledger each live behind one authoritative primitive.
 */
import { isErr, unwrapOr, type Result } from '../core/fx/result.ts'
import { resolveRunWallClockBudget, type RunWallClockBudgetInput } from '../run-safety-budgets.ts'
import type { Run, StorePart } from '../store.ts'
import type { ReposUnreadable } from './execution-grants.ts'

type EmitEvent = (runId: string, kind: string, message: string, detail?: Record<string, unknown>) => void

/** Bounded, single-line error summary for structured telemetry detail. */
function errorSummary(err: unknown, max = 200): string {
  return (err instanceof Error ? err.message : String(err)).slice(0, max)
}

/** Host-level wall-clock options merged into `ExecutionOptions`. */
export interface ExecutionWallClockOptions {
  /**
   * Operator-requested run duration floor (CLI `--timeout-sec`): `max(scaled, requested)` clamped to a finite 3h
   * ceiling. Unlike `maxDurationMs` it never shortens a run below the workload-scaled budget.
   */
  requestedMaxDurationMs?: number
}

export interface RunWallClockHost {
  storage: StorePart<'client' | 'run'>
  approvedHostCount(run: Run): number
  mountedRepoCount(projectId: string): Result<number, ReposUnreadable>
  event: EmitEvent
}

/**
 * Single authoritative per-run wall-clock reader. Precedence: an explicit per-run `maxDurationMs`
 * on the row object > the per-run memo (restored from the persisted `run.wall_clock_budget` event
 * after restart) > `resolveRunWallClockBudget` scaled by approved hosts, mounted repos, and USD
 * budget (explicit `ExecutionOptions.maxDurationMs` and `KOVO_MAX_DURATION_MS` still win inside the
 * resolver). Resolution is persisted once per run, only after scope approval (an unapproved run has
 * no workload to scale by yet).
 */
export class RunWallClockBudgets {
  /** Host-level default (explicit option > `KOVO_MAX_DURATION_MS` > base). */
  readonly defaultMs: number
  /** The durations the host was given; one that was not given, or is no positive number, is absent. */
  private readonly asked: Pick<RunWallClockBudgetInput, 'explicitMs' | 'requestedMaxDurationMs'>
  private readonly memo = new Map<string, number>()
  private readonly host: RunWallClockHost

  constructor(host: RunWallClockHost, optionMaxDurationMs?: unknown, optionRequestedMaxDurationMs?: unknown) {
    this.host = host
    const explicit = Number(optionMaxDurationMs)
    const requested = Number(optionRequestedMaxDurationMs)
    this.asked = {
      ...(Number.isFinite(explicit) && explicit > 0 ? { explicitMs: explicit } : {}),
      ...(Number.isFinite(requested) && requested > 0 ? { requestedMaxDurationMs: requested } : {}),
    }
    this.defaultMs = resolveRunWallClockBudget(this.asked).ms
  }

  resolve(run?: { id: string; maxDurationMs?: number } | null): number {
    if (!run) return this.defaultMs
    const onRow = Number(run.maxDurationMs)
    if (Number.isFinite(onRow) && onRow > 0) return onRow
    const cached = this.memo.get(run.id) ?? this.restore(run.id)
    if (cached !== undefined) return cached
    let full: Run
    try { full = 'candidates' in run && 'projectId' in run ? run as Run : this.host.storage.run(run.id) } catch { return this.defaultMs }
    const approvedHosts = this.host.approvedHostCount(full)
    const counted = this.host.mountedRepoCount(full.projectId)
    const mountedRepos = unwrapOr(counted, 0)
    const resolved = resolveRunWallClockBudget({ budgetUsd: full.budgetUsd, approvedHosts, mountedRepos, ...this.asked })
    // Not settled while the source folder cannot be read: the next call counts its repos again.
    if (approvedHosts === 0 || isErr(counted)) return resolved.ms
    this.memo.set(run.id, resolved.ms)
    this.host.event(
      run.id,
      'run.wall_clock_budget',
      `Run wall-clock budget ${Math.round(resolved.ms / 60_000)}m (${resolved.source}; ${approvedHosts} host(s), ${mountedRepos} repo(s), $${full.budgetUsd}).`,
      {
        maxDurationMs: resolved.ms, source: resolved.source, scaledMs: resolved.scaledMs, hardMaxMs: resolved.hardMaxMs,
        clamped: resolved.clamped, approvedHosts, mountedRepos, budgetUsd: full.budgetUsd,
      },
    )
    return resolved.ms
  }

  dispose(runId: string): void {
    this.memo.delete(runId)
  }

  private restore(runId: string): number | undefined {
    try {
      const row = this.host.storage.client.prepare(
        `SELECT detail FROM events WHERE run_id = ? AND kind = 'run.wall_clock_budget' ORDER BY id DESC LIMIT 1`,
      ).get(runId) as { detail?: string } | undefined
      const persisted = row?.detail ? Number((JSON.parse(row.detail) as { maxDurationMs?: unknown }).maxDurationMs) : NaN
      if (Number.isFinite(persisted) && persisted > 0) {
        this.memo.set(runId, persisted)
        return persisted
      }
    } catch (err) {
      this.host.event(runId, 'run.wall_clock_budget_restore_failed', 'Persisted run wall-clock budget could not be restored; re-resolving.', { error: errorSummary(err) })
    }
    return undefined
  }
}
