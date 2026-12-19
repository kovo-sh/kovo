/**
 * `--mode ops` for scripts/dispatch-worker.mjs + scripts/kovo-dispatch.mjs: a lightweight live-ops Claude Code
 * (`opus`) worker for SSH / Docker / SQLite / VM / `verify-flip-gates.sh` / benchmark-race diagnostics.
 *
 *  - Runs in the CURRENT checkout: no git worktree, no branch, no commits, never merges.
 *  - Placed on the LOCAL pool node while the compute-pool registry enables `local` (or `--pool local` /
 *    KOVO_POOL_OFF=1 forces it): no git bundle, sub-second startup, and the worker reaches the cluster nodes + the
 *    local data dir directly. When the registry parks `local` (`disabled: true` / no `local` entry), an ops job is
 *    offloaded like research: pool-scheduler places it on a remote node and `--out` is relayed back locally.
 *  - Tools `Bash,Read,Grep,Glob` only (no Edit / Write / NotebookEdit), with `bypassPermissions` so headless
 *    Bash calls run without prompts. dispatch-worker sets `KOVO_WORKER_GUARD=1` on the Claude child, so the tracked
 *    PreToolUse hook (scripts/lib/claude-hooks.mts) still blocks `git push` / `git stash` / `checkout main` here.
 *  - Same pinned-model watchdog, MemoryMax scope, exit-42 handoff (written OUTSIDE the repo, like research) and
 *    `--out` result relay as research.
 */

export const OPS_MODE = 'ops'
export const OPS_TOOLS = 'Bash,Read,Grep,Glob'
export const OPS_LOCAL_PIN_REASON =
  'ops mode runs on the local node (current checkout; no worktree, no git bundle)'
export const OPS_OFFLOAD_REASON =
  'local is disabled in the compute-pool registry: ops offloads to a remote node'
/** Modes whose `.kovo-handoff.json` lives outside the repo (they run against shared checkouts). */
export const OUT_OF_REPO_HANDOFF_MODES = Object.freeze(['research', OPS_MODE])
/** Prefix for the OpenCode fallback prompt of an ops dispatch (OpenCode has no tool allowlist flag). */
export const OPS_OPENCODE_DIRECTIVE =
  'OPS TASK: run diagnostic / ops commands as needed, but do not create, modify, delete, stage, or commit any ' +
  'repository file; report findings as text only.\n\n'

/** `claude -p` mode args for `--mode ops`. */
export function opsClaudeModeArgs() {
  return ['--permission-mode', 'bypassPermissions', '--tools', OPS_TOOLS]
}

/**
 * Local pin reason for an ops job (null = offload to a remote pool node). `pool` is the parsed `--pool`
 * (`local` also when KOVO_POOL_OFF=1); `localEnabled` is the registry answer (`loadPoolConfig().some(n => n.local)`).
 */
export function opsLocalPin({ pool, localEnabled }) {
  return pool === 'local' || localEnabled ? OPS_LOCAL_PIN_REASON : null
}

/** Extra kovo-dispatch job-plan fields (`--dry-run` shows them) for an ops job; `{}` for every other mode. */
export function opsJobPlanFields(job, { offloaded = false } = {}) {
  if (job.mode !== OPS_MODE) return {}
  return offloaded
    ? { node: 'remote', offloadReason: OPS_OFFLOAD_REASON, tools: OPS_TOOLS, worktree: false }
    : { node: 'local', tools: OPS_TOOLS, worktree: false }
}

/**
 * Usage problem (string) when merge / kernel-review flags are combined with ops jobs, else null. Per-job
 * kernel keys on an ops job always conflict; global flags conflict unless an implement job in the same
 * batch / DAG is what they apply to (ops jobs are never merged or reviewed).
 */
export function opsFlagConflict(opts) {
  const ops = opts.jobs.filter(j => j.mode === OPS_MODE)
  if (ops.length === 0) return null
  const perJob = ops.find(j => j.kernelReview || j.allowKernel)
  if (perJob)
    return `${perJob.stream}: kernelReview / allowKernel do not apply to --mode ops (no commits, nothing to review)`
  if (opts.jobs.some(j => j.mode === 'implement')) return null
  const flags = [
    opts.autoMerge && '--auto-merge',
    opts.preflightReview && '--preflight-review',
    opts.kernelReview && '--kernel-review',
    opts.allowKernel && '--allow-kernel',
    opts.targetBranch && '--target-branch',
  ].filter(Boolean)
  if (flags.length === 0) return null
  return `--mode ops cannot be combined with ${flags.join(', ')} (ops runs make no commits and never merge)`
}
