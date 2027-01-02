/**
 * A DAG deliverable (or --target-branch preflight) infra-fault retry resumes the WHOLE job-done chain, never a bare landing.
 *
 * job-done skips every gate after the brief's `## Deliverable Check` (sniper, Proof-GT, pre-gate oxfmt, R3-05,
 * pre-enqueue) once that check faults, because each later step is guarded by `result.exit === 0`. So the retry
 * re-runs the real `job-done` hook with `--resume-from deliverable` as an ASYNC child (the DAG leader's event loop
 * keeps its lease heartbeats, queue-wait polling and SIGTERM handling) and then settles the fresh result through the
 * caller's first-pass `settle` path (dirty-worktree refusal, R3-05 head admission, merge-train enqueue, auto-repair)
 * AND its post-settle `landRow` (the --target-branch / node-target fast-merge onto the integration branch, which the
 * first pass runs after executePlan returns, so `settle` alone never lands a target job: its exit 0 is no landing).
 * A crashed or result-less resume keeps the original no-verdict fault (fail closed).
 */
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { PREFLIGHT_INFRA_FAULT } from './dag-runner.mts'
import { DELIVERABLE_CHECK_INFRA_FAULT_DETAIL } from './host-deliverable-gate.mts'
import { sweepGroupOnExit } from './dispatch-teardown.mts'
import { reapGroup } from './process-group-reaper.mts'
import { spawnCollect, type CollectedRun } from './kovo-dispatch-merge-spawn.mts'

type Env = Record<string, string | undefined>

/** stdout+stderr ceiling of the resumed hook child: the merge-stream collector's physical ceiling. */
const RESUME_OUTPUT_MAX_BYTES = 64 << 20

/** The run-batch job record `settle` consumes (only the fields the resume reads are typed). */
export interface ResumeBatchJob {
  readonly name: string
  readonly node?: string | null
  readonly logPath?: string | null
  readonly [k: string]: unknown
}

/** A settled summary row (`settle`'s row: stream, mode, branch, attestedHead, ...). */
export interface ResumeSettledRow {
  readonly exit: number
  readonly detail: string | null
  readonly [k: string]: unknown
}

export interface DeliverableResumeDeps {
  /** The run's scratch dir (removed again after each resume) holding `ctxFile` and `resultsDir`. */
  readonly tmp: string
  readonly ctxFile: string
  readonly ctxJson: unknown
  readonly resultsDir: string
  readonly repoRoot: string
  /** The dispatcher entrypoint whose `job-done` subcommand is the hook. */
  readonly self: string
  readonly env: Env
  readonly stderr: { write: (s: string) => unknown }
  /** The run's stop: it ends the hook, which may be waiting for a machine (absent: a dispatch without one). */
  readonly stop: AbortSignal | undefined
  /** The first-pass settle (+ auto-repair) of one batch job: the ONE landing path. */
  readonly settleRow: (bj: ResumeBatchJob) => Promise<ResumeSettledRow>
  /**
   * The first pass's post-settle landing of one settled row (kovo-dispatch.mjs landRowsOnTarget): the integration
   * branch fast-merge of a target job; the identity for a main / held job. Required: a target job's `settle` exit 0
   * lands nothing, so skipping this step would report an unlanded node green.
   */
  readonly landRow: (row: ResumeSettledRow) => Promise<ResumeSettledRow>
}

/**
 * Attach `resumeJobDone` to every deliverable- / preflight-infra-fault row (dag-runner.mts NodeFailure.resumeJobDone; a
 * preflight fault uses it as a target node's `land`: the preflight runs after the deliverable step, so it re-runs too).
 * Every other row is returned unchanged.
 */
export function attachDeliverableResume<
  R extends { stream: string; exit: number; detail: string | null },
>(rows: readonly R[], jobs: readonly ResumeBatchJob[], deps: DeliverableResumeDeps): R[] {
  return rows.map(row => {
    const bj = jobs.find(j => j.name === row.stream)
    const resumable =
      row.detail === DELIVERABLE_CHECK_INFRA_FAULT_DETAIL || row.detail === PREFLIGHT_INFRA_FAULT
    if (!resumable || !bj) return row
    return { ...row, resumeJobDone: () => resumeJobDone(row, bj, deps) }
  })
}

/**
 * Spawn the real `job-done` hook as an async child on the run's current ctx (its stderr is relayed when it exits). It
 * leads its own process group, ended with the run: its wait for a machine has no limit of its own.
 */
export async function runJobDoneHook(
  at: Pick<DeliverableResumeDeps, 'ctxFile' | 'ctxJson' | 'repoRoot' | 'self' | 'stderr' | 'stop'>,
  jobEnv: Env,
  extraArgs: readonly string[],
): Promise<CollectedRun> {
  writeFileSync(at.ctxFile, JSON.stringify(at.ctxJson), { mode: 0o600 })
  const args = [at.self, 'job-done', '--ctx', at.ctxFile, ...extraArgs]
  let end = () => {}
  let unregister = () => {}
  const r = await spawnCollect(process.execPath, args, {
    cwd: at.repoRoot,
    env: jobEnv,
    maxBuffer: RESUME_OUTPUT_MAX_BYTES,
    detached: true,
    onChild: child => {
      unregister = sweepGroupOnExit(child.pid)
      end = () => void reapGroup(child.pid)
      if (at.stop?.aborted) end()
      else at.stop?.addEventListener('abort', end, { once: true })
    },
  })
  at.stop?.removeEventListener('abort', end)
  unregister()
  if (r.stderr) at.stderr.write(r.stderr.endsWith('\n') ? r.stderr : `${r.stderr}\n`)
  return r
}

async function resumeJobDone(
  row: { stream: string; exit: number; detail: string | null },
  bj: ResumeBatchJob,
  deps: DeliverableResumeDeps,
): Promise<{ exit: number; detail: string | null }> {
  const { tmp, resultsDir, env, stderr } = deps
  const say = (l: string) => stderr.write(`${l}\n`)
  mkdirSync(resultsDir, { recursive: true, mode: 0o700 }) // the first pass removed the run's scratch dir
  try {
    const childEnv = {
      ...env,
      JOB_NAME: bj.name,
      JOB_EXIT: '0',
      JOB_NODE: bj.node ?? '',
      JOB_LOG: bj.logPath ?? '',
    }
    const r = await runJobDoneHook(deps, childEnv, ['--resume-from', 'deliverable'])
    if (r.status !== 0 || !existsSync(join(resultsDir, `${bj.name}.json`))) {
      const why = r.error ? r.error.message : `status=${r.status ?? '-'} signal=${r.signal ?? '-'}`
      say(
        `[kovo-dispatch] DELIVERABLE_RESUME_HOOK_FAILED job=${bj.name} ${why} (fail closed: not landed)`,
      )
      return { exit: row.exit, detail: row.detail }
    }
    // node: null = no second post-job cooldown lease; the row keeps the hook's own node (JOB_NODE).
    const settled = await deps.settleRow({ ...bj, node: null })
    const landed = await deps.landRow(settled)
    return { exit: landed.exit, detail: landed.detail }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}
