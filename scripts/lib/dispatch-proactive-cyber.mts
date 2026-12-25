/**
 * Proactive Tier-1.5 opt-in guardrail. `opus-cyber` / `fable-cyber` quota is roughly a tenth of regular `opus`, so a
 * multi-job batch (>= 2 jobs: `--dag` / `--batch`) that REQUESTS a cyber tier up front is refused before any worker
 * spawns unless the operator opts in (`--allow-proactive-cyber` for the whole batch, or `"allowProactiveCyber": true`
 * per job). Single-job dispatches are untouched, and the reactive exit-42 hop (kovo-dispatch-escalation.mts walks
 * opus -> opus-cyber / fable -> fable-cyber after the batch was admitted) never reaches this parse-time check.
 */
import { OPUS_CYBER_56_MODEL, isCyberModel } from './dispatch-cyber-env.mts'

export const ALLOW_PROACTIVE_CYBER_FLAG = '--allow-proactive-cyber'
/** Per-job DAG manifest key (boolean). */
export const ALLOW_PROACTIVE_CYBER_KEY = 'allowProactiveCyber'
export const PROACTIVE_CYBER_OPT_IN_REQUIRED = 'PROACTIVE_CYBER_OPT_IN_REQUIRED'
/** Smallest batch the guardrail applies to (a lone `--model opus-cyber` job is a deliberate operator choice). */
export const PROACTIVE_CYBER_MIN_BATCH = 2

export const OPUS_CYBER_56_SEAT_REFUSED = 'OPUS_CYBER_56_SEAT_REFUSED'
/** The one mode the `claude-opus-5-6` seat runs in (read-only, never commits, never a merge or R3-05 lane). */
const OPUS_CYBER_56_MODE = 'research'

type BatchJob = {
  readonly stream: string
  readonly model: string
  readonly allowProactiveCyber?: boolean
}

/** Refusal message for an un-opted proactive cyber batch, else null (admitted). */
export function proactiveCyberRefusal(jobs: readonly BatchJob[], cliOptIn: boolean): string | null {
  if (cliOptIn || jobs.length < PROACTIVE_CYBER_MIN_BATCH) return null
  const offenders = jobs.filter(j => isCyberModel(j.model) && j.allowProactiveCyber !== true)
  if (offenders.length === 0) return null
  const list = offenders.map(j => `${j.stream}=${j.model}`).join(', ')
  return (
    `${PROACTIVE_CYBER_OPT_IN_REQUIRED}: ${offenders.length} of ${jobs.length} batch jobs request a scarce cyber ` +
    `tier up front (${list}). Routine codebase / engine / dead-code audits run on regular --model opus (a genuine ` +
    `exit-42 safety stop still escalates to opus-cyber automatically). council-plan, trajectory-audit, and live FP ` +
    `forensics may opt in with ${ALLOW_PROACTIVE_CYBER_FLAG} or "${ALLOW_PROACTIVE_CYBER_KEY}": true per job.`
  )
}

type SeatJob = BatchJob & {
  readonly mode: string
  readonly allowKernel?: boolean
  readonly kernelReview?: boolean
  readonly syncKernelReview?: boolean
}
/** The dispatch-wide flags a seat job inherits (`--allow-proactive-cyber`, `--allow-kernel`, `--kernel-review`). */
export type SeatCli = {
  readonly allowProactiveCyber: boolean
  readonly allowKernel: boolean
  readonly kernelReview: boolean
}

/** Why one `opus-cyber-56` job is off the research-only seat, else null. */
function seatProblem(job: SeatJob, cli: SeatCli): string | null {
  if (job.mode !== OPUS_CYBER_56_MODE) return `mode=${job.mode} (only --mode ${OPUS_CYBER_56_MODE})`
  if (cli.allowKernel || job.allowKernel === true) return 'allowKernel (never a kernel lane)'
  if (cli.kernelReview || job.kernelReview === true || job.syncKernelReview === true)
    return 'kernelReview (never an R3-05 review lane)'
  if (!cli.allowProactiveCyber && job.allowProactiveCyber !== true)
    return `missing ${ALLOW_PROACTIVE_CYBER_FLAG} / "${ALLOW_PROACTIVE_CYBER_KEY}": true`
  return null
}

/**
 * OPUS56-REDTEAM-SEAT hard lock: EVERY job (a lone 1-job dispatch too) requesting `opus-cyber-56`
 * (`claude-opus-5-6`) is refused unless it runs `--mode research` with an explicit proactive-cyber opt-in and no
 * kernel / R3-05 lane. Tier 1 and a job's exit-42 hop stay on `claude-opus-5-5`; code reviews pin their own model.
 */
export function opusCyber56SeatRefusal(jobs: readonly SeatJob[], cli: SeatCli): string | null {
  const offenders = jobs.flatMap(j => {
    const why = j.model === OPUS_CYBER_56_MODEL ? seatProblem(j, cli) : null
    return why ? [`${j.stream}: ${why}`] : []
  })
  if (offenders.length === 0) return null
  return (
    `${OPUS_CYBER_56_SEAT_REFUSED}: --model ${OPUS_CYBER_56_MODEL} (claude-opus-5-6) is a research-only red-team seat ` +
    `(--mode ${OPUS_CYBER_56_MODE} ${ALLOW_PROACTIVE_CYBER_FLAG}, no --allow-kernel / --kernel-review); refused ` +
    `${offenders.join('; ')}. Use --model opus (claude-opus-5-5) for implement / review / ops and kernel work.`
  )
}
