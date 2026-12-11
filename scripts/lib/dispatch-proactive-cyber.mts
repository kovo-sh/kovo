/**
 * Proactive Tier-1.5 opt-in guardrail. `opus-cyber` / `fable-cyber` quota is roughly a tenth of regular `opus`, so a
 * multi-job batch (>= 2 jobs: `--dag` / `--batch`) that REQUESTS a cyber tier up front is refused before any worker
 * spawns unless the operator opts in (`--allow-proactive-cyber` for the whole batch, or `"allowProactiveCyber": true`
 * per job). Single-job dispatches are untouched, and the reactive exit-42 hop (kovo-dispatch-escalation.mts walks
 * opus -> opus-cyber / fable -> fable-cyber after the batch was admitted) never reaches this parse-time check.
 */
import { isCyberModel } from './dispatch-cyber-env.mts'

export const ALLOW_PROACTIVE_CYBER_FLAG = '--allow-proactive-cyber'
/** Per-job DAG manifest key (boolean). */
export const ALLOW_PROACTIVE_CYBER_KEY = 'allowProactiveCyber'
export const PROACTIVE_CYBER_OPT_IN_REQUIRED = 'PROACTIVE_CYBER_OPT_IN_REQUIRED'
/** Smallest batch the guardrail applies to (a lone `--model opus-cyber` job is a deliberate operator choice). */
export const PROACTIVE_CYBER_MIN_BATCH = 2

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
