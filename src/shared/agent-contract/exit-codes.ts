/**
 * `kovo.agent/v1` exit algebra (c58 M1): one closed `status -> exitCode` table shared by every agent-facing `kovo` command.
 * The status says what happened; the code only says whether it failed. A status that names the normal next step of setup
 * (`needs_human`, `lab_file_needed`) is therefore `0`, and a caller that has to tell them apart reads `status`.
 *
 * The `kovo scan --fail-on` CI contract is preserved: `0` = clean, `1` = error / abnormal stop, `2` = reportable
 * findings at or above the `--fail-on` threshold (here `findings_or_reproduced`, which also covers a reproduced lead), and
 * `3` = the run waits for a person, which must stop a build. A scan that a signal stopped ends with `interrupted`, whatever
 * it had found.
 *
 * The installed CLI holds the same table (`packages/cli/src/agent-envelope.mjs`); a test compares the two.
 */
import { z } from 'zod'

export const AGENT_EXIT_CODES = {
  ok: 0,
  error: 1,
  findings_or_reproduced: 2,
  /** Not a failure: a person does the next step. A scan that waits for one ends with {@link RUN_NEEDS_HUMAN}. */
  needs_human: 0,
  env_missing: 4,
  lab_boot_failed: 5,
  budget_or_timeout: 6,
  inconclusive: 7,
  usage: 8,
  interrupted: 9,
  /** Not a failure: the app is chosen and the agent writes its lab file next. */
  lab_file_needed: 0,
  /** The app is throttling sign-ins, so the test has no answer: wait, then run the same test again. */
  rate_limited: 11,
} as const

/** The commands CI calls, by the first word of the envelope's `command`. */
const RUN_COMMANDS: readonly string[] = ['scan', 'runs']
const RUN_NEEDS_HUMAN = 3

export type AgentExitStatus = keyof typeof AGENT_EXIT_CODES
export type AgentExitCode = (typeof AGENT_EXIT_CODES)[AgentExitStatus] | typeof RUN_NEEDS_HUMAN

const AGENT_EXIT_STATUSES = Object.keys(AGENT_EXIT_CODES) as [AgentExitStatus, ...AgentExitStatus[]]

export const agentExitStatusSchema = z.enum(AGENT_EXIT_STATUSES)

export const agentExitCodeSchema = z.literal<AgentExitCode[]>([
  ...new Set<AgentExitCode>([...Object.values(AGENT_EXIT_CODES), RUN_NEEDS_HUMAN]),
])

export function exitCodeFor(command: string, status: AgentExitStatus): AgentExitCode {
  const isRun = RUN_COMMANDS.includes(command.split(' ')[0] ?? '')
  if (status === 'needs_human' && isRun) return RUN_NEEDS_HUMAN
  // A build runs `kovo scan`. A wait that tells what a good scan found has not failed.
  if (status === 'findings_or_reproduced' && command === 'wait') return AGENT_EXIT_CODES.ok
  return AGENT_EXIT_CODES[status]
}
