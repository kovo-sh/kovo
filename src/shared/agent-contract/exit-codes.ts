/**
 * `kovo.agent/v1` exit algebra (c58 M1): one closed, bijective `status <-> exitCode` table over `0..11` shared by every
 * agent-facing `kovo` command, so a calling agent (or CI) can branch on the process exit code alone and the JSON
 * envelope's `status` can never disagree with it.
 *
 * The `kovo scan --fail-on` CI contract is preserved: `0` = clean, `1` = error / abnormal stop, `2` = reportable
 * findings at or above the `--fail-on` threshold (here `findings_or_reproduced`, which also covers a reproduced lead).
 */
import { z } from 'zod'

export const AGENT_EXIT_CODES = {
  ok: 0,
  error: 1,
  findings_or_reproduced: 2,
  needs_human: 3,
  env_missing: 4,
  lab_boot_failed: 5,
  budget_or_timeout: 6,
  inconclusive: 7,
  usage: 8,
  interrupted: 9,
  /** Not a failure: the app is chosen and the agent writes its lab file next. */
  lab_file_needed: 10,
  /** Not a failure: the app is throttling sign-ins; wait, then run the same test again. */
  rate_limited: 11,
} as const

export type AgentExitStatus = keyof typeof AGENT_EXIT_CODES
export type AgentExitCode = (typeof AGENT_EXIT_CODES)[AgentExitStatus]

const AGENT_EXIT_STATUSES = Object.keys(AGENT_EXIT_CODES) as [AgentExitStatus, ...AgentExitStatus[]]

export const agentExitStatusSchema = z.enum(AGENT_EXIT_STATUSES)

export const agentExitCodeSchema = z.union(
  AGENT_EXIT_STATUSES.map(status => z.literal(AGENT_EXIT_CODES[status])) as [
    z.ZodLiteral<AgentExitCode>,
    ...z.ZodLiteral<AgentExitCode>[],
  ],
)

export function exitCodeForStatus(status: AgentExitStatus): AgentExitCode {
  return AGENT_EXIT_CODES[status]
}

/** Inverse of {@link exitCodeForStatus}; `null` for any process exit code outside the `0..10` algebra. */
export function statusForExitCode(code: number): AgentExitStatus | null {
  return AGENT_EXIT_STATUSES.find(status => AGENT_EXIT_CODES[status] === code) ?? null
}
