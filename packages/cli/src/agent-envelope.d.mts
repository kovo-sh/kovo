export type AgentStatus =
  | 'ok'
  | 'error'
  | 'findings_or_reproduced'
  | 'needs_human'
  | 'env_missing'
  | 'lab_boot_failed'
  | 'budget_or_timeout'
  | 'inconclusive'
  | 'usage'
  | 'interrupted'
  | 'lab_file_needed'
  | 'rate_limited'

export const AGENT_SCHEMA_VERSION: 'kovo.agent/v1'
export const AGENT_EXIT_CODES: Readonly<Record<AgentStatus, number>>

export function agentExitCode(command: string, status: AgentStatus): number

export function emitAgentEnvelope<T extends { exitCode: number }>(
  envelope: T,
  stdout: { write(chunk: string): unknown },
): T['exitCode']
