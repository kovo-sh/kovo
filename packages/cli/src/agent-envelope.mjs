// Portable envelope wire format shared by the installed CLI and the server CLI.
export const AGENT_SCHEMA_VERSION = 'kovo.agent/v1'
/**
 * What a command ends with, by the status of its answer: the status says what happened, the code only whether it failed. So a status
 * that names the normal next step is 0. Read it through {@link agentExitCode}.
 */
export const AGENT_EXIT_CODES = Object.freeze(
  /** @type {const} */ ({
    ok: 0,
    error: 1,
    findings_or_reproduced: 2,
    needs_human: 0,
    env_missing: 4,
    lab_boot_failed: 5,
    budget_or_timeout: 6,
    inconclusive: 7,
    usage: 8,
    interrupted: 9,
    lab_file_needed: 0,
    rate_limited: 11,
  }),
)

/** What CI calls: a run that waits for a person has not passed, so there `needs_human` stops the build. */
const RUN_COMMANDS = Object.freeze(['scan', 'runs'])
const RUN_NEEDS_HUMAN = 3

/**
 * The one place that decides what a command ends with.
 * @param {string} command as the envelope names it, such as `lab boot` @param {import('./agent-envelope.mjs').AgentStatus} status
 */
export function agentExitCode(command, status) {
  if (status === 'needs_human' && RUN_COMMANDS.includes(command.split(' ')[0])) return RUN_NEEDS_HUMAN
  // A build runs `kovo scan`. A wait that tells what a good scan found has not failed.
  if (status === 'findings_or_reproduced' && command === 'wait') return AGENT_EXIT_CODES.ok
  return AGENT_EXIT_CODES[status]
}

/** @template {{exitCode: number}} T @param {T} envelope @param {{write(chunk: string): unknown}} stdout */
export function emitAgentEnvelope(envelope, stdout) {
  stdout.write(`${JSON.stringify(envelope)}\n`)
  return envelope.exitCode
}
