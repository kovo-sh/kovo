// Portable envelope wire format shared by the installed CLI and the server CLI.
export const AGENT_SCHEMA_VERSION = 'kovo.agent/v1'
export const AGENT_EXIT_CODES = Object.freeze(
  /** @type {const} */ ({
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
    lab_file_needed: 10,
    rate_limited: 11,
  }),
)

/** @template {{exitCode: number}} T @param {T} envelope @param {{write(chunk: string): unknown}} stdout */
export function emitAgentEnvelope(envelope, stdout) {
  stdout.write(`${JSON.stringify(envelope)}\n`)
  return envelope.exitCode
}
