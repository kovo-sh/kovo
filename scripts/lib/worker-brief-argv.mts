/** The one brief line that carries a run's command as JSON; `check-worker-brief.mjs` reads it back when linting. */
export const COMMAND_ARGV_PREFIX = '- Command argv: `'

export function formatWorkerBriefArgv(argv: readonly string[]): string {
  return `${COMMAND_ARGV_PREFIX}${JSON.stringify(argv)}\``
}
