// Onboarding command envelope: one-line agent JSON envelope or human text, with shared error handling.
import { AGENT_EXIT_CODES, AGENT_SCHEMA_VERSION, emitAgentEnvelope } from './agent-envelope.mjs'
import { withContainerLimitsWarning } from './container-limits.mjs'
import { redactText } from './fix-prompt.mjs'
import { remediation, withJsonFlag } from './setup-recovery.mjs'
import { slimSetupData } from './setup-slim.mjs'

/** Commands whose `--json` data is slim by default; `--full` returns every step record. */
const SLIM_COMMANDS = Object.freeze(['setup', 'status'])

/** Error hints that are themselves the exact command to run. */
const COMMAND_HINTS = Object.freeze(['kovo setup --reset --json', 'kovo setup --json'])

/** The same one-line wire envelope is used by the package and the server CLI. */
function emitOnboarding(
  ctx,
  flags,
  command,
  started,
  status,
  message,
  data = {},
  fixes = [],
  warnings = [],
) {
  const exitCode = AGENT_EXIT_CODES[status]
  if (flags.json) {
    const shown = SLIM_COMMANDS.includes(command) && !flags.full ? slimSetupData(data) : data
    return emitAgentEnvelope(
      {
        schemaVersion: AGENT_SCHEMA_VERSION,
        command,
        status,
        exitCode,
        data: { ...shown, message },
        warnings,
        // An agent that called with --json runs the next command the same way.
        remediation: fixes.map(({ text, command }) => ({
          code: 'next_step',
          message: text,
          command: withJsonFlag(command),
        })),
        telemetry: {
          durationMs: Math.max(0, Math.floor(ctx.now() - started)),
          runId: data.runId ?? null,
        },
      },
      { write: ctx.write },
    )
  }
  const print = status === 'ok' ? ctx.out : ctx.err
  print(message)
  for (const warning of warnings) print(warning.message)
  for (const item of fixes) print(`  ${item.text}${item.command ? ` (${item.command})` : ''}`)
  return exitCode
}

/** Run onboarding command handlers through the same error and JSON envelope policy. */
export async function onboardingCommand(ctx, flags, command, run) {
  const started = ctx.now()
  const emit = (...args) => emitOnboarding(ctx, flags, command, started, ...args)
  try {
    return await run(command === 'setup' ? withContainerLimitsWarning(emit, ctx) : emit)
  } catch (error) {
    const status = error?.exitCode === 8 ? 'usage' : error?.exitCode === 4 ? 'env_missing' : 'error'
    const hint = error?.hint
    return emit(
      status,
      redactText(error?.message ?? error),
      {},
      hint
        ? [remediation(redactText(hint), COMMAND_HINTS.includes(hint) ? hint : null)]
        : [],
    )
  }
}
