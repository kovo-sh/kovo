// Onboarding command envelope: one-line agent JSON envelope or human text, with shared error handling.
import { AGENT_EXIT_CODES, AGENT_SCHEMA_VERSION, agentExitCode } from './agent-envelope.mjs'
import { redactText } from './fix-prompt.mjs'
import { emitWithNews, takeLabNews } from './lab-news.mjs'
import { withModelKey } from './model-key-state.mjs'
import { resolveHome } from './rpc.mjs'
import { personFix, personText, setUpByPerson } from './setup-person.mjs'
import { remediation, withJsonFlag } from './setup-recovery.mjs'
import { slimSetupData } from './setup-slim.mjs'

/**
 * The commands an agent goes through setup with. Their `--json` data is slim by default (`--full` returns every step record).
 * Each of their answers says where the OpenRouter key stands (`data.modelKey`), errors included.
 */
const SETUP_COMMANDS = Object.freeze(['setup', 'status'])

/** Error hints that are themselves the exact command to run. */
const COMMAND_HINTS = Object.freeze(['kovo setup --reset --json', 'kovo setup --json', 'kovo setup --runtime native --json'])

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
  const exitCode = agentExitCode(command, status)
  if (flags.json) {
    const shown = SETUP_COMMANDS.includes(command) && !flags.full ? slimSetupData(data) : data
    return emitWithNews(
      ctx,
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
    )
  }
  const print = status === 'ok' ? ctx.out : ctx.err
  const alone = setUpByPerson(resolveHome(ctx, flags.dir), ctx.now())
  const words = text => (alone ? personText(text) : text)
  print(words(message))
  for (const warning of [...warnings, ...takeLabNews(ctx)]) print(words(warning.message))
  for (const item of alone ? fixes.map(personFix) : fixes) print(`  ${item.text}${item.command ? ` (${item.command})` : ''}`)
  return exitCode
}

/** Run onboarding command handlers through the same error and JSON envelope policy. */
export async function onboardingCommand(ctx, flags, command, run) {
  const started = ctx.now()
  const emit = (status, message, data = {}, ...rest) => {
    const { message: said, ...key } = SETUP_COMMANDS.includes(command)
      ? withModelKey(ctx, resolveHome(ctx, flags.dir), message, flags.json ? 'agent' : 'person')
      : { message }
    return emitOnboarding(ctx, flags, command, started, status, said, { ...data, ...key }, ...rest)
  }
  try {
    return await run(emit)
  } catch (error) {
    if (error?.exitCode === AGENT_EXIT_CODES.needs_human) {
      const fixes = error.remediation.map(fix => remediation(fix.message, fix.command))
      return emit('needs_human', redactText(error.message, { max: Number.POSITIVE_INFINITY }), {}, fixes)
    }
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
