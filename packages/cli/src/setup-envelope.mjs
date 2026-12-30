// Onboarding command envelope: one-line agent JSON envelope or human text, with shared error handling.
import { AGENT_SCHEMA_VERSION, agentExitCode } from './agent-envelope.mjs'
import { WAIT_COMMAND } from './agent-wait.mjs'
import { redactText } from './fix-prompt.mjs'
import { emitWithNews, takeLabNews } from './lab-news.mjs'
import { withModelKey } from './model-key-state.mjs'
import { resolveHome } from './rpc.mjs'
import { isReadByPerson, personFix, personText } from './setup-person.mjs'
import { slimSetupData } from './setup-slim.mjs'
import { remediation, withJsonFlag } from './setup-state.mjs'

/**
 * The commands an agent goes through setup with. Their `--json` data is slim by default (`--full` returns every step record).
 * Each of their answers says where the OpenRouter key stands (`data.modelKey`), errors included.
 */
const SETUP_COMMANDS = Object.freeze(['setup', 'status', 'wait'])

/** For the agent, not the user: one that starts the wait first leaves the user without the link. */
const SHOW_FIRST = 'Agent: first write all of the text above, with its link or command in full, in your own reply to the user, who ' +
  `cannot see it here. Only then run ${WAIT_COMMAND}: it ends by itself as soon as there is something for you to do.`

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
  const byPerson = isReadByPerson(ctx, resolveHome(ctx, flags.dir))
  const words = text => (byPerson ? personText(text) : text)
  print(words(message))
  for (const warning of [...warnings, ...takeLabNews(ctx)]) print(words(warning.message))
  const byHand = fixes.map(fix => fix.byHand ?? fix)
  for (const item of byPerson ? byHand.map(personFix) : byHand) print(`  ${item.text}${item.command ? ` (${item.command})` : ''}`)
  return exitCode
}

/** Run onboarding command handlers through the same error and JSON envelope policy. */
export async function onboardingCommand(ctx, flags, command, run) {
  const started = ctx.now()
  const emit = (status, message, data = {}, ...rest) => {
    const { message: said, ...key } = SETUP_COMMANDS.includes(command)
      ? withModelKey(ctx, resolveHome(ctx, flags.dir), message, flags.json ? 'agent' : 'person')
      : { message }
    const asks = status === 'needs_human' || data.next?.kind === 'needs_human'
    const text = flags.json && asks && data.next?.command === WAIT_COMMAND ? `${said}\n\n${SHOW_FIRST}` : said
    return emitOnboarding(ctx, flags, command, started, status, text, { ...data, ...key }, ...rest)
  }
  try {
    return await run(emit)
  } catch (error) {
    if (error?.status === 'needs_human') {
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
