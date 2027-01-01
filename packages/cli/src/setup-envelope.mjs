// Onboarding command envelope: one-line agent JSON envelope or human text, with shared error handling.
import { AGENT_SCHEMA_VERSION, agentExitCode } from './agent-envelope.mjs'
import { IN_BACKGROUND, WAIT_AGAIN, WAIT_COMMAND } from './agent-wait.mjs'
import { redactText } from './fix-prompt.mjs'
import { saidOf } from './full-disk.mjs'
import { emitWithNews, takeLabNews } from './lab-news.mjs'
import { nameKeyTurn, withModelKey } from './model-key-state.mjs'
import { overviewData } from './overview-block.mjs'
import { resolveHome } from './rpc.mjs'
import { isNewOverview, overviewLines, setupOverview } from './setup-overview.mjs'
import { isReadByPerson, personFix, personText } from './setup-person.mjs'
import { slimSetupData } from './setup-slim.mjs'
import { remediation, withJsonFlag } from './setup-state.mjs'
import { CHAT_MARKS, PLAIN_MARKS, screenOf } from './terminal-progress.mjs'
import { answersWith, keepTold } from './told.mjs'
import { CliError, StillRunning } from './util.mjs'

/**
 * The commands an agent goes through setup with. Their `--json` data is slim by default (`--full` returns every step record).
 * Each of their answers says where the OpenRouter key stands (`data.modelKey`), errors included.
 */
const SETUP_COMMANDS = Object.freeze(['setup', 'status', 'wait'])

/**
 * For the agent, not the user, who would be left without the link: some tools show the text before a further command as one line, and
 * others show nothing while a command runs.
 */
const SHOW_IT = 'Agent: the user cannot see the text above until you write it, all of it, with its link or command in full. ' +
  `Run \`${WAIT_COMMAND}\`${IN_BACKGROUND}: then start it first, ` +
  `and write the text last, as the end of your turn. Else write the text first, and only then run \`${WAIT_COMMAND}\`.${WAIT_AGAIN}`

/** Error hints that are themselves the exact command to run. */
const COMMAND_HINTS = Object.freeze(['kovo setup --reset --json', 'kovo setup --json', 'kovo setup --runtime native --json'])
/** @param {string} hint */
const isCommand = hint => COMMAND_HINTS.includes(hint) || /^kovo up(?: --dir |$)/.test(hint)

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
  /** What a person reads above the message. @type {string[]} */
  above = [],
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
  if (above.length > 0) print(`${above.join('\n')}\n`)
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
    const asks = status === 'needs_human' || data.next?.kind === 'needs_human'
    const showsIt = flags.json && asks && data.next?.command === WAIT_COMMAND
    const withShowIt = said => (showsIt ? `${said}\n\n${SHOW_IT}` : said)
    if (!SETUP_COMMANDS.includes(command)) {
      return emitOnboarding(ctx, flags, command, started, status, withShowIt(message), data, ...rest)
    }
    const home = resolveHome(ctx, flags.dir)
    const { message: said, ...key } = withModelKey(ctx, home, message, flags.json ? 'agent' : 'person')
    const text = withShowIt(said)
    // What the user reads in their own terminal, the agent has not heard.
    if (flags.json) nameKeyTurn(ctx, home, text)
    // An answer that has asked the server knows more of the key than what is on disk.
    const all = { ...key, ...data }
    // `kovo status --url` is about a server, and an answer with a run about a scan; setup has its own display for a person, and a
    // person's wait says one sentence.
    const hasOverview = flags.url === undefined && data.runId === undefined && (flags.json || command === 'status')
    const overview = hasOverview ? setupOverview(ctx, home, command, status, all) : null
    if (overview === null) return emitOnboarding(ctx, flags, command, started, status, text, all, ...rest)
    if (flags.json) {
      const lines = overviewLines(overview, { now: ctx.now(), columns: Number.POSITIVE_INFINITY, marks: CHAT_MARKS })
      // The next command brings a newer one within seconds. What is new here counts as not shown, so that one has it.
      const goesOnAtOnce = status === 'ok' && overview.standing.kind === 'next'
      const shown = { ...all, ...overviewData(lines.join('\n'), !goesOnAtOnce && isNewOverview(home, overview, all)) }
      return emitOnboarding(ctx, flags, command, started, status, text, shown, ...rest)
    }
    const screen = screenOf(status === 'ok' ? process.stdout : process.stderr, ctx)
    const view = screen.kind === 'console'
      ? { columns: screen.columns(), marks: screen.marks }
      : { columns: Number.POSITIVE_INFINITY, marks: PLAIN_MARKS }
    const [fixes, warnings] = rest
    const above = overviewLines(overview, { now: ctx.now(), ...view })
    return emitOnboarding(ctx, flags, command, started, status, text, all, fixes, warnings, above)
  }
  const code = await answered(emit, run, error => answersWith(ctx, error), error => saidOf(error, () => resolveHome(ctx, flags.dir)))
  await keepTold(ctx)
  return code
}

/** The answer of `run`, else that its error is. @param {(error: any) => void} onError @param {(error: any) => string} said */
async function answered(emit, run, onError, said) {
  try {
    return await run(emit)
  } catch (error) {
    onError(error)
    const fixes = error instanceof CliError ? error.remediation.map(fix => remediation(fix.message, fix.command)) : []
    if (error?.status === 'needs_human' || error instanceof StillRunning) {
      const data = error instanceof StillRunning ? { next: error.next } : {}
      return emit(error.status, redactText(error.message, { max: Number.POSITIVE_INFINITY }), data, fixes)
    }
    const status = error?.exitCode === 8 ? 'usage' : error?.exitCode === 4 ? 'env_missing' : 'error'
    const hint = error?.hint
    return emit(
      status,
      redactText(said(error)),
      {},
      fixes.length === 0 && hint ? [remediation(redactText(hint), isCommand(hint) ? hint : null)] : fixes,
    )
  }
}
