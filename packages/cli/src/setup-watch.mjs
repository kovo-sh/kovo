// @ts-check
// `kovo status --watch`: the overview of setup, redrawn in place while setup runs somewhere else (a coding agent's chat, another
// terminal), and once setup is over that of the scans at work. It changes nothing. For setup it only reads the files that setup and its
// jobs write, and asks neither Docker nor the server.
import { keyReceived, modelKeyState, withReceivedKey } from './model-key-state.mjs'
import { rpcCall } from './rpc.mjs'
import { connect, RUN_LOOK_MS } from './runs.mjs'
import { scanDisplay, scanOverview, scansAtWork } from './scan-overview.mjs'
import { withLastStart, workNow } from './setup-job-report.mjs'
import { activeSetupRun } from './setup-lock.mjs'
import { overviewLines, standingOf } from './setup-overview.mjs'
import { loadSetupState, statusData } from './setup-state.mjs'
import { liveBlock, screenOf } from './terminal-progress.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/** How often it looks. */
const LOOK_MS = 1_000

/** Setup as its files have it now. @param {{ now: () => number, platform: NodeJS.Platform }} ctx @param {string} home */
function look(ctx, home) {
  const now = ctx.now()
  const recorded = loadSetupState(home, now)
  const modelKey = modelKeyState(ctx, home)
  // As in `kovo status`: a key that came since settles what its step had asked for.
  const { state } = withLastStart(home, keyReceived(home) || modelKey.kind === 'saved' ? withReceivedKey(recorded) : recorded)
  const work = workNow(home, state, activeSetupRun(home), { platform: ctx.platform, now })
  const data = { ...statusData(state, 'boot'), modelKey, ...(work?.kind === 'running' ? work.data : {}) }
  const standing = standingOf('ok', data, state)
  if (standing === null) throw new CliError('Setup is not finished, but no step of it is open.')
  return { state, standing, key: modelKey.kind }
}

/**
 * Redraw the overview until setup is complete or needs the user, or the scans do; Ctrl+C ends it before that.
 * @param {ReturnType<typeof import('./util.mjs').createContext>} ctx @param {string} home
 * @param {{ json?: boolean, url?: string, dir?: string }} flags
 * @param {{ watchScreen?: import('./terminal-progress.mjs').Screen }} overrides for hermetic tests
 * @returns {Promise<string>} what to say at the end
 */
export async function watchSetup(ctx, home, flags, overrides) {
  const screen = overrides.watchScreen ?? screenOf(process.stdout, ctx)
  const refuse = (/** @type {string} */ why) => new CliError(`${why} Leave out --watch.`, { exitCode: 8 })
  if (flags.url !== undefined) throw refuse('--watch shows the setup of this computer, not a server at a --url.')
  if (flags.json || screen.kind !== 'console') throw refuse('--watch redraws its lines in place, which needs a terminal.')
  if (look(ctx, home).standing.kind === 'done') {
    const said = await watchScans(ctx, flags, home, screen)
    if (said !== null) return said
  }
  const block = liveBlock({ screen, print: ctx.out })
  try {
    for (;;) {
      const overview = look(ctx, home)
      const { kind } = overview.standing
      block.draw(overviewLines(overview, { now: ctx.now(), columns: screen.columns(), marks: screen.marks }))
      if (kind === 'done') return 'Kovo setup is complete.'
      if (kind === 'person') return 'Setup waits for you. `kovo status` says what to do.'
      await ctx.sleep(LOOK_MS)
    }
  } finally {
    block.end()
  }
}

/**
 * The scans at work, until one of them is over or waits for the user.
 * @param {ReturnType<typeof import('./util.mjs').createContext>} ctx @param {{ dir?: string }} flags @param {string} home
 * @param {Extract<import('./terminal-progress.mjs').Screen, { kind: 'console' }>} screen
 * @returns {Promise<string | null>} what to say at the end; null: no scan is at work
 */
async function watchScans(ctx, flags, home, screen) {
  const conn = connect(ctx, flags)
  let runs = await scansAtWork(ctx, conn, home)
  if (runs.length === 0) return null
  const display = scanDisplay(home, screen, ctx.out)
  try {
    for (;;) {
      display.draw(runs)
      for (const data of runs) {
        const { id, standing } = scanOverview(home, data)
        const inspect = `\`${kovoCommand(['runs', 'inspect', id])}\``
        if (standing.kind === 'over') return `The scan ${id} is over. ${inspect} shows what it found.`
        // What an open scope needs, only the answer of a wait says.
        const says = standing.kind === 'person' && standing.asks === 'scope' ? `\`${kovoCommand(['wait', id])}\`` : inspect
        if (standing.kind === 'person') return `The scan ${id} waits for you. ${says} says what to do.`
      }
      await ctx.sleep(ctx.pollMs ?? RUN_LOOK_MS)
      runs = await Promise.all(runs.map(data => rpcCall(ctx, conn, 'runData', { runId: data.run.id })))
    }
  } finally {
    display.end()
  }
}
