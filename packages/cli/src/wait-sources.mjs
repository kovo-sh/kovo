// What `kovo wait` looks at, one source for each kind of work: the OpenRouter key, what the user does outside the chat, the background
// jobs, and the scans of Kovo's server. Whose turn it is comes from the function that `kovo setup`, `kovo status` and `kovo scan` ask too.
import { peekJob, runningJobs, unreadJobs } from './background-job.mjs'
import { activeRuns } from './active-scans.mjs'
import { KEY_RECEIVED, keyTurn } from './model-key-state.mjs'
import { listWorkspace, rpcCall, RpcServerError } from './rpc.mjs'
import { runTurn } from './run-hold.mjs'
import { connect, isServerGone, RUN_LOOK_MS, serverGoneText } from './runs.mjs'
import { runLine } from './scan-overview.mjs'
import { cutOffScans, isScanAtWork, readScan, scanAnswered } from './scan-record.mjs'
import { appRepo, labJobName, RUNTIME_JOB, START_JOB } from './setup-job-poll.mjs'
import { jobAim, jobTurn } from './setup-job-report.mjs'
import { activeSetupRun } from './setup-lock.mjs'
import { isPassed, loadSetupState } from './setup-state.mjs'
import { signInFailureMessage } from './signin-failure.mjs'
import { adminTurn, bootIdNow, restartTurn, vendorKeyTurns } from './user-steps.mjs'
import { assertNever, CliError } from './util.mjs'

/**
 * @typedef {{ step: import('./setup-job-report.mjs').JobStep, poll: { progress: any, startedAt: number } }} ShownJob
 * @typedef {{ kind: 'going', id: string, what: string, onUser: boolean, mark: import('./agent-wait.mjs').WaitedFor | null,
 *   line: string | null, job: ShownJob | null, runData: any }} Going `what`: a noun for the agent; `onUser`: only the user can go on;
 *   `mark`: tell the process that brings it that an agent waits; `line`, `job`, `runData` (a scan): what a person's terminal shows of it
 * @typedef {{ kind: 'over', id: string, said: string | null, core: string | null, early: 'news' | 'known' | 'nothing', failed: boolean,
 *   came: boolean, runId: string | null, runData: any, lab: string | null }} Over `said`: null when somebody else has read how it ended;
 *   `core`: what of `said` the answer of `kovo status` may say already; `early`: what it is to a wait that begins after it: `news` ends it,
 *   `known` is worth telling when nothing goes on; `came`: the user has brought it; `runId`, `runData`: a scan; `lab`: the folder of the
 *   app whose lab goes on with `kovo lab boot`, where `kovo status` may not say so
 * @typedef {{ look: (look: number, seen: Set<string>) => Promise<(Going | Over)[]>, warnings: () => { code: string, message: string }[] }}
 *   Source `seen`: the ids this wait has seen going on
 */

/** @param {string} id @param {string} what @param {Partial<Going>} more @returns {Going} */
const going = (id, what, more) => ({ kind: 'going', id, what, onUser: false, mark: null, line: null, job: null, runData: null, ...more })

/** @param {string} id @param {string | null} said @param {Partial<Over>} more @returns {Over} */
const over = (id, said, more) => ({
  ...{ kind: 'over', id, said, core: null, early: 'nothing', failed: false, came: false, runId: null, runData: null, lab: null },
  ...more,
})

const silent = () => []

/** @param {string} what */
const waitsLine = what => `Kovo waits for ${what}. Ctrl+C ends only this wait.`

/** @returns {Source} */
const keySource = (ctx, home) => ({
  warnings: silent,
  look: async (_look, seen) => {
    const turn = keyTurn(ctx, home, seen.has('model_key'))
    switch (turn.kind) {
      case 'waiting': {
        const line = waitsLine('your OpenRouter key')
        return [going('model_key', "the user's OpenRouter key", { onUser: true, mark: 'model_key', line })]
      }
      case 'received':
        return [over('model_key', KEY_RECEIVED, { came: true })]
      case 'saved':
        return [over('model_key', 'Your OpenRouter key is saved.', { came: true })]
      case 'failed':
        return [over('model_key', signInFailureMessage(turn.failure), { core: turn.failure.reason, early: 'known', failed: true })]
      case 'nothing':
        return [over('model_key', 'No OpenRouter key is asked for any more.', {})]
      default:
        return assertNever(turn, 'turn with the OpenRouter key')
    }
  },
})

/** @returns {Source} */
function userSource(ctx, deps, home) {
  /** Windows cannot restart under this process: one look at the boot id is enough. @type {Promise<string | null> | null} */
  let boot = null
  return {
    warnings: silent,
    look: async (_look, seen) => {
      const state = loadSetupState(home, ctx.now())
      if (state.restartPending) boot ??= bootIdNow(ctx, deps, state)
      const turns = [
        { id: 'restart', turn: restartTurn(state, await boot), mark: null, lab: null },
        { id: 'admin_script', turn: adminTurn(ctx, state), mark: null, lab: null },
        ...vendorKeyTurns(home).map(({ repo, vendor, turn }) =>
          ({ id: `vendor_key:${vendor}:${repo}`, turn, mark: /** @type {const} */ ('vendor_key'), lab: repo })),
      ]
      const now = turns.flatMap(({ id, turn, mark, lab }) => {
        if (turn === null) return []
        if (turn.kind === 'waiting') return [going(id, turn.what, { onUser: true, mark, line: waitsLine(turn.what) })]
        return [over(id, turn.said, { early: lab === null || lab === appRepo(state) ? 'news' : 'known', came: true, lab })]
      })
      const isOfUser = id => id === 'restart' || id === 'admin_script' || id.startsWith('vendor_key:')
      // Another way was taken, or a setup has gone on already.
      const gone = [...seen].filter(id => isOfUser(id) && !now.some(one => one.id === id)).map(id => over(id, null, {}))
      return [...now, ...gone]
    },
  }
}

/** A `kovo setup` at work and the jobs of its steps are one thing; the lab of another app is one of its own. @returns {Source} */
function jobSource(ctx, home) {
  /** The last job that was at work, by what it belongs to. @type {Map<string, string>} */
  const last = new Map()
  return {
    warnings: silent,
    look: async (_look, seen) => {
      const now = ctx.now()
      const state = loadSetupState(home, now)
      const repo = appRepo(state)
      const own = [RUNTIME_JOB, START_JOB, ...(repo === null ? [] : [labJobName(repo)])]
      const idOf = name => (own.includes(name) ? 'setup' : `job:${name}`)
      const run = activeSetupRun(home)
      /** @type {Map<string, Going | Over>} */
      const found = new Map()
      for (const name of runningJobs(home, now)) {
        const [aim, poll] = [jobAim(home, name), peekJob(home, name, now)]
        // It ended between the two looks: the next one says how.
        if (aim === null || poll?.kind !== 'running') continue
        const turn = jobTurn(aim.step, poll)
        if (turn.kind !== 'working') continue
        const id = idOf(name)
        last.set(id, name)
        const what = id === 'setup' || aim.repo === null ? turn.what : `the lab of ${aim.repo}`
        found.set(id, going(id, what, { onUser: turn.onUser, job: { step: aim.step, poll } }))
      }
      if (run !== null && !found.has('setup'))
        found.set('setup', going('setup', `the setup that is running (step: ${run.step ?? 'starting'})`, {}))
      // Nobody reads the end of a job but the next command, or the setup at work.
      const unread = unreadJobs(home, now)
      const names = new Set([...unread, ...[...seen].flatMap(id => last.get(id) ?? [])])
      for (const name of names) {
        const id = idOf(name)
        if (found.get(id)?.kind === 'going') continue
        const [aim, poll] = [jobAim(home, name), unread.includes(name) ? peekJob(home, name, now) : null]
        if (aim === null || poll === null || poll.kind === 'running') continue
        const turn = jobTurn(aim.step, poll)
        if (turn.kind === 'working') continue
        const said = id === 'setup' ? turn.said : `${turn.said} That is the lab of ${aim.repo}.`
        const before = found.get(id)
        // Of two that ended, the one with a fault or a question counts.
        if (before?.kind === 'over' && turn.kind === 'done') continue
        const isOwn = id === 'setup'
        // An old end of the lab of another app is no reason to start that lab.
        const early = turn.kind === 'done' ? (isOwn ? 'known' : 'nothing') : isOwn ? 'news' : 'known'
        const core = poll.kind === 'crashed' ? poll.reason : null
        // Setup reads the end of its own step.
        const lab = aim.isBoot && (!isOwn || isPassed(state.steps.lab_boot)) ? aim.repo : null
        found.set(id, over(id, said, { core, early, failed: turn.kind === 'failed', lab }))
      }
      const gone = [...seen].filter(id => (id === 'setup' || id.startsWith('job:')) && !found.has(id)).map(id => over(id, null, {}))
      return [...found.values(), ...gone]
    },
  }
}

/** The scans that Kovo's server has not finished, and those whose `kovo scan` was cut off before it could answer. @returns {Source} */
function scanSource(ctx, flags, home) {
  const every = Math.max(1, Math.round((ctx.pollMs ?? RUN_LOOK_MS) / 1_000))
  const idOf = runId => `scan:${runId}`
  /** @type {(Going | Over)[]} */
  let latest = []
  /** @type {{ code: string, message: string }[]} */
  let warnings = []
  /** The server has answered this wait before. */
  let answered = false

  /** @param {string} runId @param {boolean} isCutOff @param {Set<string>} seen @returns {Promise<(Going | Over)[]>} */
  const lookAt = async (conn, runId, isCutOff, seen) => {
    const id = idOf(runId)
    let runData
    try {
      runData = await rpcCall(ctx, conn, 'runData', { runId })
    } catch (error) {
      if (!(error instanceof RpcServerError)) throw error
      // Its project was deleted, say.
      if (isCutOff) scanAnswered(home, runId)
      return [over(id, `Kovo has nothing more on run ${runId}: ${error.message}`, { failed: true })]
    }
    const turn = runTurn(runData)
    const atWork = at => going(id, `the scan ${runId}`, { line: runLine(runId, at), runData })
    const ends = said => over(id, said, { early: isCutOff ? 'news' : 'nothing', runId, runData })
    switch (turn.kind) {
      case 'working':
        return [atWork(turn.at)]
      case 'scope_open':
        if (isScanAtWork(home, runId)) return [atWork('review/waiting')]
        // One that somebody made in the dashboard is for them to go on with.
        return readScan(home, runId) === null && !seen.has(id) ? [] : [ends(`Run ${runId} has not begun.`)]
      case 'needs_user':
        return [ends(`Run ${runId} waits for the user.`)]
      case 'over':
        return [ends(`Run ${runId} is over.`)]
      default:
        return assertNever(turn, 'turn with a run')
    }
  }

  return {
    warnings: () => warnings,
    look: async (look, seen) => {
      if (look % every !== 0) return latest
      const conn = connect(ctx, flags)
      // Before Kovo has started once there is no session, and no scan either.
      if (conn.token === undefined) return []
      const mine = [...seen].filter(id => id.startsWith('scan:')).map(id => id.slice('scan:'.length))
      try {
        const cutOff = answered ? [] : cutOffScans(home, conn.url)
        const open = activeRuns(await listWorkspace(ctx, conn)).map(({ id }) => id)
        const all = [...new Set([...mine, ...open, ...cutOff])]
        latest = (await Promise.all(all.map(runId => lookAt(conn, runId, cutOff.includes(runId), seen)))).flat()
        answered = true
        warnings = []
      } catch (error) {
        if (!(error instanceof CliError)) throw error
        if (mine.length > 0 && !isServerGone(error)) throw error
        latest = mine.map(runId => over(idOf(runId), serverGoneText(runId, error), { failed: true }))
        // That Kovo is off, the answer says itself.
        const message = `Kovo could not see whether a scan runs: ${error.message}`
        warnings = isServerGone(error) ? [] : [{ code: 'scans_unknown', message }]
      }
      return latest
    },
  }
}

/** In the order in which an answer names them. @param {object} deps setup ports @returns {Source[]} */
export const waitSources = (ctx, flags, deps, home) => [
  keySource(ctx, home), userSource(ctx, deps, home), jobSource(ctx, home), scanSource(ctx, flags, home),
]
