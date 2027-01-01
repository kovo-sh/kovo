// What `kovo wait` looks at, one source for each kind of work: the model key, what the user does outside the chat, the background
// jobs, and the scans of Kovo's server. Whose turn it is comes from the function that `kovo setup`, `kovo status` and `kovo scan` ask too.
// A source says only what is. Whether an end is news, the wait knows from `told.mjs`.
import { endedJobs, peekJob, readJob, runningJobs } from './background-job.mjs'
import { activeRuns } from './active-scans.mjs'
import { keyPlace, keyReceivedText, keyTurn, MODEL_KEY, toldReceived } from './model-key-state.mjs'
import { olderFiles } from './lab-standing.mjs'
import { isOpenRouter, keyName } from './model-providers.mjs'
import { signInNow } from './openrouter-signin.mjs'
import { listWorkspace, RpcError } from './rpc.mjs'
import { runTurn } from './run-hold.mjs'
import { connect, isServerGone, lookAtRun, RUN_LOOK_MS, serverGoneText } from './runs.mjs'
import { runLine } from './scan-overview.mjs'
import { forgetScanEnd, goneScan, isOldEnd, isScanAtWork, lostScan, readScan, scanEnd, untoldScans } from './scan-record.mjs'
import { waitingLabs, waitsText } from './labs-after-restart.mjs'
import { bootOnce, isPast } from './reports.mjs'
import { appRepo, labJobName, RUNTIME_JOB, START_JOB } from './setup-job-poll.mjs'
import { jobAim, jobTurn } from './setup-job-report.mjs'
import { activeSetupRun } from './setup-lock.mjs'
import { isPassed, loadSetupState } from './setup-state.mjs'
import { signInFailureMessage } from './signin-failure.mjs'
import { isTold, toldMark } from './told.mjs'
import { adminTurn, bootIdNow, restartTurn, vendorKeyThing, vendorKeyTurns } from './user-steps.mjs'
import { assertNever, CliError } from './util.mjs'

/**
 * @typedef {import('./told.mjs').End} End
 * @typedef {{ step: import('./setup-job-report.mjs').JobStep, poll: { progress: any, startedAt: number } }} ShownJob
 * @typedef {{ kind: 'going', id: string, what: string, onUser: boolean, inChat: boolean, mark: import('./agent-wait.mjs').WaitedFor | null,
 *   link: string | null, line: string | null, job: ShownJob | null, runData: any }} Going `what`: a noun for the agent;
 *   `onUser`: only the user can go on; `inChat`: and they do it in the chat, where an agent that waits does not hear them; `mark`: tell the
 *   process that brings it that an agent waits; `link`: of the sign-in whose code is awaited; `line`, `job`, `runData` (a scan): what a
 *   person's terminal shows of it
 * @typedef {{ kind: 'over', id: string, end: End, said: string, core: string | null, failed: boolean, isFault: boolean, came: boolean,
 *   runId: string | null, runData: any, lab: string | null }} Over `core`: what of `said` the answer of `kovo status` may say already;
 *   `isFault`: worth saying, also once it is told, when there is nothing else to say; `came`: the user has brought it; `runId`, `runData`:
 *   a scan; `lab`: the folder of the app whose lab goes on with `kovo lab boot`, where `kovo status` may not say so
 * @typedef {{ kind: 'unknown', id: string, said: string, looksAgain: boolean }} Unknown Kovo's server did not say how it is.
 *   `looksAgain`: the next look may find out, so the wait does not end before that
 * @typedef {{ look: (look: number, seen: Set<string>) => Promise<(Going | Over | Unknown)[]> }} Source `seen`: the ids this wait has seen
 *   going on. One that is no longer named has ended without a word: another command has dealt with it, say
 */

/** @param {string} id @param {string} what @param {Partial<Going>} more @returns {Going} */
const going = (id, what, more) => ({
  ...{ kind: 'going', id, what, onUser: false, inChat: false, mark: null, link: null, line: null, job: null, runData: null },
  ...more,
})

/** @param {string} id @param {End} end @param {string} said @param {Partial<Over>} more @returns {Over} */
const over = (id, end, said, more) => ({
  ...{ kind: 'over', id, end, said, core: null, failed: false, isFault: false, came: false, runId: null, runData: null, lab: null },
  ...more,
})

/** With the link: the rest of the answer can be about something else. @param {string} url */
const codeInChat = url =>
  `the code of the OpenRouter sign-in, which the user pastes into the chat: the page at ${url} shows it once they have approved Kovo there`

/** @param {string} what */
const waitsLine = what => `Kovo waits for ${what}. Ctrl+C ends only this wait.`

/** @returns {Source} */
const keySource = (ctx, home) => ({
  look: async (_look, seen) => {
    const turn = keyTurn(ctx, home, seen.has(MODEL_KEY))
    const place = keyPlace(home, loadSetupState(home, ctx.now()))
    switch (turn.kind) {
      case 'waiting': {
        const signIn = signInNow(home, ctx.now())
        if (signIn?.kind === 'waiting' && signIn.way === 'code') {
          const { url } = signIn
          const line = waitsLine(`the code of your OpenRouter sign-in. Open ${url} and approve Kovo. The page then shows a code: paste ` +
            'it into the chat with your agent, or run `kovo setup --signin-code <code>`')
          return [going(MODEL_KEY, codeInChat(url), { onUser: true, inChat: true, mark: 'model_key', link: url, line })]
        }
        const [theirs, yours] = isOpenRouter(place)
          ? ["the user's OpenRouter key", 'your OpenRouter key']
          : ["the user's key for the AI model", 'your key for the AI model']
        return [going(MODEL_KEY, theirs, { onUser: true, mark: 'model_key', line: waitsLine(yours) })]
      }
      case 'received':
        return [over(MODEL_KEY, turn.end, keyReceivedText(home), { came: true })]
      case 'saved': {
        // Every finished setup has a saved key: that is the end of something only for who has heard that it was open, and not yet that
        // the key came.
        const isHeardOf = seen.has(MODEL_KEY) || (toldMark(home, MODEL_KEY) !== null && !toldReceived(home))
        return isHeardOf ? [over(MODEL_KEY, turn.end, `Your ${keyName(place)} is saved.`, { came: true })] : []
      }
      case 'failed': {
        const said = signInFailureMessage(turn.failure)
        return [over(MODEL_KEY, turn.end, said, { core: turn.failure.reason, failed: true, isFault: true })]
      }
      case 'nothing':
        return []
      default:
        return assertNever(turn, 'turn with the model key')
    }
  },
})

/** @returns {Source} */
function userSource(ctx, deps, home) {
  /** Windows cannot restart under this process: one look at the boot id is enough. @type {Promise<string | null> | null} */
  let boot = null
  return {
    look: async () => {
      const state = loadSetupState(home, ctx.now())
      if (state.restartPending) boot ??= bootIdNow(ctx, deps, state)
      const turns = [
        { id: 'restart', turn: restartTurn(state, await boot), mark: null, lab: null },
        { id: 'admin_script', turn: adminTurn(ctx, state), mark: null, lab: null },
        ...vendorKeyTurns(home).map(({ repo, vendor, turn }) =>
          ({ id: vendorKeyThing(repo, vendor), turn, mark: /** @type {const} */ ('vendor_key'), lab: repo })),
      ]
      return turns.flatMap(({ id, turn, mark, lab }) => {
        if (turn === null) return []
        if (turn.kind === 'waiting') return [going(id, turn.what, { onUser: true, mark, line: waitsLine(turn.what) })]
        return [over(id, turn.end, turn.said, { came: true, lab })]
      })
    },
  }
}

/** A `kovo setup` at work and the jobs of its steps are one thing; the lab of another app is one of its own. @returns {Source} */
const jobSource = (ctx, deps, home, boot = bootOnce(ctx, deps)) => ({
  look: async (_look, seen) => {
    const now = ctx.now()
    const state = loadSetupState(home, now)
    const repo = appRepo(state)
    const own = [RUNTIME_JOB, START_JOB, ...(repo === null ? [] : [labJobName(repo)])]
    const idOf = name => (own.includes(name) ? 'setup' : `job:${name}`)
    const run = activeSetupRun(home)
    /** @type {Map<string, Going>} */
    const atWork = new Map()
    for (const name of runningJobs(home, now)) {
      const [task, poll] = [readJob(home, name)?.task, peekJob(home, name, now)]
      // It ended between the two looks: the next one says how.
      if (task === undefined || poll?.kind !== 'running' || task.kind === 'labs') continue
      const aim = jobAim(task)
      const turn = jobTurn(aim.step, poll)
      if (turn.kind !== 'working') continue
      const id = idOf(name)
      const what = id === 'setup' || aim.repo === null ? turn.what : `the lab of ${aim.repo}`
      atWork.set(id, going(id, what, { onUser: turn.onUser, job: { step: aim.step, poll } }))
    }
    for (const lab of waitingLabs(ctx, home)) {
      const id = idOf(labJobName(lab.repo))
      if (lab.kind === 'waits' && !atWork.has(id)) atWork.set(id, going(id, `the lab of ${lab.repo} (${waitsText(lab)})`, {}))
    }
    if (run !== null && !atWork.has('setup'))
      atWork.set('setup', going('setup', `the setup that is running (step: ${run.step ?? 'starting'})`, {}))
    const here = { setup: state, boot }
    const left = await Promise.all(endedJobs(home).map(async job => ({ ...job, isOld: !job.isStopped && (await isPast(job.record, here)) })))
    const ended = left.flatMap(({ name, record, end, poll, isStopped, isOld }) => {
      // The old one says nothing of how things are now, and the one that started labs in turn nothing at all: those it left, `kovo status`
      // names.
      if (isOld || record.task.kind === 'labs') return []
      const [id, aim] = [idOf(name), jobAim(record.task)]
      // The setup at work reads the ends of its own jobs.
      if (atWork.has(id) || (isStopped && !seen.has(id))) return []
      const turn = jobTurn(aim.step, poll)
      if (turn.kind === 'working') return []
      const isOwn = id === 'setup'
      const failed = turn.kind === 'failed'
      // Only for news: it looks at every file of the app.
      const isNewBoot = aim.isBoot && aim.repo !== null && turn.kind === 'done' && !isTold(home, end)
      const older = isNewBoot ? olderFiles(ctx, home, aim.repo) : null
      const said = older === null ? turn.said : `${turn.said} ${older}`
      return [over(id, end, isOwn ? said : `${said} That is the lab of ${aim.repo}.`, {
        core: poll.kind === 'crashed' ? poll.reason : null,
        ...{ failed, isFault: failed && record.read !== true },
        // Setup reads the end of its own step.
        lab: aim.isBoot && (!isOwn || isPassed(state.steps.lab_boot)) ? aim.repo : null,
      })]
    })
    // One with a fault leads.
    return [...atWork.values(), ...ended.filter(one => one.failed), ...ended.filter(one => !one.failed)]
  },
})

/** The scans that Kovo's server has not finished, and those of `kovo scan` whose end nobody has told. @returns {Source} */
function scanSource(ctx, flags, home) {
  const every = Math.max(1, Math.round((ctx.pollMs ?? RUN_LOOK_MS) / 1_000))
  const idOf = runId => `scan:${runId}`
  /** @type {(Going | Over | Unknown)[]} */
  let latest = []
  /** Runs whose end is no news: one look at each is enough. @type {Set<string>} */
  const old = new Set()

  /** An error for an answer: once is no reason to give up. @param {string} id @param {string} said @returns {Unknown} */
  const unknown = (id, said) => ({
    ...{ kind: 'unknown', id, said },
    looksAgain: !latest.some(one => one.kind === 'unknown' && one.id === id),
  })

  /** @param {string} runId @param {Set<string>} seen @returns {Promise<(Going | Over | Unknown)[]>} */
  const lookAt = async (conn, runId, seen) => {
    const id = idOf(runId)
    const look = await lookAtRun(ctx, conn, runId)
    if (look.kind === 'gone') {
      const said = `Kovo has nothing more on run ${runId}: ${look.error.message}`
      return [over(id, goneScan(runId), said, { failed: true })]
    }
    if (look.kind === 'unknown') return [unknown(id, `Kovo's server does not say how run ${runId} is: ${look.error.message}`)]
    const runData = look.data
    const turn = runTurn(runData)
    const atWork = at => {
      // Its next end is another one, which a second pause would not show.
      if (!seen.has(id)) forgetScanEnd(home, runId)
      return going(id, `the scan ${runId}`, { line: runLine(runId, at), runData })
    }
    const ends = said => over(id, scanEnd(runId, runData), said, { runId, runData })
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
        if (!seen.has(id) && isOldEnd(home, runId, runData)) {
          old.add(runId)
          return []
        }
        return [ends(`Run ${runId} is over.`)]
      default:
        return assertNever(turn, 'turn with a run')
    }
  }

  /** @param {string[]} mine the runs this wait has seen @param {Set<string>} seen @returns {Promise<(Going | Over | Unknown)[]>} */
  const lookAtAll = async (conn, mine, seen) => {
    /** @type {Unknown[]} */
    const unlisted = []
    /** @type {string[]} */
    let open = []
    try {
      open = activeRuns(await listWorkspace(ctx, conn)).map(({ id }) => id)
    } catch (error) {
      if (!(error instanceof CliError) || error instanceof RpcError) throw error
      unlisted.push(unknown('scans', `Kovo could not see whether a scan runs: ${error.message}`))
    }
    const all = [...new Set([...mine, ...open, ...untoldScans(home, conn.url).filter(runId => !old.has(runId))])]
    return [...unlisted, ...(await Promise.all(all.map(runId => lookAt(conn, runId, seen)))).flat()]
  }

  return {
    look: async (look, seen) => {
      if (look % every !== 0) return latest
      const conn = connect(ctx, flags)
      // Before Kovo has started once there is no session, and no scan either.
      if (conn.token === undefined) return []
      const mine = [...seen].filter(id => id.startsWith('scan:')).map(id => id.slice('scan:'.length))
      try {
        latest = await lookAtAll(conn, mine, seen)
      } catch (error) {
        if (!(error instanceof RpcError)) throw error
        if (isServerGone(error)) {
          // Nobody brings news of these any more. That Kovo is off, the answer says itself.
          latest = mine.map(runId => over(idOf(runId), lostScan(runId), serverGoneText(runId, error), { failed: true, isFault: true }))
          return latest
        }
        if (mine.length > 0) throw error
        const said = `Kovo could not see whether a scan runs: ${error.message}`
        latest = [{ kind: 'unknown', id: 'scans', said, looksAgain: false }]
      }
      return latest
    },
  }
}

/** In the order in which an answer names them. @param {object} deps setup ports @returns {Source[]} */
export const waitSources = (ctx, flags, deps, home) => [
  keySource(ctx, home), userSource(ctx, deps, home), jobSource(ctx, deps, home), scanSource(ctx, flags, home),
]
