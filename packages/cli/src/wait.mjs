// `kovo wait`: for a coding agent that has nothing to do until Kovo or the user is done. It ends as soon as it is the agent's turn again,
// with the answer of `kovo status`, or after a scan with that of `kovo scan`. It starts nothing and has no time limit of its own: it only
// looks. What it looks at is in `wait-sources.mjs`.
import { startWait, WAIT_COMMAND, WAIT_UNTIL_OVER } from './agent-wait.mjs'
import { MODEL_KEY } from './model-key-state.mjs'
import { keyTitleNow } from './model-providers.mjs'
import { signInNow } from './openrouter-signin.mjs'
import { resolveHome } from './rpc.mjs'
import { agentCommand, answerRun, connect, requireRunId, runUntilTurn } from './runs.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { personText } from './setup-person.mjs'
import { FINISH_MODEL_KEY, PASTE_CODE, remediation, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { shownSteps } from './setup-shown-steps.mjs'
import { isPassed, loadSetupState, SETUP_STEPS } from './setup-state.mjs'
import { answerStatus } from './setup-status.mjs'
import { runProgress, scanDisplay } from './scan-overview.mjs'
import { orTellCutOff, tellCutOff } from './run-stop.mjs'
import { setupDeps } from './setup-deps.mjs'
import { stepNumber } from './setup-windows.mjs'
import { goesOnText } from './terminal-jobs.mjs'
import { screenOf, stepLines } from './terminal-progress.mjs'
import { isTold, nameEnd } from './told.mjs'
import { kovoCommand } from './user-command.mjs'
import { isQuestion } from './util.mjs'
import { waitSources } from './wait-sources.mjs'

/** How often it looks. */
const LOOK_MS = 1_000

/**
 * @typedef {import('./wait-sources.mjs').Going} Going
 * @typedef {import('./wait-sources.mjs').Over} Over
 * @typedef {import('./wait-sources.mjs').Unknown} Unknown
 * @typedef {{ over: Over[], faults: Over[], going: Going[], unknown: Unknown[], waited: boolean }} WaitEnd `over`: the news that ended the
 *   wait, empty when there is nothing (any more) to wait for: then `faults` are those told before; `going`: what else goes on; `waited`:
 *   false when it ended at once
 */

/**
 * It ends with an end that no answer has told yet, or when nothing goes on.
 * @param {(going: Going[]) => void} show hears at every look what goes on @returns {Promise<WaitEnd>}
 */
async function waitForTurn(ctx, home, sources, show) {
  /** The marks for the processes that bring what the user has to do. @type {Map<string, ReturnType<typeof startWait>>} */
  const marks = new Map()
  /** What this wait has seen going on. @type {Set<string>} */
  const seen = new Set()
  try {
    for (let look = 0; ; look++) {
      const found = (await Promise.all(sources.map(source => source.look(look, seen)))).flat()
      const going = found.filter(one => one.kind === 'going')
      const over = found.filter(one => one.kind === 'over')
      const unknown = found.filter(one => one.kind === 'unknown')
      for (const { id, came } of over) {
        if (!came) continue
        marks.get(id)?.came()
        marks.delete(id)
      }
      const news = over.filter(one => !isTold(home, one.end))
      if (news.length > 0 || (going.length === 0 && !unknown.some(one => one.looksAgain))) {
        const faults = news.length > 0 ? [] : over.filter(one => one.isFault)
        return { over: news, faults, going, unknown, waited: look > 0 }
      }
      for (const id of seen) if (![...going, ...unknown].some(one => one.id === id)) seen.delete(id)
      for (const { id, mark } of going) {
        seen.add(id)
        if (mark !== null && !marks.has(id)) marks.set(id, startWait(home, mark))
      }
      show(going)
      await ctx.sleep(LOOK_MS)
    }
  } finally {
    for (const mark of marks.values()) mark.end()
  }
}

/** What goes on, in a person's terminal: the lines that setup and a scan have, and one line for each thing they have to do themselves. */
function progressLines(ctx, home, overrides) {
  const screen = overrides.screen ?? screenOf(process.stderr, ctx)
  const lines = stepLines({
    ...{ screen, print: ctx.err, margin: '', now: ctx.now, every: overrides.every },
    goesOn: goesOnText('kovo wait'),
  })
  const shown = shownSteps({
    lines,
    headOf: step => stepNumber(SETUP_STEPS, step),
    keyTitle: () => keyTitleNow(loadSetupState(home, ctx.now())),
    plainLine: (_head, title) => `[kovo] ${title}`,
    isOpen: step => !isPassed(loadSetupState(home, ctx.now()).steps[step]),
    now: ctx.now,
  })
  /** @type {Map<string, string>} */
  const told = new Map()
  /** @type {string | null} */
  let job = null
  /** The overview of the scans, while they are all that a console shows. @type {ReturnType<typeof scanDisplay> | null} */
  let scans = null
  const endScans = () => {
    scans?.end()
    scans = null
  }
  return {
    /** @param {Going[]} going */
    show(going) {
      const jobs = going.filter(one => one.job !== null)
      const runs = screen.kind === 'console' && jobs.length === 0 ? going.flatMap(one => (one.runData === null ? [] : [one.runData])) : []
      if (runs.length === 0) endScans()
      if (job !== null && !jobs.some(one => one.id === job)) {
        shown.end('left')
        job = null
      }
      for (const { id, line, runData } of going) {
        if (line === null || told.get(id) === line || (runData !== null && runs.length > 0)) continue
        endScans()
        lines.note(personText(line))
        told.set(id, line)
      }
      if (screen.kind === 'console' && runs.length > 0) {
        scans ??= scanDisplay(home, screen, ctx.err)
        scans.draw(runs)
      }
      if (jobs.length === 0) return
      job = jobs[0].id
      shown.show(jobs[0].job.step)
      shown.job(jobs[0].job.poll)
    },
    /** @param {Over[]} over */
    end(over) {
      const ended = over.flatMap(one => (one.runData === null ? [] : [one.runData]))
      if (ended.length > 0) scans?.draw(ended)
      endScans()
      if (job === null) return
      const own = over.find(one => one.id === job)
      shown.end(own === undefined ? 'running' : own.failed ? 'failed' : 'done')
    },
  }
}

/** @param {string[]} items */
const listed = items => (items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`)

/** @param {Going[]} going @param {string} [said] what the answer says before it: maybe how to wait */
const restText = (going, said = '') => {
  if (going.length === 0) return ''
  const isSaid = said.includes(WAIT_UNTIL_OVER) || going.some(one => one.inChat)
  return ` Not over yet: ${listed(going.map(one => one.what))}.${isSaid ? '' : ` ${WAIT_UNTIL_OVER}`}`
}

/** How an agent goes on with the rest. @param {Going[]} going */
const restFixes = going => (going.length === 0 ? [] : [going.some(one => one.inChat) ? PASTE_CODE : WAIT_ON])

/** What an answer says of the rest. @param {Going[]} going */
const goingData = going => going.map(({ id, onUser, job }) => {
  const [kind, runId] = id.split(':')
  return { kind, onUser, ...(kind === 'scan' ? { runId } : {}), ...(job === null ? {} : { step: job.step }) }
})

/** One scan. */
const waitForRun = (ctx, flags, raw, overrides) =>
  agentCommand(ctx, flags, 'wait', async emit => {
    const runId = requireRunId(raw)
    const [home, conn] = [resolveHome(ctx, flags.dir), connect(ctx, flags)]
    let waited = false
    const view = runProgress(ctx, flags, home, overrides.screen)
    const data = await orTellCutOff(
      () => tellCutOff(ctx, emit, [runId]),
      () => runUntilTurn(ctx, conn, home, runId, view, async () => void (waited = true)),
    )
    return answerRun(ctx, flags, emit, 'wait', conn, data, waited ? new Date(ctx.now()).toISOString() : null)
  })

/** @param {object} overrides setup port overrides for hermetic tests @param {string[]} positionals a run to wait for */
export function cmdWait(ctx, flags, overrides = {}, positionals = []) {
  if (positionals.length > 0) return waitForRun(ctx, flags, positionals[0], overrides)
  return onboardingCommand(ctx, flags, 'wait', async emit => {
    const home = resolveHome(ctx, flags.dir)
    const lines = flags.json ? { show: () => {}, end: () => {} } : progressLines(ctx, home, overrides)
    const sources = waitSources(ctx, flags, { ...setupDeps, ...overrides }, home)
    /** @type {string[]} */
    let scans = []
    const show = (/** @type {Going[]} */ going) => {
      scans = going.flatMap(one => (one.runData === null ? [] : [one.runData.run.id]))
      lines.show(going)
    }
    const end = await orTellCutOff(
      () => tellCutOff(ctx, flags.json ? emit : null, scans),
      () => waitForTurn(ctx, home, sources, show),
    )
    lines.end(end.over)
    return answer(ctx, flags, overrides, emit, home, end)
  })
}

/** @param {WaitEnd} end */
async function answer(ctx, flags, overrides, emit, home, { over, faults, going, unknown, waited }) {
  const rest = restText(going)
  /** What Kovo's server did not say: no scan of it is told by that. */
  const open = unknown.map(one => one.said)
  const nameAll = () => over.forEach(one => nameEnd(ctx, home, one.end))
  const [first, ...others] = over
  const scans = over.filter(one => one.runId !== null)
  const waitForScan = ({ runId }) => remediation('The answer about that scan', kovoCommand(['wait', runId, '--json']))
  if (first?.runData && scans.length === over.length) {
    const conn = connect(ctx, flags)
    const signInUrl = going.find(one => one.link !== null)?.link
    const linkData = signInUrl === undefined ? {} : { signInUrl }
    const said = `${[...others.map(one => one.said), ...open].map(text => ` ${text}`).join('')}${rest}`
    const say = (status, message, data, fixes = [], more = []) => {
      nameAll()
      return emit(status, message, { ...data, ...linkData, stillGoingOn: goingData(going) }, [
        ...fixes, ...others.map(waitForScan), ...restFixes(going),
      ], more)
    }
    const endedAt = waited ? new Date(ctx.now()).toISOString() : null
    const code = await answerRun(ctx, flags, flags.json ? say : null, 'wait', conn, first.runData, endedAt, said)
    if (flags.json) return code
    if (said !== '') ctx.out(personText(said.trim()))
    nameAll()
    return code
  }
  const ended = [...over, ...faults]
  const nothing = waited ? 'What Kovo waited for is over.' : 'There is nothing to wait for now.'
  /** @param {string} message what else the answer says, maybe the same */
  const leadTo = message => [
    ...(over.length > 0 || unknown.length > 0 ? [] : [nothing]),
    ...ended.filter(one => !message.includes(one.core ?? one.said)).map(one => one.said),
    ...open,
  ].join(' ')
  // A sign-in after the key step has passed (an account without credit, a skipped key): a plain setup would not look for its key. Before
  // that step a plain one asks for the key again, also while Kovo is at work.
  const key = ended.find(one => one.id === MODEL_KEY)
  const passed = isPassed(loadSetupState(home, ctx.now()).steps.model_key)
  const saved = key !== undefined && !key.failed && signInNow(home, ctx.now())?.kind === 'saved'
  const redo = { step: 'model_key', text: 'Finish the key step', command: FINISH_MODEL_KEY }
  const askAgain = { step: 'model_key', text: 'Go on with the model key', command: STEP_COMMAND_RESUME }
  const isAtWork = going.some(one => one.id === 'setup')
  const own = passed && (saved || key?.failed) ? redo : key?.failed && isAtWork ? askAgain : labToGoOn(ended)
  if (!flags.json) {
    const next = ended.length === 0 ? '' : ` Next: ${own?.command ?? STEP_COMMAND_RESUME}`
    nameAll()
    return emit('ok', personText(`${leadTo('')}${rest}${next}`))
  }
  try {
    return await answerStatus(ctx, flags, overrides, (status, message, data = {}, fixes = [], more = []) => {
      // The answer itself is about the job that goes on, and about the sign-in whose link it has.
      const hasWork = data.next?.kind === 'running' || data.job?.kind === 'running' || data.setupRun !== undefined
      const hasLink = Boolean(data.signInUrl) && message.includes(data.signInUrl)
      const apart = going.filter(one => !(one.id === 'setup' && hasWork) && !(one.inChat && hasLink))
      // That wait comes after the command that is next.
      const shown = own === askAgain ? message.replace(` ${WAIT_UNTIL_OVER}`, '') : message
      const text = `${`${leadTo(shown)} ${shown}`.trimStart()}${restText(apart, message)}`
      const all = { ...data, stillGoingOn: goingData(going) }
      const rest = restFixes(apart).filter(({ command }) => !fixes.some(fix => fix.command === command))
      const steps = [...fixes, ...scans.map(waitForScan), ...rest]
      nameAll()
      if (own === null) return emit(status, text, all, steps, more)
      const next = { kind: 'run', step: own.step, command: own.command }
      const others = steps.filter(fix => fix.command !== own.command)
      // A call for the key brings nothing that the code would not.
      const first = own.step === 'model_key' ? others.filter(fix => fix === PASTE_CODE) : []
      return emit(status, text, { ...all, complete: false, next }, [
        ...first, remediation(own.text, own.command), ...others.filter(fix => !first.includes(fix)),
      ], more)
    })
  } catch (error) {
    // `kovo status` asks what a job has left to ask.
    if (isQuestion(error)) error.message = `${error.message}${rest}`
    throw error
  }
}

const WAIT_ON = remediation('Wait for the rest', WAIT_COMMAND)

/** The command that goes on with a lab, where `kovo status` does not name it. @param {Over[]} over */
function labToGoOn(over) {
  const [lab] = over.flatMap(one => (one.lab === null ? [] : [one.lab]))
  if (lab === undefined) return null
  return { step: 'lab_boot', text: 'Go on with that lab', command: kovoCommand(['lab', 'boot', '--repo', lab, '--json']) }
}
