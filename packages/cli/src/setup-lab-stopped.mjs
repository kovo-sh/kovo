// A lab that Kovo does not start by itself, as setup and status speak of it. The user stopped it with `kovo lab stop`: that is no fault,
// and it starts only when somebody asks for it. Or its path leads to another folder than at its last start: then no command starts it.
// Or Kovo cannot tell whether its folder is still the one of its last start: then it starts only when somebody asks for it, too.
import { existsSync } from 'node:fs'
import { markRead } from './background-job.mjs'
import { labProjectName } from './lab-engine.mjs'
import { clearStoppedByUser, ledElsewhere } from './lab-folders.mjs'
import { elsewhereText, refusedByItself } from './nested-labs.mjs'
import { labJobName } from './setup-job-poll.mjs'
import { LAB_BOOT } from './setup-job-report.mjs'
import { needsHuman, remediation, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { kovoCommand } from './user-command.mjs'

/** @typedef {{ platform: NodeJS.Platform, now: () => number }} Ctx */
/** @typedef {import('./setup-revival.mjs').StoppedLab} StoppedLab */

/** @param {string} repo its app folder */
const stoppedByUser = repo => ({
  ...needsHuman(
    `The lab of ${repo} is stopped on purpose, with \`kovo lab stop\`. That is no fault: its data was kept, and Kovo does not start it ` +
      `by itself. If the user wants it back, start it with \`${LAB_BOOT}\`.`,
    'Ask the user whether to start the lab.',
  ),
  fixes: [remediation('Start the lab, if the user wants that', LAB_BOOT)],
})

/** The outcome of setup's lab step. @param {Ctx} ctx @param {string} home @param {StoppedLab} lab */
export function labStopped(ctx, home, lab) {
  const { live, next, message, fixes } = labStoppedAnswer(ctx, home, lab)
  if (live.kind === 'lab_stopped') return stoppedByUser(lab.repo)
  // Not kept as the state of the step: once the folder is back, setup goes on.
  return { kind: 'pending', status: 'needs_human', reason: message, fixes, data: { next, live } }
}

/** The answer of a command that finds setup's lab stopped. @param {Ctx} ctx @param {string} home @param {StoppedLab} lab */
export function labStoppedAnswer(ctx, home, { repo, off }) {
  const led = ledElsewhere(home, labProjectName(repo), repo)
  const step = /** @type {const} */ ('lab_boot')
  const waits = refusedByItself(ctx, home, repo, off)
  if (led === null && waits !== null) {
    // This answer is about the lab as its last job left it: the boot that the user agrees to starts, and does not report that end first.
    markRead(home, labJobName(repo), ctx.now(), () => true)
    const { kind, reason, action } = needsHuman(waits.reason, 'Ask the user whether the app in that folder is theirs.')
    const fixes = waits.fixes.map(({ text, command }) => remediation(text, command))
    // No command: the user answers first.
    const next = { kind, step, reason, action }
    return { message: reason, next, live: { kind: /** @type {const} */ ('lab_stays_off') }, fixes }
  }
  if (led === null) {
    const { kind, reason, action, fixes } = stoppedByUser(repo)
    const next = { kind, step, reason, action, command: LAB_BOOT }
    return { message: reason, next, live: { kind: /** @type {const} */ ('lab_stopped') }, fixes }
  }
  const { kind, reason, action } = needsHuman(elsewhereText(repo, led), 'Ask the user which folder Kovo should test.')
  const fixes = [
    remediation('Continue setup once the folder is back', STEP_COMMAND_RESUME),
    ...(existsSync(led.now)
      ? [remediation('Or test the other folder', kovoCommand(['setup', '--json', '--app-folder', led.now], ctx))]
      : []),
  ]
  const next = { kind, step, reason, action, command: STEP_COMMAND_RESUME }
  return { message: reason, next, live: { kind: /** @type {const} */ ('lab_led_elsewhere') }, fixes }
}

/**
 * The answer of `kovo status` when Docker did not say whether Kovo may start the lab.
 * @param {string} reason
 */
export const labUnknownAnswer = reason => ({
  message: reason,
  next: { kind: /** @type {const} */ ('run'), step: /** @type {const} */ ('lab_boot'), command: STEP_COMMAND_RESUME },
  live: { kind: /** @type {const} */ ('lab_down') },
  fixes: [remediation('Try again once Docker answers', STEP_COMMAND_RESUME)],
})

/**
 * Ask the person at the terminal whether to start the lab. With their yes it is a lab like any other again.
 * @param {{ ask: (question: string) => Promise<string> }} deps @param {string} home @param {StoppedLab} lab @returns {Promise<boolean>}
 */
export async function askToStartLab(deps, home, { repo, off }) {
  if (off !== null) return false
  const answer = await deps.ask(`You stopped the lab of ${repo} with \`kovo lab stop\`. Start it again? [y/N]\n> `)
  if (!/^y(es)?$/i.test(String(answer).trim())) return false
  clearStoppedByUser(home, labProjectName(repo))
  return true
}
