// A lab that Kovo does not start by itself, as setup and status speak of it:
//
//   lab_stopped         the user stopped it with `kovo lab stop`: that is no fault, and it starts only when somebody asks for it
//   lab_led_elsewhere   its path leads to another folder than at its last start: no command starts it
//   lab_folder_unclear  an older Kovo started it and did not write down where its path led, or its first start did not end, or its last
//                       start used another folder than the one that is at its path now: the user says whether it is the lab of this app
//   lab_unreadable      this user may not read a file that Kovo wrote about it, as after `sudo kovo`
import { existsSync } from 'node:fs'
import { labProjectName } from './lab-engine.mjs'
import { clearStoppedByUser, leadsNow } from './lab-folders.mjs'
import { linksText } from './nested-labs.mjs'
import { confirm } from './setup-host.mjs'
import { LAB_BOOT } from './setup-job-report.mjs'
import { needsHuman, remediation, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { kovoCommand } from './user-command.mjs'

/** @typedef {{ platform: NodeJS.Platform }} Ctx */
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

/** The outcome of setup's lab step. @param {Ctx} ctx @param {StoppedLab} lab */
export function labStopped(ctx, lab) {
  const { live, next, message, fixes } = labStoppedAnswer(ctx, lab)
  if (live.kind === 'lab_stopped') return stoppedByUser(lab.repo)
  // Not kept as the state of the step: once the folder is back, setup goes on.
  return { kind: 'pending', status: 'needs_human', reason: message, fixes, data: { next, live } }
}

/** The answer of a command that finds setup's lab stopped. @param {Ctx} ctx @param {StoppedLab} lab */
export function labStoppedAnswer(ctx, { repo, off: place }) {
  const step = /** @type {const} */ ('lab_boot')
  if (place === null) {
    const { kind, reason, action, fixes } = stoppedByUser(repo)
    const next = { kind, step, reason, action, command: LAB_BOOT }
    return { message: reason, next, live: { kind: /** @type {const} */ ('lab_stopped') }, fixes }
  }
  if (place.kind === 'unreadable') {
    const question = 'to let this user read that file'
    const { kind, reason, action } = needsHuman(place.reason, `Ask the user ${question}.`)
    const next = { kind, step, reason, action, command: STEP_COMMAND_RESUME }
    const fixes = [remediation('Continue setup once this user may read the file', STEP_COMMAND_RESUME)]
    return { message: reason, next, live: { kind: /** @type {const} */ ('lab_unreadable') }, fixes }
  }
  const isBackFirst = place.kind === 'elsewhere' || !existsSync(repo)
  const again = remediation(`Continue setup once ${isBackFirst ? 'the folder is back' : 'the folder is confirmed'}`, STEP_COMMAND_RESUME)
  if (place.kind !== 'elsewhere') {
    const which = place.kind === 'back' ? 'belongs to' : 'was started with'
    const question = existsSync(repo) ? `whether this is the app the lab ${which}` : 'where the folder of the app is'
    const { kind, reason, action } = needsHuman(place.reason, `Ask the user ${question}.`)
    const next = { kind, step, reason, action, command: STEP_COMMAND_RESUME }
    const fixes = [...place.fixes.map(({ text, command }) => remediation(text, command)), again]
    return { message: reason, next, live: { kind: /** @type {const} */ ('lab_folder_unclear') }, fixes }
  }
  const { kind, reason, action } = needsHuman(place.reason, 'Ask the user which folder Kovo should test.')
  const other = remediation('Or test the other folder', kovoCommand(['setup', '--json', '--app-folder', place.now], ctx))
  const next = { kind, step, reason, action, command: STEP_COMMAND_RESUME }
  const fixes = existsSync(place.now) ? [again, other] : [again]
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
 * Ask the person at the terminal whether to start the lab. `sameApp`: what they said yes to, for the job that starts it; null when it was
 * only stopped. Until that start the lab stays as it is.
 * @param {{ ask: (question: string, onLeft: () => void) => Promise<string> }} deps @param {string} home @param {StoppedLab} lab
 * @returns {Promise<{ kind: 'no' } | { kind: 'yes', sameApp: import('./lab-folders.mjs').SameApp | null }>}
 */
export async function askToStartLab(deps, home, { repo, off }) {
  const project = labProjectName(repo)
  // Of a folder that is another one, or none, there is nothing to ask here: only a boot may start the lab. The answer names the command.
  if (off !== null && off.kind !== 'unclear' && (off.kind !== 'unfinished' || !existsSync(repo))) return { kind: 'no' }
  const led = leadsNow(repo)
  const onTheWay = led.kind === 'read' && led.links.length > 0 ? `. On that path, ${linksText(led.links)}` : ''
  const began = off?.kind === 'unclear' ? `An older Kovo started the lab of ${repo}` : `The first start of the lab of ${repo} did not end`
  const question = off !== null
    ? `${began}${onTheWay}, and that path leads to ${off.now} now. Is that the same app, and may Kovo start its lab?`
    : `You stopped the lab of ${repo} with \`kovo lab stop\`. Start it again?`
  if ((await confirm(deps.ask, question, 'no')) !== 'yes') return { kind: 'no' }
  clearStoppedByUser(home, project)
  return { kind: 'yes', sameApp: off === null ? null : { repo, real: off.now } }
}
