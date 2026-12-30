// A lab that Kovo does not start by itself, as setup and status speak of it:
//
//   lab_stopped         the user stopped it with `kovo lab stop`: that is no fault, and it starts only when somebody asks for it
//   lab_led_elsewhere   its path leads to another folder than at its last start: no command starts it
//   lab_folder_unclear  an older Kovo started it and did not write down where its path led, or its last start used another folder than
//                       the one that is back at its path: the user says whether it is the lab of this app
import { existsSync } from 'node:fs'
import { labProjectName } from './lab-engine.mjs'
import { acceptFolder, clearStoppedByUser, folderNow } from './lab-folders.mjs'
import { linksText, otherPlace } from './nested-labs.mjs'
import { LAB_BOOT } from './setup-job-report.mjs'
import { needsHuman, remediation, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { kovoCommand } from './user-command.mjs'

/** @typedef {{ platform: NodeJS.Platform }} Ctx */

/** @param {string} repo its app folder */
const stoppedByUser = repo => ({
  ...needsHuman(
    `The lab of ${repo} is stopped on purpose, with \`kovo lab stop\`. That is no fault: its data was kept, and Kovo does not start it ` +
      `by itself. If the user wants it back, start it with \`${LAB_BOOT}\`.`,
    'Ask the user whether to start the lab.',
  ),
  fixes: [remediation('Start the lab, if the user wants that', LAB_BOOT)],
})

/** The outcome of setup's lab step. @param {Ctx} ctx @param {string} home @param {string} repo its app folder */
export function labStopped(ctx, home, repo) {
  const { live, next, message, fixes } = labStoppedAnswer(ctx, home, repo)
  if (live.kind === 'lab_stopped') return stoppedByUser(repo)
  // Not kept as the state of the step: once the folder is back, setup goes on.
  return { kind: 'pending', status: 'needs_human', reason: message, fixes, data: { next, live } }
}

/** The answer of a command that finds setup's lab stopped. @param {Ctx} ctx @param {string} home @param {string} repo */
export function labStoppedAnswer(ctx, home, repo) {
  const place = otherPlace(ctx, home, repo)
  const step = /** @type {const} */ ('lab_boot')
  if (place === null) {
    const { kind, reason, action, fixes } = stoppedByUser(repo)
    const next = { kind, step, reason, action, command: LAB_BOOT }
    return { message: reason, next, live: { kind: /** @type {const} */ ('lab_stopped') }, fixes }
  }
  const again = remediation(`Continue setup once the ${place.kind === 'elsewhere' ? 'folder is back' : 'lab runs'}`, STEP_COMMAND_RESUME)
  if (place.kind === 'unclear' || place.kind === 'back') {
    const which = place.kind === 'back' ? 'belongs to' : 'was started with'
    const { kind, reason, action } = needsHuman(place.reason, `Ask the user whether this is the app the lab ${which}.`)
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
 * Ask the person at the terminal whether to start the lab. With their yes it is a lab like any other again.
 * @param {{ ask: (question: string) => Promise<string> }} deps @param {string} home @param {string} repo @returns {Promise<boolean>}
 */
export async function askToStartLab(deps, home, repo) {
  const project = labProjectName(repo)
  const place = folderNow(home, project, repo)
  // `back`: setup would restore the lab, and only a boot may start it (`acceptFolder`). The answer names the command.
  if (place.kind === 'elsewhere' || place.kind === 'back') return false
  const onTheWay = place.kind === 'unclear' && place.links.length > 0 ? `. On that path, ${linksText(place.links)}` : ''
  const question = place.kind === 'unclear'
    ? `An older Kovo started the lab of ${repo}${onTheWay}, and that path leads to ${place.now} now. Is that the same app, and may Kovo start its lab?`
    : `You stopped the lab of ${repo} with \`kovo lab stop\`. Start it again?`
  const answer = await deps.ask(`${question} [y/N]\n> `)
  if (!/^y(es)?$/i.test(String(answer).trim())) return false
  if (place.kind === 'unclear') acceptFolder(home, project, repo)
  clearStoppedByUser(home, project)
  return true
}
