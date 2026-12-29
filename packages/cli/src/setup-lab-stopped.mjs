// A lab that the user stopped with `kovo lab stop`, as setup and status speak of it: it is no fault, and it starts only when somebody
// asks for it.
import { labProjectName } from './lab-engine.mjs'
import { clearStoppedByUser } from './lab-folders.mjs'
import { LAB_BOOT } from './setup-job-report.mjs'
import { needsHuman, remediation } from './setup-recovery.mjs'

/** The outcome of setup's lab step. @param {string} repo its app folder */
export const labStopped = repo => ({
  ...needsHuman(
    `The lab of ${repo} is stopped on purpose, with \`kovo lab stop\`. That is no fault: its data was kept, and Kovo does not start it ` +
      `by itself. If the user wants it back, start it with \`${LAB_BOOT}\`.`,
    'Ask the user whether to start the lab.',
  ),
  fixes: [remediation('Start the lab, if the user wants that', LAB_BOOT)],
})

/** The answer of a command that finds setup's lab stopped on purpose. @param {string} repo */
export function labStoppedAnswer(repo) {
  const { kind, reason, action, fixes } = labStopped(repo)
  const next = { kind, step: /** @type {const} */ ('lab_boot'), reason, action, command: LAB_BOOT }
  return { message: reason, next, live: { kind: /** @type {const} */ ('lab_stopped') }, fixes }
}

/**
 * Ask the person at the terminal whether to start the lab. With their yes it is a lab like any other again.
 * @param {{ ask: (question: string) => Promise<string> }} deps @param {string} home @param {string} repo @returns {Promise<boolean>}
 */
export async function askToStartLab(deps, home, repo) {
  const answer = await deps.ask(`You stopped the lab of ${repo} with \`kovo lab stop\`. Start it again? [y/N]\n> `)
  if (!/^y(es)?$/i.test(String(answer).trim())) return false
  clearStoppedByUser(home, labProjectName(repo))
  return true
}
