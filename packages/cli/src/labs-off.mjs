// @ts-check
// Labs that a start of Kovo does not bring back, and why, for the answer of the command that reads it. The reason is said in full there: no
// sentence leaves it to the command that it names.
import { markRead } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { labProjectName } from './lab-engine.mjs'
import { hasNoStartRecord } from './lab-folders.mjs'
import { labFileOf, namedLabBoot } from './lab-state.mjs'
import { isAsking, labJobName } from './setup-job-poll.mjs'
import { labData, labJobResult, labOutcome } from './setup-job-report.mjs'

/**
 * @typedef {{ repo: string, reason: string, isBoot: boolean }} OffLab `isBoot`: the reason is how its last boot ended
 * @typedef {import('./setup-jobs.mjs').JobCtx} JobCtx
 * @typedef {import('./background-job.mjs').JobPoll<import('./setup-jobs.mjs').LabJobResult>} LabPoll
 */

/**
 * The last boot of this lab did not end ready. @param {JobCtx} ctx @param {string} home @param {string} repo
 * @param {Exclude<LabPoll, { kind: 'running' }>} end @returns {OffLab}
 */
export function offSinceBoot(ctx, home, repo, end) {
  const result = labJobResult(end)
  const outcome = labOutcome(result, labData(result), ctx)
  const why = redactText('reason' in outcome ? outcome.reason : '', { max: Number.POSITIVE_INFINITY })
  const off = (/** @type {string} */ how, /** @type {string} */ next) =>
    ({ repo, reason: `Kovo did not start the lab of ${repo} again: its last boot ${how}. ${why}${next}`, isBoot: true })
  if (isAsking(result))
    return off('asked the user something first', result.fixes.map(({ text, command }) => ` ${text}: \`${command}\`.`).join(''))
  const boots = ` \`${namedLabBoot(ctx, repo, labFileOf(home, repo))}\` boots it.`
  return off(outcome.kind === 'failed' ? 'failed' : 'did not get to its end', boots)
}

/**
 * The reasons, for the answer of this command. How a boot ended counts as read then: the next `kovo lab boot` starts the lab, and does not
 * only say the same again. @param {JobCtx} ctx @param {string} home @param {OffLab[]} off @returns {string[]}
 */
export const tellOff = (ctx, home, off) => off.map(({ repo, reason, isBoot }) => {
  if (isBoot) markRead(ctx, home, labJobName(repo), () => true)
  return reason
})

/**
 * The labs with a start record that stay off. Of its own app's lab setup speaks itself, and of those without a start record, too
 * (`labsOffWarnings`).
 * @param {string} home @param {OffLab[]} off @param {string | null} app the folder of setup's app
 */
export const othersOff = (home, off, app) => off.filter(({ repo }) => repo !== app && !hasNoStartRecord(home, labProjectName(repo)))
