import { recordStart } from '../../packages/cli/src/lab-folders.mjs'
import { writeLabRecord } from '../../packages/cli/src/lab-record.mjs'

/**
 * What a start of the lab in `repo` leaves: where the path of its folder led, and how to start it again.
 * @param {string} home @param {string} project @param {string} repo
 * @param {import('../../packages/cli/src/lab-record.mjs').LabRecord} record
 */
export function recordStartedLab(home, project, repo, record) {
  recordStart(home, project, repo, record.restore?.composeFile ?? null)
  writeLabRecord(home, project, record)
}
