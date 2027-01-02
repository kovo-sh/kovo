// The per-lab lock is the lab's background job (`lab-<slug>`, `setup-jobs.mjs`): while it runs, a boot or restore owns
// the lab. `kovo lab down` must not tear the lab out from under it (the boot would then fail on a builder that vanished
// and blame the sandbox engine), so it stops the job first and leaves a finished record that says why: a poll
// of that job reports it `cancelled` by `kovo lab down`, which is no failure of Kovo or of the lab file. Once `kovo lab down`
// has told the user, that end counts as read (`markRead`) and the next `kovo lab boot` boots.
import { endJob } from './background-job.mjs'
import { isPidAlive } from './openrouter-signin.mjs'
import { labJobName } from './setup-jobs.mjs'
import { capital } from './util.mjs'

/**
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, kill: (pid: number) => void,
 *   isAlive: (pid: number) => boolean }} StopPort
 * @typedef {{ kind: 'idle' }
 *   | { kind: 'stopped', task: 'lab_boot' | 'lab_restore', was: string }
 *   | { kind: 'failed', reason: string }} LabJobStop `idle`: no boot or restore was running; `stopped`: one was, and its
 *   process is gone (`was`: the progress it had reached); `failed`: its process outlived the wait, or got no signal
 */

/** @type {StopPort} */
const osStopPort = {
  now: () => Date.now(),
  sleep: ms => new Promise(resolve => setTimeout(resolve, ms)),
  kill: pid => process.kill(pid, 'SIGTERM'),
  isAlive: isPidAlive,
}

/** What the stopped job's readers are told. @param {'lab_boot' | 'lab_restore'} task @param {string} was */
export const stoppedReason = (task, was) =>
  `The lab ${task === 'lab_boot' ? 'boot' : 'restore'} was stopped by \`kovo lab down\` while it was ${was}.`

/**
 * Stop the lab boot or restore running for `repo`, if any, waiting (on the existing job-poll budget) until its process
 * group is gone, then record the job as finished with {@link stoppedReason}.
 * @param {string} home @param {string} repo @param {StopPort} [port] @returns {Promise<LabJobStop>}
 */
export async function stopLabJob(home, repo, port = osStopPort) {
  const name = labJobName(repo)
  const taskOf = (/** @type {import('./background-job.mjs').RunningRecord} */ record) =>
    (record.task?.kind === 'lab_restore' ? 'lab_restore' : 'lab_boot')
  // Setup says it once more, before it starts a lab that somebody removed.
  const ended = await endJob(home, name, port, record => stoppedReason(taskOf(record), record.progress.label), 'untold')
  if (ended.kind === 'idle') return ended
  const { record } = ended
  const [task, was] = [taskOf(record), record.progress.label]
  if (ended.kind === 'outlived' && ended.unsure !== null)
    return { kind: 'failed', reason: `${capital(ended.unsure)}. Then run \`kovo lab down --json\` again.` }
  if (ended.kind === 'outlived')
    return {
      kind: 'failed',
      reason: `Kovo asked the running lab ${task === 'lab_boot' ? 'boot' : 'restore'} (process ${record.pid}) to stop, ` +
        'but it is still running. Run `kovo lab down --json` again.',
    }
  return { kind: 'stopped', task, was }
}
