// What one start of a lab puts down for Compose and the builder, under the Kovo home:
//
//   labs/<project>.checked-<pid>/   the lab file Kovo checked and what the env files said (`lab-app-mounts.mjs`), so values of the app's
//                                   settings. One folder for each start, named for the process that runs it
//   lab-images/<project>/           base images and Dockerfiles for the build (`lab-base-images.mjs`)
//
// Kovo's WSL distro has them at the same place on its own disk (`runtime/windows-files.mjs`). The start removes both when it ends. One
// that was killed cannot, so the next start, `kovo down`, `kovo lab down` and `kovo uninstall` look here and in the distro for what is
// left. Whether a start is still alive is what its background job says. In every other sandbox Compose runs on this computer: nothing
// is handed over, and only the files here can be left.
import { readdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { readJob, runningJobs } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { LAB_PROJECT_PREFIX } from './lab-network.mjs'
import { runtimeCommandContext } from './runtime/index.mjs'
import { givenByStarts, takeFromHome } from './runtime/windows-files.mjs'
import { wslFailure } from './runtime/windows-host.mjs'
import { resolveStackConfig, stackRuntime } from './stack-engine.mjs'
import { isQuestion } from './util.mjs'

/**
 * @typedef {{ kind: 'held', project: string, pid: number | null } | { kind: 'images', project: string }} StartFiles `pid`: the process
 *   of the start; null for the files of an older Kovo, which were named for the lab alone
 */

export const LAB_JOB_PREFIX = 'lab-'
/** The background job that starts the labs whose turn it is (`labs-after-restart.mjs`). It is the job of no lab. */
export const LABS_JOB = 'labs'
/** The background job that boots or restores this lab (`labJobName` in `setup-job-poll.mjs`). @param {string} project */
export const labJobOf = project => `${LAB_JOB_PREFIX}${project.slice(LAB_PROJECT_PREFIX.length)}`

const HELD = '.checked-'

/** Where the start of this lab that this process runs keeps the checked lab file. @param {string} home @param {string} project */
export const heldFolder = (home, project) => join(home, 'labs', `${project}${HELD}${process.pid}`)

/** @param {string} name in the Kovo home, with `/` @returns {StartFiles | null} null: not of a start */
function startFiles(name) {
  const [folder, entry = ''] = name.split('/')
  if (!entry.startsWith(LAB_PROJECT_PREFIX)) return null
  if (folder === 'lab-images') return { kind: 'images', project: entry }
  const at = entry.indexOf(HELD)
  if (at < 0) return null
  const run = entry.slice(at + HELD.length)
  return { kind: 'held', project: entry.slice(0, at), pid: /^\d+$/.test(run) ? Number(run) : null }
}

/** @param {string} home @param {string} folder */
function namesIn(home, folder) {
  try {
    return readdirSync(join(home, folder)).map(entry => `${folder}/${entry}`)
  } catch (error) {
    if (error?.code === 'ENOENT') return []
    throw error
  }
}

/**
 * Remove what starts of labs that have ended left here and in Kovo's WSL distro, and nothing of one that is alive. This process holds
 * nothing itself yet, or no longer. A failure is logged: the next call finds the rest. A question for the user is thrown.
 * @param {object} ctx whose engine runs @param {string} home
 * @param {string | null} only the lab this process starts or removes; null when the labs were stopped. The images of another lab stay
 *   then: their folder is not of one start, so a start that begins right now would use the same one
 */
export async function dropEndedStarts(ctx, home, only) {
  const host = runtimeCommandContext(ctx)
  const failed = (/** @type {unknown} */ why) => host.log(`what an ended start of a lab left is still there: ${redactText(why)}`)
  try {
    const inDistro = ctx.platform === 'win32' && (await stackRuntime(ctx, resolveStackConfig(ctx, home))).engine === 'wsl-kovo'
    const given = inDistro ? await givenByStarts(host, home) : { kind: /** @type {const} */ ('listed'), names: [] }
    if (given.kind === 'failed') failed(wslFailure(given.result))
    const there = given.kind === 'listed' ? given.names : []
    // Read after the listing: what a start has put down by then has its job recorded.
    const running = new Set(runningJobs(home, ctx.now()))
    const hasEnded = (/** @type {string} */ name) => {
      const files = startFiles(name)
      if (files === null || (files.kind === 'images' && only !== null && files.project !== only)) return false
      const job = labJobOf(files.project)
      const pid = running.has(job) ? (readJob(home, job)?.pid ?? null) : null
      return pid === null || pid === process.pid || (files.kind === 'held' && files.pid !== null && files.pid !== pid)
    }
    const here = [...namesIn(home, 'labs'), ...namesIn(home, 'lab-images')].filter(hasEnded)
    const left = there.filter(hasEnded)
    if (left.length > 0) {
      const taken = await takeFromHome(host, home, left)
      if (taken.code !== 0) failed(wslFailure(taken))
    }
    for (const name of here) rmSync(join(home, ...name.split('/')), { recursive: true, force: true })
  } catch (error) {
    if (isQuestion(error)) throw error
    failed(error?.message ?? error)
  }
}
