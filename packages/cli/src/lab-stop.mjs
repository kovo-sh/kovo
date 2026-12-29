// Stop a lab and keep it. `kovo down` does it to every running lab, and its next start brings them back (`stopLab`). `kovo lab stop`
// does it to one lab, `kovo setup` to the lab of an app the user moved on from, and `kovo uninstall` without `--purge` to every lab:
// those stay stopped until somebody starts them (`restLab`). The containers and their data stay, so the normal restore
// (`lab-restore.mjs`) starts the lab again, as it does after a computer restart. (`kovo lab down` and
// `kovo uninstall --purge` are the ones that remove a lab.)
import { endJob, forgetEnded, runningJobs } from './background-job.mjs'
import { BUILD_LABEL } from './lab-egress.mjs'
import { labProjectName, RELAY_LABEL, stopInOrder } from './lab-engine.mjs'
import {
  clearStoppedByDown, clearStoppedByUser, heldRestarts, holdRestarts, labsToBringBack, markKeptByUninstall, markStoppedByDown,
  recordStart, rememberedLabFolders,
} from './lab-folders.mjs'
import { dropEndedStarts, LAB_JOB_PREFIX, labJobOf } from './lab-held-files.mjs'
import { LAB_PROJECT_PREFIX, lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { readLabRecord } from './lab-record.mjs'
import { labsToStart, takeOffStartList } from './lab-start-list.mjs'
import { osProcessPort } from './openrouter-signin.mjs'
import { labBootedAt, loadSetupState } from './setup-state.mjs'
import { inspected } from './stack-owner.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {Pick<LabEngine, 'docker' | 'compose' | 'sandbox'>} Engine
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void> }} Clock
 * @typedef {{ kind: 'stopped' } | { kind: 'not_running' } | { kind: 'failed', reason: string }} LabStop
 * @typedef {{ name: string, stop: LabStop, returns: boolean }} StoppedLab `name`: its app folder, else its compose project;
 *   `returns`: the next start of Kovo brings it back
 * @typedef {{ project: string, repo: string | null, stop: LabStop }} KeptLab `repo`: its app folder, when Kovo knows it
 */

/**
 * Stop one lab: first a boot or restore under way, and what a start of Kovo's Docker still has to start of it, which would start
 * containers again. Then its containers, a service before those it depends on. A shutdown of the computer stops it the same way
 * (`runtime/linux-lab-shutdown.mjs`).
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {string} project @returns {Promise<LabStop>}
 */
export async function stopLab(ctx, engine, home, project) {
  const ended = await endLabJob(ctx, home, project)
  if (ended.kind === 'failed') return ended
  const stop = await stopContainers(engine, project)
  return stop.kind === 'not_running' && ended.kind === 'ended' ? { kind: 'stopped' } : stop
}

/**
 * @param {Clock} ctx @param {string} home @param {string} project
 * @returns {Promise<{ kind: 'idle' | 'ended' } | { kind: 'failed', reason: string }>}
 */
async function endLabJob(ctx, home, project) {
  const job = labJobOf(project)
  const port = { ...osProcessPort, kill: pid => osProcessPort.kill(pid, 'SIGTERM'), now: ctx.now, sleep: ctx.sleep }
  const ended = await endJob(home, job, port)
  if (ended.kind === 'outlived')
    return { kind: 'failed', reason: `its background job (process ${ended.record.pid}) is still running` }
  // It was stopped on purpose: nobody has to read how it ended.
  if (ended.kind === 'ended') forgetEnded(home, job, ended.record, ctx.now())
  return { kind: ended.kind }
}

/** What {@link stopLab} does once no job starts the lab. @param {Engine} engine @param {string} project @returns {Promise<LabStop>} */
async function stopContainers(engine, project) {
  const { docker } = engine
  // When this fails, what runs stops all the same, and the answer is that failure.
  const starts = await takeOffStartList(engine, project)
  const ids = []
  // The last two run only when a build ended halfway: its gate, and its builder, which has a name and no label.
  const parts = [PROJECT_LABEL, RELAY_LABEL, BUILD_LABEL].map(label => `label=${label}=${project}`)
  for (const part of [...parts, `name=buildx_buildkit_${project}-build`]) {
    const listed = await docker(['ps', '-q', '--filter', part])
    if (listed.code !== 0) return { kind: 'failed', reason: lastLine(listed) }
    ids.push(...listed.stdout.split(/\s+/).filter(Boolean))
  }
  if (ids.length === 0) {
    if (starts.kind === 'failed') return starts
    return { kind: starts.kind === 'taken_off' ? 'stopped' : 'not_running' }
  }
  // Compose knows the order from the containers' labels, and gives each its own stop time. `docker stop` ends all at once, so it is
  // only for what is not one of the lab's services, and for what Compose could not stop: then it says why.
  await stopInOrder(engine, project)
  const stopped = await docker(['stop', ...new Set(ids)])
  if (stopped.code !== 0) return { kind: 'failed', reason: lastLine(stopped) }
  return starts.kind === 'failed' ? starts : { kind: 'stopped' }
}

/** @typedef {{ id: string, policy: { Name: string, MaximumRetryCount: number }, state: { Status: string, ExitCode: number, Error: string,
 *   StartedAt: string } }} LabContainer */
const CONTAINER = '{"id":{{json .Id}},"policy":{{json .HostConfig.RestartPolicy}},"state":{{json .State}}}'
const DESCRIBE = ['container', 'inspect', '--format', CONTAINER]

/**
 * The lab's containers, stopped ones too; throws when Docker does not say.
 * @param {Pick<Engine, 'docker'>} engine @param {string} project @returns {Promise<LabContainer[]>}
 */
export const labContainers = ({ docker }, project) =>
  inspected(docker, `containers of ${project}`, ['ps', '-aq', '--no-trunc', '--filter', `label=${PROJECT_LABEL}=${project}`], DESCRIBE)

/** @param {Pick<Engine, 'docker'>} engine @param {string} policy @param {string[]} ids */
async function setRestart({ docker }, policy, ids) {
  const updated = await docker(['update', '--restart', policy, ...ids])
  if (updated.code !== 0) throw new Error(`Docker did not change the restart policy of the lab's containers: ${lastLine(updated)}`)
}

/**
 * Stop one lab, with its containers and data kept, so that nothing but a new start of it by somebody starts it. Docker starts a stopped
 * container with the policy `always` again when it starts itself, and one with `on-failure` that did not end with 0. So the containers
 * have no policy until {@link beginStart}.
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {string} project
 * @param {'end' | 'ours'} job what to do with the lab's background job: `ours`: it is this process
 * @returns {Promise<LabStop>}
 */
export async function restLab(ctx, engine, home, project, job) {
  const ended = job === 'ours' ? { kind: /** @type {const} */ ('idle') } : await endLabJob(ctx, home, project)
  if (ended.kind === 'failed') return ended
  /** @type {Record<string, string>} */
  const policies = {}
  let failure = null
  try {
    for (const { id, policy } of await labContainers(engine, project))
      if (policy.Name !== '' && policy.Name !== 'no')
        policies[id] = policy.MaximumRetryCount > 0 ? `${policy.Name}:${policy.MaximumRetryCount}` : policy.Name
    if (Object.keys(policies).length > 0) {
      // Written down first: whatever ends Kovo here, the next start puts them back.
      holdRestarts(home, project, { ...heldRestarts(home, project), ...policies })
      await setRestart(engine, 'no', Object.keys(policies))
    }
  } catch (error) {
    failure = String(error?.message ?? error)
  }
  // Also after a failure: what runs stops all the same.
  const stop = await stopContainers(engine, project)
  clearStoppedByDown(home, project)
  if (stop.kind === 'failed') return stop
  if (failure !== null) return { kind: 'failed', reason: failure }
  return ended.kind === 'ended' || Object.keys(policies).length > 0 ? { kind: 'stopped' } : stop
}

/**
 * Somebody starts the lab, and its containers are about to change: from now on it is the lab of the folder that is there, and its
 * containers have the restart policies of the lab file again.
 * @param {Pick<Engine, 'docker'>} engine @param {string} home @param {string} project @param {string} repo
 * @param {string} labFile relative to `repo`
 * @returns {Promise<{ kind: 'begun' } | { kind: 'failed', reason: string }>}
 */
export async function beginStart(engine, home, project, repo, labFile) {
  const held = heldRestarts(home, project)
  try {
    if (Object.keys(held).length > 0) {
      const there = (await labContainers(engine, project)).map(({ id }) => id).filter(id => Object.hasOwn(held, id))
      for (const policy of new Set(there.map(id => held[id]))) await setRestart(engine, policy, there.filter(id => held[id] === policy))
      holdRestarts(home, project, {})
    }
  } catch (error) {
    return { kind: 'failed', reason: String(error?.message ?? error) }
  }
  recordStart(home, project, repo, labFile)
  clearStoppedByUser(home, project)
  return { kind: 'begun' }
}

/** The background jobs that boot or restore a lab now. @param {string} home @param {number} now */
export const runningLabJobs = (home, now) => runningJobs(home, now).filter(name => name.startsWith(LAB_JOB_PREFIX))

/** @type {Record<'running' | 'all', string[][]>} `all`: also a stopped lab, and one of which only the data is left */
const LISTINGS = { running: [['ps']], all: [['ps', '-a'], ['volume', 'ls']] }

/**
 * The labs on the engine, and those that are being started.
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {'running' | 'all'} which
 * @returns {Promise<{ kind: 'read', projects: string[] } | { kind: 'failed', reason: string }>}
 */
async function findLabs(ctx, engine, home, which) {
  const jobs = runningLabJobs(home, ctx.now())
  const projects = new Set(jobs.map(name => `${LAB_PROJECT_PREFIX}${name.slice(LAB_JOB_PREFIX.length)}`))
  for (const list of LISTINGS[which]) {
    for (const label of [PROJECT_LABEL, RELAY_LABEL]) {
      const listed = await engine.docker([...list, '--filter', `label=${label}`, '--format', `{{.Label "${label}"}}`])
      if (listed.code !== 0) return { kind: 'failed', reason: lastLine(listed) }
      for (const name of listed.stdout.split(/\s+/)) if (name.startsWith(LAB_PROJECT_PREFIX)) projects.add(name)
    }
  }
  const toStart = await labsToStart(engine)
  if (toStart.kind === 'failed') return toStart
  for (const project of toStart.projects) projects.add(project)
  return { kind: 'read', projects: [...projects].sort() }
}

/**
 * The app folder of a lab on this computer; null when Kovo does not know it.
 * @param {Pick<Clock, 'now'>} ctx @param {string} home @param {string} project
 */
export function labFolder(ctx, home, project) {
  const remembered = rememberedLabFolders(home).find(lab => lab.project === project)
  if (remembered !== undefined) return remembered.repo
  // A lab an older Kovo booted. The record has the path the sandbox sees, which is another one where the sandbox has a copy.
  const { app } = loadSetupState(home, ctx.now())
  const paths = [app === null || app.kind === 'url' ? null : app.path, readLabRecord(home, project)?.restore?.root ?? null]
  return paths.find(path => path !== null && labProjectName(path) === project) ?? null
}

/**
 * Stop every running lab of this Kovo (`kovo down`), and note which ones the next start brings back.
 * @param {Clock} ctx @param {Engine} engine @param {string} home
 * @param {boolean} ownEngine nobody else has labs in this Docker; else only a lab this Kovo has written down is its own
 * @returns {Promise<{ kind: 'done', labs: StoppedLab[] } | { kind: 'failed', reason: string }>}
 */
export async function stopRunningLabs(ctx, engine, home, ownEngine) {
  const running = await findLabs(ctx, engine, home, 'running')
  if (running.kind === 'failed') return running
  /** @type {StoppedLab[]} */
  const labs = []
  for (const project of running.projects) {
    const repo = labFolder(ctx, home, project)
    if (!ownEngine && repo === null && readLabRecord(home, project) === null) continue
    // Before the stop, so that a stop that ends halfway is undone by the next start too.
    if (readLabRecord(home, project) !== null) markStoppedByDown(home, project, repo)
    const stop = await stopLab(ctx, engine, home, project)
    labs.push({ name: repo ?? project, stop, returns: labsToBringBack(home).some(lab => lab.project === project) })
  }
  await dropEndedStarts(ctx, home, null)
  return { kind: 'done', labs }
}

/**
 * Stop every lab of this Kovo and keep it for a later install (`kovo uninstall` without `--purge`). Until then nothing starts one: the
 * user's own Docker goes on without Kovo.
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {(project: string) => boolean} isOurs
 * @returns {Promise<{ kind: 'done', labs: KeptLab[] } | { kind: 'failed', reason: string }>}
 */
export async function stopAndKeepLabs(ctx, engine, home, isOurs) {
  const found = await findLabs(ctx, engine, home, 'all')
  if (found.kind === 'failed') return found
  /** @type {KeptLab[]} */
  const labs = []
  for (const project of found.projects.filter(isOurs)) {
    const repo = labFolder(ctx, home, project)
    markKeptByUninstall(home, project, repo === null ? null : labBootedAt(loadSetupState(home, ctx.now()), repo))
    labs.push({ project, repo, stop: await restLab(ctx, engine, home, project, 'end') })
  }
  await dropEndedStarts(ctx, home, null)
  return { kind: 'done', labs }
}
