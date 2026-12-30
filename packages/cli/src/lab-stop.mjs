// Stop a lab and keep it. `kovo down` does it to every running lab, and its next start brings them back (`stopLab`). `kovo lab stop`
// does it to one lab, `kovo setup` to the lab of an app the user moved on from, and `kovo uninstall` without `--purge` to every lab:
// those stay stopped until somebody starts them (`restLab`). The containers and their data stay, so the normal restore
// (`lab-restore.mjs`) starts the lab again, as it does after a computer restart. (`kovo lab down` and
// `kovo uninstall --purge` are the ones that remove a lab.)
// A lab that Kovo stopped starts only through Kovo, which looks at its folder first ({@link startOnlyThroughKovo}). What brings one back
// after `kovo down` is Kovo's own mark (`markStoppedByDown`), not the restart policy of its containers: they have none while they rest.
// After an uninstall there is no Kovo to look at the folder, so there only the restart policies go.
import { appFolders } from './app-folder.mjs'
import { endJob, forgetEnded, runningJobs } from './background-job.mjs'
import { BUILD_LABEL } from './lab-egress.mjs'
import { labProjectName, RELAY_LABEL, stopInOrder } from './lab-engine.mjs'
import {
  clearNotInDocker, clearStoppedByDown, clearStoppedByUser, dropRestoreOfOther, hasNoStartRecord, heldRestarts, heldSwaps, holdRestarts,
  holdSwaps, isOwnFolder, labsToBringBack, markKeptByUninstall, markStoppedByDown, placeAt, recordStart, rememberedLabFolders,
} from './lab-folders.mjs'
import { dropEndedStarts, LAB_JOB_PREFIX, labJobOf } from './lab-held-files.mjs'
import { LAB_PROJECT_PREFIX, lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { readLabRecord } from './lab-record.mjs'
import { forgetStanding } from './lab-state.mjs'
import { labsToStart, takeOffStartList } from './lab-start-list.mjs'
import { osProcessPort } from './openrouter-signin.mjs'
import { labBootedAt, loadSetupState } from './setup-state.mjs'
import { inspected } from './stack-owner.mjs'
import { isQuestion } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {Pick<LabEngine, 'docker' | 'compose' | 'sandbox'>} Engine
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void> }} Clock
 * @typedef {{ kind: 'stopped' } | { kind: 'not_running' } | { kind: 'failed', reason: string }} LabStop
 * @typedef {'dependents_first' | 'all_at_once'} StopOrder `dependents_first`: a service before those it depends on, so that each can
 *   still use them while it ends; when several ignore the stop signal, their grace periods add up. `all_at_once`: the lab runs no
 *   longer than the longest grace period
 * @typedef {{ name: string, stop: LabStop, returns: boolean }} StoppedLab `name`: its app folder, else its compose project;
 *   `returns`: the next start of Kovo brings it back
 * @typedef {{ project: string, repo: string | null, stop: LabStop }} KeptLab `repo`: its app folder, when Kovo knows it
 */

/**
 * Stop one lab, which starts only through Kovo from then on: first a boot or restore under way, and what a start of Kovo's Docker still
 * has to start of it, which would start containers again. Then its containers, a service before those it depends on. A shutdown of the
 * computer stops them in the same order (`runtime/linux-lab-shutdown.mjs`).
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {string} project @returns {Promise<LabStop>}
 */
export async function stopLab(ctx, engine, home, project) {
  const ended = await endLabJob(ctx, home, project)
  if (ended.kind === 'failed') return ended
  const stop = await stopAndHold(engine, home, project)
  return stop.kind === 'not_running' && ended.kind === 'ended' ? { kind: 'stopped' } : stop
}

/**
 * {@link stopLab} for what runs of a lab without its job: a job at work goes on, and starts the lab itself.
 * @param {Engine} engine @param {string} home @param {string} project @returns {Promise<LabStop>}
 */
export const stopAndHold = async (engine, home, project) =>
  held(engine, home, project, await stopContainers(engine, project, 'dependents_first'))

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

/**
 * What every stop of a lab does once no job starts it.
 * @param {Engine} engine @param {string} project @param {StopOrder} order @returns {Promise<LabStop>}
 */
async function stopContainers(engine, project, order) {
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
  // Compose knows the order from the containers' labels. `docker stop` ends all at once, so after Compose it is only for what is not one
  // of the lab's services, and for what Compose could not stop: then it says why. Both give each container its own stop time.
  if (order === 'dependents_first') await stopInOrder(engine, project)
  const stopped = await docker(['stop', ...new Set(ids)])
  if (stopped.code !== 0) return { kind: 'failed', reason: lastLine(stopped) }
  return starts.kind === 'failed' ? starts : { kind: 'stopped' }
}

/** @typedef {{ id: string, policy: { Name: string, MaximumRetryCount: number }, state: { Status: string, ExitCode: number, Error: string,
 *   StartedAt: string }, memory: number, swap: number, mode: string,
 *   networks: Record<string, { NetworkID?: string }> | null }} LabContainer
 *   `memory`: its limit in bytes, 0: none; `swap`: that of memory and swap together, 0 or -1: none; `mode`: its network mode */
const CONTAINER = '{"id":{{json .Id}},"policy":{{json .HostConfig.RestartPolicy}},"state":{{json .State}},' +
  '"memory":{{json .HostConfig.Memory}},"swap":{{json .HostConfig.MemorySwap}},' +
  '"mode":{{json .HostConfig.NetworkMode}},"networks":{{json .NetworkSettings.Networks}}}'
const DESCRIBE = ['container', 'inspect', '--format', CONTAINER]

/**
 * The lab's containers, stopped ones too; throws when Docker does not say.
 * @param {Pick<Engine, 'docker'>} engine @param {string} project @returns {Promise<LabContainer[]>}
 */
export const labContainers = ({ docker }, project) =>
  inspected(docker, `containers of ${project}`, ['ps', '-aq', '--filter', `label=${PROJECT_LABEL}=${project}`], DESCRIBE)

/** @type {Record<'--restart' | '--memory-swap', string>} */
const SETTINGS = { '--restart': 'restart policy', '--memory-swap': 'swap limit' }

/** @param {Pick<Engine, 'docker'>} engine @param {keyof typeof SETTINGS} flag @param {string} value @param {string[]} ids */
async function update({ docker }, flag, value, ids) {
  const updated = await docker(['update', flag, value, ...ids])
  if (updated.code !== 0) throw new Error(`Docker did not change the ${SETTINGS[flag]} of the lab's containers: ${lastLine(updated)}`)
}

/** @param {LabContainer} container */
const hasPolicy = ({ policy }) => policy.Name !== '' && policy.Name !== 'no'

/**
 * From here on Docker starts none of these containers by itself, until {@link beginStart} puts their restart policies back.
 * @param {Pick<Engine, 'docker'>} engine @param {string} home @param {string} project @param {LabContainer[]} containers
 * @returns {Promise<boolean>} whether one of them had a policy
 */
async function takeRestarts(engine, home, project, containers) {
  const policies = Object.fromEntries(containers.filter(hasPolicy).map(({ id, policy }) =>
    [id, policy.MaximumRetryCount > 0 ? `${policy.Name}:${policy.MaximumRetryCount}` : policy.Name]))
  if (Object.keys(policies).length === 0) return false
  // Written down first: whatever ends Kovo here, the next start puts them back.
  holdRestarts(home, project, { ...heldRestarts(home, project), ...policies })
  await update(engine, '--restart', 'no', Object.keys(policies))
  return true
}

/**
 * Stop one lab, with its containers and data kept, so that nothing but a new start of it by somebody starts it. Docker starts a stopped
 * container with the policy `always` again when it starts itself, and one with `on-failure` that did not end with 0. So the containers
 * have no policy until {@link beginStart}, and start only through Kovo. A service stops before those it depends on.
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {string} project
 * @param {'end' | 'ours'} job what to do with the lab's background job: `ours`: it is this process
 * @returns {Promise<LabStop>}
 */
export const restLab = async (ctx, engine, home, project, job) =>
  held(engine, home, project, await restUnlocked(ctx, engine, home, project, job, 'dependents_first'))

/**
 * What {@link restLab} does, for a lab that Kovo refuses to start: what an earlier start left running is that lab too. It must not run
 * on while one service after another takes its time to end, so here all of them get the stop signal at once.
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {string} project
 * @returns {Promise<string>} what to add to the reason, '' when nothing ran
 */
export async function stopRefusedLab(ctx, engine, home, project) {
  // When Docker does not say, the stop does.
  const containers = await labContainers(engine, project).catch(error => {
    if (isQuestion(error)) throw error
    return null
  })
  if (containers?.length === 0) return ''
  const ran = containers === null || containers.some(isOn)
  const stop = await held(engine, home, project, await restUnlocked(ctx, engine, home, project, 'ours', 'all_at_once'))
  if (stop.kind === 'failed')
    return ` Kovo could not stop the lab that an earlier start left (${stop.reason}): run \`kovo lab down --json\`, which also deletes ` +
      'its data.'
  return stop.kind === 'stopped' && ran ? ' Kovo stopped the lab, which was still running; its data stays.' : ''
}

/**
 * {@link restLab}, but somebody can still start the containers without Kovo.
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {string} project @param {'end' | 'ours'} job
 * @param {StopOrder} order @returns {Promise<LabStop>}
 */
async function restUnlocked(ctx, engine, home, project, job, order) {
  const ended = job === 'ours' ? { kind: /** @type {const} */ ('idle') } : await endLabJob(ctx, home, project)
  if (ended.kind === 'failed') return ended
  let hadPolicies = false
  let failure = null
  try {
    hadPolicies = await takeRestarts(engine, home, project, await labContainers(engine, project))
  } catch (error) {
    if (isQuestion(error)) throw error
    failure = String(error?.message ?? error)
  }
  // Also after a failure: what runs stops all the same.
  const stop = await stopContainers(engine, project, order)
  clearStoppedByDown(home, project)
  if (stop.kind === 'failed') return stop
  if (failure !== null) return { kind: 'failed', reason: failure }
  return ended.kind === 'ended' || hadPolicies ? { kind: 'stopped' } : stop
}

/**
 * A network that no Docker has. Docker looks for every network of a container before it runs anything in it, so one that is on this
 * network does not start: not by hand, not with the engine, and not without a network of its own (`network_mode: none`). Its other
 * networks, its files and its volumes stay as they are.
 */
export const KOVO_STARTS_IT = 'kovo:start-this-lab-with-kovo-lab-boot'

/** Whether only {@link beginStart} makes this container one that Docker can start. @param {LabContainer} container */
export const startsOnlyThroughKovo = ({ networks }) => networks?.[KOVO_STARTS_IT]?.NetworkID === ''

/**
 * A limit for memory and swap together that Docker refuses: it is below every memory limit, and one without a memory limit is refused
 * too. Docker looks at the limits first when somebody starts a container. The networks come too late for that since Docker 28: it has
 * prepared the mounts by then, and has made an empty folder for each that lies inside another one and for each source that is missing,
 * wherever the path of the app leads now. (https://github.com/moby/moby/blob/docker-v29.0.0/daemon/start.go, `ContainerStart`;
 * `docker update` takes the limit, as it does not look at the two together.)
 * `docker restart` does not look first: there the runtime refuses the limit, before it makes a folder for a mount inside another one, but
 * Docker has made the missing sources by then. An engine without swap limits (`docker info`) drops this one for a container that has a
 * memory limit: then only {@link KOVO_STARTS_IT} refuses the start.
 */
const REFUSED_SWAP = 1

/** One that Docker could not remove: it never starts, and nothing about it changes. @param {LabContainer} container */
const isDead = ({ state }) => state.Status === 'dead'

/**
 * A container in the network of another one has none of its own. Docker looks first whether that one runs.
 * @param {LabContainer} container
 */
const startsAlone = container => !String(container.mode).startsWith('container:') && !isDead(container)

/** @param {LabContainer} container */
const canStart = container => startsAlone(container) && !startsOnlyThroughKovo(container)

/**
 * From now on a resting lab starts only through Kovo, which looks at its folder first. Docker does not try to by itself, and refuses a
 * start by hand before it prepares anything for it ({@link REFUSED_SWAP}). Throws when it is not certain that nothing starts.
 * @param {Pick<Engine, 'docker'>} engine @param {string} home @param {string} project
 */
export async function startOnlyThroughKovo(engine, home, project) {
  const containers = await labContainers(engine, project)
  await takeRestarts(engine, home, project, containers.filter(container => !isDead(container)))
  const open = containers.filter(canStart)
  for (const { id } of open) {
    const joined = await engine.docker(['network', 'connect', KOVO_STARTS_IT, id])
    if (joined.code !== 0) throw new Error(`Docker did not change a container of ${project}: ${lastLine(joined)}`)
  }
  await refuseFirst(engine, home, project, containers.filter(startsAlone))
  // Docker takes the name of a network it does not have. With one that it has, the container would start.
  if (open.length > 0 && (await labContainers(engine, project)).some(canStart))
    throw new Error(`a container of ${project} can still be started without Kovo; no Docker network may be named ${KOVO_STARTS_IT}`)
}

/**
 * {@link REFUSED_SWAP} for these containers, until {@link beginStart}.
 * @param {Pick<Engine, 'docker'>} engine @param {string} home @param {string} project @param {LabContainer[]} containers
 */
async function refuseFirst(engine, home, project, containers) {
  const due = containers.filter(({ swap }) => swap !== REFUSED_SWAP)
  if (due.length === 0) return
  // Written down first, as the restart policies are.
  const swaps = Object.fromEntries(due.filter(({ memory }) => memory > 0).map(({ id, swap }) => [id, swap]))
  holdSwaps(home, project, { ...heldSwaps(home, project), ...swaps })
  await update(engine, '--memory-swap', String(REFUSED_SWAP), due.map(({ id }) => id))
}

/** Whether it runs now, or Docker is starting it. @param {LabContainer} container */
export const isOn = ({ state }) => !['created', 'exited', 'dead'].includes(state.Status)

/** Whether Docker may start it when it starts itself. @param {LabContainer} container */
const startsByPolicy = container => !isDead(container) && hasPolicy(container)

/**
 * From now on no start of Docker or of the computer starts this lab, until {@link beginStart}. What runs of it goes on as it is; a lab
 * of which nothing runs starts only through Kovo ({@link startOnlyThroughKovo}).
 * @param {Engine} engine @param {string} home @param {string} project
 * @returns {Promise<{ runs: boolean, isThere: boolean, failure: string | null }>} `isThere`: it has containers, as far as Kovo knows;
 *   `failure`: why that is not certain
 */
export async function holdLab(engine, home, project) {
  // First: after that no start of it is under way.
  const starts = await takeOffStartList(engine, project)
  let [runs, isThere] = [false, true]
  try {
    const containers = await labContainers(engine, project)
    isThere = containers.length > 0
    runs = containers.some(isOn)
    if (runs) await takeRestarts(engine, home, project, containers.filter(startsByPolicy))
    else await startOnlyThroughKovo(engine, home, project)
    if (containers.some(startsByPolicy) && (await labContainers(engine, project)).some(startsByPolicy))
      throw new Error("the containers of the lab still have a restart policy after Docker's yes")
  } catch (error) {
    // Docker is not on, because Kovo asks the user first: nothing can start the lab.
    if (isQuestion(error)) throw error
    return { runs, isThere, failure: String(error?.message ?? error) }
  }
  return { runs, isThere, failure: starts.kind === 'failed' ? starts.reason : null }
}

/**
 * After a stop that ended halfway, part of the lab may run on, without its restart policies: it does not stand as its last start left it.
 * @param {string} home @param {string} project @param {LabStop} stop @returns {LabStop}
 */
function noHalfStop(home, project, stop) {
  if (stop.kind === 'failed') forgetStanding(home, project)
  return stop
}

/**
 * @param {Pick<Engine, 'docker'>} engine @param {string} home @param {string} project @param {LabStop} stop @returns {Promise<LabStop>}
 */
async function held(engine, home, project, stop) {
  if (stop.kind === 'failed') return noHalfStop(home, project, stop)
  try {
    await startOnlyThroughKovo(engine, home, project)
    return stop
  } catch (error) {
    if (isQuestion(error)) throw error
    return noHalfStop(home, project, { kind: 'failed', reason: String(error?.message ?? error) })
  }
}

/**
 * Somebody starts the lab, and its containers are about to change: from now on it is the lab of the folder that is there, and its
 * containers have the restart policies and limits of the lab file again, and Docker can start them ({@link startOnlyThroughKovo}). Only
 * here is it written down whose folder that is, also when the user said so. When this fails, a lab that Kovo held is held again.
 * @param {Pick<Engine, 'docker'>} engine @param {string} home @param {string} project @param {string} repo
 * @param {string} labFile relative to `repo`
 * @param {import('./lab-folders.mjs').Place} [place] what was at `repo` when Kovo looked whether the lab may start (`placeToStart`). That
 *   is written down, so the look after the start finds a path that has come to lead elsewhere since
 * @returns {Promise<{ kind: 'begun' } | { kind: 'failed', reason: string }>}
 */
export async function beginStart(engine, home, project, repo, labFile, place = placeAt(repo)) {
  const [held, swaps] = [heldRestarts(home, project), heldSwaps(home, project)]
  let wasHeld = Object.keys(held).length > 0
  try {
    const containers = await labContainers(engine, project)
    wasHeld ||= containers.some(startsOnlyThroughKovo)
    for (const { id, memory, swap } of containers) {
      // Without a memory limit -1 is the same as none was set. With one, Docker's own choice is twice as much.
      if (swap === REFUSED_SWAP) await update(engine, '--memory-swap', String(memory > 0 ? swaps[id] || 2 * memory : -1), [id])
    }
    holdSwaps(home, project, {})
    for (const { id } of containers.filter(startsOnlyThroughKovo)) {
      const left = await engine.docker(['network', 'disconnect', '-f', KOVO_STARTS_IT, id])
      if (left.code !== 0) throw new Error(`Docker cannot start the lab's containers yet: ${lastLine(left)}`)
    }
    if (Object.keys(held).length > 0) {
      const there = containers.map(({ id }) => id).filter(id => Object.hasOwn(held, id))
      for (const policy of new Set(there.map(id => held[id])))
        await update(engine, '--restart', policy, there.filter(id => held[id] === policy))
      holdRestarts(home, project, {})
    }
  } catch (error) {
    if (isQuestion(error)) throw error
    const { failure } = wasHeld ? await holdLab(engine, home, project) : { failure: null }
    const open = failure === null ? '' : ` Docker may start the lab by itself, because Kovo could not prevent that: ${failure}`
    return { kind: 'failed', reason: `${error?.message ?? error}${open}` }
  }
  clearNotInDocker(home, project)
  dropRestoreOfOther(home, project, place)
  recordStart(home, project, repo, labFile, place)
  clearStoppedByUser(home, project)
  clearStoppedByDown(home, project)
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
  const paths = [...appFolders(loadSetupState(home, ctx.now())), readLabRecord(home, project)?.restore?.root ?? null]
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
    const isMarked = labsToBringBack(home).some(lab => lab.project === project)
    const isKnown = repo !== null && !hasNoStartRecord(home, project) && isOwnFolder(home, project, repo)
    labs.push({ name: repo ?? project, stop, returns: isMarked && isKnown })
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
    const stop = await restUnlocked(ctx, engine, home, project, 'end', 'dependents_first')
    labs.push({ project, repo, stop: noHalfStop(home, project, stop) })
  }
  await dropEndedStarts(ctx, home, null)
  return { kind: 'done', labs }
}
