// Stop a lab and keep its containers and data. `kovo down` does it to every running lab, and its next start brings them back
// (`stopLab`), by Kovo's own mark and not by a restart policy. `kovo lab stop`, `kovo setup` when the user moved on to another app, and
// `kovo uninstall` without `--purge` do it too: those labs rest until somebody starts them (`restLab`).
// A lab that Kovo stopped starts only through Kovo, which looks at its folder first ({@link startOnlyThroughKovo}). After an uninstall
// there is no Kovo to look at the folder, so there only the restart policies go.
import { existsSync } from 'node:fs'
import { appFolders } from './app-folder.mjs'
import { clockOf, endJob, readJob, runningJobs, unreadableJob } from './background-job.mjs'
import { BUILD_LABEL } from './lab-egress.mjs'
import { labProjectName, RELAY_LABEL, stopInOrder } from './lab-engine.mjs'
import {
  clearStoppedByDown, clearStoppedByUser, dropHeld, dropRestoreOfOther, forgetHeldInUpdate, forgetTakenSinceUpdate, hasNoStartRecord,
  endTurn, hasStartRecord, heldInUpdate, heldRestarts, heldSwaps, hold, isOwnFolder, isRestorable, labsHeldInUpdate, labsInLine,
  markComesBack, markKeptByUninstall, markLetGo, markStoppedByDown, noteBackFromUpdate, placeAt, recordStart, rememberedLabFolders,
  takenInSameFolder,
} from './lab-folders.mjs'
import { dropEndedStarts, LAB_JOB_PREFIX, labJobOf, LABS_JOB } from './lab-held-files.mjs'
import { LAB_PROJECT_PREFIX, lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { readableLabFile, unreadableLab } from './lab-own-files.mjs'
import { readLabRecord, recordPath } from './lab-record.mjs'
import { forgetStanding } from './lab-state.mjs'
import { labsToStart, takeOffStartList } from './lab-start-list.mjs'
import { osProcessPort } from './openrouter-signin.mjs'
import { labBootedAt, loadSetupState } from './setup-state.mjs'
import { inspected } from './stack-owner.mjs'
import { assertNever, CliError, isQuestion } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {Pick<LabEngine, 'docker' | 'compose' | 'sandbox'>} Engine
 * @typedef {import('./background-job.mjs').WaitClock} Clock
 * @typedef {{ kind: 'stopped' } | { kind: 'not_running' } | { kind: 'failed', reason: string }
 *   | { kind: 'failed', reason: string, isUnsure: true }} LabStop `isUnsure`: its job got no signal (`endJob`)
 * @typedef {'ours' | 'uninstalled' | { stopped: string }} LabJob what a stop does with the lab's background job. `ours`: nothing, it is
 *   this process; `stopped`: it ends, and this is what every call is told that waits for it; `uninstalled`: it ends too, but one that gets
 *   no signal holds nothing up: the uninstall has said so, and would fail for good on a computer that never says whose a process is
 * @typedef {'dependents_first' | 'all_at_once'} StopOrder `dependents_first`: a service before those it depends on, so that each can
 *   still use them while it ends; when several ignore the stop signal, their grace periods add up. `all_at_once`: the lab runs no
 *   longer than the longest grace period
 * @typedef {{ name: string, repo: string | null, stop: LabStop | { kind: 'had_waited' } }} StoppedLab `name`: its app folder, which is
 *   `repo` when Kovo knows it, else its compose project; `had_waited`: nothing of it ran, its turn to come back was still to come. Whether
 *   the next start of Kovo brings it back, `lab-now.mjs` says
 * @typedef {{ project: string, repo: string | null, stop: LabStop }} KeptLab `repo`: its app folder, when Kovo knows it
 */

/** What a call is told that waits for a job which `kovo down` ends. */
const STOPPED_BY_DOWN = 'The lab was stopped with `kovo down`.'

/** @type {LabStop} */
const STOPPED = Object.freeze({ kind: 'stopped' })
const HAD_WAITED = Object.freeze({ kind: /** @type {const} */ ('had_waited') })

/**
 * Stop one lab, which starts only through Kovo from then on, and comes back with its next start: first a boot or restore under way, and
 * what a start of Kovo's Docker still has to start of it, which would start containers again. Then its containers, a service before those
 * it depends on. A shutdown of the computer stops them in the same order (`runtime/linux-lab-shutdown.mjs`).
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {string} project @param {string | null} repo its app folder
 * @returns {Promise<LabStop>}
 */
export async function stopLab(ctx, engine, home, project, repo) {
  const ended = await endLabJob(ctx, home, project, STOPPED_BY_DOWN)
  // Before the stop, so that one that ends halfway is undone by the next start too. After the job, whose end clears the mark.
  if (readLabRecord(home, project) !== null) markStoppedByDown(home, project, repo)
  if (ended.kind === 'failed') return ended
  const stop = await stopAndHold(engine, home, project)
  return stop.kind === 'not_running' && ended.kind === 'ended' ? { kind: 'stopped' } : stop
}

/** {@link stopLab} without its job, which goes on. @param {Engine} engine @param {string} home @param {string} project */
export const stopAndHold = async (engine, home, project) =>
  held(engine, home, project, await stopContainers(engine, project, 'dependents_first'))

/**
 * {@link stopLab} for a lab of which this user may not read everything. Its containers stop, which takes no file. Whoever starts it is not
 * ended, and what Docker starts by itself cannot be written down, so it stays so.
 * @param {Engine} engine @param {string} home @param {string} project @param {string | null} repo @returns {Promise<LabStop>}
 */
async function stopUnread(engine, home, project, repo) {
  if (repo !== null && existsSync(recordPath(home, project))) markStoppedByDown(home, project, repo)
  return stopContainers(engine, project, 'dependents_first')
}

/** @param {Clock} ctx */
const stopPort = ctx => ({ ...osProcessPort, kill: (/** @type {number} */ pid) => osProcessPort.kill(pid, 'SIGTERM'), ...clockOf(ctx) })

/**
 * No lab waits for its turn any more, and nothing starts the next one. They still have to come back, with the next start of Kovo.
 * @param {Clock} ctx @param {string} home @returns {Promise<{ repos: string[], unsure: string | null }>} `repos`: the app folders of
 *   those that waited; `unsure`: why the job that starts the next one got no signal
 */
async function endTurns(ctx, home) {
  const waited = labsInLine(home)
  // First: a job that did not end starts nothing either then.
  for (const { project } of waited) endTurn(home, project)
  const ended = await endJob(home, LABS_JOB, stopPort(ctx), () => STOPPED_BY_DOWN, 'told')
  return { repos: waited.map(({ repo }) => repo), unsure: ended.kind === 'outlived' ? ended.unsure : null }
}

/**
 * @param {Clock} ctx @param {string} home @param {string} project @param {string} reason for the calls that wait for that job
 * @returns {Promise<{ kind: 'idle' | 'ended' } | Extract<LabStop, { kind: 'failed' }>>}
 */
async function endLabJob(ctx, home, project, reason) {
  const ended = await endJob(home, labJobOf(project), stopPort(ctx), () => reason, 'told')
  if (ended.kind === 'outlived' && ended.unsure !== null) return { kind: 'failed', reason: ended.unsure, isUnsure: true }
  if (ended.kind === 'outlived')
    return { kind: 'failed', reason: `its background job (process ${ended.record.pid}) is still running` }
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

/** What a call is told that waits for a job of Kovo while somebody uninstalls it. */
export const UNINSTALLED = 'Kovo was uninstalled meanwhile.'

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
  // First: whatever ends Kovo here, the next start puts them back.
  hold(home, project, { restarts: policies })
  await update(engine, '--restart', 'no', Object.keys(policies))
  return true
}

/**
 * Stop one lab, with its containers and data kept, so that nothing but a new start of it by somebody starts it: Docker starts a stopped
 * container with a policy again when it starts itself. A service stops before those it depends on.
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {string} project
 * @param {LabJob} job
 * @returns {Promise<LabStop>}
 */
export const restLab = async (ctx, engine, home, project, job) =>
  held(engine, home, project, await restUnlocked(ctx, engine, home, project, job, 'dependents_first'))

/**
 * {@link restLab} for what an earlier start left running of a lab that Kovo refuses to start: all services get the stop signal at once.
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
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {string} project @param {LabJob} job
 * @param {StopOrder} order @returns {Promise<LabStop>}
 */
async function restUnlocked(ctx, engine, home, project, job, order) {
  const ended = job === 'ours'
    ? { kind: /** @type {const} */ ('idle') }
    : await endLabJob(ctx, home, project, job === 'uninstalled' ? UNINSTALLED : job.stopped)
  if (ended.kind === 'failed' && !(job === 'uninstalled' && 'isUnsure' in ended)) return ended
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
 * too. Docker looks at the limits first when somebody starts a container. The networks come too late for that since Docker 28: by then it
 * has made a folder for each mount inside another one and for each missing source, wherever the path of the app leads now.
 * (https://github.com/moby/moby/blob/docker-v29.0.0/daemon/start.go, `ContainerStart`; `docker update` does not look at the two together.)
 * `docker restart` makes the missing sources before the runtime refuses the limit. An engine without swap limits (`docker info`) drops
 * this one for a container that has a memory limit: then only {@link KOVO_STARTS_IT} refuses the start.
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
  if (open.length > 0) hold(home, project, { locks: Object.fromEntries(open.map(({ id }) => [id, true])) })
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
  const swaps = Object.fromEntries(due.filter(({ memory }) => memory > 0).map(({ id, swap }) => [id, swap]))
  const unlimited = Object.fromEntries(due.filter(({ memory }) => memory <= 0).map(({ id }) => [id, /** @type {const} */ (-1)]))
  hold(home, project, { swaps, unlimited })
  await update(engine, '--memory-swap', String(REFUSED_SWAP), due.map(({ id }) => id))
}

/** Whether it runs now, or Docker is starting it. @param {LabContainer} container */
export const isOn = ({ state }) => !['created', 'exited', 'dead'].includes(state.Status)

/** Whether Docker may start it when it starts itself. @param {LabContainer} container */
export const startsByPolicy = container => !isDead(container) && hasPolicy(container)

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
 * After a stop that ended halfway, what runs on has no restart policies: the lab does not stand as its last start left it.
 * @param {string} home @param {string} project @param {LabStop} stop @returns {LabStop}
 */
function noHalfStop(home, project, stop) {
  if (stop.kind === 'failed') forgetStanding(home, project)
  return stop
}

/** @param {Pick<Engine, 'docker'>} engine @param {string} home @param {string} project @param {LabStop} stop @returns {Promise<LabStop>} */
async function held(engine, home, project, stop) {
  try {
    if (stop.kind !== 'failed') await startOnlyThroughKovo(engine, home, project)
    return noHalfStop(home, project, stop)
  } catch (error) {
    if (isQuestion(error)) throw error
    return noHalfStop(home, project, { kind: 'failed', reason: String(error?.message ?? error) })
  }
}

/**
 * Somebody starts the lab, and its containers are about to change: from now on it is the lab of the folder that is there, and Docker can
 * start its containers ({@link letStart}). Only here is it written down whose folder that is, also when the user said so. Until this
 * start has ended, the lab has to come back ({@link markComesBack}).
 * @param {Pick<Engine, 'docker'>} engine @param {string} home @param {string} project @param {string} repo
 * @param {string} labFile relative to `repo`
 * @param {import('./lab-folders.mjs').Place} [place] what was at `repo` when Kovo looked whether the lab may start (`placeToStart`). That
 *   is written down, so the look after the start finds a path that has come to lead elsewhere since
 * @returns {ReturnType<typeof letStart>}
 */
export async function beginStart(engine, home, project, repo, labFile, place = placeAt(repo)) {
  const begun = await letStart(engine, home, project)
  if (begun.kind === 'failed') return begun
  dropRestoreOfOther(home, project, place)
  recordStart(home, project, repo, labFile, place)
  forgetHeldInUpdate(home, project)
  // Before the user's own stop is forgotten. A lab of which nothing can be restored only a boot starts.
  if (isRestorable(home, project)) markComesBack(home, project, repo)
  else clearStoppedByDown(home, project)
  clearStoppedByUser(home, project)
  return begun
}

/**
 * Undo a hold. The policies come last, so that Docker starts nothing by itself before.
 * @param {Pick<Engine, 'docker'>} engine @param {LabContainer[]} refused of these the ones with {@link REFUSED_SWAP} have `swaps` again
 * @param {LabContainer[]} locked of these the ones that start only through Kovo do so no more
 * @param {Record<string, number>} swaps @param {Record<string, string>} restarts policy by the id of a container that is there
 */
async function putBack(engine, refused, locked, swaps, restarts) {
  for (const { id, memory, swap } of refused) {
    // Without a memory limit -1 is the same as none was set. With one, Docker's own choice is twice as much.
    if (swap === REFUSED_SWAP) await update(engine, '--memory-swap', String(memory > 0 ? swaps[id] || 2 * memory : -1), [id])
  }
  for (const { id } of locked.filter(startsOnlyThroughKovo)) {
    const left = await engine.docker(['network', 'disconnect', '-f', KOVO_STARTS_IT, id])
    if (left.code !== 0) throw new Error(`Docker cannot start the lab's containers yet: ${lastLine(left)}`)
  }
  const ids = Object.keys(restarts)
  for (const policy of new Set(Object.values(restarts)))
    await update(engine, '--restart', policy, ids.filter(id => restarts[id] === policy))
}

/**
 * The containers of a lab of the version before have all back that this one took in an update whose server never worked.
 * @param {Pick<Engine, 'docker'>} engine @param {string} home @param {string} project @returns {ReturnType<typeof giveBackTaken>}
 */
async function giveBackFromUpdate(engine, home, project) {
  const taken = heldInUpdate(home, project)
  if (taken === null || taken.isBack) return { kind: 'begun' }
  return giveBackTaken(engine, home, project, taken, () => noteBackFromUpdate(home, project, taken))
}

/**
 * The same after an update that worked, while the folder of the lab has stayed the same one.
 * @param {Pick<Engine, 'docker'>} engine @param {string} home @param {string} project @param {string | null} repo
 * @returns {ReturnType<typeof giveBackTaken>}
 */
async function giveBackSinceUpdate(engine, home, project, repo) {
  const taken = takenInSameFolder(home, project, repo)
  if (taken === null) return { kind: 'failed', reason: 'the folder at its path has just changed' }
  return giveBackTaken(engine, home, project, taken, () => forgetTakenSinceUpdate(home, project))
}

/**
 * Only what this version took: what the version before itself had taken stays taken. Cut off or refused by Docker, the next call does the
 * rest. @param {Pick<Engine, 'docker'>} engine @param {string} home @param {string} project
 * @param {import('./lab-folders.mjs').TakenById} taken @param {() => void} onBack they have it all
 * @returns {Promise<{ kind: 'begun' } | { kind: 'failed', reason: string }>}
 */
async function giveBackTaken(engine, home, project, { restarts, swaps, locks }, onBack) {
  try {
    const there = (await labContainers(engine, project)).filter(one => !isDead(one))
    const from = (/** @type {object} */ some) => there.filter(({ id }) => Object.hasOwn(some, id))
    const without = from(restarts).filter(one => !hasPolicy(one)).map(({ id }) => [id, restarts[id]])
    await putBack(engine, from(swaps), from(locks), swaps, Object.fromEntries(without))
    // Of one that is not there, in a Docker that Kovo has left for example, what is held stays on record.
    dropHeld(home, project, from(restarts).map(({ id }) => id), from(swaps).map(({ id }) => id))
    onBack()
    return { kind: 'begun' }
  } catch (error) {
    if (isQuestion(error)) throw error
    return { kind: 'failed', reason: String(error?.message ?? error) }
  }
}

/**
 * The start of an update's server has failed: {@link giveBackFromUpdate} for every lab. What Docker did not do stays on record, so
 * {@link heldLabs} names that lab. @param {Pick<Engine, 'docker'>} engine @param {string} home
 */
export async function giveLabsBack(engine, home) {
  for (const project of labsHeldInUpdate(home)) await giveBackFromUpdate(engine, home, project)
}

/**
 * The containers of the lab have the restart policies and limits of the lab file again, and Docker can start them
 * ({@link startOnlyThroughKovo}). When this fails, a lab that Kovo held is held again.
 * @param {Pick<Engine, 'docker'>} engine @param {string} home @param {string} project
 * @returns {Promise<{ kind: 'begun' } | { kind: 'failed', reason: string }>}
 */
export async function letStart(engine, home, project) {
  const [held, swaps] = [heldRestarts(home, project), heldSwaps(home, project)]
  let wasHeld = Object.keys(held).length > 0
  try {
    const containers = await labContainers(engine, project)
    const there = containers.map(({ id }) => id).filter(id => Object.hasOwn(held, id))
    wasHeld = there.length > 0 || containers.some(startsOnlyThroughKovo)
    await putBack(engine, containers, containers, swaps, Object.fromEntries(there.map(id => [id, held[id]])))
    dropHeld(home, project, containers.map(({ id }) => id))
    return { kind: 'begun' }
  } catch (error) {
    if (isQuestion(error)) throw error
    const { failure } = wasHeld ? await holdLab(engine, home, project) : { failure: null }
    const open = failure === null ? '' : ` Docker may start the lab by itself, because Kovo could not prevent that: ${failure}`
    return { kind: 'failed', reason: `${error?.message ?? error}${open}` }
  }
}

/**
 * @typedef {{ project: string, repo: string | null, why: { kind: 'unknown_folder' } | { kind: 'failed', reason: string } }} LabNotLetGo
 *   `unknown_folder`: nothing says that the folder at its path is still the lab's
 */

/**
 * Of a lab of the version before, with what this version took from it since the update: `as_before`, nothing of it is missing; `taken`,
 * and giving it back makes the lab what it was; `more`, something else holds it too, which nobody wrote down.
 * @param {import('./lab-folders.mjs').TakenById} taken @param {LabContainer[]} containers
 */
function standsSinceUpdate({ restarts, swaps, locks }, containers) {
  const isIn = (/** @type {object} */ some, /** @type {LabContainer} */ { id }) => Object.hasOwn(some, id)
  const there = containers.filter(one => !isDead(one))
  const [locked, refused] = [there.filter(startsOnlyThroughKovo), there.filter(({ swap }) => swap === REFUSED_SWAP)]
  if (!locked.every(one => isIn(locks, one)) || !refused.every(one => isIn(swaps, one))) return 'more'
  const isTaken = locked.length > 0 || refused.length > 0 || there.some(one => isIn(restarts, one) && !hasPolicy(one))
  return isTaken ? 'taken' : 'as_before'
}

/**
 * The labs of this Kovo that Docker does not start as their lab file says, because Kovo holds them.
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {boolean} ownEngine as for {@link stopRunningLabs}
 * @param {boolean} [stops] also those that Kovo will hold once it has stopped every lab
 * @returns {Promise<{ kind: 'read', mine: { project: string, repo: string | null, whose: 'own' | 'in_update' | 'since_update' }[],
 *   others: LabNotLetGo[] } | { kind: 'failed', reason: string }>}
 *   `mine`: `own`: it has a start record, and the folder of that start is at its path now. Else it is a lab of the version before, which
 *   this one held: `in_update`, whose server never worked, or `since_update`, and the folder at its path has been the same one since
 */
export async function heldLabs(ctx, engine, home, ownEngine, stops = false) {
  const found = await findLabs(ctx, engine, home, 'all')
  if (found.kind === 'failed') return found
  /** @type {Extract<Awaited<ReturnType<typeof heldLabs>>, { kind: 'read' }>} */
  const held = { kind: 'read', mine: [], others: [] }
  for (const project of found.projects) {
    const repo = labFolder(ctx, home, project)
    if (!ownEngine && repo === null && readLabRecord(home, project) === null) continue
    const taken = heldInUpdate(home, project)
    if (taken !== null) {
      // Once that is back, the lab is as the version before left it.
      if (!taken.isBack) held.mine.push({ project, repo, whose: 'in_update' })
      continue
    }
    try {
      const containers = await labContainers(engine, project)
      const isLocked = containers.some(one => startsOnlyThroughKovo(one) || one.swap === REFUSED_SWAP)
      const policies = heldRestarts(home, project)
      if (repo !== null && hasStartRecord(home, project) && isOwnFolder(home, project, repo)) {
        if (isLocked || containers.some(({ id }) => Object.hasOwn(policies, id))) held.mine.push({ project, repo, whose: 'own' })
        continue
      }
      const since = takenInSameFolder(home, project, repo)
      const stands = since === null ? 'more' : standsSinceUpdate(since, containers)
      if (stands === 'taken') held.mine.push({ project, repo, whose: 'since_update' })
      const willBeLocked = isLocked || (stops && containers.some(isOn))
      if (stands === 'more' && willBeLocked) held.others.push({ project, repo, why: { kind: 'unknown_folder' } })
    } catch (error) {
      if (isQuestion(error)) throw error
      held.others.push({ project, repo, why: { kind: 'failed', reason: String(error?.message ?? error) } })
    }
  }
  return held
}

/**
 * Before an older Kovo starts, which does not know the hold of this one: Docker can start every resting lab again, as its lab file says,
 * whose folder is surely still its own, and a lab that is still that Kovo's is as it left it. Cut off anywhere, the next call does the
 * rest, and a start of this Kovo instead holds the labs again (`lab-without-record.mjs`).
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {boolean} ownEngine
 * @returns {Promise<{ kind: 'done', left: LabNotLetGo[] } | { kind: 'failed', reason: string }>} `left`: those that stay held
 */
export async function letLabsGo(ctx, engine, home, ownEngine) {
  const held = await heldLabs(ctx, engine, home, ownEngine)
  if (held.kind === 'failed') return held
  const left = [...held.others]
  const giveBack = (/** @type {typeof held.mine[number]} */ { project, repo, whose }) => {
    switch (whose) {
      case 'own':
        markLetGo(home, project)
        return letStart(engine, home, project)
      case 'in_update':
        return giveBackFromUpdate(engine, home, project)
      case 'since_update':
        return giveBackSinceUpdate(engine, home, project, repo)
      default:
        return assertNever(whose, 'held lab')
    }
  }
  for (const lab of held.mine) {
    const { project, repo } = lab
    const begun = await giveBack(lab)
    if (begun.kind === 'failed') left.push({ project, repo, why: begun })
  }
  return { kind: 'done', left }
}

/** The background jobs that boot or restore a lab now. A lab that waits for its turn has none. @param {string} home @param {number} now */
export const runningLabJobs = (home, now) => runningJobs(home, now).filter(name => name.startsWith(LAB_JOB_PREFIX))

/** Is a lab being started, or does one wait for its turn? @param {string} home @param {number} now */
export const isStartingLabs = (home, now) => runningJobs(home, now).some(name => name === LABS_JOB || name.startsWith(LAB_JOB_PREFIX))

/** @param {string} name of a lab's job */
const projectOfJob = name => `${LAB_PROJECT_PREFIX}${name.slice(LAB_JOB_PREFIX.length)}`

/** @type {Record<'running' | 'all', string[][]>} `all`: also a stopped lab, and one of which only the data is left */
const LISTINGS = { running: [['ps']], all: [['ps', '-a'], ['volume', 'ls']] }

/**
 * The labs on the engine, and those that are being started.
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {'running' | 'all'} which
 * @returns {Promise<{ kind: 'read', projects: string[] } | { kind: 'failed', reason: string }>}
 */
async function findLabs(ctx, engine, home, which) {
  const jobs = runningLabJobs(home, ctx.now())
  const projects = new Set(jobs.map(projectOfJob))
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
 * The folders of setup's apps; null from a damaged setup file, which setup itself reports.
 * @param {Pick<Clock, 'now'>} ctx @param {string} home
 */
export function setupFolders(ctx, home) {
  try {
    return appFolders(loadSetupState(home, ctx.now()))
  } catch (error) {
    if (error instanceof CliError) return null
    throw error
  }
}

/**
 * The app folder of a lab on this computer; null when Kovo does not know it.
 * @param {Pick<Clock, 'now'>} ctx @param {string} home @param {string} project
 */
export function labFolder(ctx, home, project) {
  const remembered = rememberedLabFolders(home).find(lab => lab.project === project)
  if (remembered !== undefined) return remembered.repo
  // A lab an older Kovo booted. The record has the path the sandbox sees, which is another one where the sandbox has a copy.
  const record = readableLabFile(home, `${project}.json`) === null ? null : readLabRecord(home, project)
  const paths = [...(setupFolders(ctx, home) ?? []), record?.restore?.root ?? null]
  return paths.find(path => path !== null && labProjectName(path) === project) ?? null
}

/**
 * Stop every running lab of this Kovo (`kovo down`), and note that they have to come back. None waits for its turn any more.
 * @param {Clock} ctx @param {Engine} engine @param {string} home
 * @param {boolean} ownEngine nobody else has labs in this Docker; else only a lab this Kovo has written down is its own, or is starting
 * @returns {Promise<({ kind: 'done', labs: StoppedLab[] } | { kind: 'failed', reason: string }) & { unsure: string | null }>}
 *   `unsure`: why the job that starts labs in turn got no signal
 */
export async function stopRunningLabs(ctx, engine, home, ownEngine) {
  const first = await endTurns(ctx, home)
  let { unsure } = first
  const waited = new Set(first.repos)
  const running = await findLabs(ctx, engine, home, 'running')
  if (running.kind === 'failed') return { ...running, unsure }
  /** @type {StoppedLab[]} */
  const labs = []
  const stuck = new Set()
  const isOurs = (/** @type {string} */ project) =>
    ownEngine || labFolder(ctx, home, project) !== null || readLabRecord(home, project) !== null
  const note = (/** @type {string} */ name, /** @type {string | null} */ repo, /** @type {StoppedLab['stop']} */ stop) => {
    const at = labs.findIndex(lab => lab.name === name)
    labs.splice(at < 0 ? labs.length : at, 1, { name, repo, stop })
  }
  const stopOne = async (/** @type {string} */ project) => {
    if ((unreadableJob(home, labJobOf(project)) ?? unreadableLab(home, project)) !== null) {
      const repo = labFolder(ctx, home, project)
      const stop = await stopUnread(engine, home, project, repo)
      if (stop.kind === 'failed') stuck.add(project)
      note(repo ?? project, repo, stop)
      return
    }
    const task = readJob(home, labJobOf(project))?.task
    const starting = task?.kind === 'lab_boot' || task?.kind === 'lab_restore' ? task.repo : null
    // A first boot that has written nothing down yet: only its job is surely this Kovo's, and not what this Docker has under that name.
    const first = isOurs(project) ? null : await endLabJob(ctx, home, project, STOPPED_BY_DOWN)
    if (first?.kind === 'idle' && !isOurs(project)) return
    const repo = labFolder(ctx, home, project) ?? starting
    const stop = isOurs(project) ? await stopLab(ctx, engine, home, project, repo) : first?.kind === 'failed' ? first : STOPPED
    if (stop.kind === 'failed') stuck.add(project)
    note(repo ?? project, repo, stop)
  }
  for (const project of running.projects) await stopOne(project)
  // Another command, or the job that starts Kovo, can have started one meanwhile.
  const started = async () => {
    const turns = await endTurns(ctx, home)
    unsure = turns.unsure
    for (const repo of turns.repos) waited.add(repo)
    return runningLabJobs(home, ctx.now()).map(projectOfJob).filter(project => !stuck.has(project))
  }
  for (let more = await started(); more.length > 0; more = await started()) for (const project of more) await stopOne(project)
  await dropEndedStarts(ctx, home, null)
  const neverRan = [...waited].filter(repo => !labs.some(({ name }) => name === repo))
  return { kind: 'done', labs: [...labs, ...neverRan.map(repo => ({ name: repo, repo, stop: HAD_WAITED }))], unsure }
}

/**
 * Stop every lab of this Kovo and keep it for a later install (`kovo uninstall` without `--purge`). Until then nothing starts one.
 * @param {Clock} ctx @param {Engine} engine @param {string} home @param {(project: string) => boolean} isOurs
 * @returns {Promise<{ kind: 'done', labs: KeptLab[] } | { kind: 'failed', reason: string }>}
 */
export async function stopAndKeepLabs(ctx, engine, home, isOurs) {
  await endTurns(ctx, home)
  const found = await findLabs(ctx, engine, home, 'all')
  if (found.kind === 'failed') return found
  /** @type {KeptLab[]} */
  const labs = []
  for (const project of found.projects.filter(isOurs)) {
    const repo = labFolder(ctx, home, project)
    markKeptByUninstall(home, project, repo === null ? null : labBootedAt(loadSetupState(home, ctx.now()), repo))
    const stop = await restUnlocked(ctx, engine, home, project, 'uninstalled', 'dependents_first')
    labs.push({ project, repo, stop: noHalfStop(home, project, stop) })
  }
  await dropEndedStarts(ctx, home, null)
  return { kind: 'done', labs }
}
