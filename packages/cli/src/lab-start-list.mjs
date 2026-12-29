// The containers that a start of Kovo's Docker still has to start again (`runtime/linux-lab-shutdown.mjs`): the list on this
// computer, and the one in Kovo's own Linux VM. A lab that is stopped on purpose leaves the list first: else a start that is under
// way, or the next one, brings it back.
import * as fsp from 'node:fs/promises'
import { dirname } from 'node:path'
import { LAB_PROJECT_PREFIX, lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { linuxPaths, readOrNull } from './runtime/linux-host.mjs'
import { endEngineCommand } from './runtime/linux-engine-state.mjs'
import { launchScript, readLaunch, takeOffScript } from './runtime/linux-lab-shutdown.mjs'
import { livePid, vmPaths } from './runtime/linux-vm.mjs'
import { guestStartList } from './runtime/linux-vm-shutdown.mjs'
import { launchLine, sayChanges } from './runtime/stop-wait.mjs'
import { createContext } from './util.mjs'

/** How often Kovo looks how far the launch is that it waits for. */
const LAUNCH_POLL_MS = 1_000

/**
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {Pick<import('./lab-network.mjs').LabEngine, 'docker'> & Partial<Pick<import('./lab-network.mjs').LabEngine, 'sandbox'>>} Engine
 * @typedef {{ read: () => Promise<RunResult>, takeOff: (ids: string[]) => Promise<RunResult>, launching: () => Promise<RunResult>,
 *   force: () => Promise<string | null> }} StartList `read`: an id per line; `takeOff` waits for a launch under way, however long that
 *   takes; `launching`: what it launches (`readLaunch`); `force`: the command that ends that, null when Kovo does not know it
 * @typedef {{ kind: 'failed', reason: string }} Failed
 */

/** Without `sandbox` the engine's files are where they usually are: in the Kovo home. @param {string} home */
const usualSandbox = home => createContext({ homedir: dirname(home) })
/** @param {Engine} engine @param {string} home */
const sandboxOf = (engine, home) => ({ ...usualSandbox(home), ...engine.sandbox })

/** @param {Engine} engine @param {string} home @returns {Promise<StartList[]>} */
async function startLists(engine, home) {
  const { homedir, runner, env } = sandboxOf(engine, home)
  /** @param {string} cmd @param {string[]} args @param {{ timeoutMs?: number }} [options] */
  const exec = (cmd, args, options) => runner(cmd, args, { ...options, env })
  const { labsToStart } = linuxPaths(homedir, env)
  const host = /** @type {any} */ ({ fs: fsp, exec, env, homedir })
  /** @type {StartList[]} */
  const lists = [{
    read: async () => ({ code: 0, stdout: (await readOrNull(host, labsToStart)) ?? '', stderr: '' }),
    takeOff: ids => exec('sh', ['-c', takeOffScript(labsToStart, ids)]),
    launching: () => exec('sh', ['-c', launchScript(labsToStart)]),
    force: () => endEngineCommand(host),
  }]
  const vm = vmPaths(homedir)
  // A VM that does not run starts nothing, and without its port nothing reaches it.
  const sshPort = /"sshPort":(\d+)/.exec((await readOrNull(host, vm.runState)) ?? '')?.[1]
  const qemu = sshPort === undefined ? null : await livePid(host, vm)
  if (qemu !== null) lists.push({ ...guestStartList({ exec }, vm, Number(sshPort)), force: async () => `kill -KILL ${qemu}` })
  return lists
}

/**
 * The containers on one list that belong to a lab in this Docker, by lab. The other list is of another Docker, which has other ids.
 * @param {Engine} engine @param {StartList} list 
 * @returns {Promise<{ kind: 'read', labs: Map<string, string[]>, names: Map<string, string> } | Failed>} `names`: how to call each
 *   container of a lab, by its id
 */
async function labsOn(engine, list) {
  const listed = await list.read()
  if (listed.code !== 0) return { kind: 'failed', reason: lastLine(listed) }
  const [labs, names] = [new Map(), new Map()]
  for (const id of new Set(listed.stdout.split(/\s+/).filter(Boolean))) {
    const found = await engine.docker(['ps', '-a', '--filter', `id=${id}`, '--format', `{{.Label "${PROJECT_LABEL}"}} {{.Names}}`])
    if (found.code !== 0) return { kind: 'failed', reason: lastLine(found) }
    const [project, name = id.slice(0, 12)] = found.stdout.trimEnd().split(/\s+/)
    if (!project.startsWith(LAB_PROJECT_PREFIX)) continue
    labs.set(project, [...(labs.get(project) ?? []), id])
    names.set(id, `the container ${name} of the lab ${project}`)
  }
  return { kind: 'read', labs, names }
}

/**
 * The labs with a container that still has to start: `docker ps` does not have those of which none runs yet.
 * @param {Engine} engine @param {string} home @returns {Promise<{ kind: 'read', projects: string[] } | Failed>}
 */
export async function labsToStart(engine, home) {
  const projects = []
  for (const list of await startLists(engine, home)) {
    const on = await labsOn(engine, list)
    if (on.kind === 'failed') return on
    projects.push(...on.labs.keys())
  }
  return { kind: 'read', projects }
}

/**
 * Take containers off a list, and say what Kovo waits for as long as a start of Docker launches one: nothing but its end, or the user,
 * ends that wait. @param {ReturnType<typeof sandboxOf>} sandbox @param {StartList} list @param {string[]} ids
 * @param {Map<string, string>} names @returns {Promise<RunResult>}
 */
async function takeOffInTurn({ now, sleep, err }, list, ids, names) {
  const taking = list.takeOff(ids).then(result => ({ kind: /** @type {const} */ ('done'), result }))
  const orPoll = () => Promise.race([taking, sleep(LAUNCH_POLL_MS).then(() => ({ kind: /** @type {const} */ ('waits') }))])
  const say = sayChanges({ notice: event => event.kind === 'progress' && err(`[kovo] ${event.label}`) })
  // A start that names no container is one of an older Kovo.
  let launch = { id: '', since: now() }
  for (let waited = false; ; waited = true) {
    const turn = await orPoll()
    if (turn.kind === 'done') {
      if (waited && turn.result.code === 0) say("Kovo's Docker is done with that container; going on")
      return turn.result
    }
    const looked = await Promise.race([taking, list.launching().then(result => ({ kind: /** @type {const} */ ('looked'), result }))])
    if (looked.kind === 'done') continue
    const seen = readLaunch(looked.result.stdout, now())
    // The two clocks give another second at each look: the first one stands for this container.
    if (seen !== null && seen.id !== launch.id) launch = seen
    const container = names.get(launch.id) ?? 'a container'
    say(await launchLine({ container, since: launch.since, answers: looked.result.code === 0, force: list.force }, now()))
  }
}

/**
 * Take a lab off the list, before it is stopped. After that a start of Docker, under way or later, starts nothing of it.
 * @param {Engine} engine @param {string} home @param {string} project
 * @returns {Promise<{ kind: 'taken_off' } | { kind: 'not_listed' } | Failed>}
 */
export async function takeOffStartList(engine, home, project) {
  let listed = false
  for (const list of await startLists(engine, home)) {
    const on = await labsOn(engine, list)
    if (on.kind === 'failed') return failed(on.reason)
    const ids = on.labs.get(project)
    if (ids === undefined) continue
    const done = await takeOffInTurn(sandboxOf(engine, home), list, ids, on.names)
    if (done.code !== 0) return failed(lastLine(done))
    listed = true
  }
  return { kind: listed ? 'taken_off' : 'not_listed' }
}

/** @param {string} why @returns {Failed} */
const failed = why => ({ kind: 'failed', reason: `Kovo's Docker may start it again: ${why}` })
