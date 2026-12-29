// The containers that a start of Kovo's Docker still has to start again (`runtime/linux-lab-shutdown.mjs`): the list on this
// computer, and the one in Kovo's own Linux VM. A lab that is stopped on purpose leaves the list first: else a start that is under
// way, or the next one, brings it back.
import * as fsp from 'node:fs/promises'
import { dirname } from 'node:path'
import { LAB_PROJECT_PREFIX, lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { linuxPaths, readOrNull } from './runtime/linux-host.mjs'
import { START_TURN_MS, takeOffScript } from './runtime/linux-lab-shutdown.mjs'
import { livePid, vmPaths } from './runtime/linux-vm.mjs'
import { guestStartList } from './runtime/linux-vm-shutdown.mjs'
import { defaultRunner } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {Pick<import('./lab-network.mjs').LabEngine, 'docker'> & Partial<Pick<import('./lab-network.mjs').LabEngine, 'sandbox'>>} Engine
 * @typedef {{ read: () => Promise<RunResult>, takeOff: (ids: string[]) => Promise<RunResult> }} StartList `read`: an id per line
 * @typedef {{ kind: 'failed', reason: string }} Failed
 */

/** Without `sandbox` the engine's files are where they usually are: in the Kovo home. @param {string} home */
const usualSandbox = home => ({ homedir: dirname(home), runner: defaultRunner, env: process.env })

/** @param {Engine} engine @param {string} home @returns {Promise<StartList[]>} */
async function startLists(engine, home) {
  const { homedir, runner, env } = engine.sandbox ?? usualSandbox(home)
  /** @param {string} cmd @param {string[]} args @param {{ timeoutMs?: number }} [options] */
  const exec = (cmd, args, options) => runner(cmd, args, { ...options, env })
  const { labsToStart } = linuxPaths(homedir, env)
  const host = /** @type {any} */ ({ fs: fsp })
  const lists = [{
    read: async () => ({ code: 0, stdout: (await readOrNull(host, labsToStart)) ?? '', stderr: '' }),
    takeOff: ids => exec('sh', ['-c', takeOffScript(labsToStart, ids)], { timeoutMs: START_TURN_MS }),
  }]
  const vm = vmPaths(homedir)
  // A VM that does not run starts nothing, and without its port nothing reaches it.
  const sshPort = /"sshPort":(\d+)/.exec((await readOrNull(host, vm.runState)) ?? '')?.[1]
  if (sshPort !== undefined && (await livePid(host, vm)) !== null) lists.push(guestStartList({ exec }, vm, Number(sshPort)))
  return lists
}

/**
 * The containers on one list that belong to a lab in this Docker, by lab. The other list is of another Docker, which has other ids.
 * @param {Engine} engine @param {StartList} list @returns {Promise<{ kind: 'read', labs: Map<string, string[]> } | Failed>}
 */
async function labsOn(engine, list) {
  const listed = await list.read()
  if (listed.code !== 0) return { kind: 'failed', reason: lastLine(listed) }
  const labs = new Map()
  for (const id of new Set(listed.stdout.split(/\s+/).filter(Boolean))) {
    const found = await engine.docker(['ps', '-a', '--filter', `id=${id}`, '--format', `{{.Label "${PROJECT_LABEL}"}}`])
    if (found.code !== 0) return { kind: 'failed', reason: lastLine(found) }
    const project = found.stdout.split(/\s+/).find(name => name.startsWith(LAB_PROJECT_PREFIX))
    if (project !== undefined) labs.set(project, [...(labs.get(project) ?? []), id])
  }
  return { kind: 'read', labs }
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
    const done = await list.takeOff(ids)
    if (done.code !== 0) return failed(done.stderr.trim() === '' ? 'one of its containers is still starting' : lastLine(done))
    listed = true
  }
  return { kind: listed ? 'taken_off' : 'not_listed' }
}

/** @param {string} why @returns {Failed} */
const failed = why => ({ kind: 'failed', reason: `Kovo's Docker may start it again: ${why}` })
