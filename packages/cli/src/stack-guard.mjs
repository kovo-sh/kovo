// What stands between a compose command of the Kovo stack and the user's own things in the same Docker (`stack-owner.mjs`
// says whose each one is). Compose's own option for removing orphans takes every container of the project name, so no stack
// command uses it: Kovo removes the containers an older version left one by one.
//
//   up            stops with an error when compose would start using something that is not Kovo's
//   stop, down    left to compose, unless it would reach something that is not Kovo's: then Kovo's own things go one by one
//   a new stack   takes the first project name that nothing else has: `kovo`, `kovo-2`, ...
import { SERVICE_LABEL } from './lab-network.mjs'
import { DEFAULT_PROJECT, SERVICES, dataVolumeName } from './stack-files.mjs'
import {
  isForeign, isStackContainer, leftAloneNote, nameThings, readEngine, stackFullNames, stackNetworkOwner,
  stackThings, stackVolumeOwner,
} from './stack-owner.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {{ code: number, stdout: string, stderr: string }} RunResult
 * @typedef {import('./stack-owner.mjs').StackNames} StackNames
 * @typedef {import('./stack-owner.mjs').EngineState} EngineState
 * @typedef {import('./stack-owner.mjs').Container} Container
 * @typedef {{ names: StackNames, docker: (args: string[]) => Promise<RunResult>,
 *   compose: (args: string[]) => Promise<RunResult> }} StackPort `compose`: a compose command on the stack's files
 */

/** Nothing shows whose it is, and the stack does not use it. @param {import('./stack-owner.mjs').StackThing} thing */
const isUnproven = thing => thing.owner === 'unsure' && !thing.inUse

/** @param {string} what @param {RunResult} res */
const failure = (what, res) =>
  new CliError(`${what} failed (exit ${res.code}): ${String(res.stderr || res.stdout).trim()}`, { hint: 'Run `kovo doctor` to diagnose Docker.' })

/**
 * The services of the stack's files, those of a profile that is off included. Compose is only asked when a container has
 * another service than the bundled file: one of `compose.override.yml`, of an older Kovo, or of the user's project.
 * @param {StackPort} port @param {EngineState} state @returns {Promise<string[]>}
 */
async function stackServices({ names, compose }, state) {
  if (stackThings(state, names).every(({ what, service }) => what !== 'container' || SERVICES.includes(service))) return [...SERVICES]
  const res = await compose(['--profile', '*', 'config', '--services'])
  if (res.code !== 0) throw failure('`docker compose config`', res)
  return res.stdout.split(/\s+/).filter(Boolean)
}

/**
 * Remove the containers of this stack whose service its files no longer have.
 * @param {StackPort} port @param {EngineState} state @param {string[]} services
 */
async function removeOldServices({ names, docker }, state, services) {
  const old = state.containers.filter(c => isStackContainer(c, names) && !services.includes(c.labels[SERVICE_LABEL])).map(c => c.id)
  if (old.length === 0) return
  for (const args of [['container', 'stop', ...old], ['container', 'rm', '-f', ...old]]) {
    const res = await docker(args)
    if (res.code !== 0) throw failure(`\`docker container ${args[1]}\` of an old Kovo service`, res)
  }
}

/**
 * Before `compose up`: refuse what compose would recreate, join or write to although it is not Kovo's, and remove what an
 * older Kovo left. What the stack already shares with the user's project (an older Kovo did that) stays as it is.
 * @param {StackPort} port @returns {Promise<string | null>} what was left alone, as a sentence
 */
export async function prepareUp(port) {
  const { names } = port
  const state = await readEngine(port.docker)
  const services = await stackServices(port, state)
  // An empty `default` network may be the user's too, but there is nothing in it to touch.
  const suspect = stackThings(state, names).filter(thing => isForeign(thing) || (thing.what === 'volume' && isUnproven(thing)))
  const needed = { ...stackFullNames(names.project), container: services.map(service => `${names.project}-${service}-1`) }
  const clashes = suspect.filter(({ what, name, service, inUse }) => !inUse && (needed[what].includes(name) || services.includes(service)))
  if (clashes.length > 0) {
    const command = 'kovo setup --json'
    const fix = 'Kovo left it alone. Give that project another name (`docker compose -p <name>` in its folder), or, if you do not ' +
      'need it, remove it from Docker'
    throw new CliError(
      `Kovo did not start, because Docker has something of yours under a name that Kovo needs: ${nameThings(clashes)}.`,
      { hint: `${fix}. Then run \`${command}\` again.`, remediation: [{ code: 'docker_name_clash', message: `${fix}. Then continue`, command }] },
    )
  }
  await removeOldServices(port, state, services)
  return leftAloneNote(suspect.filter(thing => thing.what !== 'volume'))
}

/**
 * `compose stop` or `compose down [--volumes]` that reaches only Kovo's own things.
 * @param {StackPort} port @param {string[]} args @param {() => Promise<RunResult>} run the compose command itself
 * @returns {Promise<RunResult & { leftAlone: string | null, dataLeft: boolean }>} `leftAlone`: what stays because it is not
 *   Kovo's, as a sentence; `dataLeft`: `--volumes` was asked, and Kovo left the data volume there
 */
export async function stopOrDown(port, args, run) {
  const { names, docker } = port
  const down = args[0] === 'down'
  const state = await readEngine(docker)
  const own = state.containers.filter(c => isStackContainer(c, names))
  /** @param {(c: Container) => boolean} uses */
  const others = uses => state.containers.some(c => uses(c) && !own.includes(c))
  const things = stackThings(state, names)
  const networks = state.networks.filter(n => stackNetworkOwner(n, state, names) === 'ours')
  const shared = networks.filter(n => others(c => c.networks.includes(n.name)))
  if (!things.some(thing => isForeign(thing) || isUnproven(thing)) && shared.length === 0) {
    if (down) await removeOldServices(port, state, await stackServices(port, state))
    return { ...(await run()), leftAlone: null, dataLeft: false }
  }

  const removed = new Set()
  /** @param {'container' | 'network' | 'volume'} what @param {string[]} command @param {{ id?: string, name: string }[]} rows */
  const each = async (what, command, rows) => {
    if (rows.length === 0) return
    const res = await docker([what, ...command, ...rows.map(row => row.id ?? row.name)])
    if (res.code !== 0) throw failure(`\`docker ${what} ${command.join(' ')}\``, res)
    for (const row of rows) removed.add(`${what} ${row.name}`)
  }
  await each('container', ['stop'], own)
  if (down) {
    await each('container', ['rm', '-f'], own)
    await each('network', ['rm'], networks.filter(n => !shared.includes(n)))
    const volumes = state.volumes.filter(v => stackVolumeOwner(v, state, names) === 'ours' && !others(c => c.volumes.includes(v.name)))
    if (args.includes('--volumes')) await each('volume', ['rm'], volumes)
  }
  // Volumes stay without `--volumes`, and with it `cmdDown` says who holds the data.
  const left = things.filter(thing =>
    isForeign(thing) || (down && thing.what === 'network' && !removed.has(`network ${thing.name}`)) ||
    (args.includes('--volumes') && thing.owner === 'unsure'))
  const data = dataVolumeName(names.project)
  const dataLeft = args.includes('--volumes') && state.volumes.some(v => v.name === data) && !removed.has(`volume ${data}`)
  return { code: 0, stdout: '', stderr: '', leftAlone: leftAloneNote(left), dataLeft }
}

/**
 * The compose project of a new stack: the first name under which the engine has nothing, or only what this Kovo home's
 * earlier stack left.
 * @param {{ home: string, docker: StackPort['docker'] }} input @returns {Promise<string>}
 */
export async function freeProject({ home, docker }) {
  const state = await readEngine(docker)
  const isFree = project => stackThings(state, { home, project }).every(thing => thing.owner === 'ours')
  let project = DEFAULT_PROJECT
  for (let n = 2; !isFree(project); n++) project = `${DEFAULT_PROJECT}-${n}`
  return project
}
