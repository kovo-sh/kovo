// Whose the containers, networks and volumes of the Kovo stack's compose project are. Compose goes by the project name
// alone, and the user can have a project with that name too (one in a folder called `kovo`). Kovo only removes, changes or
// starts using what it can prove is its own:
//
//   a container   Compose recorded this Kovo home as its project folder
//   a volume      it has the compose key of one of Kovo's volumes, and no container of the user's project alone uses it
//   a network     it has the name of one of Kovo's networks, a container of the stack is in it (or its compose key is one
//                 only Kovo uses), and no container of the user's project is
//
// Another Kovo (a second install, a source checkout) can have the same names. While one is there, only what a container of
// this stack uses is this Kovo's.
import { realpathSync } from 'node:fs'
import { KOVO_SERVICE, lastLine, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { COPIES_NETWORKS, COPIES_VOLUMES, dataVolumeName, scratchVolumeName, SERVICES } from './stack-files.mjs'
import { CliError } from './util.mjs'
import { KOVO_IMAGE_REPOSITORY, WORKER_IMAGE_REPOSITORY } from './version.mjs'
import { splitForCommandLine } from './windows-command-line.mjs'

/**
 * @typedef {(args: string[], options?: { timeoutMs?: number }) => Promise<{ code: number, stdout: string, stderr: string }>} Docker
 * @typedef {Record<string, string>} Labels
 * @typedef {{ id: string, name: string, image: string, ref: string, labels: Labels, created: string, volumes: string[],
 *   networks: string[], restarting: boolean, stopped: boolean, startedAt: string, restarts: number }} Container
 *   `image`: the image id; `ref`: the image as the container was asked to run it;
 *   `restarting`: its program ended, and Docker waits to start it again; `stopped`: it does not run, and that is all Docker knows;
 *   `restarts`: how many times Docker started it again by itself
 * @typedef {{ name: string, labels: Labels, created: string }} Volume
 * @typedef {{ name: string, labels: Labels }} Network
 * @typedef {{ containers: Container[], volumes: Volume[], networks: Network[] }} EngineState
 * @typedef {'ours' | 'unsure' | 'foreign'} Owner `unsure`: it has a name of Kovo's or the stack uses it, and nothing shows whose it is
 * @typedef {{ home: string, project: string }} StackNames `home`: the Kovo home as the engine's compose sees it;
 *   `project`: the compose project of the stack
 * @typedef {{ what: 'container' | 'network' | 'volume', name: string, owner: Owner, from: string | null,
 *   service: string | null, inUse: boolean }} StackThing something under the stack's project name, or with the full name of
 *   one of Kovo's things. `from`: the folder of its project; `service`: a container's compose service; `inUse`: a container
 *   of the stack uses it
 */

const VOLUME_LABEL = 'com.docker.compose.volume'
const NETWORK_LABEL = 'com.docker.compose.network'
export const WORKING_DIR_LABEL = 'com.docker.compose.project.working_dir'
/** The volumes and networks of `assets/docker-compose.yml`, by their compose key, and the volumes of `docker-compose-copies.yml`. */
const VOLUME_KEYS = ['kovo_data', 'kovo_scratch', ...COPIES_VOLUMES]
const SOCKET_NETWORK = 'docker_socket_net'
const NETWORK_KEYS = ['default', SOCKET_NETWORK]
/** The keys only Kovo uses. */
const KOVO_NETWORK_KEYS = [SOCKET_NETWORK, ...COPIES_NETWORKS]
/** Something listed a moment ago that is gone by now (other software uses this engine too). */
const VANISHED = /no such|not found/i

const DOCTOR = { hint: 'Run `kovo doctor` to diagnose Docker.' }
const words = text => String(text ?? '').split(/\s+/).filter(Boolean)
/** @param {Labels} labels */
export const isKovoLabelled = labels => Object.keys(labels).some(key => key.startsWith('dev.kovo.') || key === 'kovo.owner_pid')

/**
 * Every object a listing names, inspected. Throws when the engine does not answer: "nothing found" is only said when the
 * engine said it.
 * @param {Docker} docker @param {string} what @param {string[]} list @param {string[]} inspect @returns {Promise<any[]>}
 */
export async function inspected(docker, what, list, inspect) {
  const listed = await docker(list)
  if (listed.code !== 0) throw new CliError(`Docker could not list its ${what}: ${lastLine(listed)}`, DOCTOR)
  const ids = [...new Set(words(listed.stdout))]
  if (ids.length === 0) return []
  const found = []
  // The user's own Docker may hold hundreds of images and volumes, each with a name of 64 characters or more.
  for (const some of splitForCommandLine(inspect, ids)) {
    const res = await docker([...inspect, ...some])
    const errors = String(res.stderr ?? '').split('\n').filter(line => line.trim() !== '')
    if (res.code !== 0 && !(errors.length > 0 && errors.every(line => VANISHED.test(line))))
      throw new CliError(`Docker could not describe its ${what}: ${lastLine(res)}`, DOCTOR)
    found.push(...res.stdout.split('\n').filter(line => line.trim() !== '' && line.trim() !== '[]').map(line => JSON.parse(line)))
  }
  return found
}

/** Only what is needed: a container's environment holds secrets. */
const CONTAINER_FORMAT =
  '{"Id":{{json .Id}},"Name":{{json .Name}},"Image":{{json .Image}},"Ref":{{json .Config.Image}},' +
  '"Labels":{{json .Config.Labels}},"Created":{{json .Created}},"Restarting":{{json .State.Restarting}},' +
  '"Running":{{json .State.Running}},"StartedAt":{{json .State.StartedAt}},"Restarts":{{json .RestartCount}},' +
  '"Mounts":{{json .Mounts}},"Networks":{{json .NetworkSettings.Networks}}}'

/** @param {Docker} docker @param {string[]} which options of `docker ps` @returns {Promise<Container[]>} */
async function readContainers(docker, which) {
  const rows = await inspected(docker, 'containers', ['ps', ...which, '--no-trunc'], ['container', 'inspect', '--format', CONTAINER_FORMAT])
  return rows.map(c => ({
    id: c.Id,
    name: c.Name.replace(/^\//, ''),
    image: c.Image,
    ref: c.Ref,
    labels: c.Labels ?? {},
    created: c.Created,
    volumes: (c.Mounts ?? []).filter(m => m.Type === 'volume').map(m => m.Name),
    networks: Object.keys(c.Networks ?? {}),
    restarting: c.Restarting === true,
    stopped: c.Running === false,
    startedAt: c.StartedAt ?? '',
    restarts: c.Restarts ?? 0,
  }))
}

/** @param {Docker} docker @returns {Promise<EngineState>} */
export async function readEngine(docker) {
  const containers = await readContainers(docker, ['-aq'])
  const volumes = await inspected(docker, 'volumes', ['volume', 'ls', '-q'], ['volume', 'inspect', '--format', '{{json .}}'])
  const networks = await inspected(
    docker, 'networks', ['network', 'ls', '-q', '--no-trunc'],
    ['network', 'inspect', '--format', '{"Name":{{json .Name}},"Labels":{{json .Labels}}}'],
  )
  return {
    containers,
    volumes: volumes.map(v => ({ name: v.Name, labels: v.Labels ?? {}, created: v.CreatedAt ?? '' })),
    networks: networks.map(n => ({ name: n.Name, labels: n.Labels ?? {} })),
  }
}

/** The names Docker shows for what the bundled compose file makes. @param {string} project */
export const stackFullNames = project => ({
  container: SERVICES.map(service => `${project}-${service}-1`),
  network: NETWORK_KEYS.map(key => `${project}_${key}`),
  volume: [dataVolumeName(project), scratchVolumeName(project)],
})

/** The folder without its symlinks; a folder that is not on this computer (any more) as it is. @param {string} folder */
function realFolder(folder) {
  try {
    return realpathSync(folder)
  } catch {
    return folder
  }
}

/** Compose made this container for the stack of this Kovo home, now or in an older version. @param {Container} c @param {StackNames} names */
export function isStackContainer(c, { home, project }) {
  const folder = c.labels[WORKING_DIR_LABEL]
  return c.labels[PROJECT_LABEL] === project && folder !== undefined && (folder === home || realFolder(folder) === realFolder(home))
}

/**
 * What Docker says about the server of this Kovo home. A container of the user's own project can have its project and service name.
 * Docker counts a container whose program ended and that waits for its next start among those that run: no server runs in it.
 * @typedef {{ kind: 'none' } | { kind: 'off', restarting: boolean } | { kind: 'up', startedAt: string, restarts: number }} StackServer
 *   `off`: its container is there and no program runs in it; `restarting`: Docker starts it again by itself
 * Throws when the engine does not say. @param {Docker} docker @param {StackNames} names @returns {Promise<StackServer>}
 */
export async function stackServer(docker, names) {
  const labels = [`label=${PROJECT_LABEL}=${names.project}`, `label=${SERVICE_LABEL}=${KOVO_SERVICE}`]
  const found = await readContainers(docker, ['-aq', ...labels.flatMap(label => ['--filter', label])])
  const own = found.filter(c => isStackContainer(c, names))
  const up = own.find(c => !c.restarting && !c.stopped)
  if (up) return { kind: 'up', startedAt: up.startedAt, restarts: up.restarts }
  return own.length === 0 ? { kind: 'none' } : { kind: 'off', restarting: own.some(c => c.restarting) }
}

/** @param {Container} c @param {StackNames} names a container of the user's own project with the stack's project name */
const isNamesake = (c, names) => c.labels[PROJECT_LABEL] === names.project && !isStackContainer(c, names)

/** `<repository>` of an image reference. @param {string} ref */
export const repositoryOf = ref => ref.replace(/@.*$/, '').replace(/:[^:/]*$/, '')
/** An image Kovo publishes. @param {string} ref */
export const isKovoRef = ref => [KOVO_IMAGE_REPOSITORY, WORKER_IMAGE_REPOSITORY].includes(repositoryOf(ref))

/** A container of the Kovo stack with this project name. @param {Container} c @param {StackNames} names */
const inStack = (c, names) => c.labels[PROJECT_LABEL] === names.project && SERVICES.includes(c.labels[SERVICE_LABEL])

/**
 * A container named like one of the stack's that a Kovo made: the user's own project can have a service called `kovo`.
 * @param {Container} c @param {StackNames} names
 */
const isKovoMade = (c, names) =>
  c.labels[SERVICE_LABEL] !== 'kovo' || isKovoRef(c.ref) || c.volumes.includes(dataVolumeName(names.project))

/** A stack container of another Kovo with the same names. @param {Container} c @param {StackNames} names */
export const isOtherKovos = (c, names) => inStack(c, names) && !isStackContainer(c, names) && isKovoMade(c, names)

/**
 * The folder of another Kovo whose server is on this engine under the same names (a source checkout, a second install);
 * null when there is none. Its volumes have the same names as this one's.
 * @param {EngineState} state @param {StackNames} names @returns {string | null}
 */
export function otherKovo(state, names) {
  const other = state.containers.find(c => isOtherKovos(c, names))
  return other === undefined ? null : (other.labels[WORKING_DIR_LABEL] ?? other.name)
}

/**
 * The folder of another Kovo when only that one has containers here: then a compose command of this Kovo would reach the
 * other's things alone. Null when there is none, or when this Kovo has containers too: then each thing is judged on its own.
 * @param {EngineState} state @param {StackNames} names @returns {string | null}
 */
export const onlyOtherKovo = (state, names) =>
  state.containers.some(c => isStackContainer(c, names)) ? null : otherKovo(state, names)

/** The server of a Kovo from another folder, whatever its project name. @param {Container} c @param {StackNames} names */
const isServerElsewhere = (c, names) => {
  const project = c.labels[PROJECT_LABEL]
  return project !== undefined && c.labels[SERVICE_LABEL] === 'kovo' && !isStackContainer(c, { ...names, project }) &&
    (isKovoRef(c.ref) || c.volumes.includes(dataVolumeName(project)))
}

/**
 * The folder of another Kovo on this engine, also one with a project name of its own: a second install gets `kovo-2`
 * (`freeProject`). Its stack is told apart by that name, its labs are not. Null when there is none.
 * @param {EngineState} state @param {StackNames} names @returns {string | null}
 */
export function kovoBeside(state, names) {
  const same = otherKovo(state, names)
  if (same !== null) return same
  const server = state.containers.find(c => isServerElsewhere(c, names))
  return server === undefined ? null : (server.labels[WORKING_DIR_LABEL] ?? server.name)
}

/** @param {Volume} volume @param {EngineState} state @param {StackNames} names @returns {Owner} */
export function stackVolumeOwner({ name, labels }, state, names) {
  const users = state.containers.filter(c => c.volumes.includes(name))
  const used = users.some(c => isStackContainer(c, names))
  const project = labels[PROJECT_LABEL]
  // Docker creates a volume without labels when a container asks for one that is not there yet.
  if (project === undefined) {
    if (!stackFullNames(names.project).volume.includes(name)) return 'foreign'
    if (used) return 'ours'
    if (users.some(c => isKovoLabelled(c.labels))) return otherKovo(state, names) === null ? 'ours' : 'unsure'
    return users.length > 0 ? 'foreign' : 'unsure'
  }
  if (project !== names.project) return 'foreign'
  // One that the user's `compose.override.yml` gave the stack: theirs, or made for it.
  if (!VOLUME_KEYS.includes(labels[VOLUME_LABEL])) return used ? 'unsure' : 'foreign'
  if (used) return 'ours'
  if (users.some(c => isNamesake(c, names))) return 'foreign'
  return otherKovo(state, names) === null ? 'ours' : 'unsure'
}

/** @param {Network} network @param {EngineState} state @param {StackNames} names @returns {Owner} */
export function stackNetworkOwner({ name, labels }, state, names) {
  if (labels[PROJECT_LABEL] !== names.project) return 'foreign'
  const users = state.containers.filter(c => c.networks.includes(name))
  if (users.some(c => isNamesake(c, names))) return 'foreign'
  const used = users.some(c => isStackContainer(c, names))
  const known = [...stackFullNames(names.project).network, ...COPIES_NETWORKS.map(key => `${names.project}_${key}`)]
  if (!known.includes(name)) return used ? 'unsure' : 'foreign'
  if (used) return 'ours'
  return KOVO_NETWORK_KEYS.includes(labels[NETWORK_LABEL]) && otherKovo(state, names) === null ? 'ours' : 'unsure'
}

/**
 * Everything on the engine that a compose command for the stack could take for the stack's.
 * @param {EngineState} state @param {StackNames} names @returns {StackThing[]}
 */
export function stackThings(state, names) {
  const { project } = names
  const own = state.containers.filter(c => isStackContainer(c, names))
  const full = stackFullNames(project)
  /** @param {string[]} reserved */
  const named = reserved => (/** @type {{ name: string, labels: Labels }} */ row) =>
    row.labels[PROJECT_LABEL] === project || reserved.includes(row.name)
  return [
    ...state.containers.filter(named(full.container)).map(c => ({
      what: /** @type {const} */ ('container'),
      name: c.name,
      owner: /** @type {Owner} */ (own.includes(c) ? 'ours' : 'foreign'),
      from: c.labels[WORKING_DIR_LABEL] ?? null,
      service: c.labels[SERVICE_LABEL] ?? null,
      inUse: own.includes(c),
    })),
    ...state.networks.filter(named(full.network)).map(n => ({
      what: /** @type {const} */ ('network'),
      name: n.name,
      owner: stackNetworkOwner(n, state, names),
      from: null,
      service: null,
      inUse: own.some(c => c.networks.includes(n.name)),
    })),
    ...state.volumes.filter(named(full.volume)).map(v => ({
      what: /** @type {const} */ ('volume'),
      name: v.name,
      owner: stackVolumeOwner(v, state, names),
      from: null,
      service: null,
      inUse: own.some(c => c.volumes.includes(v.name)),
    })),
  ]
}

/** `the container kovo-site-1 (from /home/me/kovo), the network kovo_default`. @param {StackThing[]} things */
export const nameThings = things =>
  things.map(({ what, name, from }) => `the ${what} ${name}${from === null ? '' : ` (from ${from})`}`).join(', ')

/** What stays because it is not Kovo's, as a sentence; null when there is nothing. @param {StackThing[]} things */
export const leftAloneNote = things =>
  things.length === 0 ? null : `Kovo left alone what is not its own in Docker, although the names look like Kovo's: ${nameThings(things)}.`

/** @param {StackThing} thing */
export const isForeign = thing => thing.owner === 'foreign'
