// What Kovo has in a Docker engine that is not its own, read from the engine itself, and whose each thing is. A purge
// removes only what is certainly this Kovo's (`ours`). A thing that carries Kovo's label but may belong to another Kovo on
// the same engine is `unsure`: it is named, never removed. Everything else is `foreign` and is not mentioned.
import { BUILD_LABEL, GATE_IMAGE } from './lab-egress.mjs'
import { BUILDKIT_IMAGE } from './lab-build.mjs'
import { RELAY_LABEL } from './lab-engine.mjs'
import { LAB_PROJECT_PREFIX, lastLine, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { SUPABASE_IMAGES } from './lab-supabase.mjs'
import { SERVICES, dataVolumeName } from './stack-files.mjs'
import { KOVO_IMAGE_REPOSITORY, WORKER_IMAGE_REPOSITORY } from './version.mjs'

/**
 * @typedef {(args: string[]) => Promise<{ code: number, stdout: string, stderr: string }>} Docker
 * @typedef {Record<string, string>} Labels
 * @typedef {{ id: string, name: string, image: string, ref: string, labels: Labels, created: string, volumes: string[],
 *   networks: string[] }} Container `image`: the image id; `ref`: the image as the container was asked to run it
 * @typedef {{ name: string, labels: Labels, created: string }} Volume
 * @typedef {{ name: string, labels: Labels }} Network
 * @typedef {{ id: string, tags: string[], digests: string[], labels: Labels, layers: string[], size: number, tagged: string }}
 *   Image `tagged`: when this engine got the image's name (its pull or build)
 * @typedef {{ containers: Container[], volumes: Volume[], networks: Network[] }} EngineState
 * @typedef {'ours' | 'unsure' | 'foreign'} Owner
 * @typedef {{ home: string, project: string, kovoImage: string, workerImage: string }} KovoNames `project`: the compose
 *   project of the Kovo stack
 */

const VOLUME_LABEL = 'com.docker.compose.volume'
const WORKING_DIR_LABEL = 'com.docker.compose.project.working_dir'
/** The volumes of `assets/docker-compose.yml`; the second has a fixed name, without the project in front. */
const DATA_VOLUME = 'kovo_data'
const SCRATCH_VOLUME = 'kovo_scratch'
/** The builder of a lab's images: its container and its cache volume carry no label, only this name. */
const LAB_BUILDER = new RegExp(`^buildx_buildkit_${LAB_PROJECT_PREFIX}.+-build\\d+(?:_state)?$`)
/** Something listed a moment ago that is gone by now (other software uses this engine too). */
const VANISHED = /no such|not found/i

const words = text => String(text ?? '').split(/\s+/).filter(Boolean)
const isLab = project => typeof project === 'string' && project.startsWith(LAB_PROJECT_PREFIX)
const isKovoLabelled = labels => Object.keys(labels).some(key => key.startsWith('dev.kovo.') || key === 'kovo.owner_pid')
const labProjectOf = labels => [labels[PROJECT_LABEL], labels[RELAY_LABEL], labels[BUILD_LABEL]].find(isLab)

/**
 * Every object a listing names, inspected. Throws when the engine does not answer: "nothing found" is only said when the
 * engine said it.
 * @param {Docker} docker @param {string} what @param {string[]} list @param {string[]} inspect @returns {Promise<any[]>}
 */
async function inspected(docker, what, list, inspect) {
  const listed = await docker(list)
  if (listed.code !== 0) throw new Error(`Docker could not list its ${what}: ${lastLine(listed)}`)
  const ids = [...new Set(words(listed.stdout))]
  if (ids.length === 0) return []
  const res = await docker([...inspect, ...ids])
  const errors = String(res.stderr ?? '').split('\n').filter(line => line.trim() !== '')
  if (res.code !== 0 && !(errors.length > 0 && errors.every(line => VANISHED.test(line))))
    throw new Error(`Docker could not describe its ${what}: ${lastLine(res)}`)
  return res.stdout.split('\n').filter(line => line.trim() !== '' && line.trim() !== '[]').map(line => JSON.parse(line))
}

/** Only what is needed: a container's environment holds secrets. */
const CONTAINER_FORMAT =
  '{"Id":{{json .Id}},"Name":{{json .Name}},"Image":{{json .Image}},"Ref":{{json .Config.Image}},' +
  '"Labels":{{json .Config.Labels}},"Created":{{json .Created}},"Mounts":{{json .Mounts}},"Networks":{{json .NetworkSettings.Networks}}}'

/** @param {Docker} docker @returns {Promise<Container[]>} */
async function readContainers(docker) {
  const rows = await inspected(docker, 'containers', ['ps', '-aq', '--no-trunc'], ['container', 'inspect', '--format', CONTAINER_FORMAT])
  return rows.map(c => ({
    id: c.Id,
    name: c.Name.replace(/^\//, ''),
    image: c.Image,
    ref: c.Ref,
    labels: c.Labels ?? {},
    created: c.Created,
    volumes: (c.Mounts ?? []).filter(m => m.Type === 'volume').map(m => m.Name),
    networks: Object.keys(c.Networks ?? {}),
  }))
}

/** @param {Docker} docker @returns {Promise<EngineState>} */
export async function readEngine(docker) {
  const containers = await readContainers(docker)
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

/** Every image, untagged ones included. @param {Docker} docker @returns {Promise<Image[]>} */
export async function readImages(docker) {
  const rows = await inspected(docker, 'images', ['image', 'ls', '-aq', '--no-trunc'], ['image', 'inspect', '--format', '{{json .}}'])
  return rows.map(i => ({
    id: i.Id,
    tags: (i.RepoTags ?? []).filter(tag => !tag.startsWith('<none>')),
    digests: (i.RepoDigests ?? []).filter(digest => !digest.startsWith('<none>')),
    labels: i.Config?.Labels ?? {},
    layers: i.RootFS?.Layers ?? [],
    size: i.Size ?? 0,
    tagged: i.Metadata?.LastTagTime ?? '',
  }))
}

/** A container of the Kovo stack with this project name. @param {Container} c @param {KovoNames} names */
const inStack = (c, names) => c.labels[PROJECT_LABEL] === names.project && SERVICES.includes(c.labels[SERVICE_LABEL])

/**
 * The folder of another Kovo whose server is on this engine under the same names (a source checkout, a second install);
 * null when there is none. Its volumes have the same names as this one's.
 * @param {EngineState} state @param {KovoNames} names @returns {string | null}
 */
export function otherKovo(state, names) {
  const other = state.containers.find(c => inStack(c, names) && c.labels[WORKING_DIR_LABEL] !== names.home)
  return other === undefined ? null : (other.labels[WORKING_DIR_LABEL] ?? other.name)
}

/** @param {Volume} volume @param {KovoNames} names @returns {Owner} */
export function volumeOwner({ name, labels }, names) {
  if (isLab(labels[PROJECT_LABEL]) || LAB_BUILDER.test(name)) return 'ours'
  const project = labels[PROJECT_LABEL]
  // Docker creates a volume without labels when a container asks for one that is not there yet.
  const stack = project === undefined
    ? name === dataVolumeName(names.project) || name === SCRATCH_VOLUME
    : project === names.project && [DATA_VOLUME, SCRATCH_VOLUME].includes(labels[VOLUME_LABEL])
  if (stack) return 'ours'
  return isKovoLabelled(labels) ? 'unsure' : 'foreign'
}

/** @param {Network} network @param {KovoNames} names @returns {Owner} */
export function networkOwner({ labels }, names) {
  if (labProjectOf(labels) !== undefined || labels[PROJECT_LABEL] === names.project) return 'ours'
  return isKovoLabelled(labels) ? 'unsure' : 'foreign'
}

/** @param {Container} c @param {EngineState} state @param {KovoNames} names @returns {Owner} */
export function containerOwner(c, state, names) {
  if (labProjectOf(c.labels) !== undefined || LAB_BUILDER.test(c.name)) return 'ours'
  if (inStack(c, names)) return c.labels[WORKING_DIR_LABEL] === names.home ? 'ours' : 'unsure'
  if (!isKovoLabelled(c.labels)) return 'foreign'
  // A scan's containers name no install. They are this Kovo's when they use its volumes, networks or images, unless
  // another Kovo that uses the same ones is here.
  if (otherKovo(state, names) !== null) return 'unsure'
  const kovos = new Set([
    ...state.volumes.filter(v => volumeOwner(v, names) === 'ours').map(v => v.name),
    ...state.networks.filter(n => networkOwner(n, names) === 'ours').map(n => n.name),
  ])
  const tied = [...c.volumes, ...c.networks].some(name => kovos.has(name)) || c.ref === names.workerImage || isKovoRef(c.ref)
  return tied ? 'ours' : 'unsure'
}

/** `<repository>` of an image reference. @param {string} ref */
const repositoryOf = ref => ref.replace(/@.*$/, '').replace(/:[^:/]*$/, '')
/** An image Kovo publishes. @param {string} ref */
const isKovoRef = ref => [KOVO_IMAGE_REPOSITORY, WORKER_IMAGE_REPOSITORY].includes(repositoryOf(ref))

/** Built for a lab, or published by Kovo. @param {Image} image */
export const isKovoImage = image =>
  isLabImage(image) || [...image.tags, ...image.digests].some(isKovoRef)
/** @param {Image} image */
const isLabImage = image => isLab(image.labels[PROJECT_LABEL]) || image.tags.some(isLab)

/** @param {Image} image @param {string} ref a reference as it was pulled */
function hasRef(image, ref) {
  const at = ref.indexOf('@')
  if (at !== -1) return image.digests.some(digest => digest.endsWith(ref.slice(at)))
  const short = ref.replace(/^(?:index\.)?docker\.io\//, '').replace(/^library\//, '')
  return image.tags.includes(repositoryOf(short) === short ? `${short}:latest` : short)
}

/** @param {Image} base @param {Image} built */
const isBaseOf = (base, built) =>
  base.layers.length > 0 && base.layers.length < built.layers.length && base.layers.every((layer, i) => layer === built.layers[i])

/**
 * The images a Kovo of this engine worked with that are not Kovo's own: what its containers ran (`ran`), what it pulls for
 * every lab, what it recorded pulling (`refs`), what the lab images are built on, and what carries Kovo's label. Who pulled
 * or built one is not known.
 * @param {Image[]} images the ones to choose from @param {{ ran: Set<string>, refs: string[] }} used
 * @param {Image[]} all every image, with the lab images themselves @returns {Image[]}
 */
export function imagesKovoUsed(images, { ran, refs }, all) {
  const known = [GATE_IMAGE, BUILDKIT_IMAGE, ...Object.values(SUPABASE_IMAGES), ...refs]
  const built = all.filter(isLabImage)
  return images.filter(image => !isKovoImage(image) &&
    (ran.has(image.id) || isKovoLabelled(image.labels) || known.some(ref => hasRef(image, ref)) || built.some(b => isBaseOf(image, b))))
}

/**
 * When Kovo first left something on this engine, in epoch ms: an image that got its name before that was there before
 * Kovo. +Infinity when the engine holds nothing of Kovo's.
 * @param {EngineState} state @param {Image[]} images @param {KovoNames} names
 */
export function kovoSince(state, images, names) {
  const times = [
    ...state.volumes.filter(v => volumeOwner(v, names) === 'ours').map(v => v.created),
    ...state.containers.filter(c => containerOwner(c, state, names) === 'ours').map(c => c.created),
    ...images.filter(isKovoImage).map(i => i.tagged),
  ]
  return Math.min(...times.map(time => engineTime(time)).filter(ms => ms !== null))
}

/** An engine time in epoch ms; null when the engine has none (`0001-01-01...`). @param {string} time */
export function engineTime(time) {
  const ms = Date.parse(time)
  return Number.isNaN(ms) || ms <= 0 ? null : ms
}
