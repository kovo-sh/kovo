// What Kovo has in a Docker engine that is not its own, read from the engine itself, and whose each thing is. A purge
// removes only what is certainly this Kovo's (`ours`). A thing that carries Kovo's label but may belong to another Kovo on
// the same engine is `unsure`: it is named, never removed. Everything else is `foreign` and is not mentioned.
import { BUILD_LABEL, GATE_IMAGE } from './lab-egress.mjs'
import { BUILDKIT_IMAGE } from './lab-build.mjs'
import { RELAY_LABEL } from './lab-engine.mjs'
import { LAB_PROJECT_PREFIX, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { SERVICES, dataVolumeName } from './stack-files.mjs'
import {
  inspected, isKovoLabelled, isStackContainer, stackNetworkOwner, stackVolumeOwner, WORKING_DIR_LABEL,
} from './stack-owner.mjs'
import { KOVO_IMAGE_REPOSITORY, WORKER_IMAGE_REPOSITORY } from './version.mjs'

/**
 * @typedef {import('./stack-owner.mjs').Docker} Docker
 * @typedef {import('./stack-owner.mjs').Labels} Labels
 * @typedef {import('./stack-owner.mjs').Container} Container
 * @typedef {import('./stack-owner.mjs').Volume} Volume
 * @typedef {import('./stack-owner.mjs').Network} Network
 * @typedef {import('./stack-owner.mjs').EngineState} EngineState
 * @typedef {import('./stack-owner.mjs').Owner} Owner
 * @typedef {{ id: string, tags: string[], digests: string[], labels: Labels, layers: string[], size: number, tagged: string }}
 *   Image `tagged`: when this engine got the image's name (its pull or build)
 * @typedef {{ home: string, project: string, kovoImage: string, workerImage: string }} KovoNames `project`: the compose
 *   project of the Kovo stack
 */

/** The builder of a lab's images: its container and its cache volume carry no label, only this name. */
const LAB_BUILDER = new RegExp(`^buildx_buildkit_${LAB_PROJECT_PREFIX}.+-build\\d+(?:_state)?$`)

const isLab = project => typeof project === 'string' && project.startsWith(LAB_PROJECT_PREFIX)
const labProjectOf = labels => [labels[PROJECT_LABEL], labels[RELAY_LABEL], labels[BUILD_LABEL]].find(isLab)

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
 * A container named like one of the stack's that a Kovo made: the user's own project can have a service called `kovo`.
 * @param {Container} c @param {KovoNames} names
 */
const isKovoMade = (c, names) =>
  c.labels[SERVICE_LABEL] !== 'kovo' || isKovoRef(c.ref) || c.volumes.includes(dataVolumeName(names.project))

/**
 * The folder of another Kovo whose server is on this engine under the same names (a source checkout, a second install);
 * null when there is none. Its volumes have the same names as this one's.
 * @param {EngineState} state @param {KovoNames} names @returns {string | null}
 */
export function otherKovo(state, names) {
  const other = state.containers.find(c => inStack(c, names) && !isStackContainer(c, names) && isKovoMade(c, names))
  return other === undefined ? null : (other.labels[WORKING_DIR_LABEL] ?? other.name)
}

/** @param {Volume} volume @param {EngineState} state @param {KovoNames} names @returns {Owner} */
export function volumeOwner(volume, state, names) {
  if (isLab(volume.labels[PROJECT_LABEL]) || LAB_BUILDER.test(volume.name)) return 'ours'
  const owner = stackVolumeOwner(volume, state, names)
  return owner === 'foreign' && isKovoLabelled(volume.labels) ? 'unsure' : owner
}

/** @param {Network} network @param {EngineState} state @param {KovoNames} names @returns {Owner} */
export function networkOwner(network, state, names) {
  if (labProjectOf(network.labels) !== undefined) return 'ours'
  const owner = stackNetworkOwner(network, state, names)
  return owner === 'foreign' && isKovoLabelled(network.labels) ? 'unsure' : owner
}

/** @param {Container} c @param {EngineState} state @param {KovoNames} names @returns {Owner} */
export function containerOwner(c, state, names) {
  if (labProjectOf(c.labels) !== undefined || LAB_BUILDER.test(c.name) || isStackContainer(c, names)) return 'ours'
  if (inStack(c, names) && isKovoMade(c, names)) return 'unsure'
  if (!isKovoLabelled(c.labels)) return 'foreign'
  // A scan's containers name no install. They are this Kovo's when they use its volumes, networks or images, unless
  // another Kovo that uses the same ones is here.
  if (otherKovo(state, names) !== null) return 'unsure'
  const kovos = new Set([
    ...state.volumes.filter(v => volumeOwner(v, state, names) === 'ours').map(v => v.name),
    ...state.networks.filter(n => networkOwner(n, state, names) === 'ours').map(n => n.name),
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
  const known = [GATE_IMAGE, BUILDKIT_IMAGE, ...refs]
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
    ...state.volumes.filter(v => volumeOwner(v, state, names) === 'ours').map(v => v.created),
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
