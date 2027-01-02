// What Kovo has in a Docker engine that is not its own, read from the engine itself, and whose each thing is. A purge
// removes only what is certainly this Kovo's (`ours`). A thing that carries Kovo's label but may belong to another Kovo on
// the same engine is `unsure`: it is named, never removed. Everything else is `foreign` and is not mentioned.
import { readFileSync } from 'node:fs'
import { GATE_IMAGE } from './lab-egress.mjs'
import { BUILDKIT_IMAGE } from './lab-build.mjs'
import { SHARED_LABEL } from './lab-firebase-names.mjs'
import { PROJECT_LABEL } from './lab-network.mjs'
import { inScope, isLab, labProjectOf } from './lab-scope.mjs'
import { BUNDLED_COMPOSE } from './stack-files.mjs'
import {
  inspected, isKovoLabelled, isKovoRef, isOtherKovos, isStackContainer, otherKovo, repositoryOf, stackNetworkOwner, stackVolumeOwner,
} from './stack-owner.mjs'

export { otherKovo }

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
 * @typedef {import('./lab-scope.mjs').LabScope} LabScope
 * @typedef {{ home: string, project: string, kovoImage: string, workerImage: string, labs: LabScope }} KovoNames
 *   `project`: the compose project of the Kovo stack; `labs`: the labs that are this Kovo's
 */

/** @type {string[] | undefined} */
let proxyRefs
/**
 * The other image of the stack, not published by Kovo, so anyone may have it. Read from the compose file Kovo runs, which
 * pins `<image>:<tag>@<digest>`: Docker keeps an image pulled that way under the digest alone, and an older Kovo pulled the tag.
 * @returns {string[]}
 */
function proxyImageRefs() {
  if (proxyRefs !== undefined) return proxyRefs
  const pinned = /^ {2}docker-proxy:\r?\n {4}image: (([^\s@]+)@sha256:[0-9a-f]{64})\r?$/m.exec(readFileSync(BUNDLED_COMPOSE, 'utf8'))
  if (pinned === null) throw new Error(`${BUNDLED_COMPOSE} names no docker-proxy image with a digest.`)
  proxyRefs = [pinned[1], pinned[2]]
  return proxyRefs
}
/** @param {Image} image */
export const isProxyImage = image => proxyImageRefs().some(ref => hasRef(image, ref))

/** Whose a lab's thing is: `foreign` when its lab may be another Kovo's. @param {string} lab @param {LabScope} labs @returns {Owner} */
const labOwner = (lab, labs) => (inScope(labs, project => project === lab) ? 'ours' : 'foreign')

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

/** A volume that the labs of every Kovo on the engine share. @param {Volume} volume */
export const isSharedVolume = volume => SHARED_LABEL in volume.labels

/**
 * A shared volume holds only what the next lab boot downloads again. The only Kovo here takes it along; beside another Kovo it
 * stays, for that one's labs and its purge.
 * @param {Volume} volume @param {EngineState} state @param {KovoNames} names @returns {Owner}
 */
export function volumeOwner(volume, state, names) {
  const lab = labProjectOf(volume)
  if (lab !== undefined) return labOwner(lab, names.labs)
  if (isSharedVolume(volume)) return names.labs.kind === 'all' ? 'ours' : 'foreign'
  const owner = stackVolumeOwner(volume, state, names)
  return owner === 'foreign' && isKovoLabelled(volume.labels) ? 'unsure' : owner
}

/** @param {Network} network @param {EngineState} state @param {KovoNames} names @returns {Owner} */
export function networkOwner(network, state, names) {
  const lab = labProjectOf(network)
  if (lab !== undefined) return labOwner(lab, names.labs)
  const owner = stackNetworkOwner(network, state, names)
  return owner === 'foreign' && isKovoLabelled(network.labels) ? 'unsure' : owner
}

/** @param {Container} c @param {EngineState} state @param {KovoNames} names @returns {Owner} */
export function containerOwner(c, state, names) {
  const lab = labProjectOf(c)
  if (lab !== undefined) return labOwner(lab, names.labs)
  if (isStackContainer(c, names)) return 'ours'
  if (isOtherKovos(c, names)) return 'unsure'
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

/** Built for a lab, or published by Kovo. @param {Image} image */
export const isKovoImage = image =>
  isLabImage(image) || [...image.tags, ...image.digests].some(isKovoRef)
/** @param {Image} image */
const isLabImage = image => isLab(image.labels[PROJECT_LABEL]) || image.tags.some(isLab)

/** Built for a lab that may be another Kovo's. @param {Image} image @param {LabScope} labs */
export const isOtherLabImage = (image, labs) =>
  isLabImage(image) &&
  !inScope(labs, project => image.labels[PROJECT_LABEL] === project || image.tags.some(tag => tag.startsWith(`${project}-`)))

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
 * its stack and every lab, what it recorded pulling (`refs`), what the lab images are built on, and what carries Kovo's label. Who pulled
 * or built one is not known.
 * @param {Image[]} images the ones to choose from @param {{ ran: Set<string>, refs: string[] }} used
 * @param {Image[]} all every image, with the lab images themselves @returns {Image[]}
 */
export function imagesKovoUsed(images, { ran, refs }, all) {
  const known = [GATE_IMAGE, BUILDKIT_IMAGE, ...proxyImageRefs(), ...refs]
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
