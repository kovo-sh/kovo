// A file of the app that is saved at the moment the container that mounts it starts. Most editors write a new file and rename it into
// place. Docker mounts a path below a volume in two steps: it finds the file and holds it, and mounts what it holds when the container
// is made, a moment later. Linux mounts no file that has lost its name meanwhile, so Docker refuses the container. Kovo mounts what a
// lab could replace below a volume (`lab-app-mounts.mjs`), and only these two steps keep it inside the app.
//
// So no single start is safe from a save, and the next one works unless there was another save. Kovo starts what is left again for as
// long as the file was replaced meanwhile and the lab has time (`bringLabUp`). A folder that is deleted and made anew is the same.
import { statSync } from 'node:fs'
import { join } from 'node:path'
import { mountedPaths } from './lab-mounted-files.mjs'
import { containment } from './path-containment.mjs'

/**
 * @typedef {Pick<import('./lab-app-mounts.mjs').AppPlace, 'root' | 'hostRoot'>} Place
 * @typedef {import('./lab-mounted-files.mjs').LabModel} LabModel
 * @typedef {Map<string, string | null>} MountMarks which file or folder is at each path of the app that the lab mounts; null: none
 */

/** Which file is there: a number is given out again, so also when it was made. @param {string} path @returns {string | null} */
function markOf(path) {
  try {
    const { dev, ino, birthtimeNs } = statSync(path, { bigint: true })
    return `${dev} ${ino} ${birthtimeNs}`
  } catch (error) {
    // Not there, or this user may not look: Docker says what is wrong with it.
    if (typeof error?.code === 'string') return null
    throw error
  }
}

/** @param {LabModel} model @param {Place} place @param {string[]} services */
const pathsOf = (model, { root }, services) => new Set(services.flatMap(name => mountedPaths(model.services[name], model, root)))

/** Ask before a start. @param {LabModel} model @param {Place} place @returns {MountMarks} */
export const mountMarks = (model, place) =>
  new Map([...pathsOf(model, place, Object.keys(model.services))].map(path => [path, markOf(join(place.hostRoot, path))]))

/**
 * Whether a path that the lab mounts leads out of the app by now: then nothing of it is started again.
 * @param {LabModel} model @param {Place} place
 */
export const leadsOut = (model, place) =>
  [...pathsOf(model, place, Object.keys(model.services))].some(
    path => containment(place.hostRoot, join(place.hostRoot, path), process.platform).kind !== 'inside')

/**
 * The file that made Docker refuse a container only because it was replaced since `before`; null when it was refused for something
 * else, or when the file is not there.
 * @param {import('./lab-boot-diagnostics.mjs').Refusal | undefined} refused @param {MountMarks} before @param {LabModel} model
 * @param {Place} place @returns {string | null} for people
 */
export function savedMeanwhile(refused, before, model, place) {
  if (refused?.kind !== 'refused' || !refused.lostMount) return null
  const replaced = [...pathsOf(model, place, refused.services)].find(path => {
    const now = markOf(join(place.hostRoot, path))
    return now !== null && now !== before.get(path)
  })
  return replaced === undefined ? null : replaced || "the app's folder"
}
