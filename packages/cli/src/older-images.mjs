// Kovo's older server and scan worker images. Every update pulls new ones of about 1 GB each, and the ones before are never
// used again. Once the update has proven itself they go, but only those Kovo pulled itself, known by the image id it wrote down
// at that pull: a name alone never shows whose an image is. The Docker can be the user's own; the rule is the same there.
import { readImages } from './docker-leftovers.mjs'
import { redactText } from './fix-prompt.mjs'
import { lastLine } from './lab-network.mjs'
import { pulledImageIds, writePulledImageIds } from './pulled-image-ids.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { engineHome, resolveStackConfig, runStackDocker } from './stack-engine.mjs'
import { isStackContainer, kovoBeside, readEngine } from './stack-owner.mjs'
import { isQuestion } from './util.mjs'

/**
 * @typedef {import('./pulled-image-ids.mjs').PulledImage} PulledImage
 * @typedef {{ kind: 'none' } | { kind: 'done', removed: string[], left: string[] } | { kind: 'unproven', reason: string }} OlderImages
 *   `none`: Kovo pulled no other image than those it runs now; `done`: `left` are older ones that stay, each with the reason;
 *   `unproven`: nothing was removed
 */

/** @param {string} reason @returns {OlderImages} */
const unproven = reason => ({ kind: 'unproven', reason })

/** Is there more on the list than the last pull of each image that runs now? Asks Docker nothing. @param {PulledImage[]} pulled @param {string[]} now */
const hasOlder = (pulled, now) => pulled.some(({ ref }, i) => !now.includes(ref) || pulled.slice(i + 1).some(later => later.ref === ref))

/**
 * Whether an update left something behind, without asking Docker: then the caller makes sure that the update has proven itself.
 * @param {object} ctx @param {string} home
 */
export function hasOlderImages(ctx, home) {
  const { kovoImage, workerImage } = resolveStackConfig(ctx, home)
  return hasOlder(pulledImageIds(home), [kovoImage, workerImage])
}

/** @param {object} ctx @param {string} home @returns {Promise<OlderImages>} */
async function remove(ctx, home) {
  const config = resolveStackConfig(ctx, home)
  const pulled = pulledImageIds(home)
  const refs = [config.kovoImage, config.workerImage]
  const docker = args => runStackDocker(ctx, config, args)
  const info = await docker(['info', '--format', '{{.ID}}'])
  if (info.code !== 0) return unproven(lastLine(info))
  const images = await readImages(docker)
  const state = await readEngine(docker)
  const [server, worker] = refs.map(ref => images.find(({ tags }) => tags.includes(ref))?.id)
  if (server === undefined || worker === undefined) return unproven('Docker does not list the images Kovo runs now')
  const names = { home: await engineHome(ctx, config), project: config.project }
  if (!state.containers.some(c => isStackContainer(c, names) && c.image === server)) return unproven('the new Kovo server does not run')
  // Its scans may start from an image that no container uses right now.
  const other = kovoBeside(state, names)
  if (other !== null) return unproven(`another Kovo, from ${other}, uses this Docker`)

  /** @type {{ removed: string[], left: string[] }} */
  const result = { removed: [], left: [] }
  const gone = new Set()
  const engine = info.stdout.trim()
  const here = pulled.filter(one => one.engine === engine)
  for (const id of new Set(here.map(one => one.id))) {
    if (id === server || id === worker) continue
    const image = images.find(one => one.id === id)
    if (image === undefined) {
      gone.add(id)
      continue
    }
    const name = image.tags[0] ?? here.find(one => one.id === id)?.ref ?? id
    const user = state.containers.find(c => c.image === id)
    const own = here.filter(one => one.id === id).map(one => one.ref)
    if (user !== undefined) result.left.push(`${name} (the container ${user.name} uses it)`)
    else if (image.tags.some(tag => !own.includes(tag))) result.left.push(`${name} (it has a name that Kovo did not give it)`)
    else {
      // By its id and never forced: Docker itself refuses an image that something needs after all.
      const res = await docker(['image', 'rm', id])
      if (res.code === 0) {
        gone.add(id)
        result.removed.push(name)
      } else result.left.push(`${name} (${redactText(lastLine(res))})`)
    }
  }
  if (gone.size > 0) writePulledImageIds(home, pulled.filter(one => one.engine !== engine || !gone.has(one.id)))
  return { kind: 'done', ...result }
}

/**
 * Remove Kovo's older images. Call it only when the new server is healthy and the scan worker check has passed. Throws only a question
 * for the user: an image that stays harms nothing, and `setup.log` says why it did.
 * @param {object} ctx @param {string} home @returns {Promise<OlderImages>}
 */
export async function removeOlderImages(ctx, home) {
  if (!hasOlderImages(ctx, home)) return { kind: 'none' }
  /** @type {OlderImages} */
  let result
  try {
    result = await remove(ctx, home)
  } catch (error) {
    if (isQuestion(error)) throw error
    result = unproven(redactText(error?.message ?? error))
  }
  appendSetupLog(home, `older_images=${JSON.stringify(result)}`)
  return result
}
