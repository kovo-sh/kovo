// The images that services of a lab name themselves (`image: postgres:16`). `docker compose up` would download a missing one without
// a word, within the time the lab has to start. So Kovo downloads it before that, and says how large it is and how much of it is here.
import { downloadAmount, downloadLabel, imageDownloadSize, pullFollower } from './image-prefetch.mjs'
import { engineImage, registryRef } from './lab-base-images.mjs'
import { diagnoseRegistryFault } from './lab-boot-diagnostics.mjs'
import { recordingPulls } from './lab-image-names.mjs'
import { boundedLogTail, lastLine, output } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ image: string, platform: string | null, services: string[] }} ServiceImage
 * @typedef {{ kind: 'pulled' } | { kind: 'failed', fixBy: 'network' | 'compose_file', services: string[], logTail: string[], hint: string }} ServicePull
 */

/** What Compose would have to download itself. A service that says `never` fails without its image, as its author asked for. */
const NOT_PULLED = new Set(['never', 'build'])

/**
 * The images Docker does not have. One that it has and that cannot be used is left to `compose up`, which says why.
 * @param {LabEngine} engine @param {{ services: Record<string, any> }} model
 * @param {Record<string, string>} names the images this lab builds (`labImageNames`) @returns {Promise<ServiceImage[]>}
 */
export async function missingServiceImages(engine, model, names) {
  /** @type {Map<string, ServiceImage>} */
  const wanted = new Map()
  for (const [name, { image, platform = null, pull_policy: policy }] of Object.entries(model.services)) {
    if (!image || names[name] !== undefined || NOT_PULLED.has(policy)) continue
    const same = wanted.get(`${image} ${platform}`)
    if (same === undefined) wanted.set(`${image} ${platform}`, { image, platform, services: [name] })
    else same.services.push(name)
  }
  const missing = []
  for (const each of wanted.values()) if ((await engineImage(engine, each.image)).kind === 'missing') missing.push(each)
  return missing
}

/**
 * @param {LabEngine} engine @param {ServiceImage[]} images
 * @param {{ home: string, model: { services: Record<string, any> }, shown: string, fetch: typeof fetch, told: (text: string) => string,
 *   onDownload: (label: string, amount: import('./terminal-progress.mjs').Amount | null) => void }} how
 *   `shown`: the lab file as the user knows it; `told`: Docker's words without a part of a
 *   secret, as an image can be named in `.kovo/.env`
 * @returns {Promise<ServicePull>}
 */
export async function pullServiceImages(engine, images, { home, model, shown, fetch, told, onDownload }) {
  if (images.length === 0) return { kind: 'pulled' }
  const downloads = await Promise.all(images.map(async ({ image }) => {
    const ref = registryRef(image)
    const size = ref === null ? null : await imageDownloadSize(fetch, ref)
    return { image, mb: size?.mb ?? null, older: false, layers: size?.layers ?? [] }
  }))
  return recordingPulls(engine, home, model, async () => {
    for (const [index, { image, platform, services }] of images.entries()) {
      const follow = pullFollower()
      let said = ''
      const say = (/** @type {import('./image-prefetch.mjs').PulledParts | undefined} */ parts) => {
        const label = downloadLabel('the images of the lab', downloads, index, parts)
        if (label !== said) onDownload(label, downloadAmount(downloads, index, parts))
        said = label
      }
      say(undefined)
      const pulled = await engine.docker(['pull', ...(platform === null ? [] : ['--platform', platform]), image], {
        onLine: line => say(follow(line)),
      })
      if (pulled.code === 0) continue
      const res = { ...pulled, stdout: '', stderr: told(pulled.stderr || pulled.stdout) }
      const logTail = boundedLogTail(output(res))
      const what = `Downloading the image of ${services.join(', ')}`
      const fault = diagnoseRegistryFault(what, logTail.join('\n'))
      if (fault.kind === 'network') return { kind: 'failed', fixBy: 'network', services, logTail, hint: fault.hint }
      const hint = `${what} failed: ${lastLine(res)}. Check its name and tag in ${shown} (a private image needs the engine signed in ` +
        'to its registry), then retry.'
      return { kind: 'failed', fixBy: 'compose_file', services, logTail, hint }
    }
    return { kind: 'pulled' }
  })
}
