// Every download of an image for a lab goes through `pullImage`: it shows what arrives and tries again after a connection that
// broke. The images Kovo's own helper containers run on come first, through `getOwnImage`: `docker run` and `docker buildx create`
// would download a missing one on the way, without a word, and a time-out would look like a failure of what the container was for.
import { downloadAmount, downloadLabel, pullFollower } from './image-prefetch.mjs'
import { pullWithRetry } from './image-pull-retry.mjs'
import { engineImage } from './lab-base-images.mjs'
import { downloadFault } from './lab-boot-diagnostics.mjs'
import { DOCKER_HUB, parseImageRef } from './lab-image-ref.mjs'
import { lastLine, output } from './lab-network.mjs'
import { GATE_IMAGE } from './node-image.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {import('./image-prefetch.mjs').ImageDownload} ImageDownload
 * @typedef {(label: string, amount: import('./terminal-progress.mjs').Amount | null) => void} OnDownload
 * @typedef {import('./image-pull-retry.mjs').NamedBy} NamedBy
 * @typedef {{ fixBy: 'network' | 'this_computer', reason: string }} OwnDownloadFailure
 * @typedef {{ kind: 'here' } | { kind: 'downloaded' } | ({ kind: 'failed' } & OwnDownloadFailure)} OwnImage `here`: the engine had it
 */

/**
 * `docker pull` of `downloads[index]`.
 * @param {LabEngine} engine
 * @param {{ what: string, downloads: ImageDownload[], index: number, platform: string | null, namedBy: NamedBy,
 *   onDownload: OnDownload }} how
 * @returns {Promise<RunResult>} of the last try
 */
export async function pullImage(engine, { what, downloads, index, platform, namedBy, onDownload }) {
  const follow = pullFollower()
  let said = ''
  const say = (/** @type {string} */ label, /** @type {Parameters<OnDownload>[1]} */ amount) => {
    if (label !== said) onDownload(label, amount)
    said = label
  }
  const show = (/** @type {import('./image-prefetch.mjs').PulledParts | undefined} */ parts) =>
    say(downloadLabel(what, downloads, index, parts), downloadAmount(downloads, index, parts))
  show(undefined)
  const args = ['pull', ...(platform === null ? [] : ['--platform', platform]), downloads[index].image]
  return pullWithRetry(() => engine.docker(args, { onLine: line => show(follow(line)) }), {
    namedBy,
    sleep: ms => engine.sandbox.sleep(ms),
    onRetry: () => say(`${downloadLabel(what, downloads, index)}: the connection failed, trying again`, null),
  })
}

/**
 * Why an image that Kovo itself names could not be downloaded, and from where.
 * @param {string} what @param {string} image @param {RunResult} res @returns {OwnDownloadFailure}
 */
export function ownDownloadFailure(what, image, res) {
  const registry = parseImageRef(image)?.registry ?? DOCKER_HUB
  const from = registry === DOCKER_HUB ? 'Docker Hub' : registry
  const fault = downloadFault(output(res))
  const head = `Kovo could not download ${what} from ${from}: "${fault.kind === 'none' ? lastLine(res) : fault.line}".`
  const again = 'run `kovo lab boot --json` again'
  switch (fault.kind) {
    case 'rate_limit':
      return {
        fixBy: 'network',
        reason: `${head} ${from} has had too many requests from this network and refuses more for a while. Nothing is wrong with the ` +
          `lab file: wait, then ${again}. A Docker that is signed in to ${from} may download more.`,
      }
    case 'broken':
    case 'offline':
      return {
        fixBy: 'network',
        reason: `${head} This is a network fault, usually a passing one, and nothing is wrong with the lab file: ${again}. If it keeps ` +
          "failing the same way, ask the user to check this computer's internet connection (proxy, VPN, firewall).",
      }
    case 'none':
      return {
        fixBy: 'this_computer',
        reason: `${head} Nothing is wrong with the lab file: check that this computer can download from ${from} and that its disk is ` +
          `not full, then ${again}.`,
      }
    default:
      throw new Error(`unexpected download fault ${JSON.stringify(fault)}`)
  }
}

/**
 * Make sure that the engine has an image one of Kovo's own containers needs, before that container starts.
 * @param {LabEngine} engine @param {string} image @param {string} what e.g. "Kovo's network helper" @param {OnDownload} onDownload
 * @returns {Promise<OwnImage>} an image that is there and cannot be read is `here`: its container says why
 */
export async function getOwnImage(engine, image, what, onDownload) {
  if ((await engineImage(engine, image)).kind !== 'missing') return { kind: 'here' }
  const downloads = [{ image, mb: null, older: false }]
  const res = await pullImage(engine, { what, downloads, index: 0, platform: null, namedBy: 'kovo', onDownload })
  return res.code === 0 ? { kind: 'downloaded' } : { kind: 'failed', ...ownDownloadFailure(what, image, res) }
}

/**
 * {@link getOwnImage} of the image that the gate and Kovo's checks of the network run on.
 * @param {LabEngine} engine @param {OnDownload} onDownload
 */
export const getGateImage = (engine, onDownload) => getOwnImage(engine, GATE_IMAGE, "Kovo's network helper", onDownload)
