// The downloads of `kovo up` and `kovo upgrade`: the server and scan worker images, and the image of the Docker proxy, which
// `docker compose up` would download without a word and without a second try.
import { redactText } from './fix-prompt.mjs'
import { imageDiskFull } from './full-disk.mjs'
import { pullWithRetry } from './image-pull-retry.mjs'
import { downloadFault } from './lab-boot-diagnostics.mjs'
import { DOCKER_HUB, parseImageRef } from './lab-image-ref.mjs'
import { output } from './lab-network.mjs'
import { compose, dockerFailure, runStackDocker, stackRuntime } from './stack-engine.mjs'
import { CliError } from './util.mjs'

/** Pull the pinned server and worker images on the selected engine. */
export async function pullStackImages(ctx, config, { pull = false, json = false } = {}) {
  const pulled = []
  for (const image of [config.kovoImage, config.workerImage]) {
    if (!pull && (await hasImage(ctx, config, image))) continue
    await pullStackImage(ctx, config, image, json)
    pulled.push(image)
  }
  return pulled
}

/**
 * Pull the image of the Docker proxy when the engine does not have it. The stack files name it, so they must be written; when
 * Compose cannot read them, `up` says why.
 */
export async function pullProxyImage(ctx, config, { json = false } = {}) {
  const image = await proxyImage(ctx, config)
  if (image !== null && !(await hasImage(ctx, config, image)))
    await pullStackImage(ctx, config, image, json)
}

/** @returns {Promise<string | null>} */
async function proxyImage(ctx, config) {
  const res = await compose(ctx, config, ['config', '--format', 'json'])
  if (res.code !== 0) return null
  try {
    return JSON.parse(res.stdout)?.services?.['docker-proxy']?.image ?? null
  } catch (error) {
    if (error instanceof SyntaxError) return null
    throw error
  }
}

const hasImage = async (ctx, config, image) =>
  (await runStackDocker(ctx, config, ['image', 'inspect', '--format', '{{.Id}}', image])).code === 0

async function pullStackImage(ctx, config, image, json) {
  const log = json ? () => {} : ctx.err
  log(`[kovo] Pulling ${image} ...`)
  // Docker shows its progress on stdout; its error is read here, and told once.
  const pull = () =>
    runStackDocker(ctx, config, ['pull', image], { stdio: json ? 'pipe' : 'inherit-stdout' })
  const onRetry = () =>
    log(`[kovo] The connection failed while downloading ${image}. Trying again ...`)
  const res = await pullWithRetry(pull, { namedBy: 'kovo', sleep: ctx.sleep, onRetry })
  if (res.code !== 0) throw pullFailure(image, res, { home: config.home, engine: (await stackRuntime(ctx, config)).engine })
}

/** @param {string} image @param {import('./lab-network.mjs').RunResult} res @param {{ home: string, engine: string }} at */
function pullFailure(image, res, at) {
  const full = imageDiskFull(output(res), at)
  if (full !== null) return new CliError(redactText(full, { max: Number.POSITIVE_INFINITY }))
  const fault = downloadFault(output(res))
  if (fault.kind !== 'rate_limit') return dockerFailure(`docker pull ${image}`, res)
  const registry = parseImageRef(image)?.registry ?? DOCKER_HUB
  const from = registry === DOCKER_HUB ? 'Docker Hub' : registry
  return new CliError(
    `Kovo could not download ${image}: ${from} has had too many requests from this network and refuses more for a while ` +
      `("${redactText(fault.line)}"). Wait, then try again.`,
    { hint: `A Docker that is signed in to ${from} may download more.` },
  )
}
