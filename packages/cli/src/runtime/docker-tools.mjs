// The oldest Docker Compose and buildx a lab works with. On a Docker the user already had, Kovo runs the user's own programs, and
// an older one refuses, or silently ignores, what Kovo asks for. (The oldest engine: `MIN_DOCKER_API_VERSION`.) Tried with the
// released programs on Docker Engine 26.1.5, down to these versions.
import { redactText } from '../fix-prompt.mjs'
import { assertNever } from '../util.mjs'
import { compareVersions } from '../version.mjs'

/**
 * @typedef {{ kind: 'fits' } | { kind: 'too_old', reason: string }} ToolCheck `reason`: whole sentences, without the fix
 * @typedef {{ kind: 'fits', version: string } | { kind: 'unfit', hint: string }} LabComposeCheck `version`: as Compose prints it;
 *   `hint`: what is wrong with the Docker of this computer, and what the user does about it
 */

/** The first with the `!override` tag. An older one ignores it without a word: an app keeps its own name server beside Kovo's gate. */
export const MIN_COMPOSE = '2.24.4'
/** The first with `buildx create --buildkitd-config`, which gives build steps the gate as their name server. */
export const MIN_BUILDX = '0.13.0'
/** From this Compose on, `compose build` runs `buildx bake`, and needs a newer buildx for it. */
export const BAKING_COMPOSE = '2.40.1'
export const MIN_BUILDX_TO_BAKE = '0.17.0'

/** @type {ToolCheck} */
const FITS = Object.freeze({ kind: 'fits' })

/**
 * The version a program printed. Null for one without a number (somebody's own build): nothing says that it is too old.
 * @param {string} said @returns {string | null}
 */
const versionIn = said => /\d+\.\d+\.\d+/.exec(said)?.[0] ?? null

/** @param {string} said what `docker compose version --short` printed @returns {ToolCheck} */
export function checkCompose(said) {
  const compose = versionIn(said)
  if (compose === null || compareVersions(compose, MIN_COMPOSE) >= 0) return FITS
  return { kind: 'too_old', reason: `This Docker has Docker Compose ${compose}, and Kovo needs ${MIN_COMPOSE} or newer.` }
}

/**
 * @param {string} said what `docker buildx version` printed
 * @param {string} composeSaid what `docker compose version --short` printed @returns {ToolCheck}
 */
export function checkBuildx(said, composeSaid) {
  const buildx = versionIn(said)
  if (buildx === null) return FITS
  const found = `This Docker has buildx ${buildx}`
  if (compareVersions(buildx, MIN_BUILDX) < 0)
    return { kind: 'too_old', reason: `${found}, and Kovo needs ${MIN_BUILDX} or newer to build lab images.` }
  const compose = versionIn(composeSaid)
  if (compose === null || compareVersions(compose, BAKING_COMPOSE) < 0 || compareVersions(buildx, MIN_BUILDX_TO_BAKE) >= 0) return FITS
  const why = `but Docker Compose ${compose} builds images only with buildx ${MIN_BUILDX_TO_BAKE} or newer`
  return { kind: 'too_old', reason: `${found}, ${why}. An older Compose (from ${MIN_COMPOSE} on) also works with this buildx.` }
}

/** @typedef {'linux' | 'darwin' | 'win32'} KovoPlatform the values of `process.platform` that Kovo has a sandbox runtime for */

/**
 * What the user does about a program that is too old. Only Linux can leave a Docker that works for Kovo's own (`--runtime`). On
 * macOS setup installs Kovo's own two for any engine's client. On Windows Kovo uses Docker Desktop for as long as that answers.
 * @param {'Compose' | 'buildx'} plugin @param {KovoPlatform} platform
 * @returns {string} whole sentences
 */
export function updateDockerTool(plugin, platform) {
  switch (platform) {
    case 'linux':
      return `Update ${plugin}, or use Kovo's own Docker: \`kovo setup --runtime vm --json\`.`
    case 'darwin':
      return `Run \`kovo setup --json\`: Kovo then uses its own ${plugin} and leaves yours as it is.`
    case 'win32':
      return 'Update Docker Desktop, which brings Compose and buildx.'
    default:
      return assertNever(platform, 'platform')
  }
}

/**
 * How the user gets a Compose that runs. Setup installs Kovo's own beside a Docker that has none on Linux and macOS. On Windows it
 * is a part of Docker Desktop, as in {@link updateDockerTool}.
 * @param {KovoPlatform} platform @returns {string} whole sentences
 */
function getCompose(platform) {
  switch (platform) {
    case 'linux':
    case 'darwin':
      return 'Run `kovo setup --json`: Kovo then installs a Compose of its own and leaves your Docker as it is.'
    case 'win32':
      return 'Update Docker Desktop or install it again: it brings Compose and buildx.'
    default:
      return assertNever(platform, 'platform')
  }
}

/**
 * Whether the Docker of this computer has a Compose that a lab works with. No file of the lab is read for it, and no `.env` of the
 * folder it runs in, so what fails here is never the lab file's fault. Without the plug-in Docker takes `compose` for no command
 * and complains about the first option after it, so its words alone would mislead.
 * @param {Pick<import('../lab-network.mjs').LabEngine, 'compose'>} engine @param {KovoPlatform} platform
 * @returns {Promise<LabComposeCheck>}
 */
export async function checkLabCompose(engine, platform) {
  const asked = await engine.compose(['version', '--short'], { env: { COMPOSE_DISABLE_ENV_FILE: '1' } })
  const retry = 'Then retry `kovo lab boot --json`.'
  if (asked.code !== 0) {
    const [said = `exit ${asked.code}`] = `${asked.stderr}\n${asked.stdout}`.split('\n').map(line => line.trim()).filter(Boolean)
    const reason = 'Docker on this computer finds no Docker Compose that runs, and a lab needs it. This is not a mistake in the lab ' +
      `file: change nothing there. (\`docker compose version --short\` says: ${redactText(said)})`
    return { kind: 'unfit', hint: `${reason} ${getCompose(platform)} ${retry}` }
  }
  const fit = checkCompose(asked.stdout)
  if (fit.kind === 'too_old') return { kind: 'unfit', hint: `${fit.reason} ${updateDockerTool('Compose', platform)} ${retry}` }
  return { kind: 'fits', version: asked.stdout }
}
