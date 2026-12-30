// A computer can have two Dockers: Kovo's own sandbox and one of the user's. Kovo stays in the one it last ran in (`lastDocker`), and
// the other may hold a Kovo of the same home too, from before a move. This module says so, how to look at that one, and how to move.
// It only looks: it starts, merges and deletes nothing, so in a sandbox that is off it cannot tell.
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { check, isProbeFailure, PASS, WARN } from './doctor-scan-checks.mjs'
import { lastDocker, otherDockers } from './runtime/index.mjs'
import { linuxPaths } from './runtime/linux-host.mjs'
import { selectedLinuxEngine } from './setup-state.mjs'
import { resolveStackConfig } from './stack-engine.mjs'
import { dataVolumeName } from './stack-files.mjs'
import { isStackContainer, readEngine, stackVolumeOwner } from './stack-owner.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./runtime/last-docker.mjs').LastDocker} LastDocker
 * @typedef {Exclude<LastDocker, { kind: 'none' }>} Here
 * @typedef {{ name: string, own: boolean, holds: 'yes' | 'unknown', volume: string }} OtherKovo `own`: that Docker is Kovo's own
 *   sandbox; `unknown`: it is off, or does not answer
 */

const OWN_NAMES = { linux: "Kovo's own Docker", darwin: "Kovo's virtual machine", win32: "Kovo's WSL distro" }
/** What the engines of a record are called, where that is not their name already. */
const USERS_NAMES = new Map([
  ['docker-desktop', 'Docker Desktop'],
  ['docker', 'the Docker that was already on this computer'],
  ['docker context', 'the Docker of your docker context'],
  ['DOCKER_HOST', 'the Docker that DOCKER_HOST named'],
])
const usersName = engine => USERS_NAMES.get(engine) ?? engine
const nameOf = (ctx, last) => (last.kind === 'own' ? OWN_NAMES[ctx.platform] : usersName(last.engine))

/** Where Kovo of this home is, when that is one of two Dockers; null before its first start, and in the Kovo VM on Linux. */
function placeOf(ctx, home) {
  if (ctx.platform === 'linux' && selectedLinuxEngine(home) === 'vm') return null
  const last = lastDocker(ctx, home)
  return last.kind === 'none' ? null : last
}

/**
 * Has this Docker a Kovo of this home?
 * @param {import('./stack-owner.mjs').Docker} docker @param {import('./stack-owner.mjs').StackNames} names `home` as that Docker's compose
 *   sees it @returns {Promise<'yes' | 'no' | 'unknown'>}
 */
async function holdsKovo(docker, names) {
  const volume = dataVolumeName(names.project)
  const listed = await docker(['volume', 'ls', '-q', '--filter', `name=${volume}`])
  if (listed.code !== 0) return 'unknown'
  // Every Kovo that started has one, and the filter also takes longer names.
  if (!listed.stdout.split(/\s+/).includes(volume)) return 'no'
  try {
    const state = await readEngine(docker)
    const ours = state.volumes.some(v => v.name === volume && stackVolumeOwner(v, state, names) === 'ours')
    return ours || state.containers.some(c => isStackContainer(c, names)) ? 'yes' : 'no'
  } catch (error) {
    if (error instanceof CliError) return 'unknown'
    throw error
  }
}

/** The other Dockers that hold a Kovo of this home, or may. @param {object} ctx @param {string} home @returns {Promise<OtherKovo[]>} */
export async function kovoElsewhere(ctx, home) {
  const last = placeOf(ctx, home)
  if (last === null) return []
  const { project } = resolveStackConfig(ctx, home)
  const volume = dataVolumeName(project)
  if (ctx.platform === 'linux' && last.kind === 'users') {
    // Its volumes are folders of this user, so nothing has to run.
    const there = existsSync(join(linuxPaths(ctx.homedir).dataRoot, 'volumes', volume))
    return there ? [{ name: OWN_NAMES.linux, own: true, holds: 'yes', volume }] : []
  }
  const others = await Promise.all((await otherDockers(ctx, last)).map(async ({ own, engine, seenHome, docker }) => {
    const holds = docker === null ? 'unknown' : await holdsKovo(docker, { home: seenHome(home), project })
    return { name: own ? OWN_NAMES[ctx.platform] : usersName(engine), own, holds, volume }
  }))
  // A Docker of the user's that does not answer says nothing, and Kovo may never have been there. Its own sandbox only setup makes.
  return others.flatMap(({ holds, ...other }) => (holds === 'yes' || (holds === 'unknown' && other.own) ? [{ ...other, holds }] : []))
}

/**
 * How Kovo gets into another Docker: setup from the start, which looks for one again.
 * @param {{ platform: string }} ctx @param {Here} last @param {boolean} toOwn
 */
function moveSteps({ platform }, last, toOwn) {
  const setup = `then \`kovo setup --reset${platform === 'linux' ? ' --runtime native' : ''}\``
  // With several of the user's on a Mac, setup takes the one their docker command uses.
  const that = platform === 'darwin' ? 'start that Docker and make it the one your `docker` command uses' : 'start that Docker'
  if (last.kind === 'own' || !toOwn) return `run \`kovo down\`, ${that}, ${setup}`
  // Docker's socket unit starts it again for the first command that asks it.
  const how = platform === 'linux' ? ' (with systemd: `sudo systemctl stop docker.socket docker.service`)' : ''
  return `run \`kovo down\`, quit ${usersName(last.engine)}${how}, ${setup}`
}

/** @param {OtherKovo} other */
const holdsText = ({ name, holds, volume }) =>
  holds === 'yes'
    ? `${name} also holds a Kovo of this home, with its own data (volume ${volume})`
    : `${name} is still on this computer and may hold a Kovo of this home too; it is off, so Kovo did not look`

/** @param {object} ctx @param {Here} last @param {OtherKovo} other */
const lookText = (ctx, last, other) =>
  `To look at that one, ${moveSteps(ctx, last, other.own)}. The same way leads back, and nothing is merged or deleted.`

/** @param {string} text */
const sentence = text => `${text.slice(0, 1).toUpperCase()}${text.slice(1)}`

/** For `kovo status`. @param {object} ctx @param {string} home @returns {Promise<{ code: string, message: string }[]>} */
export async function elsewhereWarnings(ctx, home) {
  const last = placeOf(ctx, home)
  if (last === null) return []
  return (await kovoElsewhere(ctx, home)).map(other => ({
    code: 'kovo_elsewhere',
    message: `Kovo runs in ${nameOf(ctx, last)}. ${sentence(holdsText(other))}. ${lookText(ctx, last, other)}`,
  }))
}

/** What an uninstall without `--purge` leaves in a Docker of the user's that Kovo does not run in. @returns {Promise<string[]>} */
export async function elsewhereAfterUninstall(ctx, home) {
  try {
    const others = await kovoElsewhere(ctx, home)
    return others.filter(({ own }) => !own).map(other => `${sentence(holdsText(other))}. This uninstall left it alone.`)
  } catch (error) {
    // A setup record that cannot be read never stops an uninstall.
    if (!isProbeFailure(error)) throw error
    return []
  }
}

/** The row of `kovo doctor`: where Kovo is, how to move it, and what is in the other Docker. @param {object} ctx @param {string} home */
export async function whereChecks(ctx, home) {
  const row = (status, detail, hint) => [check('kovo-docker', 'The Docker that Kovo runs in', false, status, detail, hint)]
  try {
    const last = placeOf(ctx, home)
    if (last === null) return []
    const others = await kovoElsewhere(ctx, home)
    const stays = `${nameOf(ctx, last)}. Kovo stays there, whatever other Docker runs`
    if (others.length > 0) {
      return row(WARN, `${stays}. ${others.map(other => sentence(holdsText(other))).join('. ')}`,
        others.map(other => lookText(ctx, last, other)).join(' '))
    }
    return row(PASS, `${stays}. To move it, ${moveSteps(ctx, last, last.kind === 'users')}; its data does not move along`)
  } catch (error) {
    if (!isProbeFailure(error)) throw error
    return row(WARN, `could not tell: ${error.message}`, error.hint)
  }
}
