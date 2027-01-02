// A computer can have two Dockers: Kovo's own sandbox and one of the user's. Kovo stays in the one it last ran in (`lastDocker`), and
// the other may hold a Kovo of the same home too, from before a move. This module says so, how to look at that one, and how to move.
// It only looks: it starts, merges and deletes nothing, so in a sandbox that is off it cannot tell.
// A Docker can take a question and never answer it. So only `kovo doctor` and `kovo uninstall` ask the other one, and they say so
// while they wait; `kovo status` says what the files of this computer show.
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { check, isProbeFailure, PASS, WARN } from './doctor-scan-checks.mjs'
import { lastDocker, otherDockers, ownSandboxHere } from './runtime/index.mjs'
import { linuxPaths } from './runtime/linux-host.mjs'
import { selectedLinuxEngine } from './setup-state.mjs'
import { resolveStackConfig } from './stack-engine.mjs'
import { dataVolumeName } from './stack-files.mjs'
import { isStackContainer, readEngine, stackVolumeOwner } from './stack-owner.mjs'
import { capital, CliError } from './util.mjs'

/**
 * @typedef {import('./runtime/last-docker.mjs').LastDocker} LastDocker
 * @typedef {Exclude<LastDocker, { kind: 'none' }>} Here
 * @typedef {{ name: string, own: boolean, holds: 'yes' | 'unknown' | 'not_asked', volume: string }} OtherKovo `own`: that Docker is
 *   Kovo's own sandbox; `unknown`: it is off, or gives no answer
 * @typedef {<T>(name: string, answer: () => Promise<T>) => Promise<T>} Ask how a Docker is asked, by its name: the caller says there
 *   what it waits for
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

/**
 * What the files of this computer show of a Kovo of this home in the other Docker. No Docker is asked. Nothing is known without that
 * while Kovo is in its own sandbox.
 * @param {object} ctx @param {string} home @returns {Promise<OtherKovo[]>}
 */
async function kovoOnRecord(ctx, home) {
  if (placeOf(ctx, home)?.kind !== 'users') return []
  const volume = dataVolumeName(resolveStackConfig(ctx, home).project)
  const own = { name: OWN_NAMES[ctx.platform], own: true, volume }
  if (ctx.platform !== 'linux') return (await ownSandboxHere(ctx)) ? [{ ...own, holds: 'not_asked' }] : []
  // The volumes of its Docker are folders of this user.
  return existsSync(join(linuxPaths(ctx.homedir).dataRoot, 'volumes', volume)) ? [{ ...own, holds: 'yes' }] : []
}

/**
 * The other Dockers that hold a Kovo of this home, or may. Without a time limit: it waits for each until that one answers.
 * @param {object} ctx @param {string} home @param {Ask} ask @returns {Promise<OtherKovo[]>}
 */
async function kovoElsewhere(ctx, home, ask) {
  const last = placeOf(ctx, home)
  if (last === null) return []
  if (ctx.platform === 'linux' && last.kind === 'users') return kovoOnRecord(ctx, home)
  const { project } = resolveStackConfig(ctx, home)
  const volume = dataVolumeName(project)
  const others = await Promise.all((await otherDockers(ctx, last)).map(async ({ own, engine, seenHome, docker }) => {
    const name = own ? OWN_NAMES[ctx.platform] : usersName(engine)
    const holds = docker === null ? 'unknown' : await ask(name, () => holdsKovo(docker, { home: seenHome(home), project }))
    return { name, own, holds, volume }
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

/** Why Kovo does not know what is in a Docker. */
const NOT_KNOWN = { unknown: 'it is off, so Kovo did not look', not_asked: 'only `kovo doctor` looks' }

/** @param {OtherKovo} other */
const holdsText = ({ name, holds, volume }) =>
  holds === 'yes'
    ? `${name} also holds a Kovo of this home, with its own data (volume ${volume})`
    : `${name} is still on this computer and may hold a Kovo of this home too; ${NOT_KNOWN[holds]}`

/** @param {object} ctx @param {Here} last @param {OtherKovo} other */
const lookText = (ctx, last, other) =>
  `To look at that one, ${moveSteps(ctx, last, other.own)}. The same way leads back, and nothing is merged or deleted.`

/**
 * For `kovo status`, which agents call often: it asks no Docker.
 * @param {object} ctx @param {string} home @returns {Promise<{ code: string, message: string }[]>}
 */
export async function elsewhereWarnings(ctx, home) {
  const last = placeOf(ctx, home)
  if (last === null) return []
  return (await kovoOnRecord(ctx, home)).map(other => ({
    code: 'kovo_elsewhere',
    message: `Kovo runs in ${nameOf(ctx, last)}. ${capital(holdsText(other))}. ${lookText(ctx, last, other)}`,
  }))
}

/**
 * What an uninstall without `--purge` leaves in a Docker of the user's that Kovo does not run in.
 * @param {object} ctx @param {string} home @param {import('./uninstall-progress.mjs').SteadyProgress} progress @returns {Promise<string[]>}
 */
export async function elsewhereAfterUninstall(ctx, home, progress) {
  try {
    const others = await kovoElsewhere(ctx, home, (name, answer) => {
      progress.start(`asking ${name} whether it holds a Kovo too`)
      return answer()
    })
    return others.filter(({ own }) => !own).map(other => `${capital(holdsText(other))}. This uninstall left it alone.`)
  } catch (error) {
    // A setup record that cannot be read never stops an uninstall.
    if (!isProbeFailure(error)) throw error
    return []
  } finally {
    progress.stop()
  }
}

/**
 * The row of `kovo doctor` ({@link whereChecks}) while it is made: what doctor waits for, and whether it does.
 * @param {object} ctx @param {string} home
 */
export function askWhere(ctx, home) {
  /** @type {Set<string>} */
  const waiting = new Set()
  /** @type {() => void} */
  let onAsked
  const asked = new Promise(resolve => (onAsked = () => resolve(undefined)))
  const started = ctx.now()
  const rows = whereChecks(ctx, home, async (name, answer) => {
    waiting.add(name)
    onAsked()
    try {
      return await answer()
    } finally {
      waiting.delete(name)
    }
  }).then(made => made.map(row => ({ ...row, durationMs: Math.max(0, ctx.now() - started) })))
  // Who waits for them gets the error; until then it is no unhandled one.
  rows.catch(() => {})
  return {
    rows,
    /** The rows, or null when a Docker was asked and has not answered. Kovo's own files are no Docker: it waits while they are read. */
    byNow: async () => {
      await Promise.race([rows, asked])
      // All are asked in one go. An answer that is there already is taken in before the event loop turns.
      await new Promise(resolve => setImmediate(resolve))
      return waiting.size > 0 ? Promise.race([rows, null]) : rows
    },
    waitText: () =>
      `Still waiting for ${[...waiting].join(' and ')} to say whether it holds a Kovo of ` +
      'this home too. The checks above do not depend on it: stop this command if you do not want to wait.',
  }
}

/** Where Kovo is, how to move it, and what is in the other Docker. @param {object} ctx @param {string} home @param {Ask} ask */
async function whereChecks(ctx, home, ask) {
  const row = (status, detail, hint) => [check('kovo-docker', 'The Docker that Kovo runs in', false, status, detail, hint)]
  try {
    const last = placeOf(ctx, home)
    if (last === null) return []
    const others = await kovoElsewhere(ctx, home, ask)
    const stays = `${nameOf(ctx, last)}. Kovo stays there, whatever other Docker runs`
    if (others.length > 0) {
      return row(WARN, `${stays}. ${others.map(other => capital(holdsText(other))).join('. ')}`,
        others.map(other => lookText(ctx, last, other)).join(' '))
    }
    return row(PASS, `${stays}. To move it, ${moveSteps(ctx, last, last.kind === 'users')}; its data does not move along`)
  } catch (error) {
    if (!isProbeFailure(error)) throw error
    return row(WARN, `could not tell: ${error.message}`, error.hint)
  }
}
