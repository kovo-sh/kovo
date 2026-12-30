// The Docker an administrator installed for the whole computer, when it does not answer Kovo: is it stopped, or may this user
// not use it? Read from what is on the computer (its programs, and the kernel's list of sockets), so it is the same on every
// distro and with every service manager. Effects go through the injected `ctx`.
import { commandPath, readOrNull, run } from './linux-host.mjs'

const GROUP = 'docker'
/** The kernel lists each socket that a running program holds. A socket file alone can be left over from a Docker that ended. */
const OPEN_SOCKETS = '/proc/net/unix'
/** One place with two names (`/var/run` is a link to `/run`); the kernel's list has the name Docker used. */
const DOCKER_SOCKETS = Object.freeze(['/var/run/docker.sock', '/run/docker.sock'])

/** @typedef {import('./linux.mjs').RuntimeCtx} RuntimeCtx */

export const DOCKER_GROUP_POWER =
  `Membership of the group ${GROUP} gives a user the same power as an administrator of this computer`

/** @param {string} user */
export const joinDockerGroup = user => `add the user ${user} to the group ${GROUP}, then log in again. ${DOCKER_GROUP_POWER}`

/**
 * @param {RuntimeCtx} ctx
 * @returns {Promise<{ kind: 'missing' } | { kind: 'stopped' } | { kind: 'denied' } | { kind: 'silent' }>} `silent`: it runs (or
 *   the kernel does not say) and this user may use it, but it did not answer
 */
async function dockerState(ctx) {
  const [client, engine] = [await commandPath(ctx, 'docker'), await commandPath(ctx, 'dockerd')]
  // One in the user's home is their own rootless Docker, which has no service of the whole computer.
  if (client === null || engine === null || engine.startsWith(`${ctx.homedir}/`)) return { kind: 'missing' }
  const sockets = await readOrNull(ctx, OPEN_SOCKETS)
  if (sockets === null) return { kind: 'silent' }
  if (!sockets.split('\n').some(line => DOCKER_SOCKETS.includes(line.trim().split(/\s+/).at(-1) ?? ''))) return { kind: 'stopped' }
  return { kind: (await mayOpen(ctx, DOCKER_SOCKETS[0])) ? 'silent' : 'denied' }
}

/** No program can open a socket as a file, but the kernel checks the user's rights first. @param {RuntimeCtx} ctx @param {string} path */
async function mayOpen(ctx, path) {
  try {
    await (await ctx.fs.open(path, 'r+')).close()
    return true
  } catch (error) {
    return !['EACCES', 'EPERM'].includes(/** @type {any} */ (error)?.code)
  }
}

/** @param {RuntimeCtx} ctx @param {string} user */
async function inDockerGroup(ctx, user) {
  const groups = await run(ctx, 'id', ['-nG', user])
  return groups.code === 0 && groups.stdout.trim().split(/\s+/).includes(GROUP)
}

/**
 * How the user makes the Docker of this computer, which is stopped, one that Kovo can use: words that go on in a sentence. Null
 * when none is installed, or it is not known to be stopped.
 * @param {RuntimeCtx} ctx @param {string} user @returns {Promise<string | null>}
 */
export async function startStoppedDocker(ctx, user) {
  if ((await dockerState(ctx)).kind !== 'stopped') return null
  const start = 'start it (with systemd: `sudo systemctl start docker`)'
  if (await inDockerGroup(ctx, user)) return start
  return `${start}, add the user ${user} to the group ${GROUP} (which gives the same power as an administrator), log in again`
}

/**
 * Why the Docker of this computer does not answer, and what the user does about it; null when none is installed.
 * @param {RuntimeCtx} ctx @param {string} user @returns {Promise<{ reason: string, title: string } | null>}
 */
export async function installedDockerGap(ctx, user) {
  const state = await dockerState(ctx)
  if (state.kind === 'missing') return null
  const member = await inDockerGroup(ctx, user)
  switch (state.kind) {
    case 'stopped':
      return {
        reason: 'Docker is installed on this computer, but it is not running. Kovo uses it as soon as it runs.',
        title: 'Have an administrator start the Docker service now, and set it to start at every start of this computer' +
          (member ? '' : `. Also ${joinDockerGroup(user)}`),
      }
    case 'denied':
      return {
        reason: `Docker is installed and running on this computer, but the user ${user} may not use it. Kovo uses it as soon as ` +
          'this user may.',
        title: member
          ? `Log out and log in again: the user ${user} is in the group ${GROUP}, but this login does not have that yet`
          : `Have an administrator ${joinDockerGroup(user)}`,
      }
    case 'silent':
      return {
        reason: 'Docker is installed on this computer, but it does not answer.',
        title: 'Have an administrator look at why the Docker service does not answer (`docker info` prints the error)',
      }
    default:
      throw new Error(`unhandled Docker state: ${JSON.stringify(/** @type {never} */ (state))}`)
  }
}
