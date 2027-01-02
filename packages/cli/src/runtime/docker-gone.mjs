// Is a Docker of the user's really gone? A search for docker programs finds only those it knows, and a Docker whose app is closed and
// whose folder is not on PATH looks like none. So a search that finds nothing is not enough: this module asks what is on record,
// which is the address of the Docker that Kovo ran in. It only looks.
import { lstatSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, relative, sep } from 'node:path'
import { pathWithin } from '../path-containment.mjs'
import { userDockerConfigDir } from './docker-registry-logins.mjs'
import { macDockerSockets } from './macos-engine.mjs'

/**
 * @typedef {{ kind: 'gone' } | { kind: 'unproven', folder: string | null }} Proof `folder`: what is still there of that Docker; null
 *   when Kovo cannot tell
 */

/** @type {Proof} */
const GONE = Object.freeze({ kind: 'gone' })
/** @type {Proof} */
const UNKNOWN = Object.freeze({ kind: 'unproven', folder: null })
const SOCKET = 'unix://'
/** Where the Docker of a Linux system answers, and a rootless one. No such one of a Mac's: there it is a link to some Docker's socket. */
const LINUX_SOCKET = /^(\/var)?\/run(\/user\/\d+)?\/docker\.sock$/

/**
 * Is `path` (below `base`) there? `unknown` when that cannot be read, or when a link on the way leads nowhere: a folder moved
 * to a drive that is not connected still has its data.
 * @param {string} base @param {string} path @returns {'present' | 'absent' | 'unknown'}
 */
export function look(base, path) {
  let at = base
  for (const part of relative(base, path).split(sep)) {
    at = join(at, part)
    try {
      if (lstatSync(at).isSymbolicLink()) statSync(at)
    } catch (error) {
      return error?.code === 'ENOENT' && error.syscall === 'lstat' ? 'absent' : 'unknown'
    }
  }
  return 'present'
}

/**
 * Is the Docker at this address gone, now that the search found no docker program? In one of Docker's own places the search knows
 * whose the socket is. Anywhere else the folder of the socket shows it: a Docker that is only off keeps it.
 * @param {{ platform: string, homedir: string }} ctx @param {string} host @returns {Proof}
 */
function goneAt({ platform, homedir }, host) {
  if (!host.startsWith(SOCKET)) return UNKNOWN
  const socket = host.slice(SOCKET.length)
  if (platform === 'linux' && LINUX_SOCKET.test(socket)) return GONE
  const folder = dirname(socket)
  const inHome = parent => pathWithin(parent, folder, /** @type {NodeJS.Platform} */ (platform))
  if (inHome(join(homedir, '.docker'))) return GONE
  // The system empties folders such as /tmp and /run by itself, so there a folder that is not there says nothing.
  if (!inHome(homedir) || pathWithin(folder, homedir, /** @type {NodeJS.Platform} */ (platform))) return UNKNOWN
  switch (look(homedir, folder)) {
    case 'absent':
      return GONE
    case 'present':
      return { kind: 'unproven', folder }
    case 'unknown':
      return UNKNOWN
  }
}

/** The addresses of the user's docker contexts; null when they cannot be read. @returns {string[] | null} */
function contextHosts({ homedir, env }) {
  const meta = join(userDockerConfigDir(homedir, env), 'contexts', 'meta')
  try {
    return readdirSync(meta).map(name => String(JSON.parse(readFileSync(join(meta, name, 'meta.json'), 'utf8')).Endpoints.docker.Host))
  } catch (error) {
    return error?.code === 'ENOENT' && error.path === meta ? [] : null
  }
}

/**
 * Where the Docker on record may answer; null when that cannot be told. The docker command by itself uses the system's Docker or the
 * one of a context, and the record does not say which.
 * @param {{ platform: string, homedir: string, env: Record<string, string | undefined> }} ctx
 * @param {import('./last-docker.mjs').LastDocker} last @returns {string[] | null}
 */
function recordedHosts(ctx, last) {
  if (last.kind === 'users' && last.host !== null) return [last.host]
  if (ctx.platform === 'linux') {
    const contexts = contextHosts(ctx)
    return contexts === null ? null : [`${SOCKET}/var/run/docker.sock`, ...contexts]
  }
  // An older CLI wrote only which of the known sockets it was.
  const known = macDockerSockets({ homedir: () => ctx.homedir, env: ctx.env })
    .find(({ source }) => last.kind === 'users' && source === last.engine)
  return known === undefined ? null : [`${SOCKET}${known.socket}`]
}

/**
 * Is the Docker of the user's that Kovo ran in gone from this computer? Only for a search that found no docker program at all.
 * @param {{ platform: string, homedir: string, env: Record<string, string | undefined> }} ctx
 * @param {import('./last-docker.mjs').LastDocker} last @returns {Proof}
 */
export function provenGone(ctx, last) {
  // The record of Windows is of Docker Desktop, which has no socket, and the search asks the registry for exactly that.
  if (ctx.platform === 'win32') return GONE
  const hosts = recordedHosts(ctx, last)
  if (hosts === null) return UNKNOWN
  return hosts.map(host => goneAt(ctx, host)).find(({ kind }) => kind === 'unproven') ?? GONE
}
