// What Kovo says about the Docker it uses on Linux when that is one the user already had. The engine itself says whose it is, by
// the folder of its data: the docker command alone does not, because either one can reach either engine.
import { join } from 'node:path'
import { ENGINE_VERSION_ARGS, engineAnswer } from './docker-answer.mjs'
import { linuxPaths, realPath } from './linux-host.mjs'

/** @typedef {(args: string[]) => Promise<{ code: number, stdout: string }>} Docker a docker command on the engine Kovo uses */

/** From this Docker Engine on, the network of an image build can shut out this computer over IPv6 too (`lab-host-wall.mjs`). */
export const ISOLATED_SINCE = 28

/**
 * Which engine answers Kovo's Docker client: Kovo's own, or one Kovo reuses.
 * @param {Docker} docker @param {string} homedir
 * @returns {Promise<{ kind: 'kovo' } | { kind: 'other', dataRoot: string } | { kind: 'unknown' }>} `unknown`: none answers
 */
export async function engineInUse(docker, homedir) {
  const info = await docker(['info', '--format', '{{.DockerRootDir}}'])
  const dataRoot = info.code === 0 ? info.stdout.trim() : ''
  if (!dataRoot.startsWith('/')) return { kind: 'unknown' }
  const p = linuxPaths(homedir)
  return [realPath(p.dataRoot), p.dataRoot, join(p.rootAsGiven, 'data')].includes(dataRoot) ? { kind: 'kovo' } : { kind: 'other', dataRoot }
}

/**
 * The sentences for a user whose own Docker Kovo uses; null on Kovo's own engine, or when the engine does not say.
 * @param {Docker} docker @param {string} homedir @returns {Promise<string | null>}
 */
export async function reusedDockerNote(docker, homedir) {
  if ((await engineInUse(docker, homedir)).kind !== 'other') return null
  const engine = engineAnswer(await docker([...ENGINE_VERSION_ARGS]))
  const major = engine.kind === 'answers' ? Number.parseInt(engine.version, 10) : Number.NaN
  const old = major < ISOLATED_SINCE ? ` Docker Engine ${ISOLATED_SINCE} or newer isolates image builds better.` : ''
  return `Kovo uses the Docker you already have. Its containers have names that start with kovo.${old}`
}
