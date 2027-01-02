// The server and scan worker images Kovo's own pulls brought to a Docker engine, by image id (`<kovoHome>/pulled-image-ids.json`).
// The clean-up after an update (`older-images.mjs`) removes nothing that is not on this list.
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { writeAtomic } from './stack-files.mjs'

/**
 * @typedef {{ id: string, ref: string, engine: string }} PulledImage an image that a pull of Kovo's brought to the Docker `engine`
 *   (its own id), under the name `ref`
 */

const pulledImageIdsFile = home => join(home, 'pulled-image-ids.json')

/** Kovo's own images its pulls brought, the latest last. An unreadable list names none. @param {string} home @returns {PulledImage[]} */
export function pulledImageIds(home) {
  const file = pulledImageIdsFile(home)
  if (!existsSync(file)) return []
  try {
    const list = JSON.parse(readFileSync(file, 'utf8'))
    return Array.isArray(list) ? list.filter(one => ['id', 'ref', 'engine'].every(key => typeof one?.[key] === 'string' && one[key] !== '')) : []
  } catch (error) {
    if (error instanceof SyntaxError) return []
    throw error
  }
}

/** @param {string} home @param {PulledImage[]} list */
export const writePulledImageIds = (home, list) => writeAtomic(pulledImageIdsFile(home), `${JSON.stringify(list, null, 2)}\n`, 0o600)

/**
 * Run `pull`, which brings Kovo's image `ref` to an engine, and write down the id of the image it brought. One that the engine had
 * before, under any name, is not written down, and neither is one the engine cannot tell apart: it may be the user's.
 * @template {{ code: number }} R
 * @param {(args: string[]) => Promise<{ code: number, stdout?: string }>} docker @param {string} home @param {string} ref
 * @param {() => Promise<R>} pull @returns {Promise<R>}
 */
export async function recordingPull(docker, home, ref, pull) {
  const before = await docker(['image', 'ls', '-aq', '--no-trunc'])
  const result = await pull()
  if (result.code !== 0 || before.code !== 0 || !existsSync(home)) return result
  const answer = async args => {
    const res = await docker(args)
    return res.code === 0 ? String(res.stdout ?? '').trim() : ''
  }
  const id = await answer(['image', 'inspect', '--format', '{{.Id}}', ref])
  if (id === '' || String(before.stdout ?? '').split(/\s+/).includes(id)) return result
  const engine = await answer(['info', '--format', '{{.ID}}'])
  if (engine !== '') writePulledImageIds(home, [...pulledImageIds(home).filter(one => one.id !== id || one.engine !== engine), { id, ref, engine }])
  return result
}
