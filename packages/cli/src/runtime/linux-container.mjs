// Does Kovo run inside a container whose user namespace has only some of the computer's ids (Toolbx, Distrobox, rootless
// Podman or Docker)? Root in there is not the computer's root: no change made inside can add ids, groups or kernel modules.
// The kernel's id map decides; a container's marker file is only named as the reason. Effects go through the injected `ctx`.
import { readOrNull } from './linux-host.mjs'

/**
 * @typedef {{ fs: { readFile(path: string, enc: 'utf8'): Promise<string> } }} FileCtx
 * @typedef {{ first: number, count: number }} IdRange
 * @typedef {{ kind: 'every_id' } | { kind: 'some_ids', where: string, uids: IdRange[], gids: IdRange[] }} IdNamespace
 *   `every_id`: the computer itself, or a container that has all of its ids. `where`: the words for "inside what"
 */

/** Podman (so Toolbx and Distrobox) and Docker each put one of these in every container. */
const MARKERS = Object.freeze(['/run/.containerenv', '/.dockerenv'])
/** The ids of a full map: every 32-bit id except the reserved last one. */
const EVERY_ID = 4_294_967_295

/** The ids that exist in this namespace; null without a readable map. @param {FileCtx} ctx @param {string} file */
async function idMap(ctx, file) {
  const text = await readOrNull(ctx, file)
  if (text === null || text.trim() === '') return null
  return text.trim().split('\n').map(line => {
    const [first, , count] = line.trim().split(/\s+/).map(Number)
    return { first, count }
  })
}

/** @param {readonly IdRange[]} map @param {IdRange} range */
function covers(map, { first, count }) {
  let next = first
  while (next < first + count) {
    const part = map.find(ids => ids.first <= next && next < ids.first + ids.count)
    if (part === undefined) return false
    next = part.first + part.count
  }
  return true
}

/** The marker file of the container Kovo runs in; undefined without one. @param {FileCtx} ctx @returns {Promise<string | undefined>} */
export async function containerMarker(ctx) {
  for (const file of MARKERS) if ((await readOrNull(ctx, file)) !== null) return file
  return undefined
}

/** @param {FileCtx} ctx @returns {Promise<IdNamespace>} */
export async function idNamespace(ctx) {
  const uids = await idMap(ctx, '/proc/self/uid_map')
  const gids = await idMap(ctx, '/proc/self/gid_map')
  const all = { first: 0, count: EVERY_ID }
  if (uids === null || gids === null || (covers(uids, all) && covers(gids, all))) return { kind: 'every_id' }
  const marker = await containerMarker(ctx)
  const where = marker === undefined ? 'a container (it has only some of the user ids)' : `a container (it has the file ${marker})`
  return { kind: 'some_ids', where, uids, gids }
}

/**
 * Can `newuidmap` and `newgidmap` give these ranges to a sandbox here? The kernel refuses ids the namespace does not have.
 * @param {IdNamespace} ids @param {{ uids: IdRange[], gids: IdRange[] }} wanted
 */
export const canMap = (ids, wanted) => ids.kind === 'every_id'
  || (wanted.uids.every(range => covers(ids.uids, range)) && wanted.gids.every(range => covers(ids.gids, range)))
