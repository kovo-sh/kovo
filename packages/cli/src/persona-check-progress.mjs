// How far a sign-in check is, while `kovo persona test` waits for the server's one answer at its end: an app that needs seconds
// for each of up to 15 answers makes a check take minutes. The lines go to stderr, so `--json` stays one envelope.
import { setTimeout as delay } from 'node:timers/promises'
import { rpcCall } from './rpc.mjs'

const POLL_MS = 1_000
/** Most checks are over by then, and say nothing. */
const QUIET_MS = 5_000

/** @param {string} handle @param {any} progress `PersonaCheckProgress` of the server @returns {string | null} null: it does not say */
function progressLine(handle, progress) {
  switch (progress?.kind) {
    case 'signing_in':
      return `Kovo is signing ${handle} in.`
    case 'asking':
      return `Checking ${handle}: the app has given ${progress.answers} answer(s), and a check needs at most ${progress.most}. `
        + `Waiting for ${progress.asked}.`
    default:
      return null
  }
}

/**
 * Wait for `check`, and say each step of it on the way.
 * @template T @param {any} ctx CLI context @param {any} conn @param {{ id: string, handle: string }} persona @param {Promise<T>} check
 * @returns {Promise<T>}
 */
export async function withCheckProgress(ctx, conn, { id, handle }, check) {
  // The last pause ends with the check: the command does not stay for it.
  const pauses = new AbortController()
  const end = () => (pauses.abort(), /** @type {const} */ ('over'))
  const over = check.then(end, end)
  const pause = () => delay(ctx.pollMs ?? POLL_MS, undefined, { signal: pauses.signal }).catch(() => undefined)
  const began = ctx.now()
  let said = ''
  while ((await Promise.race([over, pause()])) !== 'over') {
    if (ctx.now() - began < QUIET_MS) continue
    // An older server does not know the question, and one that is gone fails the check itself, which says so.
    const asked = rpcCall(ctx, conn, 'personaCheckProgressAction', { personaId: id }).catch(() => null)
    const progress = await Promise.race([over, asked])
    if (progress === 'over') break
    const line = progressLine(handle, progress) ?? `Still checking ${handle}.`
    if (line !== said) ctx.err(line)
    said = line
  }
  return check
}
