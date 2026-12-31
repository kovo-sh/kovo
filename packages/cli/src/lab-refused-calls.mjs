// @ts-check
// The requests that Kovo's stand-in for the app's Auth0 tenant did not do, read from the log of the container `kovo-ext`: for `kovo lab
// logs kovo-ext` and `kovo persona test`. The stand-in writes a line for each (`auth0Refusal` in
// `src/server/runtime/lab/lab-idp-auth0.ts`) without query, headers or body. Its path can still hold a user id, a mail address or a
// ticket, so only plain words of it are shown. Leaf module: no I/O.
import { ANSI_ESCAPES } from './lab-network.mjs'

/** @typedef {{ call: string, line: string, isMissing: boolean }} RefusedCall `isMissing`: the lab does not have this address at all */

const REFUSED_LINE = /^kovo-ext: (Auth0 stand-in): ([A-Z]+) (\/\S*) (is not in the lab \(404\)|refused \([\w .-]+\))$/
/** A part of a path that names an address: `users-by-email`, `v2`, `.well-known`, `jwks.json`. All else is somebody's value. */
const ADDRESS_WORD = /^(?:v\d|\.?[a-z]+(?:[._-][a-z]+)*)?$/

/** @param {string} text a line, or none of the stand-in's @returns {RefusedCall | null} */
export function refusedCall(text) {
  const found = REFUSED_LINE.exec(text.replace(ANSI_ESCAPES, '').trim())
  if (found === null) return null
  const [, who, method, path, what] = found
  const shown = path.split('/').map(part => (ADDRESS_WORD.test(part) ? part : '<id>')).join('/')
  const call = `${method} ${shown}`
  return { call, line: `${who}: ${call} ${what}`, isMissing: what.startsWith('is not') }
}

/** The calls of a log for which the lab has no address, each once. @param {string} log @returns {string[]} */
export function missingCalls(log) {
  const calls = log.split(/\r?\n/).map(refusedCall)
  return [...new Set(calls.flatMap(one => (one?.isMissing ? [one.call] : [])))].sort()
}
