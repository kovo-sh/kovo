// @ts-check
// A service of a lab with `secureAddress` that calls another one by its secure name (`http://api.shop-0123abcd.localhost:3000`): `curl`,
// and so PHP's curl extension, takes every name that ends in `.localhost` for its own container, and only the app's log says that the
// call failed. `kovo lab boot`, `kovo persona test` and `kovo lab logs` ask here whether a log has such a name beside an error of a
// connection. No I/O. What it says is made of the lab's own names and a port, never of the words of the log.
import { labHost } from './lab-engine.mjs'
import { REFUSED } from './lab-start-logs.mjs'
import { KONG, SUPABASE_NAME } from './lab-supabase-names.mjs'

/**
 * @typedef {{ service: string, lines: string[] }} ReadLog
 * @typedef {{ from: string, host: string, write: string }} WrongName `from`: the service that calls; `host`: the secure name in its log;
 *   `write`: the address to call instead, or only its name when the log has neither scheme nor port
 * @typedef {{ name: string, scheme?: string, port?: string }} Call
 * @typedef {import('./lab-news.mjs').FoundAgain<'secure_name_between_containers'>} WrongNameWarning
 */

/** curl's own words, which name what it called. */
const CURL_CALLED = /\bfailed to connect to (?<name>[\w.-]+) port (?<port>\d+)/gi
const NO_SERVER = /\bcould(?:n't| not) connect to server\b/i
/** Any container but the own one: a refusal beside it says that the name led there, or is about something else. */
const OTHER_ADDRESS = /(?<![\d.])(?!127\.)\d{1,3}(?:\.\d{1,3}){3}:\d/
/** What Apache and nginx add to an error: the page the browser came from. */
const REFERER = /, referr?er: .*$/i
/** A name that ends in `.localhost`, with the scheme and the port when they stand there. */
const LOCALHOST_NAME = /(?:(?<scheme>https?):\/\/)?(?<![\w.-])(?<name>[a-z0-9-]+\.[a-z0-9-]+\.localhost)(?![\w-]|\.\w)(?::(?<port>\d+))?/gi

/** What a line says could not be reached. @param {string} line @returns {Call[]} */
function failedCalls(line) {
  const callsIn = (/** @type {string} */ text, /** @type {RegExp} */ form) =>
    [...text.matchAll(form)].map(({ groups }) => /** @type {Call} */ ({ ...groups }))
  const named = callsIn(line, CURL_CALLED)
  if (named.length > 0) return named
  if (!(REFUSED.test(line) || NO_SERVER.test(line)) || OTHER_ADDRESS.test(line)) return []
  return callsIn(line.replace(REFERER, ''), LOCALHOST_NAME)
}

/**
 * The secure names of other services of the lab that these logs have beside an error, each once.
 * @param {string} project the lab's compose project @param {string[]} services every service of the lab @param {ReadLog[]} logs
 * @returns {WrongName[]}
 */
export function wrongNames(project, services, logs) {
  const nameOf = (/** @type {string} */ service) => labHost({ project, form: 'secure' }, service)
  const owners = new Map(services.map(service => [nameOf(service), service]))
  if (services.includes(KONG)) owners.set(nameOf(SUPABASE_NAME), KONG)
  /** @type {Map<string, WrongName>} */
  const found = new Map()
  for (const { service: from, lines } of logs)
    for (const { name, scheme, port } of lines.flatMap(failedCalls)) {
      const host = name.toLowerCase()
      const owner = owners.get(host)
      if (owner === undefined || owner === from) continue
      const write = scheme === undefined && port === undefined ? owner
        : `${(scheme ?? 'http').toLowerCase()}://${owner}${port === undefined ? '' : `:${port}`}`
      found.set(`${from} ${host} ${write}`, { from, host, write })
    }
  const all = [...found.keys()].sort().map(key => /** @type {WrongName} */ (found.get(key)))
  const isAddress = (/** @type {WrongName} */ { write }) => write.includes('://')
  return all.filter(one => isAddress(one) || !all.some(other => isAddress(other) && other.from === one.from && other.host === one.host))
}

/** One sentence with the names to write, or ''. @param {WrongName[]} found */
export function wrongNamesText(found) {
  if (found.length === 0) return ''
  const named = found.map(({ from, host, write }) => `\`${write}\` instead of \`${host}\` (beside an error in the log of ${from})`)
  return `Between containers, write ${named.join(', and ')}: ` +
    '`curl` and PHP take every name that ends in `.localhost` for their own container.'
}
