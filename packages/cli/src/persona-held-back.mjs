// @ts-check
// The requests of the page that Kovo held back while an account signed in all the same (`heldBack` of `testPersonaAuth`): an app
// that makes the person, or connects their data, in such a request never got it, and nothing else of a passed check says so. A
// sign-in that failed has them in its own observation. One that can have made nothing (`makesNothing`: the last call of Clerk's
// library for Next.js) stays in the data and gets no warning. Leaf module: no I/O.

/**
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').HeldBackRequest} HeldBackRequest
 */

/**
 * What the server sent; empty from an older one, and a request that does not say `makesNothing` counts as a loss.
 * @param {unknown} raw @returns {HeldBackRequest[]}
 */
export const parseHeldBack = raw =>
  (Array.isArray(raw) ? raw : []).flatMap(asked =>
    (typeof asked?.method === 'string' && typeof asked.url === 'string' && URL.canParse(asked.url) && typeof asked.reason === 'string'
      ? [{ method: asked.method, url: asked.url, reason: asked.reason, makesNothing: asked.makesNothing === true }]
      : []))

/**
 * @param {readonly HeldBackRequest[]} heldBack @param {'terminal' | 'envelope'} reader an envelope has every reason in its data
 * @returns {string | null}
 */
function sentence([first, ...more], reader) {
  if (first === undefined) return null
  const reason = reader === 'envelope' ? 'its reason is in `check.heldBack`' : first.reason
  const others = more.length === 0 ? '' : ` and ${more.length} more ${more.length === 1 ? 'request' : 'requests'} of the page`
  return `held back ${first.method} ${new URL(first.url).pathname}${others} (${reason}), so the app may lack what `
    + `${more.length === 0 ? 'it' : 'they'} would have made.`
}

/**
 * One sentence for all the accounts whose sign-ins lost the same; empty when nothing was held back that can have made something.
 * @param {{ handle: string, heldBack: readonly HeldBackRequest[] }[]} tested @param {'terminal' | 'envelope'} reader
 * @returns {string[]}
 */
export function heldBackLines(tested, reader) {
  /** @type {Map<string, string[]>} */
  const groups = new Map()
  for (const { handle, heldBack } of tested) {
    const said = sentence(heldBack.filter(({ makesNothing }) => !makesNothing), reader)
    if (said !== null) groups.set(said, [...groups.get(said) ?? [], handle])
  }
  return [...groups].map(([said, handles]) => `While ${handles.join(', ')} signed in, Kovo ${said}`)
}
