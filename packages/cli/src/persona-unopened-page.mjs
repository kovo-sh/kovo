// @ts-check
// The last page of a sign-in that worked, when it did not open (`unopenedPage` of `testPersonaAuth`): the account is signed in, but
// whoever follows the app's own way there sees an error page. Leaf module: no I/O.

/**
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').UnopenedPage} UnopenedPage
 */

/** What the server sent; null from an older one. @param {unknown} raw @returns {UnopenedPage | null} */
export function parseUnopenedPage(raw) {
  const { address, reason } = /** @type {any} */ (raw ?? {})
  return typeof address === 'string' && typeof reason === 'string' ? { address, reason } : null
}

/**
 * One warning for all the accounts whose sign-ins ended at the same address.
 * @param {{ handle: string, unopenedPage: UnopenedPage | null }[]} tested
 * @returns {string[]}
 */
export function unopenedPageLines(tested) {
  /** @type {Map<string, { page: UnopenedPage, handles: string[] }>} */
  const groups = new Map()
  for (const { handle, unopenedPage: page } of tested) {
    if (page === null) continue
    groups.set(page.address, { page, handles: [...groups.get(page.address)?.handles ?? [], handle] })
  }
  return [...groups.values()].map(({ page: { address, reason }, handles }) =>
    `At the end of the sign-in of ${handles.join(', ')}, the app led the browser to ${address}, and that page did not open: `
      + `${reason}. If that is not the app's address in the lab, the app made it from a setting or from the name its server listens on: `
      + 'in .kovo/lab.compose.yml set the first to `${KOVO_APP_URL}`, or start the server with `${KOVO_HOST_<SERVICE>}` as its host name. '
      + 'Then boot the lab and test again with --fresh.')
}
