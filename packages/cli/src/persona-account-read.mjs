// @ts-check
// A request of the signed-in page that named the account (`accountRead` of `testPersonaAuth`): when a check cannot tell whether the
// sign-in worked, that is the one to name next. Leaf module: no I/O.
import { originArgs, verifyArgs } from './persona-verify-request.mjs'
import { kovoCommand } from './user-command.mjs'

/** @typedef {import('../../../src/server/boundary/auth/account-read.ts').AccountRead} AccountRead */

/** What the server sent; null when it saw none, or is an older one. @param {any} raw @returns {AccountRead | null} */
export function parseAccountRead(raw) {
  if (raw?.kind === 'page' && typeof raw.path === 'string')
    return { kind: 'page', path: raw.path, ...(typeof raw.origin === 'string' ? { origin: raw.origin } : {}) }
  if (raw?.kind === 'address' && typeof raw.method === 'string' && typeof raw.url === 'string')
    return { kind: 'address', method: raw.method, url: raw.url }
  if (raw?.kind === 'record' && typeof raw.path === 'string' && typeof raw.origin === 'string')
    return { kind: 'record', path: raw.path, origin: raw.origin }
  return null
}

/** The sentence about it, with a leading space; '' without one. @param {AccountRead | null} read */
export function accountReadText(read) {
  if (read === null) return ''
  const seen = (/** @type {string} */ asked) =>
    ` In this sign-in the page itself sent ${asked}, and the app answered with the account's own sign-in name or user id`
  if (read.kind === 'record')
    return ` In this sign-in the page itself asked for a document with the account's user id in its path, and the lab has it at GET ${
      read.origin}${read.path}: check with that one, if the rules of the app let only this account read it.`
  return read.kind === 'page'
    ? `${seen(`GET ${read.origin ?? ''}${read.path}`)}: check with that one.`
    : `${seen(`${read.method} ${read.url}`)}. See in the app's code whether that only reads, or which request returns the same.`
}

/**
 * The fixes of a check that cannot tell: the page's own `GET`, or the document it asked for, as the path to use, with its address, else `others`, for the address
 * the page asked (null when it is not known).
 * @template {{ text: string, command: string | null }} F
 * @param {AccountRead | null} read @param {{ platform: string }} ctx @param {string[]} again the arguments of the same test
 * @param {import('./persona-scan.mjs').PersonaView} persona
 * @param {(origin: string | null) => F[]} others @returns {(F | { text: string, command: string })[]}
 */
export const accountReadFixes = (read, ctx, again, persona, others) =>
  (read?.kind === 'page' || read?.kind === 'record'
    ? [{ text: read.kind === 'page' ? 'Test with the request that named the account' : "Test with the account's own document",
      command: kovoCommand([
        ...again, ...originArgs(read.origin, persona, 'page'), ...verifyArgs({ kind: 'page', path: read.path }),
      ], ctx) }]
    : others(read === null ? null : new URL(read.url).origin))
