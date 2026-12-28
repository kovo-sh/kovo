// What `kovo persona add` and `kovo persona test` say when an account is one the project already has. The grouping is
// `kovo persona list`'s own (`accountGroups`), never the words of a server error. Leaf module: no I/O.
import { createHash } from 'node:crypto'
import { accountGroups, sharedIdentity } from './persona-scan.mjs'
import { kovoCommand } from './user-command.mjs'

/**
 * @typedef {import('./persona-scan.mjs').PersonaView} PersonaView
 * @typedef {{ kind: 'distinct' }
 *   | { kind: 'counted', of: string[], shared: string }
 *   | { kind: 'repeat', of: string[], shared: string }} Duplicate `counted`: coverage counts this persona and the
 *   personas in `of` repeat it; `repeat`: this persona repeats the ones in `of`. `shared` names what they share
 */

/**
 * The account key the server will record for a bearer or header persona (`computeCredentialFingerprint` in
 * `src/server/boundary/transport/origin-budget-breaker.ts`; a test pins the two equal), so a repeated token shows when it
 * is added. Null for the kinds whose sent credential is not the secret itself (a login's session, a cookie jar).
 * @param {string} kind @param {string | undefined} headerName @param {string} secret @returns {string | null}
 */
export function sentCredentialKey(kind, headerName, secret) {
  const token = secret.trim()
  let name = 'authorization'
  let value = `bearer ${token}`
  if (kind === 'header' && headerName !== undefined) {
    name = headerName.trim().toLowerCase()
    value = token
    if (name === 'authorization' || name === 'proxy-authorization') {
      const [scheme, ...rest] = token.split(/\s+/)
      value = rest.length > 0 ? `${scheme.toLowerCase()} ${rest.join(' ')}` : scheme
    }
  } else if (kind !== 'bearer') return null
  const canonical = JSON.stringify([[`h:${name}`, value]])
  const digest = createHash('sha256').update(`kovo.credential-fingerprint.v1\0${canonical}`).digest()
  return `credential:${digest.subarray(0, 16).toString('hex')}`
}

/**
 * Whether one persona is an account another persona already is.
 * @param {PersonaView[]} personas @param {string} id @param {import('./persona-scan.mjs').SentKeys} [sent]
 * @returns {Duplicate}
 */
export function duplicateOf(personas, id, sent = {}) {
  const group = accountGroups(personas, sent).find(g => g.members.some(p => p.id === id))
  if (group === undefined || group.members.length === 1) return { kind: 'distinct' }
  const of = group.members.filter(p => p.id !== id).map(p => p.handle)
  const shared = [...new Set([...group.shared].map(sharedIdentity))].join(', ')
  return { kind: group.counted.id === id ? 'counted' : 'repeat', of, shared }
}

/**
 * Whether a persona repeats another one by its sign-in email or username alone, which is known before any sign-in.
 * @param {PersonaView[]} personas @param {PersonaView} persona
 */
export function repeatsSignInName(personas, persona) {
  if (persona.accountKey === null) return false
  const sameName = personas.filter(p => p.signInWith === persona.signInWith && p.accountKey === persona.accountKey)
  return duplicateOf(sameName, persona.id).kind === 'repeat'
}

/** The handles a persona shares its account with, for `data.duplicateOf`. @param {Duplicate} dup */
export const duplicateHandles = dup => (dup.kind === 'distinct' ? [] : dup.of)

/** One sentence for the message ('' for a distinct account). @param {string} handle @param {Duplicate} dup */
export function duplicateSentence(handle, dup) {
  switch (dup.kind) {
    case 'distinct':
      return ''
    case 'counted':
      return ` ${dup.of.join(' and ')} ${dup.of.length > 1 ? 'are' : 'is'} the same account as ${handle} (${dup.shared}), so `
        + `Kovo counts them once: replace ${dup.of.join(' and ')} with a different user.`
    case 'repeat':
      return ` ${handle} is the same account as ${dup.of.join(' and ')} (${dup.shared}), so Kovo counts them once and a fresh `
        + `secret does not help: replace ${handle} with a different user.`
    default:
      throw new Error(`unexpected duplicate ${JSON.stringify(dup)}`)
  }
}

/**
 * The remediation of a persona that repeats another (none for the counted one: its sentence names the others).
 * @param {string} handle @param {Duplicate} dup @param {string} projectId
 */
export function duplicateFix(handle, dup, projectId) {
  return dup.kind === 'repeat'
    ? [{ text: `Remove ${handle}, then add an account of a different user`,
      command: kovoCommand(['persona', 'remove', handle, '--project', projectId]) }]
    : []
}
