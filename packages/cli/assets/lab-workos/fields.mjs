// What the calls of an app's server have in common (`administration.mjs`): how a field of the body is read, and how a wrong one is
// refused. A field this service does not keep is refused by its name, because an app that sets one would believe that it is there.
import { isObject } from '../lab-sign-in/jwt.mjs'
import { failed, optional, Refusal, wrongField } from './sessions.mjs'

/** @typedef {Record<string, unknown>} Fields the body of a call */

/** @param {'User' | 'Organization' | 'UserOrganizationMembership' | 'Session'} what @param {string} id */
export const notFound = (what, id) =>
  failed(404, 'entity_not_found', `${what} not found: '${id}'.`, { entity_id: id })

/** The refusal of lists and events, which has no `code` of its own. @param {{ field: string, code: string }[]} errors */
export const invalid = errors =>
  new Refusal(422, 'validation_failed', { message: 'Validation failed', errors })

/**
 * Refuse every field that asks for something and is not in `kept`.
 * @param {Fields} asked @param {string[]} kept @param {string} what
 */
export function assertKept(asked, kept, what) {
  const asksNothing = (/** @type {unknown} */ value) =>
    value === null || (Array.isArray(value) && value.length === 0)
  const other = Object.keys(asked).find(name => !kept.includes(name) && !asksNothing(asked[name]))
  if (other === undefined) return
  const name = /^[a-z_]+$/.test(other) ? other : 'field'
  throw failed(422, `not_in_the_lab ${name}`, `The Kovo lab keeps no ${name} of ${what}.`)
}

/** A text that may be empty, such as a name. @param {Fields} asked @param {string} name */
export const textOrNull = (asked, name) => (asked[name] === '' ? '' : optional(asked, name))

/** A field that must be there. @param {Fields} asked @param {string} name @returns {string} */
export function required(asked, name) {
  const value = optional(asked, name)
  if (value === null) throw wrongField(`${name}_string_required`, `${name} must be a string.`)
  return value
}

/** @param {Fields} asked @param {string} name @returns {boolean | null} */
export function flag(asked, name) {
  const value = asked[name] ?? null
  if (value !== null && typeof value !== 'boolean')
    throw wrongField(`${name}_boolean_required`, `${name} must be a boolean.`)
  return value
}

/** @param {Fields} asked */
export function externalIdOf(asked) {
  const value = optional(asked, 'external_id')
  if (value !== null && !/^[\x00-\x7f]+$/.test(value))
    throw wrongField('external_id_ascii_required', 'external_id must be ASCII.')
  return value
}

/**
 * The metadata after a call: what is sent is laid over what is there, a null removes its key, `{}` removes all, and a call that
 * names none changes nothing (E `metadata.ts`).
 * @param {Record<string, string>} there @param {Fields} asked @returns {Record<string, string>}
 */
export function metadataAfter(there, asked) {
  const sent = asked.metadata ?? null
  if (sent === null) return there
  const isRight = (/** @type {unknown} */ value) => value === null || typeof value === 'string'
  if (!isObject(sent) || !Object.values(sent).every(isRight))
    throw failed(400, 'invalid_metadata', 'Metadata must be an object of strings.')
  const all = Object.entries(sent).length === 0 ? [] : [...Object.entries(there), ...Object.entries(sent)]
  // By way of a map, so that no key means anything to JavaScript.
  return Object.fromEntries(
    [...new Map(all)].flatMap(([key, value]) => (typeof value === 'string' ? [[key, value]] : [])),
  )
}
