// The lab's users and open mail codes, in memory and in one file. Every change is on disk before it counts, and a change is
// all or nothing. Users are values: a change puts a new one in place of the old. Passwords are kept as scrypt hashes, codes
// as SHA-256 hashes.
import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto'
import { join } from 'node:path'
import { readJsonFile, writeJsonFile } from './files.mjs'

/**
 * @typedef {{ salt: string, hash: string, updatedAt: number }} Password `updatedAt` in milliseconds
 * @typedef {{ localId: string, email: string | null, emailVerified: boolean, displayName: string | null,
 *   password: Password | null, google: { sub: string, email: string, displayName: string | null } | null,
 *   claims: string | null, disabled: boolean, validSince: number, createdAt: number, lastLoginAt: number | null,
 *   lastRefreshAt: number | null }} User `claims`: the administrator's, as JSON text; `validSince` in seconds, the other
 *   times in milliseconds
 * @typedef {'PASSWORD_RESET' | 'VERIFY_EMAIL' | 'EMAIL_SIGNIN'} CodeType
 * @typedef {{ type: CodeType, email: string, hash: string }} Code
 * @typedef {{ users: Map<string, User>, codes: Code[] }} Data
 */

/** @param {string} text @param {number} now @returns {Password} */
export function hashPassword(text, now) {
  const salt = randomBytes(16)
  return { salt: salt.toString('base64url'), hash: scryptSync(text, salt, 32).toString('base64url'), updatedAt: now }
}

const NOBODY = hashPassword(randomBytes(16).toString('base64url'), 0)

/**
 * Whether `text` is the password. An account without one takes as long to answer as one with a wrong password.
 * @param {Password | null} password @param {string} text
 */
export function isPassword(password, text) {
  const { salt, hash } = password ?? NOBODY
  const same = timingSafeEqual(scryptSync(text, Buffer.from(salt, 'base64url'), 32), Buffer.from(hash, 'base64url'))
  return same && password !== null
}

/** @param {string} code */
const codeHash = code => createHash('sha256').update(code).digest('base64url')

/** @param {string} dir @param {() => User[]} firstUsers the accounts a new lab starts with */
export function openStore(dir, firstUsers) {
  const path = join(dir, 'users.json')
  const write = (/** @type {Data} */ data) => writeJsonFile(path, { users: [...data.users.values()], codes: data.codes })
  const saved = readJsonFile(path)
  /** @type {Data} */
  let data = { users: new Map((saved?.users ?? firstUsers()).map(user => [user.localId, user])), codes: saved?.codes ?? [] }
  if (saved === undefined) write(data)

  /** @param {(draft: Data) => void} edit */
  function change(edit) {
    const draft = { users: new Map(data.users), codes: [...data.codes] }
    edit(draft)
    write(draft)
    data = draft
  }

  return {
    /** @param {string} localId */
    user: localId => data.users.get(localId) ?? null,
    /** @param {string} email in small letters */
    userByEmail: email => [...data.users.values()].find(user => user.email === email) ?? null,
    /** @param {string} sub */
    userByGoogle: sub => [...data.users.values()].find(user => user.google?.sub === sub) ?? null,

    /** Put a user in place. A new password ends the codes to reset the old one. @param {User} user */
    put(user) {
      change(draft => {
        if (user.password !== (draft.users.get(user.localId)?.password ?? null))
          draft.codes = draft.codes.filter(code => code.type !== 'PASSWORD_RESET' || code.email !== user.email)
        draft.users.set(user.localId, user)
      })
      return user
    },
    /** Remove a user and every code sent to the address. @param {User} user */
    remove(user) {
      change(draft => {
        draft.users.delete(user.localId)
        draft.codes = draft.codes.filter(code => code.email !== user.email)
      })
    },

    /** A new code. It takes the place of the one of the same kind for the same address. @param {CodeType} type @param {string} email */
    newCode(type, email) {
      const code = randomBytes(40).toString('base64url')
      change(draft => {
        draft.codes = draft.codes.filter(other => other.type !== type || other.email !== email)
        draft.codes.push({ type, email, hash: codeHash(code) })
      })
      return code
    },
    /** @param {CodeType} type @param {string} code @returns {string | null} the address the open code was made for */
    codeEmail: (type, code) => data.codes.find(open => open.type === type && open.hash === codeHash(code))?.email ?? null,
    /** Put a user in place and use up the code that allowed it. @param {User} user @param {string} code */
    putWithCode(user, code) {
      change(draft => {
        draft.users.set(user.localId, user)
        draft.codes = draft.codes.filter(open => open.hash !== codeHash(code))
      })
      return user
    },
  }
}

/** @typedef {ReturnType<typeof openStore>} Store */
