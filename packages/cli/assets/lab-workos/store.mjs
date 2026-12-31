// Everything the service keeps, in memory and in one file: accounts, organizations, memberships, sessions, open codes and keys.
// Every change is on disk before it counts, and a change is whole or not at all. The accounts' made-up passwords stand there
// readable, because the proof of a sign-in (`page.mjs`) is made with the password itself; only the user the server runs as can
// read the folder.
import { createHash, generateKeyPairSync, randomBytes, timingSafeEqual } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { readJsonFile, writeJsonFile } from '../lab-sign-in/files.mjs'

/**
 * @typedef {'active' | 'inactive'} MembershipStatus
 * @typedef {{ id: string, email: string, password: string, firstName: string | null, lastName: string | null,
 *   createdAt: number, lastSignInAt: number | null }} Account times in milliseconds, here and below
 * @typedef {{ id: string, name: string }} Organization
 * @typedef {{ id: string, userId: string, organizationId: string, role: string, status: MembershipStatus }} Membership
 * @typedef {{ clientId: string, userId: string, organizationId: string | null, signedInAt: number }} SignedIn who signed in, where
 * @typedef {SignedIn & { code: string, codeChallenge: string | null }} Code
 * @typedef {{ token: string, usedAt: number | null }} RenewalToken `usedAt`: when it was first exchanged
 * @typedef {SignedIn & { id: string, renewalTokens: RenewalToken[] }} Session `renewalTokens`: the last one is the newest
 * @typedef {{ signingKey: string, sealKey: string, accounts: Account[], organizations: Organization[], memberships: Membership[],
 *   sessions: Session[], codes: Code[], answeredRequests: string[] }} Data `answeredRequests`: the sign-ins that got their code
 */

const DIGITS = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'

/** 26 characters, the form of a ULID, which WorkOS's numbers have. @param {Buffer} bytes 16 of them */
function numberOf(bytes) {
  let rest = BigInt(`0x${bytes.toString('hex')}`)
  let text = ''
  for (let at = 0; at < 26; at++) {
    text = DIGITS[Number(rest & 31n)] + text
    rest >>= 5n
  }
  return text
}
export const newNumber = () => numberOf(randomBytes(16))
/** The number that follows from a name: the same one in every lab. @param {'user' | 'org' | 'om'} kind @param {string} name */
export const numberFrom = (kind, name) => `${kind}_${numberOf(createHash('sha256').update(`${kind}\n${name}`).digest().subarray(0, 16))}`
/** A code or a renewal token: nothing can be read from it. */
export const newSecret = () => randomBytes(32).toString('base64url')

/** @param {unknown} given @param {string} right */
export function isSameText(given, right) {
  const [x, y] = [Buffer.from(typeof given === 'string' ? given : ''), Buffer.from(right)]
  return x.length === y.length && timingSafeEqual(x, y)
}

/** @returns {Data} */
const newData = () => ({
  signingKey: generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  sealKey: randomBytes(32).toString('base64url'),
  accounts: [],
  organizations: [],
  memberships: [],
  sessions: [],
  codes: [],
  answeredRequests: [],
})

/**
 * Add what the settings name and the lab does not have yet. An account that is there stays as it is, with its memberships.
 * @param {Data} data @param {import('./settings.mjs').Settings} settings @param {number} at
 */
function addFrom(data, settings, at) {
  for (const { id, name } of settings.organizations)
    if (!data.organizations.some(there => there.id === id)) data.organizations.push({ id, name })
  for (const { id, email, password, firstName, lastName, memberships } of settings.accounts) {
    const isThere = there => there.id === id || there.email.toLowerCase() === email.toLowerCase()
    if (data.accounts.some(isThere)) continue
    data.accounts.push({ id, email, password, firstName, lastName, createdAt: at, lastSignInAt: null })
    for (const { organizationId, role, status } of memberships)
      data.memberships.push({ id: numberFrom('om', `${id}\n${organizationId}`), userId: id, organizationId, role, status })
  }
}

/** @param {import('./settings.mjs').Settings} settings @param {number} at */
export function openStore(settings, at) {
  mkdirSync(settings.dataDir, { recursive: true, mode: 0o700 })
  const path = join(settings.dataDir, 'state.json')
  /** @type {Data} */
  let data = readJsonFile(path) ?? newData()
  addFrom(data, settings, at)
  writeJsonFile(path, data)
  return {
    /** What is kept now. To be changed by {@link change} alone. */
    data: () => data,
    /** @template T @param {(draft: Data) => T} edit @returns {T} */
    change(edit) {
      const draft = structuredClone(data)
      const result = edit(draft)
      writeJsonFile(path, draft)
      data = draft
      return result
    },
    /** The place of an account in an organization. @param {string} userId @param {string} organizationId */
    activeMembership: (userId, organizationId) =>
      data.memberships.find(own => own.userId === userId && own.organizationId === organizationId && own.status === 'active') ?? null,
  }
}

/** @typedef {ReturnType<typeof openStore>} Store */
