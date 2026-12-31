// Everything the service keeps, in memory and in one file: accounts, organizations, memberships, sessions, open codes, the steps
// and mails of the app's own forms, the events the app has not taken yet (`events.mjs`), and keys.
// Every change is on disk before it counts, and a change is whole or not at all. The accounts' made-up passwords stand there
// readable, because the proof of a sign-in (`page.mjs`) is made with the password itself; only the user the server runs as can
// read the folder.
import { createHash, generateKeyPairSync, randomBytes, timingSafeEqual } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { readJsonFile, writeJsonFile } from '../lab-sign-in/files.mjs'

/**
 * @typedef {'active' | 'inactive'} MembershipStatus
 * @typedef {'Password' | 'MagicAuth'} Method how somebody signed in, in WorkOS's words
 * @typedef {{ id: string, email: string, emailVerified: boolean, password: string | null, name: string | null,
 *   firstName: string | null, lastName: string | null, externalId: string | null, metadata: Record<string, string>,
 *   locale: string | null, createdAt: number, updatedAt: number, lastSignInAt: number | null }} Account `password`: null for one that
 *   has none yet; times in milliseconds, here and below
 * @typedef {{ id: string, name: string, externalId: string | null, metadata: Record<string, string>,
 *   allowsOutsideProfiles: boolean, stripeCustomerId: string | null, createdAt: number, updatedAt: number }} Organization
 * @typedef {{ id: string, userId: string, organizationId: string, role: string, status: MembershipStatus, createdAt: number,
 *   updatedAt: number }} Membership
 * @typedef {{ clientId: string, userId: string, organizationId: string | null, signedInAt: number }} SignedIn who signed in, where
 * @typedef {SignedIn & { code: string, codeChallenge: string | null }} Code
 * @typedef {{ token: string, usedAt: number | null }} RenewalToken `usedAt`: when it was first exchanged
 * @typedef {SignedIn & { id: string, method: Method, renewalTokens: RenewalToken[] }} Session `renewalTokens`: the last one is the newest
 * @typedef {'EmailVerification' | 'OrganizationSelection'} StepName
 * @typedef {{ token: string, clientId: string, userId: string, name: StepName, method: Method }} Step what is left to do before a
 *   session, and how it began
 * @typedef {'magic_auth' | 'email_verification'} MailedKind
 * @typedef {{ id: string, kind: MailedKind, userId: string, email: string, code: string, createdAt: number, misses: number,
 *   isUsed: boolean }} MailedCode an account has one of each kind, the newest
 * @typedef {{ id: string, userId: string, email: string, token: string, createdAt: number }} PasswordReset an account has one
 * @typedef {{ labObject: string | null, body: string, delivery: import('../lab-sign-in/events.mjs').Delivery }} KeptEvent
 *   `labObject`: the organization, account or membership of the lab file that it first tells the app of, and then it stays; null for any
 *   other, which goes once it is taken or given up; `body`: empty when nothing is left to send
 * @typedef {{ add: (before: Data, draft: Data) => void, wake: () => void }} Follower what makes events of the changes: `add` puts those
 *   of one change into it, `wake` is called once it is on disk
 * @typedef {{ createdAt: number, signingKey: string, sealKey: string, accounts: Account[], organizations: Organization[],
 *   memberships: Membership[], sessions: Session[], codes: Code[], answeredRequests: string[], steps: Step[],
 *   mailedCodes: MailedCode[], passwordResets: PasswordReset[], events: KeptEvent[] }} Data `answeredRequests`: the sign-ins that got their code. Accounts,
 *   organizations, memberships and sessions stand in the order they were made in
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
/** The number that follows from a name: the same one in every lab. @param {'user' | 'org' | 'om' | 'role'} kind @param {string} name */
export const numberFrom = (kind, name) => `${kind}_${numberOf(createHash('sha256').update(`${kind}\n${name}`).digest().subarray(0, 16))}`
/** The place of an account of the lab file. @param {string} userId @param {string} organizationId */
export const firstMembershipId = (userId, organizationId) => numberFrom('om', `${userId}\n${organizationId}`)
/** A code or a renewal token: nothing can be read from it. */
export const newSecret = () => randomBytes(32).toString('base64url')

/** @param {unknown} given @param {string} right */
export function isSameText(given, right) {
  const [x, y] = [Buffer.from(typeof given === 'string' ? given : ''), Buffer.from(right)]
  return x.length === y.length && timingSafeEqual(x, y)
}

/** @param {{ id: string, email: string } & Partial<Account>} given @param {number} at @returns {Account} */
export const newAccount = (given, at) => ({
  ...{ password: null, emailVerified: false, name: null, firstName: null, lastName: null, externalId: null },
  ...{ metadata: {}, locale: null, createdAt: at, updatedAt: at, lastSignInAt: null },
  ...given,
})
/** @param {{ id: string, name: string } & Partial<Organization>} given @param {number} at @returns {Organization} */
export const newOrganization = (given, at) => ({
  ...{ externalId: null, metadata: {}, allowsOutsideProfiles: false, stripeCustomerId: null, createdAt: at, updatedAt: at },
  ...given,
})
/** @param {Omit<Membership, 'createdAt' | 'updatedAt'> & Partial<Membership>} given @param {number} at @returns {Membership} */
export const newMembership = (given, at) => ({ createdAt: at, updatedAt: at, ...given })

/**
 * End the sessions of an account, or only those in one organization, with the codes nobody has exchanged yet.
 * @param {Data} draft @param {string} userId @param {string} [organizationId]
 */
export function endSessions(draft, userId, organizationId) {
  const goesOn = (/** @type {SignedIn} */ own) =>
    own.userId !== userId || (organizationId !== undefined && own.organizationId !== organizationId)
  draft.sessions = draft.sessions.filter(goesOn)
  draft.codes = draft.codes.filter(goesOn)
}

/** @param {number} at @returns {Data} */
const newData = at => ({
  createdAt: at,
  signingKey: generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  sealKey: randomBytes(32).toString('base64url'),
  accounts: [],
  organizations: [],
  memberships: [],
  sessions: [],
  codes: [],
  answeredRequests: [],
  steps: [],
  mailedCodes: [],
  passwordResets: [],
  events: [],
})

/**
 * What an older Kovo kept, with what it did not have: every address was confirmed, and everybody signed in with a password.
 * @param {any} kept @param {number} at @returns {Data}
 */
const upToDate = (kept, at) => ({
  createdAt: at,
  steps: [],
  mailedCodes: [],
  passwordResets: [],
  events: [],
  ...kept,
  accounts: kept.accounts.map(own => newAccount({ ...own, emailVerified: own.emailVerified ?? true }, own.createdAt)),
  organizations: kept.organizations.map(own => newOrganization(own, at)),
  memberships: kept.memberships.map(own => newMembership(own, at)),
  sessions: kept.sessions.map(session => ({ method: 'Password', ...session })),
})

/**
 * Add what the settings name and the lab does not have yet. An account that is there stays as it is, with its memberships.
 * @param {Data} data @param {import('./settings.mjs').Settings} settings @param {number} at
 */
function addFrom(data, settings, at) {
  for (const { id, name } of settings.organizations)
    if (!data.organizations.some(there => there.id === id)) data.organizations.push(newOrganization({ id, name }, at))
  for (const { memberships, ...account } of settings.accounts) {
    const { id, email } = account
    const isThere = there => there.id === id || there.email.toLowerCase() === email.toLowerCase()
    if (data.accounts.some(isThere)) continue
    data.accounts.push(newAccount(account, at))
    for (const { organizationId, role, status } of memberships)
      data.memberships.push(
        newMembership({ id: firstMembershipId(id, organizationId), userId: id, organizationId, role, status }, at),
      )
  }
}

/** @param {import('./settings.mjs').Settings} settings */
export const stateFile = settings => join(settings.dataDir, 'state.json')

/** @param {import('./settings.mjs').Settings} settings @param {number} at @param {Follower} follower */
export function openStore(settings, at, follower) {
  mkdirSync(settings.dataDir, { recursive: true, mode: 0o700 })
  const path = stateFile(settings)
  /** @type {Data} */
  let data = upToDate(readJsonFile(path) ?? newData(at), at)
  addFrom(data, settings, at)
  writeJsonFile(path, data)
  return {
    /** What is kept now. To be changed by {@link change} alone. */
    data: () => data,
    /** @template T @param {(draft: Data) => T} edit @returns {T} */
    change(edit) {
      const draft = structuredClone(data)
      const result = edit(draft)
      follower.add(data, draft)
      writeJsonFile(path, draft)
      data = draft
      follower.wake()
      return result
    },
    /** The account with this address, whatever its capitals. @param {string} email */
    accountWith: email => data.accounts.find(own => own.email.toLowerCase() === email.toLowerCase()) ?? null,
    /** The place of an account in an organization. @param {string} userId @param {string} organizationId */
    activeMembership: (userId, organizationId) =>
      data.memberships.find(own => own.userId === userId && own.organizationId === organizationId && own.status === 'active') ?? null,
  }
}

/** @typedef {ReturnType<typeof openStore>} Store */
