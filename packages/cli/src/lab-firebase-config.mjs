// The `firebase` block of `.kovo/lab.json`: what an app that signs its users in with Firebase has in its own code, and the
// test accounts (`lab-firebase.mjs` runs the service).
//
//   { "firebase": { "projectId": "my-app", "webKey": "AIza...", "authDomain": "my-app.firebaseapp.com",
//                   "signInMethods": ["password", "emailLink"], "hideAddresses": true,
//                   "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada", "id": "ada", "claims": { "role": "admin" },
//                                  "persona": { "privilege": "admin" } }],
//                   "firestore": { "rules": "firestore.rules" } } }
//
// `firestore` is for an app that keeps its data there (`lab-firestore.mjs`): its rules file, by its path in the repo. The lab judges
// by the text of that file, so a change of it is one of the block.
// `persona` is for `kovo persona add --all-lab-accounts` (`lab-persona-labels.mjs`); the service never hears of it.
// The web key is no secret: it stands in every page of such an app (https://firebase.google.com/docs/projects/api-keys). A key
// of the user's service account never belongs here. No message repeats the web key or a password.
import { realpathSync, readFileSync, statSync } from 'node:fs'
import { isAbsolute, join, relative, sep } from 'node:path'
import { OWN_HOSTS, SHARED_HOSTS } from '../assets/lab-firebase/hosts.mjs'
import { FIRESTORE_HOST } from '../assets/lab-firestore/names.mjs'
import { CHECK_ACCOUNT, firstUsers } from '../assets/lab-firebase/users.mjs'
import { parsePersonaLabels } from './lab-persona-labels.mjs'
import { isHostName, readManifestObject } from './lab-repo-config.mjs'

/**
 * @typedef {import('../assets/lab-firebase/settings.mjs').FirstAccount} FirstAccount
 * @typedef {{ kind: 'off' } | { kind: 'on', rulesFile: string, rules: string }} LabFirestore `rulesFile`: as the block names it;
 *   `rules`: its text
 * @typedef {{ kind: 'on', block: Record<string, unknown>, written: Record<string, unknown>, projectId: string, webKey: string, authDomain: string,
 *   signInMethods: ('password' | 'emailLink')[], hideAddresses: boolean, accounts: FirstAccount[], firestore: LabFirestore }} FirebaseOn
 *   `block` and `written`: as the
 *   lab file has it, but for what it says of the accounts to Kovo alone: a change of that is none of the service
 * @typedef {{ kind: 'off' } | { kind: 'invalid', reason: string } | FirebaseOn} LabFirebase
 */

const KEYS = ['projectId', 'webKey', 'authDomain', 'signInMethods', 'hideAddresses', 'accounts', 'firestore']
const ACCOUNT_KEYS = ['email', 'password', 'id', 'name', 'claims', 'emailVerified', 'disabled', 'persona']
/** The largest rules file that Google takes (https://firebase.google.com/docs/firestore/quotas#security_rules). */
const RULES_BYTES = 256 * 1024
const METHODS = /** @type {const} */ (['password', 'emailLink'])

const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const isText = v => typeof v === 'string' && v.trim() !== ''
const isFlag = v => typeof v === 'boolean'

/** `firebase` of `.kovo/lab.json`, checked. @param {string} repo host path @returns {LabFirebase} */
export function readLabFirebase(repo) {
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const { firebase: block, externalServices } = read.value
  if (block === undefined) return { kind: 'off' }
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), reason: `.kovo/lab.json firebase${why}. Fix it, then retry.` })
  if (!isObject(block)) return invalid(' must be an object')
  const extra = Object.keys(block).find(key => !KEYS.includes(key))
  if (extra !== undefined) return invalid(` has "${extra}"; it takes ${KEYS.join(', ')}`)
  const { projectId, webKey, signInMethods = ['password'], hideAddresses = true, accounts: listed = [] } = block
  if (!isText(projectId) || !/^[a-z][a-z0-9-]*[a-z0-9]$/.test(projectId))
    return invalid('.projectId must be the `projectId` of the app\'s Firebase config: small letters, digits and "-"')
  if (!isText(webKey) || !/^AIza[\w-]{35}$/.test(webKey))
    return invalid(
      ".webKey must be the `apiKey` of the app's Firebase config: `AIza` and 35 more characters. It is public. If the app's code has " +
        "none, make one up and set the app's own variable to it in the lab file",
    )
  const authDomain = block.authDomain ?? `${projectId}.firebaseapp.com`
  if (!isHostName(authDomain) || !/\.[^.]*[a-z][^.]*$/i.test(authDomain))
    return invalid('.authDomain must be a bare host name such as my-app.firebaseapp.com')
  const domain = authDomain.toLowerCase()
  const googles = [...OWN_HOSTS, ...SHARED_HOSTS]
  if (googles.includes(domain)) return invalid(`.authDomain must be the app's own, not ${domain}`)

  const possible = `It takes ${METHODS.join(' and ')}`
  if (!Array.isArray(signInMethods) || signInMethods.length === 0) return invalid(`.signInMethods must be a list. ${possible}`)
  if (signInMethods.includes('google'))
    return invalid(
      ".signInMethods has \"google\": Google's sign-in window does not open in the lab yet, so nobody could sign in with it. " +
        `${possible}. Leave "google" out and tell the user that sign-in with Google is not tested`,
    )
  const unknown = signInMethods.find(method => !METHODS.includes(method))
  if (unknown !== undefined)
    return invalid(`.signInMethods has ${JSON.stringify(unknown)}, which the lab's Firebase sign-in service does not have. ${possible}`)
  if (!isFlag(hideAddresses)) return invalid('.hideAddresses must be true or false (Firebase calls it email enumeration protection)')

  const accounts = readAccounts(listed)
  if (accounts.kind === 'invalid') return invalid(accounts.why)
  const firestore = readFirestore(repo, block.firestore)
  if (firestore.kind === 'invalid') return invalid(firestore.why)
  const answered = [...googles, domain, ...(firestore.kind === 'on' ? [FIRESTORE_HOST] : [])]
  const outside = (Array.isArray(externalServices) ? externalServices : []).map(s => String(s?.host).toLowerCase())
  const both = answered.find(host => outside.includes(host))
  if (both !== undefined)
    return invalid(` answers for ${both}, which externalServices also lists; Kovo never forwards such a host. Remove it there`)
  const ofService = accounts.accounts.length === 0 ? block : { ...block, accounts: listed.map(({ persona: _, ...account }) => account) }
  return {
    kind: 'on', block: ofService, written: ofService, projectId, webKey, authDomain: domain, signInMethods: [...new Set(signInMethods)],
    hideAddresses, accounts: accounts.accounts, firestore,
  }
}

/** `firebase.firestore`. @param {string} repo @param {unknown} block @returns {LabFirestore | { kind: 'invalid', why: string }} */
function readFirestore(repo, block) {
  if (block === undefined) return { kind: 'off' }
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), why: `.firestore${why}` })
  if (!isObject(block)) return invalid(' must be an object such as { "rules": "firestore.rules" }')
  if (Object.hasOwn(block, 'indexes'))
    return invalid(".indexes is not there yet: the lab runs every query, also one whose index is missing. Leave it out and tell the user")
  const extra = Object.keys(block).find(key => key !== 'rules')
  if (extra !== undefined) return invalid(` has "${extra}"; it takes rules`)
  const { rules: file } = block
  const wrong = why =>
    invalid(
      `.rules ${why}. It must be the app's own security rules, in a file of the repo by its path there. If the repo has none, ask the ` +
        'user for the text (Firebase console, Firestore, Rules) and save it there',
    )
  if (!isText(file)) return wrong('names no file')
  const path = join(repo, file)
  let real
  let size
  try {
    real = realpathSync(path)
    const stats = statSync(real)
    if (!stats.isFile()) return wrong(`names ${file}, which is no file`)
    ;({ size } = stats)
  } catch (error) {
    if (!['ENOENT', 'ENOTDIR'].includes(/** @type {NodeJS.ErrnoException} */ (error).code ?? '')) throw error
    return wrong(`names ${file}, which does not exist`)
  }
  const inRepo = relative(realpathSync(repo), real)
  if (isAbsolute(file) || isAbsolute(inRepo) || inRepo === '..' || inRepo.startsWith(`..${sep}`))
    return wrong(`names ${file}, which is outside the repo`)
  if (size > RULES_BYTES) return wrong(`names ${file}, which is larger than the 256 KB that Google takes`)
  return { kind: 'on', rulesFile: file, rules: readFileSync(real, 'utf8') }
}

/** @param {unknown} listed @returns {{ kind: 'accounts', accounts: FirstAccount[] } | { kind: 'invalid', why: string }} */
function readAccounts(listed) {
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), why })
  if (!Array.isArray(listed)) return invalid('.accounts must be a list of test accounts')
  /** @type {FirstAccount[]} */
  const accounts = []
  for (const [i, account] of listed.entries()) {
    const at = `.accounts[${i}]`
    if (!isObject(account) || !isText(account.email) || !isText(account.password))
      return invalid(`${at} needs an \`email\` and a made-up lab \`password\``)
    const extra = Object.keys(account).find(key => !ACCOUNT_KEYS.includes(key))
    if (extra !== undefined) return invalid(`${at} has "${extra}"; an account takes ${ACCOUNT_KEYS.join(', ')}`)
    const { email, password, id, name, claims, emailVerified = true, disabled = false } = account
    const labels = parsePersonaLabels(account.persona)
    if (labels.kind === 'wrong') return invalid(`${at}${labels.why}`)
    if (id !== undefined && !(isText(id) && id.length <= 128)) return invalid(`${at}.id must be a text of 1 to 128 characters`)
    if (name !== undefined && !isText(name)) return invalid(`${at}.name must be a text`)
    if (claims !== undefined && !isObject(claims)) return invalid(`${at}.claims must be an object`)
    if (!isFlag(emailVerified) || !isFlag(disabled)) return invalid(`${at} needs \`emailVerified\` and \`disabled\` to be true or false`)
    const first = {
      email: email.toLowerCase(), password, emailVerified, disabled,
      ...(id === undefined ? {} : { localId: id }),
      ...(name === undefined ? {} : { displayName: name }),
      ...(claims === undefined ? {} : { claims }),
    }
    try {
      // The service's own rules, so that it never stops at its start over an account.
      firstUsers([first], 0)
    } catch (error) {
      return invalid(`${at} is one that Firebase refuses (${String(error?.message).split(' is not valid: ').at(-1)})`)
    }
    if (first.email === CHECK_ACCOUNT.email || id === CHECK_ACCOUNT.localId)
      return invalid(`${at} is an account Kovo keeps for its own check`)
    if (accounts.some(other => other.email === first.email || (id !== undefined && other.localId === id)))
      return invalid(`.accounts has the \`email\` or the \`id\` of accounts[${i}] twice`)
    accounts.push(first)
  }
  return { kind: 'accounts', accounts }
}

/**
 * The accounts of `firebase.accounts` that can sign in, for `kovo persona add --all-lab-accounts`; none without the block. An account
 * that the lab file disables is there to be refused.
 * @param {string} repo host path
 * @returns {{ kind: 'accounts', accounts: { email: string, password: string, persona?: unknown }[] } | { kind: 'invalid', reason: string }}
 */
export function labFirebaseAccounts(repo) {
  const firebase = readLabFirebase(repo)
  if (firebase.kind === 'invalid') return firebase
  if (firebase.kind === 'off') return { kind: 'accounts', accounts: [] }
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const listed = read.value.firebase.accounts ?? []
  return { kind: 'accounts', accounts: listed.filter((/** @type {{ disabled?: boolean }} */ { disabled }) => disabled !== true) }
}
