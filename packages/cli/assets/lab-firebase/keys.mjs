// The secrets of one lab, made at its first start and kept in its folder: the key that signs ID tokens, the one that signs
// session cookies, the service account's key, the web key, and the key that seals renewal and access tokens. The app gets
// its part from two files beside them: `service-account.json`, in the form Google hands out, and `web-app.json`. The app's
// server gets the first at `accountFile` of the settings. The lab's Firestore reads the same secrets (`readKeys`), and both
// services know a genuine token by the two readers here.
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, randomInt } from 'node:crypto'
import { chmodSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { readJsonFile, writeJsonFile } from '../lab-sign-in/files.mjs'
import { isSignedBy, readJwt, saidClaims } from '../lab-sign-in/jwt.mjs'
import { seal, unseal } from '../lab-sign-in/sealed.mjs'
import { keyId } from '../lab-sign-in/certificate.mjs'

/**
 * @typedef {{ id: string, privateKey: import('node:crypto').KeyObject, publicKey: import('node:crypto').KeyObject }} SigningKey
 * @typedef {'renewal' | 'access' | 'page'} SealPurpose
 * @typedef {{ kind: 'other' } | { kind: 'forged' } | { kind: 'genuine', claims: Record<string, any> }} IdToken `other`: does not
 *   even say that it is an ID token of Firebase; `genuine`: made by this lab, but it may have run out
 * @typedef {'accounts' | 'firestore' | 'signing'} Opened what an access token may open: the calls of the administrator at the sign-in
 *   service, Firestore, and a signature of the service account
 * @typedef {{ exp: number, opens: Opened[] }} Grant what stands in an access token
 * @typedef {'opens' | 'scope_missing' | 'refused'} Access `scope_missing`: a good token, for something else; `refused`: no access token
 *   of the service account, or one that has run out
 * @typedef {{ project: string, projectNumber: string, webKey: string, accountEmail: string, issuer: string, idTokens: SigningKey,
 *   cookies: SigningKey, account: SigningKey, seal: (purpose: SealPurpose, value: unknown) => string,
 *   unseal: (purpose: SealPurpose, text: string) => any, readIdToken: (token: string) => IdToken,
 *   readAccountToken: (token: string) => Record<string, any> | null, scopesOpen: (scopes: string[], what: Opened) => boolean,
 *   accessToken: (scopes: string[], exp: number) => string | null,
 *   readAccessToken: (token: string, what: Opened, now: number) => Access }} LabKeys `unseal` gives null for anything `seal` did not
 *   make; `readAccountToken` gives what stands in a token that the service account signed itself; `accessToken` for scopes that open nothing in the lab; `exp` in seconds, `now` in ms
 */

/** What the issuer of every ID token of Firebase begins with, before the project's id. */
export const ID_TOKEN_ISSUERS = 'https://securetoken.google.com/'

/** What each scope opens, the one place that says it. @type {ReadonlyMap<string, readonly Opened[]>} */
const OPENED_BY = new Map(
  Object.entries({
    'cloud-platform': ['accounts', 'firestore', 'signing'],
    datastore: ['firestore'],
    firebase: ['accounts'],
    identitytoolkit: ['accounts'],
  }).map(([name, opens]) => [`https://www.googleapis.com/auth/${name}`, /** @type {Opened[]} */ (opens)]),
)

/** @param {string[]} scopes */
const openedBy = scopes => [...new Set(scopes.flatMap(scope => OPENED_BY.get(scope) ?? []))]

const newRsaKey = () =>
  generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()

/** @param {string} pem @returns {SigningKey} */
export function signingKey(pem) {
  const privateKey = createPrivateKey(pem)
  return { id: keyId(privateKey), privateKey, publicKey: createPublicKey(privateKey) }
}

/** @param {string} project */
const newSecrets = project => ({
  project,
  projectNumber: String(randomInt(100_000_000_000, 281_474_976_710_655)),
  // The form of Google's web keys: `AIza` and 35 more characters.
  webKey: `AIza${randomBytes(27).toString('base64url').slice(0, 35)}`,
  sealKey: randomBytes(32).toString('base64url'),
  idTokenKey: newRsaKey(),
  cookieKey: newRsaKey(),
  accountKey: newRsaKey(),
})

/** Where the secrets are. @param {string} dir */
export const keysFile = dir => join(dir, 'keys.json')
/** The address of the lab's service account. @param {string} project */
export const accountEmailOf = project => `firebase-adminsdk-kovo@${project}.iam.gserviceaccount.com`

/** @param {import('./settings.mjs').Settings} settings @returns {LabKeys} */
export function openKeys({ dataDir: dir, project, webKey: ownWebKey, authDomain, accountFile }) {
  const path = keysFile(dir)
  let secrets = readJsonFile(path)
  if (secrets === undefined) {
    secrets = newSecrets(project)
    writeJsonFile(path, secrets)
  }
  if (secrets.project !== project) throw new Error(`${dir} holds the data of another project`)
  const account = signingKey(secrets.accountKey)
  const accountEmail = accountEmailOf(project)
  const webKey = ownWebKey ?? secrets.webKey
  const accountKeyFile = {
    type: 'service_account',
    project_id: project,
    private_key_id: account.id,
    private_key: secrets.accountKey,
    client_email: accountEmail,
    client_id: secrets.projectNumber,
    token_uri: 'https://oauth2.googleapis.com/token',
    universe_domain: 'googleapis.com',
  }
  writeJsonFile(join(dir, 'service-account.json'), accountKeyFile)
  if (accountFile !== null) {
    mkdirSync(dirname(accountFile), { recursive: true })
    chmodSync(dirname(accountFile), 0o755)
    // The app's server may run as any user of its own container.
    writeJsonFile(accountFile, accountKeyFile, 0o644)
  }
  writeJsonFile(join(dir, 'web-app.json'), { apiKey: webKey, authDomain, projectId: project })
  return labKeys(secrets, webKey)
}

/**
 * The secrets of a lab whose sign-in service has started, for another service of it. Writes nothing.
 * @param {string} dir @param {string} project @returns {LabKeys}
 */
export function readKeys(dir, project) {
  const secrets = readJsonFile(keysFile(dir))
  if (secrets?.project !== project) throw new Error(`${dir} does not hold the keys of the project ${project}`)
  return labKeys(secrets, secrets.webKey)
}

/** @param {ReturnType<typeof newSecrets>} secrets @param {string} webKey @returns {LabKeys} */
function labKeys(secrets, webKey) {
  const { project } = secrets
  const issuer = ID_TOKEN_ISSUERS + project
  const idTokens = signingKey(secrets.idTokenKey)
  const account = signingKey(secrets.accountKey)
  const accountEmail = accountEmailOf(project)
  const sealKey = Buffer.from(secrets.sealKey, 'base64url')
  /** @type {LabKeys} */
  const keys = {
    project,
    projectNumber: secrets.projectNumber,
    webKey,
    accountEmail,
    issuer,
    idTokens,
    cookies: signingKey(secrets.cookieKey),
    account,
    seal: (purpose, value) => seal(sealKey, purpose, value),
    unseal: (purpose, text) => unseal(sealKey, purpose, text),
    readIdToken(token) {
      // The real service refuses each one with such an issuer alike, whatever is wrong with its signature, one left out included.
      const said = saidClaims(token)?.iss
      if (typeof said !== 'string' || !said.startsWith(ID_TOKEN_ISSUERS)) return { kind: 'other' }
      const jwt = readJwt(token)
      if (jwt === null) return { kind: 'forged' }
      const { header, claims } = jwt
      const isOurs = header.kid === idTokens.id && isSignedBy(jwt, idTokens.publicKey) && claims.iss === issuer && claims.aud === project
      return isOurs ? { kind: 'genuine', claims } : { kind: 'forged' }
    },
    readAccountToken(token) {
      const jwt = readJwt(token)
      if (jwt === null) return null
      const { header, claims } = jwt
      // `firebase-admin` hands only the key on to the library that signs, not its name, when it got the account by `cert()`.
      const namesOurs = header.kid === undefined || header.kid === account.id
      const isOurs = namesOurs && isSignedBy(jwt, account.publicKey) && claims.iss === accountEmail && claims.sub === accountEmail
      return isOurs ? claims : null
    },
    scopesOpen: (scopes, what) => openedBy(scopes).includes(what),
    accessToken(scopes, exp) {
      const opens = openedBy(scopes)
      return opens.length === 0 ? null : keys.seal('access', { exp, opens })
    },
    readAccessToken(token, what, now) {
      /** @type {Grant | null} */
      const grant = keys.unseal('access', token)
      if (grant === null || now / 1000 >= grant.exp) return 'refused'
      return grant.opens.includes(what) ? 'opens' : 'scope_missing'
    },
  }
  return keys
}
