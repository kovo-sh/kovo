// The secrets of one lab, made at its first start and kept in its folder: the key that signs ID tokens, the one that signs
// session cookies, the service account's key, the web key, and the key that seals renewal and access tokens. The app gets
// its part from two files beside them: `service-account.json`, in the form Google hands out, and `web-app.json`. The app's
// server gets the first at `accountFile` of the settings.
import { createCipheriv, createDecipheriv, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, randomInt } from 'node:crypto'
import { chmodSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { keyId } from './certificate.mjs'
import { readJsonFile, writeJsonFile } from './files.mjs'
import { fromBase64Url } from './jwt.mjs'

/**
 * @typedef {{ id: string, privateKey: import('node:crypto').KeyObject, publicKey: import('node:crypto').KeyObject }} SigningKey
 * @typedef {'renewal' | 'administrator' | 'page'} SealPurpose
 * @typedef {{ project: string, projectNumber: string, webKey: string, accountEmail: string, idTokens: SigningKey,
 *   cookies: SigningKey, account: SigningKey, seal: (purpose: SealPurpose, value: unknown) => string,
 *   unseal: (purpose: SealPurpose, text: string) => any }} LabKeys `unseal` gives null for anything `seal` did not make
 */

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
  const sealKey = Buffer.from(secrets.sealKey, 'base64url')
  return {
    project,
    projectNumber: secrets.projectNumber,
    webKey,
    accountEmail,
    idTokens: signingKey(secrets.idTokenKey),
    cookies: signingKey(secrets.cookieKey),
    account,
    seal(purpose, value) {
      const iv = randomBytes(12)
      const cipher = createCipheriv('aes-256-gcm', sealKey, iv, { authTagLength: 16 }).setAAD(Buffer.from(purpose))
      const sealed = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()])
      return Buffer.concat([iv, cipher.getAuthTag(), sealed]).toString('base64url')
    },
    unseal(purpose, text) {
      const bytes = fromBase64Url(text)
      if (bytes === null || bytes.length < 28) return null
      const opener = createDecipheriv('aes-256-gcm', sealKey, bytes.subarray(0, 12), { authTagLength: 16 })
      opener.setAAD(Buffer.from(purpose)).setAuthTag(bytes.subarray(12, 28))
      try {
        return JSON.parse(Buffer.concat([opener.update(bytes.subarray(28)), opener.final()]).toString('utf8'))
      } catch {
        return null
      }
    },
  }
}
