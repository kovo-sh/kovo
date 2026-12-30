// The settings of one lab, from one JSON file. A name that is not known, or a value of the wrong kind, stops the start.
//   { "project": "app-a", "dataDir": "/data",
//     "listen": { "host": "0.0.0.0", "port": 443, "certFile": "/tls/cert.pem", "keyFile": "/tls/key.pem" },
//     "allowedDomains": ["localhost"], "signInMethods": ["password", "emailLink", "google"], "hideAddresses": true,
//     "accounts": [{ "email": "ada@app-a.test", "password": "...", "emailVerified": true, "claims": { "role": "admin" } }],
//     "smtp": { "host": "mock-smtp", "port": 2525 }, "google": { "issuer": "https://idp.test", "clientId": "app-a" } }
// Only `project`, `dataDir` and `listen` must be there. `accounts` counts at a lab's first start only.
import { isObject } from './answers.mjs'
import { readJsonFile } from './files.mjs'

/**
 * @typedef {'password' | 'emailLink' | 'google'} SignInMethod
 * @typedef {{ localId?: string, email: string, password: string, displayName?: string, emailVerified?: boolean,
 *   disabled?: boolean, claims?: Record<string, unknown> }} FirstAccount
 * @typedef {{ host: string, port: number }} Address
 * @typedef {{ issuer: string, clientId: string }} GoogleSettings
 * @typedef {{ project: string, dataDir: string, listen: Address & { certFile: string, keyFile: string },
 *   allowedDomains: string[], signInMethods: SignInMethod[], hideAddresses: boolean, accounts: FirstAccount[],
 *   smtp: Address | null, google: GoogleSettings | null }} Settings
 */

const text = value => typeof value === 'string' && value !== ''
const flag = value => typeof value === 'boolean'
const port = value => Number.isInteger(value) && value >= 0 && value < 65536
const listOf = check => value => Array.isArray(value) && value.every(check)
/** An object with these names only; those that end in `?` may be left out. */
const shape = names => value =>
  isObject(value) &&
  Object.keys(value).every(name => name in names || `${name}?` in names) &&
  Object.entries(names).every(([name, check]) => {
    const given = value[name.replace(/\?$/, '')]
    return given === undefined ? name.endsWith('?') : check(given)
  })
const orNull = check => value => value === null || check(value)

const SETTINGS = {
  project: value => text(value) && /^[a-z][a-z0-9-]*[a-z0-9]$/.test(value),
  dataDir: text,
  listen: shape({ host: text, port, certFile: text, keyFile: text }),
  'allowedDomains?': listOf(value => text(value) && /^[a-z0-9.-]+$/.test(value)),
  'signInMethods?': listOf(value => ['password', 'emailLink', 'google'].includes(value)),
  'hideAddresses?': flag,
  'accounts?': listOf(
    shape({
      'localId?': text,
      email: text,
      password: text,
      'displayName?': text,
      'emailVerified?': flag,
      'disabled?': flag,
      'claims?': isObject,
    }),
  ),
  'smtp?': orNull(shape({ host: text, port })),
  'google?': orNull(shape({ issuer: value => text(value) && URL.canParse(value), clientId: text })),
}

/** @param {unknown} given @returns {Settings} */
export function parseSettings(given) {
  if (!isObject(given)) throw new Error('the settings are not a JSON object')
  for (const name of Object.keys(given))
    if (!(name in SETTINGS || `${name}?` in SETTINGS)) throw new Error(`the settings have no ${JSON.stringify(name)}`)
  for (const [key, check] of Object.entries(SETTINGS)) {
    const name = key.replace(/\?$/, '')
    if (given[name] === undefined ? name === key : !check(given[name]))
      throw new Error(`the setting "${name}" is missing or not valid`)
  }
  const project = String(given.project)
  const settings = /** @type {Settings} */ ({
    allowedDomains: ['localhost', `${project}.firebaseapp.com`, `${project}.web.app`],
    signInMethods: ['password'],
    hideAddresses: true,
    accounts: [],
    smtp: null,
    google: null,
    ...given,
  })
  if (settings.signInMethods.includes('google') && settings.google === null)
    throw new Error('sign-in with Google is on, but the setting "google" names no issuer')
  return settings
}

/** @param {string} path */
export function readSettings(path) {
  const given = readJsonFile(path)
  if (given === undefined) throw new Error(`there is no settings file ${path}`)
  return parseSettings(given)
}
