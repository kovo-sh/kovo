// How the lab's Firebase sign-in service says no, and how it reads a request. What is allowed and refused comes from the
// recorded answers of the real service (`tests/fixtures/firebase-expected.json`, `firebase-administrator-expected.json`). A
// field Google knows but the record says nothing about is refused by name, so an app that needs it fails where it can be seen.
// No answer repeats text of the request: where the real service does, the text is left out here.

/** A refusal: thrown by a call, sent by the server. `code` is the word libraries read, `detail` the fixed text after it. */
export class Refusal extends Error {
  /** @param {string} code @param {{ detail?: string, status?: number, name?: string }} [more] `name`: Google's name of the status */
  constructor(code, { detail, status = 400, name = 'INVALID_ARGUMENT' } = {}) {
    super(detail === undefined ? code : `${code} : ${detail}`)
    this.code = code
    this.status = status
    this.statusName = name
  }

  body() {
    const errors = [{ message: this.message, domain: 'global', reason: 'invalid' }]
    return { error: { code: this.status, message: this.message, errors, status: this.statusName } }
  }
}

/** A refusal of an access token, in the form of RFC 6749 5.2. */
export class OAuthRefusal extends Refusal {
  body() {
    return { error: this.code, error_description: 'The assertion does not give access to this Kovo lab.' }
  }
}

const SIGN_IN_HELP =
  'Expected OAuth 2 access token, login cookie or other valid authentication credential. ' +
  'See https://developers.google.com/identity/sign-in/web/devconsole-project.'

export const noWebKey = () => new Refusal('Permission denied on the service.', { status: 403, name: 'PERMISSION_DENIED' })
export const wrongWebKey = () => new Refusal('API key not valid. Please pass a valid API key.')
export const noAdministrator = () =>
  new Refusal(`Request is missing required authentication credential. ${SIGN_IN_HELP}`, { status: 401, name: 'UNAUTHENTICATED' })
export const wrongAdministrator = () =>
  new Refusal(`Request had invalid authentication credentials. ${SIGN_IN_HELP}`, { status: 401, name: 'UNAUTHENTICATED' })
export const noProject = () => new Refusal('PROJECT_NOT_FOUND')
export const noServiceAccount = () => new Refusal('Not found; Gaia id not found', { status: 404, name: 'NOT_FOUND' })
/** @param {string} text */
export const notPermitted = text => new Refusal(text, { status: 403, name: 'PERMISSION_DENIED' })

/** Fields the libraries add to calls that change nothing about the answer. */
const NO_MEANING = new Set(['clientType'])
/** Fields the real service knows and the record says nothing about. Only for naming one in a refusal. */
const NOT_RECORDED = new Set([
  'androidInstallApp', 'androidMinimumVersion', 'androidPackageName', 'autoCreate', 'captchaResp', 'captchaResponse',
  'delegatedProjectNumber', 'deleteAttribute', 'dynamicLinkDomain', 'email', 'emailVerified', 'displayName', 'iOSAppStoreId',
  'iOSBundleId', 'idToken', 'instanceId', 'linkDomain', 'linkProviderUserInfo', 'mfa', 'mfaInfo', 'newEmail', 'oldPassword',
  'pendingIdToken', 'pendingToken', 'phoneNumber', 'photoUrl', 'provider', 'recaptchaVersion', 'targetProjectId', 'tenantId',
  'upgradeToFederatedLogin', 'userIp',
])

/** @param {unknown} value @returns {value is Record<string, unknown>} */
export const isObject = value => typeof value === 'object' && value !== null && !Array.isArray(value)

/** What a field may hold. `whole`: a whole number, also as a string of digits. `any`: refused or ignored whatever it holds. */
const KINDS = {
  text: value => (typeof value === 'string' ? value : undefined),
  flag: value => (typeof value === 'boolean' ? value : undefined),
  texts: value => (Array.isArray(value) && value.every(item => typeof item === 'string') ? value : undefined),
  whole: value => {
    const number = typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value
    return Number.isSafeInteger(number) && Number(number) >= 0 ? number : undefined
  },
  any: value => value,
}

/**
 * The fields of a call. A field that is `null` counts as left out, as in Google's JSON. Any field not in `spec` is refused.
 * @param {unknown} body @param {Record<string, keyof typeof KINDS>} spec @returns {Record<string, any>}
 */
export function readFields(body, spec) {
  if (!isObject(body)) throw new Refusal('Invalid JSON payload received.')
  /** @type {Record<string, any>} */
  const out = {}
  for (const [name, value] of Object.entries(body)) {
    if (value === null || NO_MEANING.has(name)) continue
    if (!Object.hasOwn(spec, name)) {
      const which = NOT_RECORDED.has(name) ? name : 'A field of this request'
      throw new Refusal('UNEXPECTED_PARAMETER', { detail: `${which} is not supported for this call in a Kovo lab.` })
    }
    const read = KINDS[spec[name]](value)
    if (read === undefined) throw new Refusal('Invalid JSON payload received.', { detail: `${name} is of the wrong kind.` })
    out[name] = read
  }
  return out
}
