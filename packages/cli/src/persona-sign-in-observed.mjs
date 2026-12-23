// What the server's sign-in browser saw when a `kovo persona test` sign-in failed (`testPersonaAuth` `signIn`, see
// `src/server/boundary/auth/sign-in-observation.ts`): the step, the page (`origin + pathname`), the sign-in page's HTTP
// status and the sign-in inputs the page rendered. This module reads it off the wire, says it in one sentence and
// names the concrete next step for that step.

/**
 * @typedef {'open_sign_in' | 'identifier' | 'password' | 'one_time_code' | 'completion'} SignInStep
 * @typedef {{ identifier: boolean, password: boolean, oneTimeCode: boolean, ssoLink: boolean }} SignInInputs
 * @typedef {{ step: SignInStep, url: string | null, httpStatus: number | null, inputs: SignInInputs | null }}
 *   SignInObservation `inputs`: null when the page could no longer be read
 * @typedef {{ text: string, command: string | null }} Fix
 */

const STEPS = /** @type {const} */ (['open_sign_in', 'identifier', 'password', 'one_time_code', 'completion'])
const INPUT_NAMES = /** @type {const} */ ([
  ['identifier', 'email/username'],
  ['password', 'password'],
  ['oneTimeCode', 'one-time code'],
  ['ssoLink', 'SSO link'],
])

/**
 * The server's observation, or null when the result carries none (or one this CLI cannot read).
 * @param {unknown} raw @returns {SignInObservation | null}
 */
export function parseSignInObservation(raw) {
  if (typeof raw !== 'object' || raw === null) return null
  const o = /** @type {Record<string, unknown>} */ (raw)
  if (!STEPS.includes(/** @type {any} */ (o.step))) return null
  const url = typeof o.url === 'string' ? o.url : null
  const httpStatus = Number.isInteger(o.httpStatus) ? /** @type {number} */ (o.httpStatus) : null
  const i = /** @type {Record<string, unknown> | null} */ (typeof o.inputs === 'object' ? o.inputs : null)
  const inputs = i === null || INPUT_NAMES.some(([key]) => typeof i[key] !== 'boolean')
    ? null
    : /** @type {SignInInputs} */ ({
      identifier: i.identifier,
      password: i.password,
      oneTimeCode: i.oneTimeCode,
      ssoLink: i.ssoLink,
    })
  return { step: /** @type {SignInStep} */ (o.step), url, httpStatus, inputs }
}

/** @param {SignInInputs | null} inputs */
function foundInputs(inputs) {
  if (inputs === null) return 'the page could not be read'
  const found = INPUT_NAMES.filter(([key]) => inputs[key]).map(([, name]) => name)
  return `inputs found: ${found.length ? found.join(', ') : 'none'}`
}

const STEP_TEXT = {
  open_sign_in: 'opening the sign-in page',
  identifier: 'after submitting the email/username',
  password: 'after submitting the password',
  one_time_code: 'at a one-time-code step',
  completion: 'checking the sign-in completed',
}

/**
 * One sentence of what the sign-in browser saw, for the message.
 * @param {SignInObservation} o
 */
export function describeSignInObservation(o) {
  const page = o.url ?? 'a non-web page'
  const status = o.step === 'open_sign_in' && o.httpStatus !== null ? ` (the sign-in page answered HTTP ${o.httpStatus})` : ''
  return `Kovo's sign-in browser stopped ${STEP_TEXT[o.step]} on ${page}${status}; ${foundInputs(o.inputs)}.`
}

/**
 * The concrete next step for a sign-in that failed at the observed step. `null`: the outcome's own remediation
 * applies (the completion check is a refusal of the credentials, which `rejected` already handles).
 * @param {SignInObservation} o @param {{ handle: string }} persona @param {string} projectId
 * @returns {Fix[] | null}
 */
export function signInObservationFix(o, persona, projectId) {
  const remove = `kovo persona remove ${persona.handle} --project ${projectId}`
  switch (o.step) {
    case 'open_sign_in': {
      if (o.inputs === null) return [{ text: 'The sign-in browser closed before Kovo could read the page: check the Kovo server', command: 'kovo doctor' }]
      const lead = o.httpStatus !== null && o.httpStatus >= 400
        ? `The sign-in page answered HTTP ${o.httpStatus}`
        : `No email/username or password field appeared on ${o.url ?? 'the sign-in page'} within the sign-in step timeout`
      return [{
        text: `${lead}: open the app's sign-in page (the one with the email/username or password field), then remove `
          + 'the persona and add it again with --login-url <absolute URL of that page>',
        command: remove,
      }]
    }
    case 'identifier':
      return [{
        text: 'Kovo submitted the email/username, but no password or one-time-code field followed: make sure the user '
          + 'exists in the app and signs in with a password (in a lab running Clerk in test mode, remove the persona and '
          + 'add it again with --create-in-clerk), then test again',
        command: remove,
      }]
    case 'one_time_code':
      return [{
        text: 'The app asked for a one-time code Kovo cannot answer for this persona: in a lab running Clerk in test '
          + 'mode, remove the persona and add it again with --create-in-clerk (a +clerk_test address Kovo answers with '
          + "Clerk's development code); otherwise turn the code step off for this test user in the app",
        command: remove,
      }]
    case 'password':
    case 'completion':
      return null
    default:
      throw new Error(`unexpected sign-in step ${JSON.stringify(o.step)}`)
  }
}
