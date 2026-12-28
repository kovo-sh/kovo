// What the server's sign-in browser saw when a `kovo persona test` sign-in failed (`testPersonaAuth` `signIn`, see
// `src/server/boundary/auth/sign-in-observation.ts`): the step, the page (`origin + pathname`), the sign-in page's HTTP
// status, the sign-in inputs the page rendered and the error answers the app or its identity provider gave to what the
// browser typed (`login-observation.ts`). This module reads it off the wire, says it in one sentence and names the
// concrete next step, owned by whoever answered: an error answer is the app's or the provider's, never the secret's.

import { pinnedNote } from './install-behind.mjs'
import { removeEach } from './persona-test-output.mjs'
import { THIS_COMPUTER, kovoCommand, userShellQuote } from './user-command.mjs'
import { assertNever } from './util.mjs'

/**
 * @typedef {'open_sign_in' | 'provider_control' | 'identifier' | 'password' | 'mail' | 'one_time_code' | 'completion'} SignInStep
 * @typedef {{ identifier: boolean, password: boolean, oneTimeCode: boolean, ssoLink: boolean }} SignInInputs
 * @typedef {{ responder: 'app' | 'identity_provider', method: string, url: string | null, status: number,
 *   codes: string[], message: string | null }} SignInResponderError
 * @typedef {'time_limit' | 'connection_refused' | 'connection_reset' | 'unreadable_answer' | 'failed'} NoAnswerReason
 * @typedef {{ responder: 'kovo_proxy', askedOf: 'app' | 'identity_provider', method: string, url: string | null,
 *   status: number, why: NoAnswerReason }} SignInUnansweredRequest the app or its provider gave no answer, so Kovo's own
 *   proxy made one; `status` is that page's, never the app's
 * @typedef {SignInResponderError | SignInUnansweredRequest} SignInErrorResponse
 * @typedef {{ resourceType: string | null, url: string | null, code: string, reason: string,
 *   needed: boolean, refusedBy: 'kovo' | 'write_gate' | 'redirect_address' | 'origin_limit', overHttps: boolean }} SignInBlockedRequest a request of the sign-in browser that Kovo
 *   itself refused; the server's message leads with it when it is `needed` (its loss can stop the sign-in). `origin_limit`:
 *   it went to an origin the persona was not added with; `write_gate`: Kovo's rule for what a sign-in page may send;
 *   `redirect_address`: a redirect led to an address the sign-in may not go to (`reason` says why); `overHttps`: the app
 *   asked over https for a lab address that answers only http
 * @typedef {{ reason: 'lab_app_not_running', origin: string, observed: 'host_unresolved' | 'no_answer' }} LabAppNotRunning
 *   the sign-in page never opened because the lab app at `origin` is down
 * @typedef {'finished' | 'timed_out' | 'failed'} SignInPageLoad how opening the sign-in page went, whichever step asked for it
 * @typedef {{ step: SignInStep, url: string | null, httpStatus: number | null, pageLoad: SignInPageLoad | null, inputs: SignInInputs | null,
 *   errorResponses: SignInErrorResponse[], blockedRequests: SignInBlockedRequest[],
 *   providerControl: string | null, notRunning: LabAppNotRunning | null }} SignInObservation `pageLoad`: null from a
 *   server that predates it; `inputs`: null when the page could no longer be read;
 *   `providerControl`: after a refused password form, the lab's sign-in provider another control of the page leads to
 * @typedef {{ text: string, command: string | null }} Fix
 */

const STEPS = /** @type {const} */ (['open_sign_in', 'provider_control', 'identifier', 'password', 'mail', 'one_time_code', 'completion'])
const PAGE_LOADS = /** @type {const} */ (['finished', 'timed_out', 'failed'])
const NO_ANSWER_REASONS = /** @type {const} */ (['time_limit', 'connection_refused', 'connection_reset', 'unreadable_answer', 'failed'])
const REFUSERS = /** @type {const} */ (['kovo', 'write_gate', 'redirect_address', 'origin_limit'])
const INPUT_NAMES = /** @type {const} */ ([
  ['identifier', 'email/username'],
  ['password', 'password'],
  ['oneTimeCode', 'one-time code'],
  ['ssoLink', 'SSO link'],
])

/**
 * One error answer off the wire, or null when it is not one this CLI can read.
 * @param {unknown} raw @returns {SignInErrorResponse | null}
 */
function parseErrorResponse(raw) {
  if (typeof raw !== 'object' || raw === null) return null
  const r = /** @type {Record<string, unknown>} */ (raw)
  if (typeof r.method !== 'string' || !Number.isInteger(r.status)) return null
  if (r.responder === 'kovo_proxy') {
    return {
      responder: r.responder, askedOf: r.askedOf === 'identity_provider' ? 'identity_provider' : 'app', method: r.method,
      url: typeof r.url === 'string' ? r.url : null, status: /** @type {number} */ (r.status),
      // A reason only a newer server knows still means that nothing answered.
      why: NO_ANSWER_REASONS.find(why => why === r.why) ?? 'failed',
    }
  }
  if ((r.responder !== 'app' && r.responder !== 'identity_provider') || !Array.isArray(r.codes) || r.codes.some(code => typeof code !== 'string')) return null
  return {
    responder: r.responder, method: r.method, url: typeof r.url === 'string' ? r.url : null,
    status: /** @type {number} */ (r.status), codes: /** @type {string[]} */ (r.codes),
    message: typeof r.message === 'string' ? r.message : null,
  }
}

/** One refused request off the wire, or null when this CLI cannot read it. @param {unknown} raw */
function parseBlockedRequest(raw) {
  if (typeof raw !== 'object' || raw === null) return null
  const r = /** @type {Record<string, unknown>} */ (raw)
  if (typeof r.code !== 'string' || typeof r.reason !== 'string') return null
  return {
    resourceType: typeof r.resourceType === 'string' ? r.resourceType : null,
    url: typeof r.url === 'string' ? r.url : null, code: r.code, reason: r.reason,
    needed: r.needed === true,
    refusedBy: REFUSERS.find(who => who === r.refusedBy) ?? 'kovo',
    overHttps: r.overHttps === true,
  }
}

/** The lab app that is down, or null (also when this CLI cannot read it). @param {unknown} raw @returns {LabAppNotRunning | null} */
function parseNotRunning(raw) {
  if (typeof raw !== 'object' || raw === null) return null
  const { reason, origin, observed } = /** @type {Record<string, unknown>} */ (raw)
  if (reason !== 'lab_app_not_running' || typeof origin !== 'string') return null
  return observed === 'host_unresolved' || observed === 'no_answer' ? { reason, origin, observed } : null
}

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
  const pageLoad = PAGE_LOADS.find(load => load === o.pageLoad) ?? null
  const i = /** @type {Record<string, unknown> | null} */ (typeof o.inputs === 'object' ? o.inputs : null)
  const inputs = i === null || INPUT_NAMES.some(([key]) => typeof i[key] !== 'boolean')
    ? null
    : /** @type {SignInInputs} */ ({
      identifier: i.identifier,
      password: i.password,
      oneTimeCode: i.oneTimeCode,
      ssoLink: i.ssoLink,
    })
  // A server that predates error answers sends none; an unreadable entry is dropped, never guessed.
  const errorResponses = (Array.isArray(o.errorResponses) ? o.errorResponses : [])
    .map(parseErrorResponse)
    .filter(/** @returns {r is SignInErrorResponse} */ r => r !== null)
  const blockedRequests = (Array.isArray(o.blockedRequests) ? o.blockedRequests : [])
    .map(parseBlockedRequest)
    .filter(/** @returns {r is SignInBlockedRequest} */ r => r !== null)
  const providerControl = typeof o.providerControl === 'string' && URL.canParse(o.providerControl) ? o.providerControl : null
  const notRunning = parseNotRunning(o.notRunning)
  return {
    step: /** @type {SignInStep} */ (o.step), url, httpStatus, pageLoad, inputs, errorResponses, blockedRequests,
    providerControl, notRunning,
  }
}

/** @param {SignInInputs | null} inputs */
function foundInputs(inputs) {
  if (inputs === null) return 'the page could not be read'
  const found = INPUT_NAMES.filter(([key]) => inputs[key]).map(([, name]) => name)
  return `inputs found: ${found.length ? found.join(', ') : 'none'}`
}

const STEP_TEXT = {
  open_sign_in: 'opening the sign-in page',
  provider_control: "looking for the control that leads to the lab's sign-in provider",
  identifier: 'at the email/username step',
  password: 'at the password step',
  mail: "waiting for the app's sign-in mail or opening its link",
  one_time_code: 'at a one-time-code step',
  completion: 'checking the sign-in completed',
}

/** Who answered, or was asked, in words. @param {'app' | 'identity_provider'} who @param {string | null} url */
function responderName(who, url) {
  const host = url !== null && URL.canParse(url) ? new URL(url).host : null
  if (who === 'app') return 'the app'
  return host === null ? "the app's identity provider" : `the app's identity provider ${host}`
}

/**
 * How the provider's own message is said: quoted in a human line, or pointed at in an agent envelope, where
 * `data.check.signIn.errorResponses` already carries it (each fact once).
 * @typedef {'quote' | 'refer'} ProviderWords
 */

/** @param {SignInErrorResponse} r */
const requestText = r => (r.url === null ? r.method : `${r.method} ${new URL(r.url).pathname}`)

/** A request nobody answered, in words. @param {SignInUnansweredRequest} r */
function describeNoAnswer(r) {
  const who = responderName(r.askedOf, r.url)
  switch (r.why) {
    case 'time_limit':
      return `${who} was too slow: it did not answer ${requestText(r)} within Kovo's own time limit`
    case 'connection_refused':
      return `${who} did not answer ${requestText(r)}: it refused the connection`
    case 'connection_reset':
      return `${who} did not answer ${requestText(r)}: it closed the connection first`
    case 'unreadable_answer':
      return `${who} answered ${requestText(r)} with something that is not readable as HTTP`
    case 'failed':
      return `${who} did not answer ${requestText(r)}`
    default:
      throw new Error(`unexpected reason for no answer ${JSON.stringify(r.why)}`)
  }
}

/**
 * One error answer in words: who, which request, the status and the provider's own codes and message.
 * @param {SignInErrorResponse} r @param {ProviderWords} words
 */
function describeErrorResponse(r, words) {
  if (r.responder === 'kovo_proxy') return describeNoAnswer(r)
  const message = r.message === null ? '' : words === 'quote' ? r.message : 'its message is in data.check.signIn.errorResponses'
  const said = [r.codes.join(', '), message].filter(Boolean).join(words === 'quote' ? ': ' : '; ')
  return `${responderName(r.responder, r.url)} answered ${requestText(r)} with HTTP ${r.status}${said ? ` (${said})` : ''}`
}

/**
 * One sentence of what the sign-in browser saw, for the message.
 * @param {SignInObservation} o @param {ProviderWords} words
 */
export function describeSignInObservation(o, words) {
  // The server's message names the app and the reason; no page opened, so there is nothing of one to describe.
  if (o.notRunning) return "Kovo's sign-in browser never reached the sign-in page."
  // The page before the load is still a blank one.
  if (o.pageLoad === 'timed_out') return "Kovo's sign-in browser stopped waiting for the sign-in page, which did not finish loading in time."
  const page = o.url ?? 'a non-web page'
  const status = o.step === 'open_sign_in' && o.httpStatus !== null ? ` (the sign-in page answered HTTP ${o.httpStatus})` : ''
  const answers = o.errorResponses.length === 0
    ? ''
    : ` While signing in, ${o.errorResponses.map(r => describeErrorResponse(r, words)).join('; ')}.`
  const other = o.providerControl === null
    ? ''
    : ` Kovo filled in the password form, but another control of that page leads to the lab's sign-in provider (${o.providerControl}).`
  return `Kovo's sign-in browser stopped ${STEP_TEXT[o.step]} on ${page}${status}; ${foundInputs(o.inputs)}.${answers}${other}`
}

/**
 * The fix for an error answer, owned by whoever answered. Clerk's refusal of an outdated clerk-js (a new Clerk app
 * enforces a newer SDK than the app ships) is the app's SDK, fixed in the app or by using the user's own Clerk keys.
 * @param {SignInErrorResponse} r @param {string} again @returns {Fix[]}
 */
function errorResponseFix(r, again) {
  if (r.responder === 'kovo_proxy') {
    const said = describeNoAnswer(r)
    return loadAgain(`${said[0].toUpperCase()}${said.slice(1)}`, again)
  }
  if (r.codes.includes('clerk_js_outdated')) {
    return [{
      text: "The app's Clerk SDK is too old for a new Clerk app: upgrade the app's @clerk/* packages and boot again, "
        + 'or use your existing Clerk development keys (the user types them in their own terminal)',
      command: 'kovo lab vendor clerk --use test',
    }]
  }
  const [whose, where] = r.responder === 'app'
    ? ["the app's", 'the app']
    : ["the identity provider's", "the app's identity provider settings"]
  return [{
    text: `The HTTP ${r.status} is ${whose} answer to what Kovo typed, not a Kovo failure: fix what it names in ${where} `
      + '(if it names the credentials, remove the persona and add it again with the right secret), then test again',
    command: again,
  }]
}

/**
 * The page load or a sign-in request got no answer, so nothing is known of the account or of --login-url: test again, then read the app's log.
 * @param {string} what @param {string} again @returns {Fix[]}
 */
const loadAgain = (what, again) => [{
  text: `${what}. An app often compiles its pages on first use, so run the same \`kovo persona test\` command again. `
    + "If it happens again, check the app's log with `kovo lab logs`. The account is not the problem",
  command: again,
}]

/** The refused request that stopped the sign-in: the first needed one, which the server's message names. @param {SignInObservation} o */
const stoppedBy = o => o.blockedRequests.find(blocked => blocked.needed)

/** Kovo's own fault stopped the sign-in, not an address the persona may not sign in at. @param {SignInObservation} o */
export const blockedByKovo = o => {
  if (o.notRunning) return false
  const stopped = stoppedBy(o)
  return stopped !== undefined && stopped.refusedBy !== 'origin_limit' && stopped.refusedBy !== 'redirect_address'
}

/**
 * What to do about a refusal of Kovo's own before using another way to sign in, and the command that does it.
 * @param {import('./install-update.mjs').InstallUpdate} update @returns {[string, string | null]}
 */
function updateFirst(update) {
  switch (update.kind) {
    case 'current':
      return ['This Kovo is already the newest, so updating does not help:', null]
    case 'pinned': {
      const note = pinnedNote(update.what)
      return [`${note[0].toUpperCase()}${note.slice(1)}. With this version,`, null]
    }
    case 'available':
    case 'unknown':
      return ['Update Kovo. Then run `kovo setup --json`, which moves the server to the new version, and test again. '
        + 'Until it signs in,', update.command]
    default:
      return assertNever(update, 'install update')
  }
}

/**
 * What to do about a write Kovo's own rule refused: a newer Kovo need not change that rule, so the way that works now comes
 * first, and an update is named only when there is one.
 * @param {string[]} handles @param {string} projectId @param {import('./install-update.mjs').InstallUpdate} update
 */
function addAnotherWay(handles, projectId, update) {
  const newer = update.kind === 'available' ? `. ${update.what} is out and may sign it in by itself: \`${update.command}\`` : ''
  return removeEach(handles, projectId,
    "Kovo's own rule for what a sign-in page may send refused what data.check.signIn.blockedRequests lists, so do not change "
      + '--login-url or the secret. Add the account another way: ask the user to sign in to it once in their own browser and export '
      + "Playwright's storageState.json, remove the persona, then add it again with --storage-state <file> (or --kind cookie with "
      + `its session cookie)${newer}`)
}

/**
 * Scripts of the page that Kovo blocked because no one allowed their host: its controls may do nothing without them, whatever
 * page it is. Only a lab has a file to list a host in, and only https is ever loaded.
 * @param {SignInObservation} o @returns {Fix[]}
 */
function listScriptHosts(o) {
  const hosts = o.blockedRequests.flatMap(b => {
    const url = b.resourceType === 'script' && b.refusedBy === 'origin_limit' && b.url !== null ? URL.parse(b.url) : null
    return url?.protocol === 'https:' ? [url.host] : []
  })
  if (hosts.length === 0) return []
  return [{
    text: `The page asks for scripts from ${[...new Set(hosts)].join(', ')}, which Kovo's sign-in browser blocked. In a lab, list each `
      + 'host the sign-in needs under `externalServices` in .kovo/lab.json (`{ "name": ..., "host": ..., "mode": "test" }`; leave '
      + 'out analytics and ads), boot the lab again, then test again',
    command: 'kovo lab boot --json',
  }]
}

/**
 * The concrete next step for a sign-in that failed at the observed step, or for the app's or identity provider's error
 * answer when there was one. `null`: the outcome's own remediation applies (the completion check is a refusal of the
 * credentials, which `rejected` already handles).
 * @param {SignInObservation} o @param {string[]} handles every persona that stopped this way @param {string} projectId
 * @param {import('./install-update.mjs').InstallUpdate | null} update whether a newer Kovo exists; null unless {@link blockedByKovo}
 * @param {{ platform: string }} [ctx] the shell its commands are for
 * @returns {Fix[] | null}
 */
export function signInObservationFix(o, handles, projectId, update, ctx = THIS_COMPUTER) {
  if (o.notRunning) {
    return [{
      text: `Restore the lab app at ${o.notRunning.origin}, then test again. The persona, its secret and --login-url are not the problem`,
      command: 'kovo setup',
    }]
  }
  // The password form was the wrong way in for an account of the provider, whatever the app answered it.
  if (o.providerControl !== null) {
    return removeEach(handles, projectId,
      'If the account signs in through the provider, its secret is not the problem: make sure `signIn.accounts` in '
        + '.kovo/lab.json lists it with the same password (boot the lab again after a change), then remove the persona and '
        + "add it again in the app's repo, and Kovo uses the provider instead of the password form. If it does sign in with "
        + 'the password form, remove the persona and add it again with the right secret')
  }
  // The last error answer is the one the sign-in stopped on; it names its owner's fix at any step.
  const again = kovoCommand(['persona', 'test', ...handles, '--project', projectId], ctx)
  const answer = o.errorResponses.at(-1)
  if (answer !== undefined) return errorResponseFix(answer, again)
  const stopped = stoppedBy(o)
  if (stopped?.refusedBy === 'origin_limit' || stopped?.refusedBy === 'redirect_address') {
    // The tested app chose this origin, and a host may hold `&` or `;`.
    const origin = stopped.url !== null && URL.canParse(stopped.url) ? new URL(stopped.url).origin : null
    const at = origin ?? 'that origin'
    const flag = `--origin ${origin === null ? '<that origin>' : userShellQuote(ctx, origin, '--origin')}`
    if (stopped.refusedBy === 'redirect_address') {
      return removeEach(handles, projectId,
        `A redirect of the sign-in page led to ${at}, where Kovo does not let this persona go; its reason is in `
          + 'data.check.signIn.blockedRequests. Do not change the secret or --login-url for that. If the app should not lead '
          + 'there, or that address does not resolve, correct the app and test again. If the sign-in needs that address, remove '
          + `the persona, then add it again with --origin for the app first and another ${flag}`)
    }
    return removeEach(handles, projectId,
      `The secret is not the problem: the persona was added without ${at}, where the app sends it. Remove the persona, then add `
        + 'it again without --origin (Kovo then uses every origin of the project), or with --origin for the app first and another '
        + flag)
  }
  // Kovo's own proxy refused a request of the page, and the app answered no error: nothing in the persona can fix that.
  if (blockedByKovo(o)) {
    if (update === null) throw new Error('a sign-in that Kovo itself refused needs the answer of installUpdate')
    if (stopped?.refusedBy === 'write_gate') return addAnotherWay(handles, projectId, update)
    const [next, command] = updateFirst(update)
    return [{
      text: 'Kovo itself refused what data.check.signIn.blockedRequests lists, so do not change --login-url or the secret. '
        + "If its reason says that the lab's address answers only http, the app leads to https: make the app use its http address in "
        + 'the lab, boot it and test again. If it says that an address does not resolve, correct that address in the app or start '
        + `its service in the lab, and test again. For any other reason: ${next} add the account with --storage-state <file> or --kind cookie`,
      command,
    }]
  }
  if (o.pageLoad === 'timed_out') return loadAgain('The sign-in page did not finish loading in time', again)
  switch (o.step) {
    case 'open_sign_in': {
      if (o.inputs === null) return [{ text: 'The sign-in browser closed before Kovo could read the page: check the Kovo server', command: 'kovo doctor' }]
      if (o.pageLoad === 'failed') return loadAgain('The sign-in page did not load: Kovo got no HTTP answer for it', again)
      const lead = o.httpStatus !== null && o.httpStatus >= 400
        ? `The sign-in page answered HTTP ${o.httpStatus}`
        : `No email/username or password field appeared on ${o.url ?? 'the sign-in page'} within the sign-in step timeout`
      return [...listScriptHosts(o), ...removeEach(handles, projectId,
        `${lead}: open the app's sign-in page (the one with the email/username or password field), then remove `
          + 'the persona and add it again with --login-url <absolute URL of that page>. If the app has no such page (its form '
          + 'opens from a button), do what the message says instead')]
    }
    case 'provider_control':
      return [...listScriptHosts(o), ...removeEach(handles, projectId,
        "The sign-in page does not lead to the lab's sign-in provider: remove the persona and add it again with "
          + "--login-url set to the app's page or URL that starts that sign-in. An account that signs in with the app's own "
          + 'password form does not belong in `signIn.accounts` of .kovo/lab.json')]
    case 'identifier':
      return [...listScriptHosts(o), ...removeEach(handles, projectId,
        'Kovo submitted the email/username, but no password or one-time-code field followed: make sure the user '
          + 'exists in the app and signs in with a password (in a lab running Clerk in test mode, remove the persona and '
          + 'add it again with --create-in-clerk). If the app mails a sign-in link or code instead of asking for a password, '
          + 'remove the persona and add it again with --sign-in-via mail-link or --sign-in-via mail-code')]
    case 'mail':
      return [{
        text: 'See what the app mailed. With no new message, check that the user exists in the app and what its log says about '
          + 'mail; with one Kovo could not use, do what the message says. A changed `signIn.mail` in .kovo/lab.json counts once '
          + 'the persona is removed and added again',
        command: 'kovo lab mail --json',
      }]
    case 'one_time_code':
      return removeEach(handles, projectId,
        'The app asked for a one-time code Kovo cannot answer for this persona: in a lab running Clerk in test '
          + 'mode, remove the persona and add it again with --create-in-clerk (a +clerk_test address Kovo answers with '
          + "Clerk's development code); otherwise turn the code step off for this test user in the app")
    case 'password':
    case 'completion':
      return null
    default:
      throw new Error(`unexpected sign-in step ${JSON.stringify(o.step)}`)
  }
}
