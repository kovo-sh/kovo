// @ts-check
// What the server's sign-in browser saw when a `kovo persona test` sign-in failed (`testPersonaAuth` `signIn`, see
// `src/server/boundary/auth/sign-in-observation.ts`): the step, the page (`origin + pathname`), the sign-in page's HTTP
// status, the sign-in inputs the page rendered, the error answers the app or its identity provider gave to what the
// browser typed, and the one cause the server chose from all that (`sign-in-cause.ts`). This module reads it off the wire,
// says it in one sentence and names the next step for that cause. It never chooses a cause itself: the type of the cause is
// the server's own, so a kind without a reader and an advice here does not compile.

import { OWN_HOSTS, SHARED_HOSTS } from '../assets/lab-firebase/hosts.mjs'
import { pinnedNote } from './install-behind.mjs'
import { SEED_AGAIN } from './lab-database.mjs'
import { isOtherLabs } from './lab-own-names.mjs'
import { removeEach } from './persona-test-output.mjs'
import { THIS_COMPUTER, kovoCommand, userShellQuote } from './user-command.mjs'
import { assertNever, urlOrNull } from './util.mjs'

/**
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').SignInStep} SignInStep
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').SignInInputs} SignInInputs
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').SignInResponderError} SignInResponderError
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').SignInUnansweredRequest} SignInUnansweredRequest
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').SignInErrorResponse} SignInErrorResponse
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').SignInBlockedRequest} SignInBlockedRequest
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').LabAppNotRunning} LabAppNotRunning
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').SignInPageLoad} SignInPageLoad
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').SignInCause} SignInCause
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').SeenForm} SeenForm
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').FormChoice} FormChoice
 * @typedef {import('../../../src/server/boundary/auth/sign-in-seen.ts').SignInObservation} ServerObservation
 * @typedef {Omit<ServerObservation, 'pageLoad' | 'cause'> & { pageLoad: SignInPageLoad | null, cause: SignInCause | null }} SignInObservation
 *   what this CLI could read: `pageLoad` is null from a server that predates it, `cause` from one older or newer than this CLI
 * @typedef {{ text: string, command: string | null }} Fix
 * @typedef {{ kind: 'read', hosts: string[] } | { kind: 'unread', reason: string }} RefusedToApp the outside
 *   hosts the lab's gate refused to the app's own server while Kovo signed in
 * @typedef {{ project: string | null, service: string | null, firebase: boolean, refusedToApp: RefusedToApp }} SignInLab `project`: the
 *   lab's compose project, null without a lab; `service`: the one of the lab that failed the sign-in, null when Kovo does not know it; `firebase`: Google's sign-in addresses lead to Kovo's
 *   service, and only inside the lab
 */

/** Of a project without a lab, or one whose cause does not ask. @type {SignInLab} */
export const NO_LAB = Object.freeze({ project: null, service: null, firebase: false, refusedToApp: Object.freeze({ kind: 'read', hosts: [] }) })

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

/** One refused request off the wire, or null when this CLI cannot read it. @param {unknown} raw @returns {SignInBlockedRequest | null} */
function parseBlockedRequest(raw) {
  if (typeof raw !== 'object' || raw === null) return null
  const r = /** @type {Record<string, unknown>} */ (raw)
  if (typeof r.code !== 'string' || typeof r.reason !== 'string') return null
  return {
    method: typeof r.method === 'string' ? r.method : null,
    resourceType: typeof r.resourceType === 'string' ? r.resourceType : null,
    url: typeof r.url === 'string' ? r.url : null, code: r.code, reason: r.reason,
    needed: r.needed === true,
    refusedBy: REFUSERS.find(who => who === r.refusedBy) ?? 'kovo',
    overHttps: r.overHttps === true,
    ledNowhere: r.ledNowhere === true,
  }
}

/** The lab app that is down, or null (also when this CLI cannot read it). @param {unknown} raw @returns {LabAppNotRunning | null} */
function parseNotRunning(raw) {
  if (typeof raw !== 'object' || raw === null) return null
  const { reason, origin, observed } = /** @type {Record<string, unknown>} */ (raw)
  if (reason !== 'lab_app_not_running' || typeof origin !== 'string') return null
  return observed === 'host_unresolved' || observed === 'no_answer' ? { reason, origin, observed } : null
}

/** @param {Record<string, unknown>} raw */
const readScripts = ({ scriptHosts }) =>
  (Array.isArray(scriptHosts) ? { scriptHosts: scriptHosts.filter(host => typeof host === 'string') } : null)
/** @type {(raw: Record<string, unknown>) => {}} */
const readNothing = () => ({})
/** @param {Record<string, unknown>} raw */
function readAnswer({ answer }) {
  const read = parseErrorResponse(answer)
  return read === null || read.responder === 'kovo_proxy' ? null : { answer: read }
}
/** @param {Record<string, unknown>} raw */
const readUnfinished = raw => ({
  service: typeof raw.service === 'string' ? raw.service : null,
  took: raw.took === 'code' ? /** @type {const} */ ('code') : /** @type {const} */ ('password'),
  answer: readAnswer(raw)?.answer ?? null,
  missingHosts: Array.isArray(raw.missingHosts) ? raw.missingHosts.filter(host => typeof host === 'string') : [],
})
/** @param {Record<string, unknown>} raw */
function readRefused({ refused, requests, lost }) {
  const read = parseBlockedRequest(refused)
  if (read === null || typeof requests !== 'number') return null
  return { refused: read, requests, lost: lost === 'sign_in' ? /** @type {const} */ ('sign_in') : /** @type {const} */ ('page_control') }
}

/**
 * How what each kind of cause holds is read off the wire: null when this CLI cannot read it.
 * @type {{ [Kind in SignInCause['kind']]: (raw: Record<string, unknown>) => Omit<Extract<SignInCause, { kind: Kind }>, 'kind'> | null }}
 */
const CAUSE_READERS = {
  app_not_running: raw => {
    const app = parseNotRunning(raw.app)
    return app === null ? null : { app }
  },
  page_unanswered: ({ pageLoad }) => ({ pageLoad: pageLoad === 'timed_out' ? 'timed_out' : 'failed' }),
  network_changed: readNothing,
  page_unreadable: readNothing,
  address_refused: readNothing,
  rate_limited: ({ retryAfterSec }) => ({ retryAfterSec: typeof retryAfterSec === 'number' ? retryAfterSec : null }),
  origin_not_allowed: readRefused,
  redirect_not_allowed: readRefused,
  write_refused: readRefused,
  refused_by_kovo: readRefused,
  code_step: readNothing,
  headers_unproven: readNothing,
  request_unanswered: raw => {
    const request = parseErrorResponse(raw.request)
    return request?.responder === 'kovo_proxy' ? { request } : null
  },
  provider_refused_app: raw => {
    const answer = readAnswer(raw)
    return answer === null ? null : { ...answer, returnTo: typeof raw.returnTo === 'string' ? raw.returnTo : null }
  },
  no_session_after_provider: ({ returned }) => {
    const answer = parseErrorResponse(returned)
    return { returned: answer === null || answer.responder === 'kovo_proxy' ? null : answer }
  },
  no_way_back_from_provider: ({ address }) => ({ address: typeof address === 'string' ? address : null }),
  app_did_not_finish: readUnfinished,
  no_account_at_provider: readNothing,
  other_way_in: ({ provider }) => (typeof provider === 'string' && URL.canParse(provider) ? { provider } : null),
  sdk_outdated: readAnswer,
  error_answer: readAnswer,
  secret_not_judged: ({ answer }) => (typeof answer === 'object' && answer !== null ? { answer: /** @type {any} */ (answer) } : null),
  credentials_refused: readNothing,
  password_asked_again: readNothing,
  no_form: readScripts,
  no_provider_control: readScripts,
  no_secret_step: readScripts,
  mail_not_used: readNothing,
  mail_not_requested: readScripts,
  button_off: readScripts,
  form_not_sent: readScripts,
  unexplained: readNothing,
}

/** @param {unknown} raw @returns {SeenForm | null} */
function parseForm(raw) {
  if (typeof raw !== 'object' || raw === null) return null
  const said = (/** @type {unknown} */ value) => (typeof value === 'string' ? value : null)
  const { emailField, passwordField, button } = /** @type {Record<string, unknown>} */ (raw)
  return { emailField: said(emailField), passwordField: said(passwordField), button: said(button) }
}

/** The forms the page showed, or null (also from a server that says nothing of them). @param {unknown} raw @returns {FormChoice | null} */
function parseForms(raw) {
  if (typeof raw !== 'object' || raw === null) return null
  const { typedInto, others } = /** @type {Record<string, unknown>} */ (raw)
  const into = parseForm(typedInto)
  const left = (Array.isArray(others) ? others : []).map(parseForm).filter(/** @returns {form is SeenForm} */ form => form !== null)
  return into === null || left.length === 0 ? null : { typedInto: into, others: left }
}

/** The cause the server chose, or null when this CLI cannot read it. @param {unknown} raw @returns {SignInCause | null} */
function parseCause(raw) {
  if (typeof raw !== 'object' || raw === null) return null
  const cause = /** @type {Record<string, unknown>} */ (raw)
  const kind = String(cause.kind)
  if (!Object.hasOwn(CAUSE_READERS, kind)) return null
  const held = CAUSE_READERS[/** @type {SignInCause['kind']} */ (kind)](cause)
  return held === null ? null : /** @type {SignInCause} */ ({ kind, ...held })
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
  const cause = parseCause(o.cause)
  return {
    step: /** @type {SignInStep} */ (o.step), url, httpStatus, pageLoad, inputs, errorResponses, blockedRequests,
    providerControl, notRunning, forms: parseForms(o.forms), cause,
  }
}

/**
 * The observation as an envelope shows it, each fact once: of the cause its kind, for what the cause holds is in the other fields.
 * `forms` only when the page showed several.
 * @typedef {Omit<SignInObservation, 'cause' | 'forms'> & { forms?: FormChoice, cause: SignInCause['kind'] | null }} ShownObservation
 * @param {SignInObservation | null} o @returns {ShownObservation | null}
 */
export function shownObservation(o) {
  if (o === null) return null
  const { forms, cause, ...seen } = o
  return { ...seen, ...(forms === null ? {} : { forms }), cause: cause?.kind ?? null }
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

/** Whether `url` is a sign-in address of Firebase: Kovo's sign-in browser reaches one only in a lab that runs Kovo's own service. */
function isLabFirebase(/** @type {string | null} */ url) {
  const { host, pathname } = url !== null && URL.canParse(url) ? new URL(url) : { host: '', pathname: '' }
  return OWN_HOSTS.includes(host) || (SHARED_HOSTS.includes(host) && pathname.startsWith('/identitytoolkit/'))
}

/**
 * The fix for an error answer, owned by whoever answered.
 * @param {SignInResponderError} r @param {string} again @returns {Fix[]}
 */
function errorResponseFix(r, again) {
  if (isLabFirebase(r.url)) {
    return [{
      text: `The HTTP ${r.status} is the answer of the lab's Firebase sign-in service to what Kovo typed. If it names the credentials, `
        + 'the account needs the same email and password as in `firebase.accounts` of .kovo/lab.json: remove the persona and add it again. '
        + "The lab makes those accounts at its first start only: after a change there, run `kovo lab down --json` (it deletes the lab's "
        + 'data) and boot again. For any other answer, fix what it names in the `firebase` block. Then test again',
      command: again,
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

/** Kovo's own fault stopped the sign-in, not an address the persona may not sign in at. @param {SignInObservation} o */
export const blockedByKovo = o => o.cause?.kind === 'write_refused' || o.cause?.kind === 'refused_by_kovo'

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
 * @param {boolean} firebase {@link NO_WAY_BY_HAND} holds
 * @returns {Fix[]}
 */
function addAnotherWay(handles, projectId, update, firebase) {
  const newer = update.kind === 'available' ? `. ${update.what} is out and may sign it in by itself: \`${update.command}\`` : ''
  const refused = "Kovo's own rule for what a sign-in page may send refused what data.check.signIn.blockedRequests lists, so do not "
    + 'change --login-url or the secret. '
  if (firebase) {
    return [{
      text: `${refused}Leave the app as it is, and ${NO_WAY_BY_HAND}${newer}`,
      command: null,
    }]
  }
  return removeEach(handles, projectId,
    refused + 'Add the account another way: ask the user to sign in to it once in their own browser and export '
      + "Playwright's storageState.json, remove the persona, then add it again with --storage-state <file> (or --kind cookie with "
      + `its session cookie)${newer}`)
}

/**
 * In a lab with a `firebase` block Google's addresses lead to Kovo's service inside the lab alone: the user's own browser asks the
 * real Google, which knows none of the lab's accounts.
 */
const NO_WAY_BY_HAND = "tell the user that Kovo cannot sign in to this account: a session made by hand does not help, because the lab's "
  + "Firebase answers nobody's own browser"

/** Where the app's data is when it signs its users in with Firebase and keeps their profiles there. */
const FIRESTORE = 'firestore.googleapis.com'

/**
 * The page asked for something at the lab's Firestore that Kovo does not let it do, most often to make a record that is not the
 * account's own. @returns {Fix[]}
 */
const seedMakesIt = () => [{
  text: 'Do not change the app, --login-url or the secret. The reason in data.check.signIn.blockedRequests names where in Firestore the '
    + "page wanted to change something. See in the app's code what it makes there, let the lab's seed make that, boot again, and test "
    + `again. If the page needs more than a record that is there, ${NO_WAY_BY_HAND}`,
  command: SEED_AGAIN,
}]

/**
 * Outside hosts that the page or the app's server asked in vain while Kovo signed in: the sign-in may wait for them for good.
 * @param {readonly string[]} hosts @returns {Fix[]}
 */
function missingHostsFix(hosts) {
  if (hosts.length === 0) return []
  const others = hosts.filter(host => host !== FIRESTORE)
  const firestore = others.length === hosts.length ? '' : `${FIRESTORE} is the app's database: turn it on in the lab, as "Firestore" in `
    + '`kovo guide firebase` says. '
  const rest = others.length === 0 ? '' : `Give the lab a stand-in for each of ${others.join(', ')} that the sign-in needs (leave out `
    + 'analytics and ads), as `kovo guide external-services` says. '
  return [{
    text: `The app may wait for an answer that this lab cannot give. ${firestore}${rest}Then boot the lab and test again`,
    command: 'kovo lab boot --json',
  }]
}

/**
 * The account is signed in where it is judged, and the app made nothing of it.
 * @param {Extract<SignInCause, { kind: 'app_did_not_finish' }>} cause @param {string} again
 * @param {SignInLab} lab @returns {Fix[]}
 */
function unfinishedFix({ service, took, answer, missingHosts }, again, { firebase, refusedToApp }) {
  const asked = refusedToApp.kind === 'read' ? refusedToApp.hosts : []
  const missing = missingHostsFix([...new Set([...missingHosts, ...asked])])
  const said = answer === null
    ? 'See in the app what it does after that'
    : `See why the app answered ${requestText(answer)} with HTTP ${answer.status}`
      + (answer.status < 400 ? '' : ' (its message is in data.check.signIn.errorResponses)')
  const checks = firebase ? ", and that it checks tokens as `kovo guide firebase` says" : ''
  const own = {
    text: `${service ?? 'The app'} accepted the ${took === 'code' ? 'one-time code' : 'password'}, so do not change the secret or `
      + `--login-url. ${said}: read its log with \`kovo lab logs\`${checks}. Then test again`,
    command: again,
  }
  // An app that got the token and refused it says more than a host it asked beside that.
  return answer !== null && answer.status >= 400 ? [own, ...missing] : [...missing, own]
}

/**
 * Scripts of the page that Kovo blocked because no one allowed their host: its controls may do nothing without them, whatever
 * page it is. Only a lab has a file to list a host in, and only https is ever loaded.
 * @param {readonly string[]} hosts @returns {Fix[]}
 */
function listScriptHosts(hosts) {
  if (hosts.length === 0) return []
  return [{
    text: `The page asks for scripts from ${hosts.join(', ')}, which Kovo's sign-in browser blocked. In a lab, list each `
      + 'host the sign-in needs under `externalServices` in .kovo/lab.json (`{ "name": ..., "host": ..., "mode": "test" }`; leave '
      + 'out analytics and ads), boot the lab again, then test again',
    command: 'kovo lab boot --json',
  }]
}

/**
 * The origin that `url` is at, in words and as the flag that allows it. The tested app chose it, and a host may hold `&` or `;`.
 * @param {string | null} url @param {{ platform: string }} ctx
 */
function originToAllow(url, ctx) {
  const origin = url !== null && URL.canParse(url) ? new URL(url).origin : null
  return { at: origin ?? 'that origin', flag: `--origin ${origin === null ? '<that origin>' : userShellQuote(ctx, origin, '--origin')}` }
}

/**
 * The app led to the address of a lab in another folder: no account can sign in there from here, and no --origin helps.
 * @param {string | null} url where it led @param {string | null} project this lab's @returns {Fix[] | null} null for any other address
 */
function otherFolderFix(url, project) {
  const at = url === null ? null : urlOrNull(url)
  if (at === null || project === null || !isOtherLabs(project, at.hostname)) return null
  return [{
    text: `The account and its secret are not the problem, so do not remove the persona: the app leads to ${at.origin}, `
      + 'the address of a lab in another folder. Look for that address in .kovo/lab.compose.yml and the env files, and write Kovo\'s variable in its place: '
      + '`${KOVO_APP_URL}` for the app, `${KOVO_HOST_<SERVICE>}` for the name of another container, `${KOVO_SUPABASE_URL}` for Supabase. '
      + 'Boot the lab, then test again',
    command: 'kovo lab boot --json',
  }]
}

/**
 * The concrete next step for the cause of a failed sign-in. `null`: the outcome's own remediation applies (a refusal of the
 * credentials is what `rejected` already handles, and a cause this CLI cannot read has only the server's message).
 * @param {SignInObservation} o @param {string[]} handles every persona that stopped this way @param {string} projectId
 * @param {import('./install-update.mjs').InstallUpdate | null} update whether a newer Kovo exists; null unless {@link blockedByKovo}
 * @param {{ platform: string }} [ctx] the shell its commands are for
 * @param {SignInLab} [lab]
 * @returns {Fix[] | null}
 */
export function signInObservationFix(o, handles, projectId, update, ctx = THIS_COMPUTER, lab = NO_LAB) {
  const { cause } = o
  if (cause === null) return null
  const again = kovoCommand(['persona', 'test', ...handles, '--project', projectId], ctx)
  const remove = (/** @type {string} */ text) => removeEach(handles, projectId, text)
  const known = () => {
    if (update === null) throw new Error('a sign-in that Kovo itself refused needs the answer of installUpdate')
    return update
  }
  switch (cause.kind) {
    case 'app_not_running':
      return [{
        text: `Restore the lab app at ${cause.app.origin}, then test again. The persona, its secret and --login-url are not the problem`,
        command: 'kovo setup',
      }]
    case 'page_unanswered':
      return loadAgain(cause.pageLoad === 'timed_out'
        ? 'The sign-in page did not finish loading in time'
        : 'The sign-in page did not load: Kovo got no HTTP answer for it', again)
    case 'network_changed':
      return [{
        text: 'The network of this computer changed during the sign-in, as it does when containers start or stop. Run the same '
          + '`kovo persona test` command again once they are up. The account, its secret and --login-url are not the problem',
        command: again,
      }]
    case 'page_unreadable':
      return [{ text: 'The sign-in browser closed before Kovo could read the page: check the Kovo server', command: 'kovo doctor' }]
    case 'other_way_in':
      return remove('If the account signs in through the provider, its secret is not the problem: make sure `signIn.accounts` in '
        + '.kovo/lab.json lists it with the same password (boot the lab again after a change), then remove the persona and '
        + "add it again in the app's repo, and Kovo uses the provider instead of the password form. If it does sign in with "
        + 'the password form, remove the persona and add it again with the right secret')
    case 'request_unanswered': {
      const said = describeNoAnswer(cause.request)
      return loadAgain(`${said[0].toUpperCase()}${said.slice(1)}`, again)
    }
    case 'sdk_outdated':
      return [{
        text: "The app's Clerk SDK is too old for a new Clerk app: upgrade the app's @clerk/* packages and boot again, "
          + 'or use your existing Clerk development keys (the user types them in their own terminal)',
        command: 'kovo lab vendor clerk --use test',
      }]
    case 'error_answer':
      return errorResponseFix(cause.answer, again)
    case 'redirect_not_allowed': {
      const otherFolder = otherFolderFix(cause.refused.url, lab.project)
      if (otherFolder !== null) return otherFolder
      const { at, flag } = originToAllow(cause.refused.url, ctx)
      return remove(`A redirect of the sign-in page led to ${at}, where Kovo does not let this persona go; its reason is in `
        + 'data.check.signIn.blockedRequests. Do not change the secret or --login-url for that. If the app should not lead '
        + 'there, or that address does not resolve, correct the app and test again. If the sign-in needs that address, remove '
        + `the persona, then add it again with --origin for the app first and another ${flag}`)
    }
    case 'origin_not_allowed': {
      const otherFolder = otherFolderFix(cause.refused.url, lab.project)
      if (otherFolder !== null) return otherFolder
      const { at, flag } = originToAllow(cause.refused.url, ctx)
      return remove(`The secret is not the problem: the persona was added without ${at}, where the app sends it. Remove the persona, then add `
        + 'it again without --origin (Kovo then uses every origin of the project), or with --origin for the app first and another '
        + flag)
    }
    case 'write_refused':
      if (cause.refused.url !== null && new URL(cause.refused.url).hostname === FIRESTORE) return seedMakesIt()
      return addAnotherWay(handles, projectId, known(), lab.firebase)
    case 'refused_by_kovo': {
      // Nothing in the persona can fix that.
      const [next, command] = updateFirst(known())
      return [{
        text: 'Kovo itself refused what data.check.signIn.blockedRequests lists, so do not change --login-url or the secret. '
          + "If its reason says that the lab's address answers only http, the app leads to https: make the app use its http address in "
          + 'the lab, boot it and test again. If it says that an address does not resolve, correct that address in the app or start '
          + `its service in the lab, and test again. For any other reason: ${next} `
          + (lab.firebase ? NO_WAY_BY_HAND : 'add the account with --storage-state <file> or --kind cookie'),
        command,
      }]
    }
    case 'provider_refused_app':
      return [{
        text: "The lab's sign-in provider refused the app's own request, whoever signs in, so do not change the account, its secret or "
          + '--login-url: correct what the provider names. A return address that is not registered goes into `redirectUris` of that provider '
          + `in .kovo/lab.json${cause.returnTo === null ? '' : ` (the app asks for ${cause.returnTo})`}, unless the lab file gives the app a `
          + "wrong address or client id. Boot the lab, then test again",
        command: 'kovo lab boot --json',
      }]
    case 'no_session_after_provider': {
      const { returned } = cause
      const log = `\`${kovoCommand(['lab', 'logs', ...(lab.service === null ? [] : [lab.service]), '--json'], ctx)}\``
      const next = returned === null
        ? "Do what the message says; the app's log (`kovo lab logs`) may say why"
        : `It answered its own callback address, ${requestText(returned)}, with HTTP ${returned.status}: `
          + `${lab.project === null ? "read the app's own log" : `look at ${log}`} for the reason, and correct that in the app`
      return [{
        text: "The lab's sign-in provider accepted the account, so the account and its secret are not the problem: the app kept no "
          + `session after it. ${next}. Then test again`,
        command: again,
      }]
    }
    case 'no_way_back_from_provider':
      return [{
        text: 'The identity provider took what Kovo typed without an error, so do not change the secret: the sign-in then stopped at '
          + `${cause.address ?? 'a page without a web address'} and never came back to the app. Make the app's address in `
          + "the lab one that the provider may lead back to (in the provider's settings, or where the app names its return address), then test again",
        command: again,
      }]
    case 'app_did_not_finish':
      return unfinishedFix(cause, again, lab)
    case 'no_account_at_provider':
      return remove("The lab's sign-in provider does not have this account with this password: add it under `signIn.accounts` in "
        + '.kovo/lab.json and boot the lab again, then remove the persona and add it again with the same password')
    case 'no_form': {
      const lead = o.httpStatus !== null && o.httpStatus >= 400
        ? `The sign-in page answered HTTP ${o.httpStatus}`
        : `No email/username or password field appeared on ${o.url ?? 'the sign-in page'} within the sign-in step timeout`
      return [...listScriptHosts(cause.scriptHosts), ...remove(
        `${lead}: open the app's sign-in page (the one with the email/username or password field), then remove `
          + 'the persona and add it again with --login-url <absolute URL of that page>. If the app has no such page (its form '
          + 'opens from a button), do what the message says instead')]
    }
    case 'no_provider_control':
      return [...listScriptHosts(cause.scriptHosts), ...remove(
        "The sign-in page does not lead to the lab's sign-in provider: remove the persona and add it again with "
          + "--login-url set to the app's page or URL that starts that sign-in. An account that signs in with the app's own "
          + 'password form does not belong in `signIn.accounts` of .kovo/lab.json. If the message quotes an error that the page threw, '
          + 'keep the persona and correct that error first')]
    case 'no_secret_step':
      return [...listScriptHosts(cause.scriptHosts), ...remove(
        'Kovo submitted the email/username, but no password or one-time-code field followed: make sure the user '
          + 'exists in the app and signs in with a password (in a lab running Clerk in test mode, remove the persona and '
          + 'add it again with --create-in-clerk). If the app mails a sign-in link or code instead of asking for a password, '
          + 'remove the persona and add it again with --sign-in-via mail-link or --sign-in-via mail-code')]
    case 'mail_not_used':
      return [{
        text: 'See what the app mailed. With no new message, check that the user exists in the app and what its log says about '
          + 'mail; with one Kovo could not use, do what the message says. A changed `signIn.mail` in .kovo/lab.json counts once '
          + 'the persona is removed and added again',
        command: 'kovo lab mail --json',
      }]
    case 'mail_not_requested':
      return [...listScriptHosts(cause.scriptHosts), ...remove(
        "Kovo sent no form that asks for a mail, so the app's mail log has nothing to say. Find the page whose form takes only the "
          + 'address, then remove the persona and add it again with --login-url <absolute URL of that page>. If the app has no such page, '
          + (lab.firebase ? NO_WAY_BY_HAND : "ask the user to sign in once in their own browser and export Playwright's "
            + 'storageState.json, and add the account with --storage-state <file>'))]
    case 'button_off':
      return [...listScriptHosts(cause.scriptHosts), {
        text: "The sign-in form's button stayed switched off, so Kovo sent nothing and the secret is not the problem: open "
          + `${o.url ?? 'the sign-in page'} in a browser, see what switches the button on, and correct that in the app. Then test again`,
        command: again,
      }]
    case 'form_not_sent':
      return [...listScriptHosts(cause.scriptHosts), {
        text: 'The page sent nothing when Kovo submitted its sign-in form, so nobody refused the account and the secret is not the '
          + `problem: open ${o.url ?? 'the sign-in page'} in a browser, see what the form waits for, and correct that in the app. Then test again`,
        command: again,
      }]
    case 'code_step':
      return remove('The app asked for a one-time code Kovo cannot answer for this persona: in a lab running Clerk in test '
        + 'mode, remove the persona and add it again with --create-in-clerk (a +clerk_test address Kovo answers with '
        + "Clerk's development code); otherwise turn the code step off for this test user in the app")
    case 'password_asked_again':
      return remove('Either the password is wrong, or the app did not look at it where the page asked for the address. Check it once by '
        + 'hand: sign in to the app with the same address and password. If the app refuses them, remove the persona and add it again with '
        + 'the right secret. If they work and the page that asks for the password has an address of its own, remove the persona and add '
        + 'it again with --login-url <absolute URL of that page>')
    // The outcome's own remediation: a refused secret, a wait, or an address Kovo's policy kept the credentials from.
    case 'credentials_refused':
    case 'rate_limited':
    case 'address_refused':
    // The message says all there is.
    case 'headers_unproven':
    case 'secret_not_judged':
    case 'unexplained':
      return null
    default:
      return assertNever(cause, 'cause of a failed sign-in')
  }
}
