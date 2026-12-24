// The sign-in checks of `kovo persona test`: sign in as each persona on the server, say its verdict and the next step, and
// mark the personas that repeat an account.
import { duplicateFix, duplicateHandles, duplicateOf, duplicateSentence, repeatsSignInName } from './persona-duplicates.mjs'
import { installUpdate } from './install-update.mjs'
import { blockedByKovo, describeSignInObservation, parseSignInObservation, signInObservationFix } from './persona-sign-in-observed.mjs'
import { removeEach, subject } from './persona-test-output.mjs'
import { normalizeOrigin } from './live-target.mjs'
import { RpcServerError, rpcCall } from './rpc.mjs'
import { userShellQuote } from './user-command.mjs'

/** @typedef {import('./persona-scan.mjs').PersonaView} PersonaView */

/**
 * What to check before the secret: the sign-in page only for a persona that has one (a cookie, bearer or header persona
 * never opens it). @param {PersonaView} persona
 */
function checkFirst(persona) {
  const verify = '--verify-path is a page only signed-in users can open'
  return persona.authKind === 'login' ? `--login-url is the absolute URL of the sign-in page and ${verify}` : verify
}

const TOKEN_ACCOUNTS = '"Token accounts for an API that ignores cookies" in '
  + 'https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/test-accounts.md'

/**
 * What the checked page refused after Kovo signed in: the `session` (401: it may not read the browser's), or this
 * `account` (403: it knows who asks and says no). `none`: the sign-in itself failed, or nothing proves it worked. The
 * server opens that page (and so reports its status) only after the sign-in step succeeded, and a sign-in that failed on a
 * step carries what the browser saw there. A stored credential (cookie, header, imported session) never signed in here.
 * @param {SignInCheck} check @param {PersonaView} persona @returns {'none' | 'session' | 'account'}
 */
function refusedAfterSignIn(check, persona) {
  if (persona.authKind !== 'login' || persona.accountKey === null) return 'none'
  const seen = check.signIn
  const signedIn = seen === null || (seen.step === 'completion' && seen.errorResponses.length === 0
    && seen.httpStatus !== null && seen.httpStatus >= 200 && seen.httpStatus < 300)
  if (!signedIn) return 'none'
  if (check.httpStatus === 403 && check.outcome === 'rejected')
    return persona.adapter === 'browser_session' || persona.adapter === 'json' ? 'account' : 'none'
  const unread = check.httpStatus === 401 && (check.outcome === 'expired' || check.outcome === 'rejected')
  return unread && persona.adapter === 'browser_session' ? 'session' : 'none'
}

/**
 * The next step for a failed sign-in, from the server's outcome alone: only an explicit refusal of the credentials
 * (`rejected`, unless {@link refusedAfterSignIn}) points at the secret; the rest name what else to check first.
 * @param {string} outcome @param {PersonaView} persona
 */
function signInNextStep(outcome, persona) {
  switch (outcome) {
    case 'rejected':
      return 'The app refused these credentials: if the secret is wrong or expired, remove the persona and add it '
        + 'again with a fresh secret.'
    case 'expired':
      return 'No signed-in session reached the page (no session was issued, the session cookie was dropped, or the '
        + `app redirected back to sign-in). Check that ${checkFirst(persona)} before changing the secret.`
    case 'rate_limited':
      return 'Keep the persona and its secret.'
    case 'blocked':
      return 'The app blocked the sign-in (for example a CAPTCHA, MFA or a locked account): resolve that on the '
        + 'account, then test again.'
    default:
      return `Fix the cause named above, check that ${checkFirst(persona)}, then test again; only if it points at the `
        + 'credentials, remove the persona and add it again with a fresh secret.'
  }
}

/**
 * The remediation for a failed sign-in, matching {@link signInNextStep}: only a refusal of the credentials
 * (`rejected`) removes the persona to add it again; every other outcome fixes the cause, then tests again.
 * @param {string} outcome @param {PersonaView} persona @param {string[]} handles every persona the fix is for
 * @param {string} projectId @param {string} retry the same test again
 */
function signInRemediation(outcome, persona, handles, projectId, retry) {
  const again = `kovo persona test ${handles.join(' ')} --project ${projectId}`
  switch (outcome) {
    case 'rejected':
      return removeEach(handles, projectId, 'Remove the persona, then add it again with the right secret')
    case 'expired':
      return [{ text: `Test again against a page only signed-in users can open: ${again} --verify-path /<path>`
        + (persona.authKind === 'login'
          ? '; if the sign-in page is not the app root, remove the persona and add it again with --login-url <data.origin>/<path>'
          : ''),
      command: null }]
    case 'blocked':
      return [{ text: 'Resolve the block on the account, then test again', command: retry }]
    default:
      return [{ text: 'Fix what Kovo observed, then test again', command: retry }]
  }
}

/**
 * @typedef {{ outcome: string, origin: string | null, path: string | null, httpStatus: number | null,
 *   retryAfterSec: number | null, signIn: import('./persona-sign-in-observed.mjs').SignInObservation | null }} SignInCheck
 *   `path` and `httpStatus`: the check page and its own status, null when it was never opened (a sign-in that failed first
 *   has its page and status in `signIn`); `outcome` is the server's, or `page_refused` ({@link refusedAfterSignIn} `account`); `retryAfterSec`: the wait the server asked for on a `rate_limited` outcome, null when it named none
 * @typedef {import('./persona-test-output.mjs').Said & { facts: string | null }} SignInWords
 *   `facts`: what a repeated account's message says before its duplicate advice, when the message's own advice is about the
 *   secret, else null; never the words of an error the server threw, whose advice contradicts the duplicate's
 * @typedef {{ status: import('./persona-test-output.mjs').TestStatus, check: SignInCheck,
 *   say: (handles: string[]) => SignInWords }} SignInVerdict `say`: the words for every persona with this same verdict
 * @typedef {{ waitedSec: number, retried: true }} RateLimitWait the app rate limited the first check, Kovo waited as long as
 *   it asked and checked again (the verdict is the second check's)
 * @typedef {{ persona: PersonaView, verdict: SignInVerdict, rateLimit: RateLimitWait | null }} CheckedPersona
 */

/** A check that never opened a page. @param {string} outcome @returns {SignInCheck} */
const unopenedCheck = outcome =>
  ({ outcome, origin: null, path: null, httpStatus: null, retryAfterSec: null, signIn: null })

/**
 * The verdict of a persona whose sign-in email or username another persona already has: Kovo asks for no sign-in, which
 * would only spend the app's own sign-in limit. Null for any other persona. {@link withDuplicate} adds the account and the fix.
 * @param {PersonaView[]} personas @param {PersonaView} persona @returns {SignInVerdict | null}
 */
export function knownRepeat(personas, persona) {
  if (!repeatsSignInName(personas, persona)) return null
  return { status: 'error', check: unopenedCheck('duplicate'), say: handles => {
    const facts = `Kovo did not sign ${handles.join(', ')} in, because the project already has `
      + (handles.length === 1 ? 'this account.' : 'these accounts.')
    return { message: facts, fixes: [], facts }
  } }
}

/** How long the server may take: a sign-in check signs in twice when one sign-in cannot tell the session headers. */
const SIGN_IN_CHECK_RPC_TIMEOUT_MS = 180_000

/**
 * Sign in as one persona on the server and say its verdict (`ok` signed in; `inconclusive` looked like anonymous;
 * anything else failed).
 * @param {PersonaView} persona @param {'quote' | 'refer'} words how a provider's own message is said
 * @returns {Promise<SignInVerdict>}
 */
export async function checkSignIn(ctx, conn, flags, project, persona, words) {
  const path = flags['verify-path']
  const testAgain = (/** @type {string[]} */ handles) => `kovo persona test ${handles.join(' ')} --project ${project.projectId}`
  // The same check once more; a page this test named is saved only when it passes.
  const retry = (/** @type {string[]} */ handles) =>
    (path === undefined ? testAgain(handles) : `${testAgain(handles)} --verify-path ${userShellQuote(ctx, path)}`)
  let result
  try {
    result = await rpcCall(ctx, conn, 'testPersonaAuthAction', {
      projectId: project.projectId, personaId: persona.id,
      ...(flags.origin === undefined ? {} : { origin: normalizeOrigin(flags.origin) }), ...(path === undefined ? {} : { path }),
    }, { timeoutMs: SIGN_IN_CHECK_RPC_TIMEOUT_MS })
  } catch (error) {
    // The sign-in itself threw on the server: report its words (no internal RPC name) as a failed check.
    if (!(error instanceof RpcServerError)) throw error
    // The server's words are said once, in the message.
    return { status: 'error', check: unopenedCheck('failed'), say: handles => ({
      message: `${subject(handles)} did not sign in: ${error.message} ${signInNextStep('failed', persona)}`,
      fixes: signInRemediation('failed', persona, handles, project.projectId, retry(handles)),
      facts: `${subject(handles)} did not sign in.`,
    }) }
  }
  const check = {
    outcome: String(result?.outcome ?? 'failed'), origin: result?.origin ?? null, path: result?.path ?? null,
    httpStatus: typeof result?.status === 'number' ? result.status : null,
    retryAfterSec: typeof result?.retryAfterSec === 'number' ? result.retryAfterSec : null,
    signIn: parseSignInObservation(result?.signIn),
  }
  // The server's observation (`authHint`) is said once, in the message.
  const hint = typeof result?.authHint === 'string' && result.authHint ? result.authHint : null
  const where = `${check.origin ?? ''}${check.path ?? ''} (HTTP ${check.httpStatus ?? '?'})`
  if (check.outcome === 'ok') {
    return { status: 'ok', check, say: handles => ({
      message: `${subject(handles)} ${handles.length === 1 ? 'signs' : 'sign'} in: ${where} differs from a signed-out request.`,
      fixes: [], facts: null,
    }) }
  }
  if (check.outcome === 'inconclusive') {
    const login = persona.authKind === 'login'
    return { status: 'inconclusive', check, say: handles => ({
      message: `${subject(handles)} reached ${where}, but the page looks the same signed out, so Kovo cannot tell whether the `
        + `sign-in worked.${login ? " If the app's API does not read the browser session, a token account works." : ''}`,
      fixes: [{
        text: `Retry with a page only signed-in users can open: ${testAgain(handles)} --verify-path /<path>`
          + (login ? ` (if the API takes only a token in a header, see ${TOKEN_ACCOUNTS})` : ''),
        command: null,
      }],
      facts: null,
    }) }
  }
  if (check.outcome === 'refused') {
    // A policy refusal: Kovo never sent the secret, so the secret is not the problem.
    return { status: 'error', check, say: handles => ({
      message: `Kovo refused to send the credentials of ${handles.join(', ')} to ${check.origin ?? 'the origin'}; `
        + `the secret was never sent and is not the problem. ${hint ?? ''}`.trimEnd(),
      fixes: [{ text: 'Sign in through the lab origin (http://<service>:<port> on a local-lab project) or an HTTPS origin, '
        + `then retry: ${testAgain(handles)}`, command: null }],
      facts: null,
    }) }
  }
  const observed = hint ? ` Kovo observed: ${hint}.`.replace(/\.\.$/, '.') : ''
  if (check.outcome === 'rate_limited') {
    const wait = check.retryAfterSec === null ? 'Wait until the app accepts sign-ins again' : `Wait ${check.retryAfterSec} seconds`
    return { status: 'error', check, say: handles => ({
      message: `${subject(handles)} ${handles.length === 1 ? 'was' : 'were'} not checked (rate_limited).${observed} `
        + signInNextStep(check.outcome, persona),
      fixes: [{ text: `${wait}, then test again`, command: retry(handles) }], facts: null,
    }) }
  }
  // A browser sign-in that stopped on a step says where, and its fix names that step's next move. An agent envelope
  // already carries the provider's own message in data.check.signIn, so only a human line quotes it.
  const signIn = check.signIn
  const saw = signIn === null ? '' : ` ${describeSignInObservation(signIn, words)}`
  // Only a refusal of Kovo's own asks GitHub whether a newer Kovo exists.
  /** @type {import('./install-update.mjs').InstallUpdate} */
  const update = signIn !== null && blockedByKovo(signIn) ? await installUpdate(ctx) : { kind: 'unknown', command: 'kovo upgrade' }
  if (signIn !== null && signInObservationFix(signIn, [persona.handle], project.projectId, update) !== null) {
    return { status: 'error', check, say: handles => ({
      message: `${subject(handles)} did not sign in (${check.outcome}).${observed}${saw}`,
      fixes: signInObservationFix(signIn, handles, project.projectId, update) ?? [], facts: null,
    }) }
  }
  const refused = refusedAfterSignIn(check, persona)
  if (refused === 'account') {
    // The server's hint for a 403 blames the credentials, which the finished sign-in proved right.
    return { status: 'error', check: { ...check, outcome: 'page_refused' }, say: handles => ({
      message: `${subject(handles)} signed in; ${where} refused ${handles.length === 1 ? 'this persona' : 'these personas'} `
        + '(likely the role), so the sign-in page and the secret are not the problem.',
      fixes: [{
        text: `Test a page this role may open: ${testAgain(handles)} --verify-path /<path>`, command: null,
      }],
      facts: null,
    }) }
  }
  if (refused === 'session') {
    return { status: 'error', check, say: handles => ({
      message: `${subject(handles)} signed in, but ${where} refused the session (${check.outcome}).${observed}${saw} `
        + 'The API may not read the browser session and take only a token in a header, so the sign-in page and the secret are '
        + 'not the problem.',
      fixes: [
        { text: `If the app's code reads a token there, add a token account: ${TOKEN_ACCOUNTS}`, command: null },
        { text: `Otherwise test a page the browser session opens: ${testAgain(handles)} --verify-path /<path>`, command: null },
      ],
      facts: null,
    }) }
  }
  // A check page that was never opened is not where the sign-in failed.
  const at = check.httpStatus === null ? '' : ` at ${where}`
  return { status: 'error', check, say: handles => {
    const facts = `${subject(handles)} did not sign in (${check.outcome})${at}.${observed}${saw}`
    return {
      message: `${facts} ${signInNextStep(check.outcome, persona)}`,
      fixes: signInRemediation(check.outcome, persona, handles, project.projectId, retry(handles)),
      facts: check.outcome === 'rejected' || check.outcome === 'failed' ? facts : null,
    }
  } }
}

/**
 * The words of a verdict for a persona that may repeat another one: when it does, a different user replaces the advice on
 * the secret, so only the facts stay.
 * @param {SignInVerdict} verdict @param {import('./persona-duplicates.mjs').Duplicate} duplicate
 * @returns {import('./persona-test-output.mjs').Say}
 */
function wordsBesideDuplicate(verdict, duplicate) {
  return handles => {
    const { message, fixes, facts } = verdict.say(handles)
    return duplicate.kind === 'repeat' && facts !== null ? { message: facts, fixes: [] } : { message, fixes }
  }
}

/**
 * Which of the just-checked personas repeat an account, read from the checks the server has just recorded. A failed check
 * clears who the persona was, so a failed one keeps the identity its last good check proved.
 * @param {PersonaView[]} before @param {PersonaView[]} after @param {CheckedPersona[]} done
 * @param {string} projectId @returns {import('./persona-test-output.mjs').TestedPersona[]}
 */
export function markDuplicates(before, after, done, projectId) {
  const failed = new Set(done.filter(({ verdict }) => verdict.status !== 'ok').map(({ persona }) => persona.id))
  return done.map(({ persona, verdict, rateLimit }) => {
    const known = after.map(p => (p.id === persona.id && failed.has(p.id) ? before.find(b => b.id === p.id) ?? p : p))
    const duplicate = duplicateOf(known, persona.id)
    return {
      persona, status: verdict.status, check: verdict.check, say: wordsBesideDuplicate(verdict, duplicate),
      note: { message: duplicateSentence(persona.handle, duplicate), fixes: duplicateFix(persona.handle, duplicate, projectId) },
      rateLimit, duplicateOf: duplicateHandles(duplicate),
    }
  })
}

/**
 * Check several personas one after another, waiting as long as a rate-limiting server asks before the next sign-in. A
 * throttled persona is checked again after that wait; when the server throttles it even then, waiting as asked did not
 * help, so that is its verdict. A persona with a `known` verdict needs no sign-in, so nothing waits for it.
 * @param {PersonaView[]} personas @param {(persona: PersonaView) => SignInVerdict | null} known
 * @param {(persona: PersonaView) => Promise<SignInVerdict>} check @returns {Promise<CheckedPersona[]>}
 */
export async function checkInTurn(ctx, personas, known, check) {
  const waitAsAsked = async (/** @type {number | null} */ seconds, /** @type {PersonaView} */ next) => {
    if (seconds === null) return
    ctx.err(`The app is rate limiting sign-ins: waiting ${seconds} s as it asked, then testing ${next.handle}.`)
    await ctx.sleep(seconds * 1000)
  }
  /** @type {CheckedPersona[]} */
  const done = []
  /** @type {number | null} */
  let asked = null
  for (const persona of personas) {
    const settled = known(persona)
    if (settled !== null) {
      done.push({ persona, verdict: settled, rateLimit: null })
      continue
    }
    await waitAsAsked(asked, persona)
    let verdict = await check(persona)
    /** @type {RateLimitWait | null} */
    let rateLimit = null
    if (verdict.check.retryAfterSec !== null) {
      rateLimit = { waitedSec: verdict.check.retryAfterSec, retried: true }
      await waitAsAsked(verdict.check.retryAfterSec, persona)
      verdict = await check(persona)
    }
    asked = verdict.check.retryAfterSec
    done.push({ persona, verdict, rateLimit })
  }
  return done
}
