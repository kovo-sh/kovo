// The sign-in checks of `kovo persona test`: sign in as each persona on the server, say its verdict and the next step, and
// mark the personas that repeat an account.
import { duplicateFix, duplicateHandles, duplicateOf, duplicateSentence, repeatsSignInName } from './persona-duplicates.mjs'
import { installUpdate } from './install-update.mjs'
import { reachClerk, silentClerk } from './lab-clerk.mjs'
import { organizationsOf } from './lab-clerk-organizations.mjs'
import { SEED_AGAIN } from './lab-database.mjs'
import { MAIL_SIGN_INS } from './lab-persona-labels.mjs'
import {
  blockedByKovo, describeSignInObservation, NO_LAB, parseSignInObservation, shownObservation, signInObservationFix,
} from './persona-sign-in-observed.mjs'
import { signInLab } from './persona-sign-in-lab.mjs'
import { joinAgainFixes } from './persona-add-provider.mjs'
import { withCheckProgress } from './persona-check-progress.mjs'
import { accountReadFixes, accountReadText, parseAccountRead } from './persona-account-read.mjs'
import { parseAppSays } from './persona-app-says.mjs'
import { parseHeldBack } from './persona-held-back.mjs'
import { parseUnopenedPage } from './persona-unopened-page.mjs'
import { removeEach, subject } from './persona-test-output.mjs'
import { normalizeOrigin } from './scan-target.mjs'
import { RpcServerError, rpcCall } from './rpc.mjs'
import { kovoCommand } from './user-command.mjs'
import { originArgs, verifyArgs, verifyFixes, verifyInput } from './persona-verify-request.mjs'

/** @typedef {import('./persona-scan.mjs').PersonaView} PersonaView */

/**
 * What to check before the secret: the sign-in page only for a persona that has one (a cookie, bearer or header persona
 * never opens it). @param {PersonaView} persona
 */
function checkFirst(persona) {
  const verify = '--verify-path is a page only signed-in users can open'
  return persona.authKind === 'login' ? `--login-url is the absolute URL of the sign-in page and ${verify}` : verify
}

const TOKEN_ACCOUNTS = '"Token accounts for an API that ignores cookies" in `kovo guide test-accounts-more`'

/**
 * What the checked page refused after Kovo signed in: the `session` (401), or this
 * `account` (403: it knows who asks and says no). `none`: the sign-in itself failed, or nothing proves it worked. The
 * server opens that page (and so reports its status) only after the sign-in step succeeded, and a sign-in that failed on a
 * step carries what the browser saw there. A stored credential (cookie, header, imported session) never signed in here, so
 * only the server's own proof (`stillGoodAt`) says so of one.
 * @param {SignInCheck} check @param {PersonaView} persona @returns {'none' | 'session' | 'account'}
 */
function refusedAfterSignIn(check, persona) {
  if (check.stillGoodAt !== null) return 'account'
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
      // An account that signs in with what the app mails it has no secret to keep.
      return MAIL_SIGN_INS.includes(/** @type {any} */ (persona.signInVia)) ? 'Keep the persona.' : 'Keep the persona and its secret.'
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
 * @param {import('./persona-verify-request.mjs').Fix[]} name how to name another request to check with
 */
function signInRemediation(outcome, persona, handles, projectId, retry, name) {
  switch (outcome) {
    case 'rejected':
      return removeEach(handles, projectId, 'Remove the persona, then add it again with the right secret')
    case 'expired':
      return [...name, ...(persona.authKind === 'login'
        ? [{ text: 'If the sign-in page is not the app root, remove the persona and add it again with --login-url '
          + '<data.origin>/<path>', command: null }]
        : [])]
    case 'blocked':
      return [{ text: 'Resolve the block on the account, then test again', command: retry }]
    default:
      return [{ text: 'Fix what Kovo observed, then test again', command: retry }]
  }
}

/**
 * @typedef {{ outcome: string, origin: string | null, path: string | null, method: 'GET' | 'POST' | null, httpStatus: number | null,
 *   retryAfterSec: number | null, session: 'reused' | 'signed_in' | null,
 *   signIn: import('./persona-sign-in-observed.mjs').ShownObservation | null, stillGoodAt: string | null, lastGoodAt: string | null,
 *   heldBack: import('./persona-held-back.mjs').HeldBackRequest[], unopenedPage: string | null }} SignInCheck
 *   `path` and `httpStatus`: the check page and its own status, null when it was never opened (a sign-in that failed first
 *   has its page and status in `signIn`); `outcome` is the server's, `page_refused`
 *   ({@link refusedAfterSignIn} `account`) or `page_missing` (404 or 405); `retryAfterSec`: the wait the server asked for on a `rate_limited` outcome, null when it named none;
 *   `session`: whether the check reused the session Kovo held or signed in, null for neither (a stored cookie or token, a
 *   sign-in that failed, or a server that does not say); `stillGoodAt`: the page of the last good check, when it still
 *   answers the session this page refused, so that check still counts; `lastGoodAt`: the page of the last good check, which still
 *   counts because this one could not tell; `heldBack`: what Kovo kept the page from sending in a sign-in
 *   that worked (one that failed has it in `signIn`); `unopenedPage`: the address of its last page, when
 *   that did not open (the message has the reason)
 * @typedef {import('./persona-test-output.mjs').Said & { facts: string | null }} SignInWords
 *   `facts`: what a repeated account's message says before its duplicate advice, when the message's own advice is about the
 *   secret, else null; never the words of an error the server threw, whose advice contradicts the duplicate's
 * @typedef {{ status: import('./persona-test-output.mjs').TestStatus, signsIn: import('./persona-test-output.mjs').SignsIn, check: SignInCheck,
 *   appSays?: import('./persona-app-says.mjs').AppSays | null, unopenedPage?: import('./persona-unopened-page.mjs').UnopenedPage | null,
 *   sessionRefusedAt?: string,
 *   say: (handles: string[]) => SignInWords }} SignInVerdict `say`: the words for every persona with this same verdict;
 *   `appSays`: what the check page of an `ok` one says of the account; `sessionRefusedAt`: the page that refused the session of an
 *   account that signed in
 * @typedef {{ waitedSec: number, retried: true }} RateLimitWait the app rate limited the first check, Kovo waited as long as
 *   it asked and checked again (the verdict is the second check's)
 * @typedef {{ persona: PersonaView, verdict: SignInVerdict, rateLimit: RateLimitWait | null }} CheckedPersona
 */

const SESSION_TEXT = Object.freeze({
  reused: ' Kovo reused the session it already held, with no new sign-in.',
  signed_in: ' Kovo signed in for this check.',
  none: '',
})

/** A check that never opened a page. @param {string} outcome @returns {SignInCheck} */
const unopenedCheck = outcome => ({
  outcome, origin: null, path: null, method: null, httpStatus: null, retryAfterSec: null, session: null, signIn: null, stillGoodAt: null,
  lastGoodAt: null, heldBack: [], unopenedPage: null,
})

/**
 * The verdict of a persona whose sign-in email or username another persona already has: Kovo asks for no sign-in, which
 * would only spend the app's own sign-in limit. Null for any other persona. {@link withDuplicate} adds the account and the fix.
 * @param {PersonaView[]} personas @param {PersonaView} persona @returns {SignInVerdict | null}
 */
export function knownRepeat(personas, persona) {
  if (!repeatsSignInName(personas, persona)) return null
  return { status: 'error', signsIn: 'not_checked', check: unopenedCheck('duplicate'), say: handles => {
    const facts = `Kovo did not sign ${handles.join(', ')} in, because the project already has `
      + (handles.length === 1 ? 'this account.' : 'these accounts.')
    return { message: facts, fixes: [], facts }
  } }
}

/**
 * The server answers when the check is over. It limits each sign-in and each answer of the app, so the call has no limit that could
 * cut a check off before that; a server that ends closes the connection.
 */
const NO_TIMEOUT = 0

/** What a persona's made-up credential is called: the value the user gave, or a sign-in's session. @param {PersonaView} persona */
const madeUpName = ({ authKind }) =>
  (authKind === 'cookie' ? 'session cookie' : authKind === 'login' ? 'session' : 'token')

/**
 * The words for an account the app does not tell from a made-up one (`same`), or whose answers change by themselves (`varies`).
 * Null when the check did not end there. @param {unknown} madeUp the server's comparison @param {PersonaView} persona
 * @param {string} where @param {(handles: string[], pageText: string) => import('./persona-verify-request.mjs').Fix[]} nameOther
 * @param {string} seen what the sign-in showed of a request to name ({@link accountReadText})
 * @returns {((handles: string[]) => SignInWords) | null}
 */
function wordsForMadeUp(madeUp, persona, where, nameOther, seen) {
  if (madeUp !== 'same' && madeUp !== 'varies') return null
  const name = madeUpName(persona)
  const what = madeUp === 'same'
    ? `but the app gave a made-up ${name} the same answer, so this proves no account and Kovo does not count it. Either the page is `
      + `open to everyone with any ${name}, or a stand-in in the lab does not check ${name}s. What helps is a path that shows who is `
      + 'signed in, best one that returns the user\'s own id.'
    : `but the page's answers change by themselves, so Kovo could not tell whether the app checks the ${name}: a made-up one is not told from `
      + 'the account for sure. What helps is a path that shows who is signed in and answers one account the same each time, best one that '
      + 'returns the user\'s own id.'
  return handles => ({
    message: `${subject(handles)} reached ${where}, ${what}${seen}`,
    fixes: [
      ...nameOther(handles, 'Retry with a path that shows who is signed in'),
      ...(madeUp === 'same'
        ? [{ text: `If every path answers a made-up ${name}, make the lab check ${name}s (its real sign-in service or an emulator that `
          + 'refuses unknown ones), boot the lab again, then test again', command: null }]
        : []),
    ],
    facts: null,
  })
}

/** What the app's own server asked in vain meanwhile. @param {import('./persona-sign-in-observed.mjs').RefusedToApp} refused */
function refusedToAppText(refused) {
  if (refused.kind === 'unread') return ` Kovo could not read which outside hosts the app's server asked for (${refused.reason}).`
  return refused.hosts.length === 0 ? ''
    : ` Meanwhile the app's server asked for ${refused.hosts.join(', ')}, which this lab does not have.`
}

/**
 * Sign in as one persona on the server and say its verdict (`ok` signed in; `inconclusive` proved no account;
 * `rate_limited` the app is throttling sign-ins; anything else failed).
 * @param {import('./persona-verify-request.mjs').VerifyTarget} target what to ask the app with
 * @param {PersonaView} persona @param {'quote' | 'refer'} words how a provider's own message is said
 * @returns {Promise<SignInVerdict>}
 */
export async function checkSignIn(ctx, conn, flags, target, project, persona, words) {
  /** @type {any} */
  let result
  const testArgs = (/** @type {string[]} */ handles) => ['persona', 'test', ...handles, '--project', project.projectId]
  const named = flags.origin === undefined ? null : normalizeOrigin(flags.origin)
  // The same check once more; a request this test named is saved only when it passes.
  const retry = (/** @type {string[]} */ handles) =>
    kovoCommand([...testArgs(handles), ...originArgs(named, persona, target.kind), ...verifyArgs(target), ...(flags.fresh ? ['--fresh'] : [])], ctx)
  /** Another request, at the address this check asked unless the sign-in showed a better one (`at`). */
  const nameOther = (/** @type {string[]} */ handles, /** @type {string} */ pageText, /** @type {string | undefined} */ postPath,
    /** @type {string | null} */ at = null) =>
    verifyFixes(ctx, [...testArgs(handles), ...originArgs(at ?? result?.origin ?? named, persona, 'page')], pageText, postPath)
  const signedInPage = 'Retry with a page only signed-in users can open'
  const since = new Date(ctx.now())
  try {
    result = await withCheckProgress(ctx, conn, persona, rpcCall(ctx, conn, 'testPersonaAuthAction', {
      projectId: project.projectId, personaId: persona.id,
      ...(named === null ? {} : { origin: named }), ...verifyInput(target),
      ...(flags.fresh ? { fresh: true } : {}),
    }, { timeoutMs: NO_TIMEOUT }))
  } catch (error) {
    // The sign-in itself threw on the server: report its words (no internal RPC name) as a failed check.
    if (!(error instanceof RpcServerError)) throw error
    // Kovo's own limit on sessions: the server's words say what helps, and nothing is wrong with the account.
    if (error.code === 'SESSION_LIMIT') {
      return { status: 'error', signsIn: 'not_checked', check: unopenedCheck('failed'), say: handles => ({
        message: `${subject(handles)} ${handles.length === 1 ? 'was' : 'were'} not checked: ${error.message}`,
        fixes: [{ text: 'Test again once the other checks and scans are done', command: retry(handles) }],
        facts: null,
      }) }
    }
    // The server's words are said once, in the message.
    return { status: 'error', signsIn: 'no', check: unopenedCheck('failed'), say: handles => ({
      message: `${subject(handles)} did not sign in: ${error.message} ${signInNextStep('failed', persona)}`,
      fixes: signInRemediation('failed', persona, handles, project.projectId, retry(handles), nameOther(handles, signedInPage)),
      facts: `${subject(handles)} did not sign in.`,
    }) }
  }
  const signIn = parseSignInObservation(result?.signIn)
  const unopenedPage = parseUnopenedPage(result?.unopenedPage)
  const check = {
    outcome: String(result?.outcome ?? 'failed'), origin: result?.origin ?? null, path: result?.path ?? null,
    method: result?.method === 'POST' ? /** @type {const} */ ('POST') : /** @type {const} */ ('GET'),
    httpStatus: typeof result?.status === 'number' ? result.status : null,
    retryAfterSec: typeof result?.retryAfterSec === 'number' ? result.retryAfterSec : null,
    session: result?.session === 'reused' || result?.session === 'signed_in' ? result.session : null,
    signIn: shownObservation(signIn),
    stillGoodAt: typeof result?.stillGoodAt === 'string' ? result.stillGoodAt : null,
    lastGoodAt: typeof result?.lastGoodAt === 'string' ? result.lastGoodAt : null,
    heldBack: parseHeldBack(result?.heldBack),
    unopenedPage: unopenedPage?.address ?? null,
  }
  // The server's observation (`authHint`) is said once, in the message.
  const hint = typeof result?.authHint === 'string' && result.authHint ? result.authHint : null
  // Why a scan asks the lab's address of the app's data never as this account: said where the hint is not.
  const atData = typeof result?.notAtGateway === 'string' ? ` ${result.notAtGateway}` : ''
  const where = `${check.method === 'POST' ? 'POST ' : ''}${check.origin ?? ''}${check.path ?? ''} (HTTP ${check.httpStatus ?? '?'})`
  if (check.outcome === 'ok') {
    return { status: 'ok', signsIn: 'yes', check, unopenedPage, appSays: parseAppSays(result?.appSays), say: handles => ({
      message: `${subject(handles)} ${handles.length === 1 ? 'signs' : 'sign'} in: ${where} differs from a signed-out request.${SESSION_TEXT[check.session ?? 'none']}${atData}`,
      fixes: [], facts: null,
    }) }
  }
  /** A check that could not tell; what an earlier one proved stays. @param {(handles: string[]) => SignInWords} say @returns {SignInVerdict} */
  const undecided = say => ({ status: 'inconclusive', signsIn: 'cannot_tell', check, unopenedPage, say: handles => {
    const words = say(handles)
    const lastGood = check.lastGoodAt === null ? '' : ` The last good check, on ${check.lastGoodAt}, still counts.`
    return { ...words, message: `${words.message}${lastGood}${atData}` }
  } })
  // The request that ended the check, because the app did not answer it in time.
  const unanswered = typeof result?.unanswered === 'string' ? result.unanswered : null
  if (check.outcome === 'inconclusive' && unanswered !== null) {
    return undecided(handles => ({
      message: `${subject(handles)} reached ${where}, but then the app did not answer in time, so Kovo cannot tell whether the sign-in `
        + `worked. It got no answer to ${unanswered}.`,
      fixes: [{ text: 'See in the app\'s log why it takes that long, then test again', command: retry(handles) }], facts: null,
    }))
  }
  if (check.outcome === 'inconclusive') {
    const read = parseAccountRead(result?.accountRead)
    const seen = accountReadText(read)
    const nameSeen = (/** @type {string[]} */ handles, /** @type {string} */ pageText) =>
      accountReadFixes(read, ctx, testArgs(handles), persona, at => nameOther(handles, pageText, undefined, at))
    const unproven = wordsForMadeUp(result?.madeUp, persona, where, nameSeen, seen)
    if (unproven !== null) return undecided(unproven)
    // The token-account page helps only before the agent has named a request: a named one that answers alike is public.
    const token = persona.authKind === 'login' && target.kind === 'saved' && read?.kind !== 'page'
    const it = check.method === 'POST' ? 'it' : 'the page'
    const what = result?.signedOut === 'varies'
      ? `${it} answers every request differently, even`
      : `${it} ${check.method === 'POST' ? 'answers' : 'looks'} the same`
    // The server reuses a session for an undecided check only when its last sign-in for the same check ended there too.
    const again = check.session === 'reused'
    return undecided(handles => ({
      message: `${subject(handles)} reached ${where}, but ${what} signed out, so Kovo ${again ? 'still ' : ''}cannot tell whether the sign-in worked. `
        + (again ? 'Nothing changed since its last sign-in for this check, so it did not sign in again (--fresh does). ' : '')
        + (read?.kind === 'page' ? seen.trimStart()
          : `Missing is a request the app answers differently signed in, best one that returns the user's own id.${seen}`)
        + (token ? " If the app's API does not read the browser session, a token account works." : ''),
      fixes: [
        ...nameSeen(handles, signedInPage),
        ...(token ? [{ text: `If the API takes only a token in a header, see ${TOKEN_ACCOUNTS}`, command: null }] : []),
      ],
      facts: null,
    }))
  }
  if (check.outcome === 'refused') {
    // A policy refusal: Kovo never sent the secret, so the secret is not the problem.
    return { status: 'error', signsIn: 'not_checked', check, say: handles => ({
      message: `Kovo refused to send the credentials of ${handles.join(', ')} to ${check.origin ?? 'the origin'}; `
        + `the secret was never sent and is not the problem. ${hint ?? ''}`.trimEnd(),
      fixes: [{ text: 'Sign in through the lab origin (http://<service>:<port> on a local-lab project) or an HTTPS origin, '
        + 'then retry', command: kovoCommand(testArgs(handles), ctx) }],
      facts: null,
    }) }
  }
  const observed = hint ? ` Kovo observed: ${hint}.`.replace(/\.\.$/, '.') : ''
  if (check.outcome === 'rate_limited') {
    const wait = check.retryAfterSec === null ? 'Wait until the app accepts sign-ins again' : `Wait ${check.retryAfterSec} seconds`
    return { status: 'rate_limited', signsIn: 'not_checked', check, say: handles => ({
      message: `${subject(handles)} ${handles.length === 1 ? 'was' : 'were'} not checked (rate_limited).${observed} `
        + signInNextStep(check.outcome, persona),
      fixes: [{ text: `${wait}, then test again`, command: retry(handles) }], facts: null,
    }) }
  }
  // A browser sign-in that stopped on a step says where, and its fix names that step's next move. An agent envelope
  // already carries the provider's own message in data.check.signIn, so only a human line quotes it.
  const saw = signIn === null ? '' : ` ${describeSignInObservation(signIn, words)}`
  // Only a refusal of Kovo's own asks GitHub whether a newer Kovo exists.
  /** @type {import('./install-update.mjs').InstallUpdate | null} */
  const update = signIn !== null && blockedByKovo(signIn) ? await installUpdate(ctx, { kind: 'passing' }) : null
  const lab = signIn === null ? NO_LAB : await signInLab(ctx, flags, project, signIn, since)
  if (signIn !== null && signInObservationFix(signIn, [persona.handle], project.projectId, update, ctx, lab) !== null) {
    return { status: 'error', signsIn: 'no', check, say: handles => ({
      message: `${subject(handles)} did not sign in (${check.outcome}).${observed}${saw}${refusedToAppText(lab.refusedToApp)}`,
      fixes: signInObservationFix(signIn, handles, project.projectId, update, ctx, lab) ?? [], facts: null,
    }) }
  }
  if (check.outcome === 'failed' && (check.httpStatus === 404 || check.httpStatus === 405)) {
    // The server opens the check page only once the sign-in committed; a stored credential never signed in here.
    const signedIn = persona.authKind === 'login' && persona.adapter !== 'imported'
    // A 405 says the path exists for another method, so the POST to try is known.
    const postPath = check.httpStatus === 405 && check.method === 'GET' && check.path !== null ? check.path : undefined
    return { status: 'error', signsIn: signedIn ? 'page_refused' : 'not_checked', check: { ...check, outcome: 'page_missing' }, say: handles => ({
      message: `${subject(handles)} ${signedIn ? 'signed in;' : `${handles.length === 1 ? 'was' : 'were'} not checked:`} the check page `
        + `does not exist: ${where}. ${signedIn ? 'The sign-in and the secret are not the problem.' : 'That says nothing about the credential.'}`,
      fixes: nameOther(handles, signedInPage, postPath),
      facts: null,
    }) }
  }
  const refused = refusedAfterSignIn(check, persona)
  if (refused === 'account') {
    // The server's hint for a 403 blames the credentials, which the finished sign-in proved right.
    const refusal = typeof result?.refusal === 'string' ? result.refusal : null
    return { status: 'error', signsIn: 'page_refused', check: { ...check, outcome: 'page_refused' }, say: handles => ({
      message: `${subject(handles)} signed in; ${where} refused ${handles.length === 1 ? 'this persona' : 'these personas'} `
        + `${refusal === null ? '(likely the role)' : `and said "${refusal}"`}, so the sign-in page and the secret are not the problem.`
        + (check.stillGoodAt === null ? '' : ` The last good check, on ${check.stillGoodAt}, still passes and still counts.`)
        + (unanswered === null ? '' : ` The app did not answer ${unanswered} in time.`),
      fixes: nameOther(handles, `Test a page this ${refusal === null ? 'role' : 'account'} may open`),
      facts: null,
    }) }
  }
  if (refused === 'session') {
    // The outcome (`expired`, say) is the server's name for it and stays in `data.check`: nothing expired after a sign-in that just worked.
    return { status: 'error', signsIn: 'page_refused', check, sessionRefusedAt: where, say: handles => ({
      message: `${subject(handles)} signed in, but ${where} refused the session.${observed}${saw} `
        + 'The sign-in itself worked, so the sign-in page and the secret are not the problem.',
      fixes: [
        { text: `If the app's code reads a token there, add a token account: ${TOKEN_ACCOUNTS}`, command: null },
        ...nameOther(handles, 'Otherwise test a page the browser session opens'),
      ],
      facts: null,
    }) }
  }
  // A check page that was never opened is not where the sign-in failed.
  const at = check.httpStatus === null ? '' : ` at ${where}`
  // Nothing expired right after a sign-in; the outcome itself stays in `data.check`.
  const as = check.outcome === 'expired' && check.session === 'signed_in' ? '' : ` (${check.outcome})`
  return { status: 'error', signsIn: 'no', check, say: handles => {
    const facts = `${subject(handles)} did not sign in${as}${at}.${observed}${saw}`
    return {
      message: `${facts} ${signInNextStep(check.outcome, persona)}`,
      fixes: signInRemediation(check.outcome, persona, handles, project.projectId, retry(handles), nameOther(handles, signedInPage)),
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
      persona, status: verdict.status, signsIn: verdict.signsIn, check: verdict.check, appSays: verdict.appSays ?? null,
      unopenedPage: verdict.unopenedPage ?? null, say: wordsBesideDuplicate(verdict, duplicate),
      note: { message: duplicateSentence(persona.handle, duplicate), fixes: duplicateFix(persona.handle, duplicate, projectId) },
      rateLimit, duplicateOf: duplicateHandles(duplicate),
    }
  })
}

/**
 * Whether the app itself turned the account away: not a page or a request that failed, nor a refusal of Kovo's own.
 * @param {CheckedPersona} checked
 */
function turnedAway({ persona, verdict: { status, check } }) {
  const cause = check.signIn?.cause ?? null
  const byApp = cause === null || ['credentials_refused', 'password_asked_again', 'error_answer', 'no_secret_step', 'unexplained'].includes(cause)
  const opened = check.origin !== null || check.signIn !== null
  return status === 'error' && opened && byApp && ['rejected', 'blocked', 'expired', 'failed'].includes(check.outcome)
    && refusedAfterSignIn(check, persona) === 'none'
}

/**
 * What to say first when no test account of a lab signs in any more although some did: a lab that lost its data in a restart refuses
 * them all, and each refusal alone reads like a wrong password. Null when that is not what happened.
 * @param {PersonaView[]} after every persona of the project, once checked @param {CheckedPersona[]} done
 * @param {import('./lab-database.mjs').LabDatabase} database of the lab @param {string} repo its folder @param {{ platform: string }} ctx
 * @returns {{ message: string, fix: import('./persona-verify-request.mjs').Fix } | null}
 */
export function lostAccountsAdvice(after, done, database, repo, ctx) {
  const tested = done.filter(({ verdict }) => verdict.check.outcome !== 'duplicate')
  const worked = tested.filter(({ persona }) => persona.signIn.state === 'working').map(({ persona }) => persona.handle)
  if (worked.length === 0 || !tested.every(turnedAway) || after.some(({ signIn }) => signIn.state === 'working')) return null
  const stores = database.kind === 'forgetful' ? database.stores.map(({ service }) => service) : []
  const known = stores.length === 0 ? '' : ` (${stores.join(' and ')} ${stores.length === 1 ? 'has' : 'have'} no volume)`
  return {
    message: `No test account of the lab signs in any more, although ${worked.join(', ')} did before. If the lab or the computer was `
      + `restarted since, the lab may have lost its test data${known}: then the passwords are not the `
      + "problem, and the lab's seed has to run again.",
    fix: {
      text: 'If the lab was restarted since the accounts last signed in, run its seed again, then test again',
      command: kovoCommand([...SEED_AGAIN.split(' ').slice(1), '--repo', repo], ctx),
    },
  }
}

/**
 * What to say when no account of a lab that runs on a real Clerk app signed in and this computer does not reach that Clerk: the
 * reason of each account alone would lead to the app's log or its secret. Null when that is not what happened.
 * @param {import('./lab-clerk.mjs').ClerkFetch} fetch @param {import('./lab-clerk.mjs').PersonaClerk} clerk
 * @param {CheckedPersona[]} done @param {string} projectId @param {{ platform: string }} ctx
 * @returns {Promise<{ message: string, fix: import('./persona-verify-request.mjs').Fix } | null>}
 */
export async function silentClerkAdvice(fetch, clerk, done, projectId, ctx) {
  const tried = done.filter(({ persona, verdict }) => persona.authKind === 'login' && verdict.check.outcome !== 'duplicate')
  if (clerk.kind === 'none' || clerk.signIn === null || tried.length === 0) return null
  if (done.some(({ verdict }) => verdict.status !== 'error')) return null
  const reached = await reachClerk(fetch, clerk.signIn)
  if (reached.kind === 'answers') return null
  const handles = tried.map(({ persona }) => persona.handle)
  const { reason, check } = silentClerk(reached.address, reached.reason)
  return {
    message: `Nobody can sign in to the lab's app now (tested: ${handles.join(', ')}): the app signs in with Clerk, and `
      + `${reason}. The accounts, their secrets and the app are not the problem.`,
    fix: {
      text: `${check}, then test again`,
      command: kovoCommand(['persona', 'test', ...handles, '--project', projectId], ctx),
    },
  }
}

/**
 * The same verdicts, with the likely cause where the app refused the session of an account that Clerk has in no organization: a new
 * Clerk app treats such a user as signed out. Only Clerk knows it, so when it does not say, or has its organizations off, the words stay
 * as they are.
 * @param {import('./lab-clerk.mjs').ClerkFetch} fetch @param {import('./lab-clerk.mjs').PersonaClerk} clerk
 * @param {CheckedPersona[]} done @param {any} detail `projectData()` of the project, with the addresses the accounts sign in with
 * @param {{ projectId: string, repo: string }} lab its project and folder @param {{ platform: string }} ctx
 * @returns {Promise<CheckedPersona[]>}
 */
export async function explainNoOrganization(fetch, clerk, done, detail, { projectId, repo }, ctx) {
  if (clerk.kind === 'none') return done
  /** @type {Map<string, Parameters<typeof joinAgainFixes>[3]>} */
  const outside = new Map()
  for (const { persona, verdict } of done) {
    if (verdict.sessionRefusedAt === undefined || persona.signInWith !== 'email') continue
    const login = detail.personas.find(p => p?.id === persona.id)?.loginConfig
    if ((await organizationsOf(fetch, clerk, login.email)) === 'in_none') outside.set(persona.handle, { persona, login })
  }
  const listed = clerk.organizations
  const whenUsed = "If the app uses Clerk's organizations"
  const cause = listed
    ? 'That is the likely cause: a new Clerk app treats such a user as signed out.'
    : `${whenUsed}, that is the likely cause: a new Clerk app treats such a user as signed out, and Kovo puts no `
      + 'account in an organization while `uses` of `vendors.clerk` in .kovo/lab.json does not list `organizations`.'
  const boot = {
    text: `${whenUsed}, add \`organizations\` to \`uses\` of \`vendors.clerk\` in .kovo/lab.json, then boot the lab again`,
    command: kovoCommand(['lab', 'boot', '--repo', repo], ctx),
  }
  const otherwise = {
    text: `If the app does not use them and its code reads a token there, add a token account: ${TOKEN_ACCOUNTS}`, command: null,
  }
  /** @param {string} where @returns {SignInVerdict['say']} */
  const say = where => handles => ({
    message: `${subject(handles)} signed in, but ${where} refused the session. Clerk says that `
      + `${handles.length === 1 ? 'this user belongs' : 'these users belong'} to no organization. ${cause} `
      + `The sign-in page and the secret are not the problem.`,
    fixes: [
      ...(listed ? [] : [boot]),
      // The words are also asked for a stand-in handle, to group the accounts that share them.
      ...handles.flatMap((handle, i) => {
        const account = outside.get(handle)
        return account === undefined ? [] : joinAgainFixes(ctx, clerk, projectId, account, i === 0)
      }),
      ...(listed ? [] : [otherwise]),
    ],
    facts: null,
  })
  return done.map(entry => (outside.has(entry.persona.handle)
    ? { ...entry, verdict: { ...entry.verdict, say: say(String(entry.verdict.sessionRefusedAt)) } }
    : entry))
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
