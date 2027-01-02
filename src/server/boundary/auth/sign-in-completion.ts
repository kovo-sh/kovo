/**
 * The end of a browser sign-in whose steps are done (`layer: boundary`): whether the app took the account, which session that left
 * in the browser and what proves it, and the page that may stay open behind it.
 */
import { decodeJwtPayload } from './auth-credential-codec.ts'
import { accountAnswers } from './account-answers.ts'
import {
  passwordLoginCadence,
  type SecondSignInNeeded,
  type SignedIn,
} from './browser-login-session.ts'
import { unreadPlanesNote } from './context-storage-state.ts'
import { assertNoDroppedSecureCookie } from './dropped-secure-cookie.ts'
import { type Err, isErr, ok, type Result } from '../../core/fx/result.ts'
import { asksFirestore } from '../egress/lab-firestore-service.ts'
import type { SignInPass } from './issued-session-custody.ts'
import { hiddenValues, isAnswered, logDerivedSignIn } from './login-observation.ts'
import { deriveSignInOperation } from './observed-sign-in-operation.ts'
import type {
  AuthenticateResult,
  CredentialAuthRequest,
  PersonaAuthStrategyDeps,
} from './persona-auth-types.ts'
import type { AuthBrowserPage } from './auth-browser-driver.ts'
import { openSignedInAtProvider } from './provider-session.ts'
import {
  checkPersonalCredentials,
  candidateHeaders,
  settleSessionHeaders,
  unprovenHeadersMessage,
} from './session-header-settlement.ts'
import type { NamedStop } from './sign-in-cause.ts'
import { unopenedPage, type SignInBlockRecorder } from './sign-in-blocked-requests.ts'
import type { SignInBrowser } from './sign-in-browser.ts'
import type { FailedOnPage, StoppedBy } from './sign-in-failure.ts'
import type { LoginFieldSelector } from './sign-in-fields.ts'
import type { SignInHoldings } from './sign-in-holdings.ts'
import type { SignInForms } from './sign-in-mail-form.ts'
import { asksToSignInAgain } from './sign-in-page-steps.ts'
import { askedAgain, noSession, refusalCode, type SignInProof } from './sign-in-proof.ts'
import { signInRateLimit } from './sign-in-rate-limit.ts'
import type { SignInRecord } from './sign-in-record.ts'
import { failedReturn } from './sign-in-return.ts'
import { keepSignedInPage, type FinishedSignIn } from './signed-in-page.ts'
import { heldAfter, readSignedIn, sessionHeld, SignedInSession } from './signed-in-session.ts'

/** A sign-in that did every step its page asked for. */
export interface StepsDone {
  readonly deps: PersonaAuthStrategyDeps
  readonly request: CredentialAuthRequest
  readonly pass: SignInPass
  /** The browser that the steps were done in. */
  readonly signInBrowser: SignInBrowser
  /** The one that is open now, asked for anew at each use. */
  readonly opened: () => SignInBrowser
  readonly record: SignInRecord
  readonly blocks: SignInBlockRecorder
  readonly forms: SignInForms
  readonly holdings: SignInHoldings
  readonly emailField: LoginFieldSelector
  readonly loginUrl: URL
  /** The headers the operator declared for the account. */
  readonly declared: Readonly<Record<string, string>>
  readonly proof: SignInProof
  /** The step of the account's one-time code that this sign-in used, or null. */
  readonly usedTotpStep: number | null
  readonly containment: FinishedSignIn['containment']
  /** Closes the browser at the end, unless the page stays open. */
  readonly cleanUp: AsyncDisposableStack
  readonly assertNotContained: () => void
  readonly assertLive: () => void
  readonly otpVisible: (page: AuthBrowserPage) => Promise<boolean>
  /** What a sign-in that stopped on the open page of `browser` ends with. */
  readonly failedOn: (browser: SignInBrowser, stopped: StoppedBy) => Promise<Err<FailedOnPage>>
}

export async function completeSignIn(
  done: StepsDone,
): Promise<Result<SignedIn | SecondSignInNeeded, FailedOnPage>> {
  const { deps, request, pass, signInBrowser, opened, record, blocks, forms, holdings } = done
  const { emailField, loginUrl, declared, proof, usedTotpStep, containment, cleanUp } = done
  const { assertNotContained, assertLive, otpVisible, failedOn } = done
  const { persona, config, email, password, targetOrigin, plaintext, signal, tenantId } = request
  const { signIn: labSignIn, afterSignIn, persist } = request
  const { typed, typedAt, responderOf, isApp, receivesCredentials, candidatesIn } = record
  const { secretsIn, hiddenNow, everythingHidden, isForOnce, signedInGets } = record
  const { page, observer, writes } = signInBrowser
  const endedBy = (stop: NamedStop) => failedOn(opened(), { kind: 'stopped', stop })
  const validatedLoginUrl = loginUrl.toString()
  const signedInAt = { account: persona.handle, loginUrl: validatedLoginUrl }
  // A sign-in that kept no session because the browser dropped a plain-HTTP `Secure` cookie fails with that reason.
  const assertKeptCookies = () => assertNoDroppedSecureCookie(opened(), validatedLoginUrl)
  const appCookies = () => holdings.cookies()
  // The provider signed the account in, and the page still asks: it stands at a write Kovo refused.
  if (writes.stoppedAfterProvider() && ((await otpVisible(page)) || (await forms.rendered()))) {
    const urls = { appUrl: `${targetOrigin}/`, signInUrl: validatedLoginUrl }
    const opening = { ...urls, timeoutMs: deps.timeoutMs, assertLive, appCookies }
    await openSignedInAtProvider(signInBrowser, opening)
  }
  // The page stays open while its session is read and proven: from here on it writes nothing.
  const over = await signInBrowser.endSignIn(deps.timeoutMs)
  if (isErr(over)) return await endedBy(over.error)
  // A throttled sign-in request signs nobody in, whatever anonymous cookies (such as a CSRF one) the app set.
  const seen = await observer.settleCustody()
  const limited = signInRateLimit({
    ...{ exchanges: seen.exchanges, typed, responderOf, secrets: secretsIn(seen.exchanges) },
  })
  if (limited?.stoppedSignIn)
    return await failedOn(opened(), { kind: 'rate_limited', ...limited, observation: null })
  // The password or code may have been typed at a provider too, without a word of it in the account (`signInVia`).
  if (proof.kind !== 'mailed') {
    const hidden = hiddenValues(secretsIn(seen.exchanges), typed)
    const at = { exchanges: seen.exchanges, page, signIn: labSignIn, isApp, hidden }
    const failed = await failedReturn(at)
    if (failed !== null) return await endedBy(failed)
  }
  const asks = { loginUrl, typedAt, emailField, forms }
  if (await asksToSignInAgain(page, proof, asks)) {
    await assertKeptCookies()
    const atProvider = responderOf(new URL(page.url()).origin) === 'identity_provider'
    const otherwise =
      'Kovo never bypasses CAPTCHA / anti-bot challenges — use a cookie-based or token-based persona instead'
    return await endedBy(askedAgain(proof, { ...signedInAt, otherwise, atProvider }))
  }

  const cookieRecords = await appCookies()
  const candidates = candidatesIn(seen.exchanges)
  const proved = await settleSessionHeaders({
    ...{ deps, persona: persona.handle, identifier: email, candidates, pass, signal, tenantId },
    held: persona.session ?? null,
    verifyUrl: config.verifyPath
      ? URL.parse(config.verifyPath, config.verifyOrigin ?? targetOrigin)
      : null,
    pages: signedInGets(seen.exchanges).filter(url => receivesCredentials(new URL(url).origin)),
    scope: { allowlist: persona.originAllowlist, plaintext },
    cookies: cookieRecords,
    declared,
  })
  if (isErr(proved)) return await failedOn(opened(), proved.error)
  const settled = proved.value
  const { provenOrigins } = settled
  const signedIn = {
    ...{ holdings, observer, writes, targetOrigin, allowlist: persona.originAllowlist },
    ...{ fallbackOrigin: loginUrl.origin, gateway: labSignIn.gateway },
  }
  const found = await readSignedIn(signedIn, provenOrigins)
  const { capture, sentBearer } = found
  const { unread } = found.stored
  const { primary: bearerToken } = found.bearers
  // Beside candidate headers, cookies are a session only when the app's answers say so, and a bearer only when the
  // page sent it (a token merely found in storage may be one of those headers).
  const stands =
    candidates.size === 0
      ? bearerToken !== null || cookieRecords.length > 0
      : provenOrigins.size > 0 || settled.cookies === 'stand' || sentBearer
  const { cookies } = settled
  const first = { byOrigin: candidateHeaders(candidates), usedTotpStep, cookies }
  if (!stands) {
    if (settled.needsSecondSignIn || cookies === 'undecided')
      return ok({ kind: 'needs_second_sign_in', first, standing: null })
    await assertKeptCookies()
    if (candidates.size > 0)
      return await endedBy({
        kind: 'headers_unproven',
        message: unprovenHeadersMessage(validatedLoginUrl, settled.unproven),
      })
    return await endedBy(
      noSession(
        refusalCode(proof),
        `Browser login on ${validatedLoginUrl} produced no session cookies, token headers or Bearer JWT for allowlisted origins.` +
          (unread.length > 0 ? ` ${unreadPlanesNote(unread)}` : ''),
      ),
    )
  }

  logDerivedSignIn(deriveSignInOperation(capture.exchanges, password), {
    ...{ persona: persona.handle, provedBy: proof.kind },
    everywhere: hiddenNow(capture.exchanges),
  })
  const held = heldAfter(settled, found, cookieRecords)
  const session = sessionHeld(signedIn, held)
  const claims = session.headerType === 'bearer' ? decodeJwtPayload(session.value) : null
  const result: AuthenticateResult = {
    personaId: persona.id,
    handle: persona.handle,
    adapterUsed: 'browser_session',
    headerType: session.headerType,
    ...(claims?.exp ? { expiresAt: claims.exp * 1000 } : {}),
    // Same wire credentials the session carries: the bearer, token headers + jar cookie values (JWT-shaped ones schedule).
    ...passwordLoginCadence(config, [
      ...(bearerToken ? [bearerToken] : []),
      ...settled.provenValues,
      ...cookieRecords.map(c => c.value),
    ]),
    pageGets: signedInGets(capture.exchanges),
    accountAnswers: accountAnswers(capture.exchanges, {
      ...{ typed, isApp, signInName: email, gateway: labSignIn.gateway },
    }).filter(({ url }) => !isForOnce(url)),
    heldBack: blocks.heldBack(
      hiddenNow(capture.exchanges),
      origin => responderOf(origin) !== null || asksFirestore(new URL(origin)),
    ),
    unopenedPage: unopenedPage(page.url(), blocks.failedWindows(hiddenNow(capture.exchanges))),
    session,
  }
  if (settled.needsSecondSignIn)
    return ok({ kind: 'needs_second_sign_in', first, standing: { session, result } })
  const personal = checkPersonalCredentials(validatedLoginUrl, session, request.peerCredentials())
  if (isErr(personal)) return await endedBy(personal.error)
  assertNotContained()
  deps.finishSession(persona.sessionPath, session, persist)
  if (afterSignIn.kind === 'use_page') {
    assertNotContained()
    signInBrowser.beginOperatorStep()
    await afterSignIn.run(page)
  }
  // An interval that the operator set means a new sign-in at each one.
  if (afterSignIn.kind === 'keep_open' && config.refreshIntervalSec === undefined) {
    const refresh = keepSignedInPage(
      {
        ...{ deps, request, afterSignIn, containment, isForOnce, hidden: everythingHidden },
        ...{ browser: signInBrowser, loginUrl: validatedLoginUrl },
        session: new SignedInSession(signedIn, held),
        isProvider: origin => responderOf(origin) === 'identity_provider',
        answered: capture.exchanges.filter(isAnswered).map(({ url }) => new URL(url).origin),
      },
      session.headerCustody === undefined ? 'none' : 'proven',
    )
    if (refresh !== null) {
      // The page that stays open releases and closes both itself.
      cleanUp.move()
      return ok({ kind: 'signed_in', result: { ...result, refresh } })
    }
  }
  return ok({ kind: 'signed_in', result })
}
