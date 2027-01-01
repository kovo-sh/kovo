/**
 * Persona sign-in probe (`testPersonaAuth`): replays one persona's custody against an allowlisted origin through the
 * request broker, follows at most one same-origin non-login redirect, and compares the answer with repeated signed-out
 * ones (`signed-out-differential.ts`), so a public shell, or a page whose every answer differs, is `inconclusive` instead
 * of a false-green sign-in; so is an app that answers a made-up credential like the account's. When nobody named a check
 * page, a `GET` the signed-in page sent itself that passes the same comparison replaces it, also one at another address of
 * the app; the next check asks it there. A check a fresh sign-in left `inconclusive` never signs in again for the same
 * answer. Every verdict is recorded on the persona (`PersonaSignInCheck`): account coverage counts only accounts whose last check was `ok`.
 * Two exceptions leave the last good check in place: a check that could not tell, and a page named for one check that refuses
 * the persona's role (`403`) while the page of that good check still answers the same session.
 */
import { loginTargetsOf } from '../../../domain.ts'
import type { PersonaAuthTestOutcome, PersonaVerifyRequest } from '../../../domain.ts'
import { isScanTargetOrigin, scanTargetRefusal } from '../../../domain/project-inputs.ts'
import type { BrokerExchangeResult, RequestBroker } from '../transport/broker.ts'
import type { BrokerRawCapture } from '../transport/broker-exact-wire-view.ts'
import {
  type CapturedResponseBody,
  readCompleteBrokerBody,
} from '../transport/broker-response-custody.ts'
import { underDeadline } from '../transport/broker-wire-deadline.ts'
import {
  checkOriginsOf,
  checkTargetOf,
  lastGoodCheckOf,
  placeOf,
  recordedLoginUrl,
  recordPersonaSignInCheck,
  rememberUndecided,
  saveCheckRequest,
  undecidedCheckKey,
} from '../custody/persona-sign-in-check.ts'
import type { PersonaCheckRequest } from '../custody/persona-sign-in-check.ts'
import {
  allowsLocalLab,
  askAgain,
  askMadeUp,
  checkGrant,
  checksUnderWay,
  checkWireOf,
  describeTried,
  noAnswerInTime,
  sendCheck,
  triedCredentials,
  withCheckSessions,
} from './persona-check-ask.ts'
import type { CheckScope, PendingCheck } from './persona-check-ask.ts'
import {
  accountKeysOf,
  namedCheckRequest,
  resolveSameOriginRedirectPath,
} from './persona-check-request.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { isJarBudgetExhausted } from '../transport/broker-jar-policy.ts'
import {
  describeHeldSession,
  describeLoginAdapter,
  PersonaAuthError,
  PersonaAuthManager,
} from './persona-auth.ts'
import { PersonaRateLimitedError } from './persona-auth-types.ts'
import { stillGoodAt } from './persona-role-refusal.ts'
import { SignInTurnTimeoutError } from './sign-in-turns.ts'
import { NOTHING_TYPED } from './login-observation.ts'
import { describeRateLimit, ownWords, rateLimitAnswer } from './sign-in-rate-limit.ts'
import type { RateLimitAnswer } from './sign-in-rate-limit.ts'
import { calibrationForRequest, detectSessionExpiry } from './session-liveness.ts'
import { personaSignInFailureError } from './session-liveness-refusal.ts'
import type { HeldBackRequest, SignInObservation, UnopenedPage } from './sign-in-seen.ts'
import { witnessPagesOn } from './signed-in-page-gets.ts'
import { accountReadOf } from './account-answers.ts'
import { notAtGateway } from './gateway-account-note.ts'
import type { AccountAnswer } from './account-answers.ts'
import type { AccountRead } from './account-read.ts'
import type { AppSays } from './app-fact.ts'
import { appSays } from './what-the-app-says.ts'
import {
  checkAnswer,
  compareMadeUp,
  compareSignedOut,
  describeDifferential,
  describeMadeUp,
} from './signed-out-differential.ts'
import type { MadeUpDifferential, SignedOutDifferential } from './signed-out-differential.ts'
import { personaSecrets, refreshPersonaSession, resolveRunPersonas } from '../custody/vault.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { redact } from '../../redact.ts'
import type { BoundaryStore as Store } from '../../core/ports/boundary-storage.ts'

interface PersonaAuthTestInput {
  projectId: string
  personaId: string
  origin?: string
  /** The page to open; `request` names a `POST` to send instead (never both). */
  path?: string | undefined
  request?: PersonaVerifyRequest | undefined
  /** Sign in again even when Kovo holds a session. */
  fresh?: boolean | undefined
}

interface PersonaAuthTestResult {
  ok: boolean
  outcome: PersonaAuthTestOutcome
  origin: string
  /** The check page; a sign-in that failed first never opened it (its own page and status are in `signIn`). */
  path: string
  /** How the check page was asked: `POST` only for the read-only request a coding agent named. */
  method: PersonaCheckRequest['method']
  /** The check page's HTTP status; null when it was never opened. */
  status: number | null
  durationMs: number
  authHint: string
  /** What the browser sign-in saw when it failed (step, page, status, rendered inputs); null otherwise. */
  signIn: SignInObservation | null
  /** What Kovo kept the page from sending in the sign-in of this check, which worked; one that failed has it in `signIn`. */
  heldBack: readonly HeldBackRequest[]
  /** Where the browser of this check's own sign-in was led last, when that page did not open although the sign-in worked; else null. */
  unopenedPage: UnopenedPage | null
  /** Seconds the server asked to wait on a `rate_limited` outcome; null when it named none, and on every other one. */
  retryAfterSec: number | null
  /** The session the check used: one Kovo already held, or a new sign-in's; null for a stored credential or no session. */
  session: Exclude<CheckedSession['kind'], 'stored'> | null
  /** How the signed-out answers compare; null when they were not asked for or could not be read. */
  signedOut: Exclude<SignedOutDifferential['kind'], 'unreadable'> | null
  /** How the answer to a made-up credential compares; null when it was not asked for or could not be read. */
  madeUp: Exclude<MadeUpDifferential['kind'], 'unreadable'> | null
  /** What the check page of a good check says of whoever is signed in; null for every other check. */
  appSays: AppSays | null
  /** A request of the page of this check's own sign-in that named the account, when the check could not tell; else null. */
  accountRead: AccountRead | null
  /** What the app itself said when it refused the check page (401 or 403); null when it said nothing quotable. */
  refusal: string | null
  /** The page of the last good check, when it still answers a session the named page refused for its role; else null. */
  stillGoodAt: string | null
  /** The page of the last good check, which this one leaves in place because it could not tell; else null. */
  lastGoodAt: string | null
  /** What the app did not answer in time, in words, when that ended the check; else null. */
  unanswered: string | null
  /** Why no request of a scan reaches the lab's gateway as this account, in one sentence; null when one does, or there is none. */
  notAtGateway: string | null
}

/** What a check sends: the persona's stored credential, or a sign-in's session (`hint` says how Kovo got it). */
type CheckedSession =
  | { readonly kind: 'stored' }
  | { readonly kind: 'reused'; readonly hint: string }
  | {
      readonly kind: 'signed_in'
      readonly hint: string
      /** A browser holds what the app gives to every visitor too, so only the check tells whether the app knows the account. */
      readonly byBrowser: boolean
      readonly heldBack: readonly HeldBackRequest[]
      readonly unopenedPage: UnopenedPage | null
    }

/** A fresh sign-in either holds a session (`hint` names its adapter) or is itself the verdict of the check. */
type FreshSignIn =
  | (Extract<CheckedSession, { kind: 'signed_in' }> & {
      /** `AuthenticateResult.pageGets` */
      readonly pageGets: readonly string[]
      /** `AuthenticateResult.accountAnswers` */
      readonly accountAnswers: readonly AccountAnswer[]
    })
  | { readonly kind: 'verdict'; readonly result: PersonaAuthTestResult }

/** What the answer of the check page says by itself; `answered`: it takes the session, which only the comparisons can prove. */
type PageVerdict =
  | { readonly kind: 'answered' }
  | { readonly kind: 'inconclusive' | 'expired' | 'rejected' | 'failed' }
  | { readonly kind: 'rate_limited'; readonly limit: RateLimitAnswer }

/** What the whole check says of the session, named as its outcome; `compared`: how the comparisons came out. */
type SessionVerdict = { readonly compared: Compared } & (
  | { readonly kind: 'ok'; readonly says: AppSays | null }
  | Exclude<PageVerdict, { kind: 'answered' }>
)
type Compared = Pick<PersonaAuthTestResult, 'signedOut' | 'madeUp'>
const NOTHING_COMPARED: Compared = { signedOut: null, madeUp: null }

/** What a check that never opened its page says of a session and the signed-out answers. */
const NOTHING_CHECKED = {
  ...{ session: null, signedOut: null, madeUp: null, appSays: null, stillGoodAt: null },
  ...{ lastGoodAt: null, unopenedPage: null },
  ...{ heldBack: [], accountRead: null, refusal: null, unanswered: null, notAtGateway: null },
} as const

/**
 * Playwright / browser-form logins need long for launch, hydration, and redirect: 60 s for each sign-in of a pair
 * (`sign-in-pair.ts`), and the 30 s time step a one-time code may have to wait for between them.
 */
const SIGN_IN_TIMEOUT_MS = 150_000

const STILL_UNDECIDED =
  'nothing changed since the last sign-in for this check, so Kovo did not sign in again: name another request to check'

const APP_ROOT: PersonaCheckRequest = { method: 'GET', path: '/' }

/**
 * Check that a persona signs in (with its saved request unless `input` names one) and record the verdict. A named request
 * that passes becomes the saved one, and so does the page's own request that proved an unnamed check. A `POST` goes only to
 * a local lab: elsewhere the agent's word that it changes nothing is not enough to send one.
 */
export async function testPersonaAuth(
  storage: Store,
  broker: RequestBroker,
  input: PersonaAuthTestInput,
  personaAuth?: PersonaAuthManager,
): Promise<PersonaAuthTestResult> {
  // An unusable request is the caller's mistake, never a check of the account.
  const named = namedCheckRequest(input)
  const check: PendingCheck = {
    request: named ?? APP_ROOT,
    accountKeys: [],
    ...{ origin: null, save: null, key: null, undecidedBefore: false, unanswered: null },
  }
  const record = (
    outcome: PersonaAuthTestOutcome,
    checkedPath: string,
    status: number | null,
    undecided: string | null,
  ) =>
    recordPersonaSignInCheck(storage, input.projectId, input.personaId, {
      outcome,
      path: checkedPath,
      ...(check.origin === null ? {} : { origin: check.origin }),
      status,
      ...(check.request.method === 'POST' ? { request: check.request } : {}),
      checkedAt: Date.now(),
      accountKeys: outcome === 'ok' ? check.accountKeys : [],
      ...(undecided === null ? {} : { undecided }),
    })
  try {
    const result = await checksUnderWay.track(input.personaId, () =>
      withCheckSessions(broker, name =>
        probePersonaAuth(storage, broker, input, named, check, personaAuth, name),
      ),
    )
    const undecided = stillUndecided(result, check)
    if (result.outcome === 'inconclusive' && check.origin !== null) {
      const good = lastGoodCheckOf(storage, input.projectId, input.personaId, check.origin)
      if (good !== null) {
        rememberUndecided(storage, input.projectId, input.personaId, undecided)
        return { ...result, lastGoodAt: placeOf(good, check.origin) }
      }
    }
    if (result.stillGoodAt === null) record(result.outcome, result.path, result.status, undecided)
    if (result.outcome === 'ok' && check.save !== null)
      saveCheckRequest(storage, input.projectId, input.personaId, check.save)
    return result
  } catch (err) {
    // Kovo stopping itself says nothing about the account; any other error is a sign-in that did not work.
    if (!stoppedByKovo(err)) record('failed', check.request.path, null, null)
    // The code tells the CLI that the account's sign-in address and password are not in question.
    if (isJarBudgetExhausted(err) || err instanceof SignInTurnTimeoutError)
      throw new Error(`SESSION_LIMIT: ${err.message}`, { cause: err })
    throw err
  }
}

/** A tripped kill switch, Kovo's own limit on sessions, or a turn to sign in that never came: no verdict. */
const stoppedByKovo = (err: unknown): boolean =>
  err instanceof KillSwitchTrippedError ||
  err instanceof SignInTurnTimeoutError ||
  isJarBudgetExhausted(err)

/**
 * The key of a check its own sign-in left undecided; a throttled look at that same session changes nothing. A check that an
 * answer ended by not coming in time decided nothing about the session, so nothing of it is remembered.
 */
function stillUndecided(
  { outcome, session }: PersonaAuthTestResult,
  { key, undecidedBefore, unanswered }: PendingCheck,
): string | null {
  if (unanswered !== null) return null
  const undecided =
    (outcome === 'inconclusive' && session !== null) ||
    (outcome === 'rate_limited' && session === 'reused' && undecidedBefore)
  return undecided ? key : null
}

async function probePersonaAuth(
  storage: Store,
  broker: RequestBroker,
  input: PersonaAuthTestInput,
  named: PersonaCheckRequest | undefined,
  check: PendingCheck,
  personaAuth: PersonaAuthManager | undefined,
  name: string,
): Promise<PersonaAuthTestResult> {
  const project = storage.project(input.projectId)
  const tenantId = project.tenantId ?? null
  // The broker's injected kill switch (`BrokerOptions.killSwitch`, else the process-wide one) gates every probe request.
  const ks = broker.getKillSwitch()
  ks.assertAllowed(tenantId)

  const resolved = resolveRunPersonas(storage, project.id, [input.personaId])
  const persona = [...resolved.values()][0]
  if (!persona) throw new Error('Persona not found.')

  const target = checkTargetOf(storage, project.id, persona.id, input.origin, named)
  if (target === null) throw new Error('Persona has no allowlisted origin configured.')
  const { origin, request = APP_ROOT } = target
  const checkPage = target.request === undefined ? 'default' : 'named'
  check.request = request
  check.origin = origin
  if (named !== undefined) check.save = { origin, request: named }
  const origins = checkOriginsOf(storage, project.id, persona.originAllowlist, origin)
  check.key = undecidedCheckKey(new URL(origin), checkPage, request, origins)
  check.undecidedBefore =
    storage.boundaryRows.findProjectPersona(project.id, persona.id)?.signInCheck?.undecided ===
    check.key
  // Before any sign-in, which goes out without `checkGrant`, to the first origin whatever the check asks. A sign-in
  // provider outside the lab is none of the persona's origins (`loginConfig.idpOrigins`).
  const signInAt = persona.authKind === 'login' ? (persona.originAllowlist[0] ?? origin) : origin
  const refusal =
    request.method === 'POST' && !allowsLocalLab(project)
      ? 'Kovo sends a POST sign-in check only to an app in a local lab: name a page here'
      : scanTargetRefusal([signInAt, origin])
  if (refusal !== null)
    return {
      ...{ ok: false, outcome: 'refused', origin, path: request.path, method: request.method },
      ...{ status: null, durationMs: 0, signIn: null, retryAfterSec: null, ...NOTHING_CHECKED },
      authHint: refusal,
    }

  // Each answer of the app has its own limit (`sendCheck`), and so has a sign-in: nothing limits the check as a whole.
  const ksBound = ks.bindSignal(new AbortController().signal, tenantId)
  const scope: CheckScope = {
    ...{ storage, broker, project, resolved, persona, origin, request, check },
    ...{ checkPage, name, origins },
    signal: ksBound.signal,
  }
  try {
    const judged = async (result: PersonaAuthTestResult, session: CheckedSession) => {
      if (named === undefined || result.outcome !== 'rejected' || result.status !== 403)
        return result
      const goodAt = await stillGoodAt({ ...scope, allowsPost: allowsLocalLab(project) }, again =>
        checkSession(again, session),
      )
      return { ...endedBy(result, check.unanswered), stillGoodAt: goodAt }
    }
    if (persona.authKind !== 'login') {
      const stored = { kind: 'stored' } as const
      return await judged(await checkSession(scope, stored), stored)
    }
    const held = input.fresh === true ? null : await checkHeldSession(scope)
    if (held !== null) return held
    const signIn = await signInAgain(
      scope,
      personaAuth ?? new PersonaAuthManager({ killSwitch: ks }),
    )
    if (signIn.kind === 'verdict') return signIn.result
    const result = await checkSession(scope, signIn)
    if (result.outcome !== 'inconclusive') return await judged(result, signIn)
    const triedGets = scope.checkPage === 'default'
    const onPageGet = triedGets ? await checkOnPageGet(scope, signIn, result) : null
    if (onPageGet !== null) return onPageGet
    const { secrets } = checkGrant(scope)
    const asked = { checked: { origin, path: request.path }, triedGets }
    const isSecretFree = (text: string) => redact(text, secrets) === text
    const accountRead = accountReadOf(signIn.accountAnswers, scope.origins, asked, isSecretFree)
    return { ...result, accountRead }
  } finally {
    ksBound.release()
  }
}

/**
 * Check the session Kovo already holds before any new sign-in (each one counts against the app's own sign-in limits).
 * Only the app's answer decides: `ok` is the verdict, and so is a throttled page, where signing in again would only add
 * to the limit; null for no held session, or one the app did not provably accept (an `inconclusive` one may be dead). An
 * `inconclusive` answer is the verdict only when the last sign-in for this same check ended there too: another would.
 */
async function checkHeldSession(scope: CheckScope): Promise<PersonaAuthTestResult | null> {
  const { broker, persona, project, resolved, signal } = scope
  const session = refreshPersonaSession(persona)
  if (session === null) return null
  try {
    const result = await checkSession(scope, {
      kind: 'reused',
      hint: describeHeldSession(session.adapterUsed),
    })
    // An app that has stopped answering is not signed in to either.
    if (result.unanswered !== null) return result
    if (result.outcome === 'inconclusive' && scope.check.undecidedBefore)
      return { ...result, authHint: `${result.authHint} · ${STILL_UNDECIDED}` }
    return result.outcome === 'ok' || result.outcome === 'rate_limited' ? result : null
  } catch (err) {
    broker.getKillSwitch().assertAllowed(project.tenantId ?? null)
    if (stoppedByKovo(err) || signal.aborted) throw err
    if (scope.check.unanswered !== null) throw err
    // The held session could not even be sent (for example an unresolved header capture): a fresh one repairs it.
    const reason = err instanceof Error ? err.message : String(err)
    console.info(
      JSON.stringify({
        type: 'auth.held_session.unusable',
        persona: persona.handle,
        reason: redact(reason, personaSecrets(resolved)),
      }),
    )
    return null
  }
}

/** A verdict whose check went on with another request, when the app did not answer that one in time (`asked`). */
const endedBy = (result: PersonaAuthTestResult, asked: string | null): PersonaAuthTestResult =>
  asked === null
    ? result
    : { ...result, unanswered: asked, authHint: `${result.authHint} · ${noAnswerInTime(asked)}` }

/** Sign the persona in afresh; a failure the app or Kovo's own policy explains is the check's typed verdict. */
async function signInAgain(
  scope: CheckScope,
  authManager: PersonaAuthManager,
): Promise<FreshSignIn> {
  const { storage, broker, project, resolved, persona, origin, request, signal } = scope
  const tenantId = project.tenantId ?? null
  const ks = broker.getKillSwitch()
  const verdict = (
    outcome: PersonaAuthTestOutcome,
    authHint: string,
    signIn: SignInObservation | null,
    retryAfterSec: number | null = null,
  ): FreshSignIn => ({
    kind: 'verdict',
    result: {
      ...{ ok: false, outcome, origin, path: request.path, method: request.method, status: null },
      ...{ durationMs: 0, authHint, signIn, retryAfterSec, ...NOTHING_CHECKED },
    },
  })
  try {
    ks.assertAllowed(tenantId)
    const custodyBefore = authManager.custodyTelemetry()
    checksUnderWay.signingIn(persona.id)
    const authRes = await underDeadline(broker.runtime, SIGN_IN_TIMEOUT_MS, limit =>
      authManager.authenticatePersona(
        ...([storage, project.id, persona.id, AbortSignal.any([signal, limit])] as const),
      ),
    )
    refreshPersonaSession(persona)
    const hint = describeLoginAdapter(
      authRes.adapterUsed,
      custodyBefore,
      authManager.custodyTelemetry(),
    )
    const secrets = personaSecrets(resolved)
    const heldBack = authRes.heldBack.map(({ url, reason, ...held }) => ({
      ...{ ...held, url: redact(url, secrets), reason: redact(reason, secrets) },
    }))
    const { pageGets, accountAnswers, adapterUsed, unopenedPage: page } = authRes
    const unopenedPage = page && {
      ...{ address: redact(page.address, secrets), reason: redact(page.reason, secrets) },
    }
    const byBrowser = adapterUsed === 'browser_session'
    const kept = { heldBack, unopenedPage }
    return { kind: 'signed_in', hint, byBrowser, pageGets, accountAnswers, ...kept }
  } catch (err) {
    if (err instanceof KillSwitchTrippedError) throw err
    if (ks.isActive(tenantId)) ks.assertAllowed(tenantId)
    if (err instanceof SignInTurnTimeoutError) throw err
    const safeSecrets = personaSecrets(resolved)
    const scrub = (message: string) => redact(message, safeSecrets)
    // An origin-policy refusal is a typed verdict (the secret never left the host), not a sign-in failure.
    if (err instanceof PersonaAuthError && err.code === 'ORIGIN_REFUSED')
      return verdict('refused', scrub(err.message), null)
    // A throttled sign-in never judged the credentials: its verdict is the wait the server asked for.
    if (err instanceof PersonaRateLimitedError)
      return verdict('rate_limited', scrub(err.message), err.observation, err.retryAfterSec)
    // The sign-in adapter's own structural refusal of the credentials (the form stayed on sign-in, no session was
    // minted, or the login API answered 401/403) is a typed `rejected` verdict, not an untyped sign-in failure.
    if (err instanceof PersonaAuthError && err.code === 'INVALID_CREDENTIALS')
      return verdict('rejected', scrub(err.message), err.observation)
    // A browser sign-in that failed on a step reports what it saw there: a one-time-code or CAPTCHA step it may
    // not answer is the app blocking the sign-in, anything else a failed sign-in.
    if (err instanceof PersonaAuthError && err.observation !== null) {
      const blocked = err.code === 'MFA_REQUIRED' || err.code === 'CAPTCHA_DETECTED'
      return verdict(blocked ? 'blocked' : 'failed', scrub(err.message), err.observation)
    }
    // Liveness refusals keep their typed code/verdict and carry an actionable, secret-free message.
    throw personaSignInFailureError(err, scrub)
  }
}

/**
 * The verdict of an unnamed check whose default page proves no session (`signedOut`, `madeUp`: why), from the
 * signed-in page's own `GET`s: the first one that passes the comparison a named page must pass (`compareSignedOut`) is the
 * check page, whichever address of the check (`checkOriginsOf`) it is at. Null when none does or the app throttles; the
 * first answer that does not come in time ends the check there.
 */
async function checkOnPageGet(
  scope: CheckScope,
  signIn: Extract<FreshSignIn, { kind: 'signed_in' }>,
  undecided: PersonaAuthTestResult,
): Promise<PersonaAuthTestResult | null> {
  const { signedOut, madeUp } = undecided
  const { broker, project, persona, origin, signal, check } = scope
  const initialPath = scope.request.path
  const { secrets } = checkGrant(scope)
  const pages = witnessPagesOn(
    signIn.pageGets,
    scope.origins.filter(isScanTargetOrigin),
    { origin, path: initialPath },
    path => redact(path, secrets) === path,
  )
  if (check.unanswered !== null) return null
  for (const page of pages) {
    const { path } = page
    const request: PersonaCheckRequest = { method: 'GET', path }
    const asks = { origin: page.origin, request }
    try {
      const result = await checkSession({ ...scope, ...asks }, signIn)
      if (result.outcome === 'rate_limited') return null
      if (result.unanswered !== null) return endedBy(undecided, result.unanswered)
      // A redirect the check followed is another page's answer, not this one's.
      if (result.outcome !== 'ok' || result.path !== path) continue
      check.request = request
      check.origin = page.origin
      check.save = asks
      const looks =
        signedOut === 'varies' || madeUp === 'varies'
          ? 'answers every request differently'
          : `looks the same ${madeUp === 'same' ? 'with a made-up session' : 'signed out'}`
      const why = `GET ${initialPath} ${looks}, so Kovo checked GET ${placeOf(asks, origin)}, which the signed-in page sent`
      return { ...result, authHint: `${why} · ${result.authHint}` }
    } catch (err) {
      broker.getKillSwitch().assertAllowed(project.tenantId ?? null)
      if (stoppedByKovo(err)) throw err
      const reason = err instanceof Error ? err.message : String(err)
      console.info(
        JSON.stringify({
          type: 'auth.page_get_check.failed',
          persona: persona.handle,
          path: placeOf(asks, origin),
          reason: redact(reason, secrets),
        }),
      )
      if (signal.aborted) return null
      if (check.unanswered !== null) return endedBy(undecided, check.unanswered)
    }
  }
  return null
}

/**
 * Signed-out signals (status, login redirects, RPC redirects) are `classifyAuthState`'s alone, read through
 * `detectSessionExpiry`; this probe never re-derives them. A limit outranks them: a throttled answer judged no session.
 */
function verdictOfPage(
  { status, respHeaders }: BrokerExchangeResult,
  { expired, inconclusive }: ReturnType<typeof detectSessionExpiry>,
): PageVerdict {
  const limit = rateLimitAnswer(status, Object.entries(respHeaders), Date.now())
  if (limit !== null) return { kind: 'rate_limited', limit }
  if (expired) return { kind: 'expired' }
  if (status === 401 || status === 403) return { kind: 'rejected' }
  if (status < 200 || status >= 300) return { kind: 'failed' }
  // A page that refreshes elsewhere is settled by the signed-out comparison, not by its target.
  if (!inconclusive || inconclusive === 'unattributed_redirect') return { kind: 'answered' }
  return { kind: 'inconclusive' }
}

/** A comparison that proves no session. Throttled, the page was still answered: a wait settles it, not a new request. */
const unproven = (
  by: Exclude<SignedOutDifferential | MadeUpDifferential, { kind: 'differs' }>,
  compared: Compared,
): SessionVerdict =>
  by.kind === 'unreadable' && by.why === 'throttled'
    ? { kind: 'rate_limited', limit: by.limit, compared }
    : { kind: 'inconclusive', compared }

/**
 * Compare the answer with the identical signed-out request, then with a made-up credential's, so a public shell or an
 * always-different page is flagged inconclusive instead of returning a false-green sign-in verification. A target-supplied
 * `signed-in` status header is untrusted and never skips the differential.
 */
async function compareSession(
  scope: CheckScope,
  session: CheckedSession,
  res: BrokerExchangeResult,
  redirectPath: string | null,
  secrets: ReturnType<typeof checkGrant>['secrets'],
  hints: string[],
): Promise<SessionVerdict> {
  const { broker, project, persona, origin, request } = scope
  const { method, path: initialPath } = request
  const effectivePath = redirectPath ?? initialPath
  const signedIn = () =>
    askAgain(scope, 'as the account', { persona: persona.handle }, redirectPath)
  let compared = NOTHING_COMPARED
  try {
    const nobody = await compareSignedOut(checkAnswer(res, redirectPath), {
      ...{ signedIn, signedOut: () => askAgain(scope, 'signed out', {}, redirectPath) },
    })
    if (nobody.kind !== 'unreadable') compared = { signedOut: nobody.kind, madeUp: null }
    hints.push(
      describeDifferential(nobody, {
        ...{ method, app: new URL(origin), initialPath, effectivePath, status: res.status },
        mediaType: res.mediaType,
        signedInHere: session.kind !== 'stored',
        scrub: text => redact(text, secrets),
      }),
    )
    if (nobody.kind !== 'differs') return unproven(nobody, compared)
    const madeUp = await compareMadeUp(nobody.seen, {
      ...{ signedIn, madeUp: () => askMadeUp(scope, redirectPath) },
    })
    if (madeUp.kind !== 'unreadable') compared = { signedOut: nobody.kind, madeUp: madeUp.kind }
    if (madeUp.kind === 'differs') {
      const seen = { ...nobody.seen, account: madeUp.account }
      return { kind: 'ok', compared, says: appSays(seen, persona, res.mediaType) }
    }
    const hint = describeMadeUp(madeUp, method, `${origin}${effectivePath}`)
    if (hint !== null) hints.push(hint)
    return unproven(madeUp, compared)
  } catch (err) {
    const tenantId = project.tenantId ?? null
    const ks = broker.getKillSwitch()
    if (stoppedByKovo(err) || ks.isActive(tenantId)) {
      ks.assertAllowed(tenantId)
      throw err
    }
    // Fail closed: without the anonymous differential a public 200 shell is indistinguishable from signed-in.
    const reason = err instanceof Error ? err.message : String(err)
    const which = compared.signedOut === null ? 'anonymous' : 'made-up credential'
    hints.push(`Inconclusive: ${which} comparison request failed (${redact(reason, secrets)})`)
    return { kind: 'inconclusive', compared }
  }
}

/** Open the check page with the persona's current session and compare it with signed-out requests. */
async function checkSession(
  scope: CheckScope,
  session: CheckedSession,
): Promise<PersonaAuthTestResult> {
  const { storage, broker, project, persona, origin, request, check } = scope
  const { method, path: initialPath } = request
  const loginAdapterHint = session.kind === 'stored' ? null : session.hint
  const sent = checkWireOf(scope, request)
  const tenantId = project.tenantId ?? null
  const ks = broker.getKillSwitch()
  ks.assertAllowed(tenantId)
  const { secrets } = checkGrant(scope)

  // The projected headers scrub `WWW-Authenticate`; the expiry classifier reads its Bearer challenge from this capture.
  type RawCheck = Pick<BrokerRawCapture, 'headers'> & { readonly body: CapturedResponseBody }
  const raw: { check: RawCheck | null } = { check: null }
  const onRawResponse = (capture: BrokerRawCapture) => {
    raw.check = { headers: capture.headers, body: readCompleteBrokerBody(capture) }
  }
  const { loginUrl: ownPage, loginApiUrl } = loginTargetsOf(persona.loginConfig)
  const loginUrl = recordedLoginUrl(storage, project.id, ownPage, origin)
  const nothingAtGateway = notAtGateway(persona)
  if (nothingAtGateway !== null && origin === persona.labGateway?.origin)
    return {
      ...{ ok: false, outcome: 'refused', origin, path: initialPath, method, status: null },
      ...{ durationMs: 0, signIn: null, retryAfterSec: null, ...NOTHING_CHECKED },
      ...{ authHint: nothingAtGateway, notAtGateway: nothingAtGateway },
    }
  checksUnderWay.startsPage(persona.id)
  const asAccount = { persona: persona.handle, onRawResponse }
  const firstAuthRes = await sendCheck(scope, request, 'as the account', asAccount)

  const firstLocation = headerCI(firstAuthRes.respHeaders, 'location')
  const firstExpiry = detectSessionExpiry({
    ...calibrationForRequest(persona.livenessCalibration, method, new URL(initialPath, origin)),
    status: firstAuthRes.status,
    request:
      request.method === 'GET'
        ? { method, pathAndQuery: initialPath }
        : { method, pathAndQuery: initialPath, headers: sent.headers, body: request.body },
    headers: raw.check?.headers ?? firstAuthRes.respHeaders,
    body: firstAuthRes.body,
    bodyIncomplete: firstAuthRes.bodyTruncated,
    requestOrigin: origin,
    ...{ loginUrl, loginApiUrl },
  })

  // Follow at most 1 same-origin non-login redirect (e.g. GET / -> 302 /dashboard).
  // Never follow a 3xx login redirect into a 200 sign-in page and misreport it as authenticated. A redirected `POST` is
  // not followed either: the page behind it is not the answer the agent named.
  const sameOriginNext =
    method === 'GET' &&
    !firstExpiry.expired &&
    firstAuthRes.status >= 300 &&
    firstAuthRes.status < 400 &&
    firstLocation
      ? resolveSameOriginRedirectPath(origin, firstLocation)
      : null
  const redirectPath = sameOriginNext === initialPath ? null : sameOriginNext
  const effectivePath = redirectPath ?? initialPath
  const hop: PersonaCheckRequest = { method: 'GET', path: effectivePath }
  const res =
    redirectPath === null ? firstAuthRes : await sendCheck(scope, hop, 'as the account', asAccount)

  checksUnderWay.answered(persona.id)
  check.accountKeys = accountKeysOf(
    new URL(origin),
    { ...request, path: effectivePath },
    res,
    raw.check?.body ?? null,
  )

  const finalExpiry =
    res === firstAuthRes
      ? firstExpiry
      : detectSessionExpiry({
          ...calibrationForRequest(
            persona.livenessCalibration,
            'GET',
            new URL(effectivePath, origin),
          ),
          status: res.status,
          request: { method: 'GET', pathAndQuery: effectivePath },
          headers: raw.check?.headers ?? res.respHeaders,
          body: res.body,
          bodyIncomplete: res.bodyTruncated,
          requestOrigin: origin,
          ...{ loginUrl, loginApiUrl },
        })

  const first = verdictOfPage(res, finalExpiry)
  const hints: string[] = []
  if (first.kind === 'rate_limited')
    hints.push(
      describeRateLimit(
        ...(['The app', `${method} ${origin}${effectivePath}`, first.limit, res.body] as const),
        NOTHING_TYPED,
      ),
    )
  if (redirectPath !== null) hints.push(`redirect -> ${redact(redirectPath, secrets).slice(0, 80)}`)
  const location = headerCI(res.respHeaders, 'location')
  if (res.status >= 300 && res.status < 400 && location) {
    hints.push(`redirect -> ${redact(location, secrets).slice(0, 80)}`)
  }
  // Right after a sign-in in the browser nothing has expired: the app never took what the browser held for a session.
  const signedOutNow =
    session.kind === 'signed_in' && session.byBrowser
      ? 'The app does not take the browser that just signed in for signed in'
      : 'Session expired'
  if (finalExpiry.expired && finalExpiry.redirectTarget) {
    hints.push(`${signedOutNow} (redirected to login)`)
  } else if (finalExpiry.reason === 'http_403_session_expired') {
    hints.push(`${signedOutNow} (HTTP 403)`)
  } else if (finalExpiry.expired && res.status >= 200 && res.status < 300) {
    // A signed-out 2xx (RPC login redirect, protocol denial, anonymous shell); 401/403 keep their hint.
    hints.push(`${signedOutNow} (${finalExpiry.reason})`)
  }
  if (first.kind === 'inconclusive')
    hints.push(`Session verification inconclusive (${finalExpiry.inconclusive})`)

  const verdict: SessionVerdict =
    first.kind === 'answered'
      ? await compareSession(scope, session, res, redirectPath, secrets, hints)
      : { ...first, compared: NOTHING_COMPARED }

  const rejected = res.status === 401 || res.status === 403
  const judged = rejected && verdict.kind !== 'rate_limited'
  const words = judged ? ownWords(res.body, NOTHING_TYPED) : null
  const refusal = words === null ? null : redact(words, secrets)
  if (!hints.length) {
    if (res.status >= 200 && res.status < 300) {
      hints.push(
        loginAdapterHint
          ? 'signed-in'
          : `Authenticated ${method} accepted (${res.mediaType || 'ok'})`,
      )
    } else if (res.status === 401 && session.kind !== 'stored') {
      // What was sent and what came back; a cause is not to be had from a refusal.
      const tried = describeTried(triedCredentials(scope, effectivePath, res))
      hints.push(tried ?? 'The app answered HTTP 401')
    } else if (rejected) {
      // The app's own words, added below, come before a guess.
      if (refusal === null)
        hints.push('Rejected with auth error — verify credentials or session freshness')
    } else {
      hints.push(`HTTP ${res.status} (${res.mediaType || 'response'})`)
    }
  }
  if (refusal !== null) hints.push(`The app said "${refusal}"`)
  if (loginAdapterHint) {
    hints.push(loginAdapterHint)
  }
  if (nothingAtGateway !== null) hints.push(nothingAtGateway)

  return {
    ok: verdict.kind === 'ok',
    outcome: verdict.kind,
    origin,
    path: effectivePath,
    method,
    status: res.status,
    durationMs: firstAuthRes.durationMs + (res === firstAuthRes ? 0 : res.durationMs),
    authHint: redact(hints.join(' · '), secrets),
    signIn: null,
    heldBack: session.kind === 'signed_in' ? session.heldBack : [],
    unopenedPage: session.kind === 'signed_in' ? session.unopenedPage : null,
    retryAfterSec: verdict.kind === 'rate_limited' ? verdict.limit.retryAfterSec : null,
    session: session.kind === 'stored' ? null : session.kind,
    ...verdict.compared,
    ...{ appSays: verdict.kind === 'ok' ? verdict.says : null, accountRead: null },
    refusal,
    ...{ stillGoodAt: null, lastGoodAt: null },
    ...{ unanswered: check.unanswered, notAtGateway: nothingAtGateway },
  }
}
