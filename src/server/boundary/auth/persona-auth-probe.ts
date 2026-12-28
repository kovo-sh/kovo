/**
 * Persona sign-in probe (`testPersonaAuth`): replays one persona's custody against an allowlisted origin through the
 * request broker, follows at most one same-origin non-login redirect, and compares the answer with repeated signed-out
 * ones (`signed-out-differential.ts`), so a public shell, or a page whose every answer differs, is `inconclusive` instead
 * of a false-green sign-in; so is an app that answers a made-up credential like the account's. When nobody named a check page, a `GET` the signed-in page sent itself that passes the same
 * comparison replaces it. A check a fresh sign-in left `inconclusive` never signs in again for the same answer. Every
 * verdict is recorded on the persona (`PersonaSignInCheck`): account coverage counts only accounts whose last check was `ok`.
 * The one exception is a page named for one check that refuses the persona's role (`403`) while the page of its last good
 * check still answers the same session: that good check stays.
 */
import { requireCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { isLocalLabEnvEnabled, loginTargetsOf } from '../../../domain.ts'
import type { PersonaAuthTestOutcome, PersonaVerifyRequest } from '../../../domain.ts'
import type { RequestBroker } from '../transport/broker.ts'
import type { BrokerRawCapture } from '../transport/broker-exact-wire-view.ts'
import {
  type CapturedResponseBody,
  readCompleteBrokerBody,
} from '../transport/broker-response-custody.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from '../transport/persona-auth-custody.ts'
import {
  recordedLoginUrl,
  recordPersonaSignInCheck,
  saveCheckRequest,
  storedCheckRequestOf,
  undecidedCheckKey,
} from '../custody/persona-sign-in-check.ts'
import type { PersonaCheckRequest } from '../custody/persona-sign-in-check.ts'
import {
  accountKeysOf,
  checkWire,
  namedCheckRequest,
  resolveSameOriginRedirectPath,
} from './persona-check-request.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import {
  describeHeldSession,
  describeLoginAdapter,
  PersonaAuthError,
  PersonaAuthManager,
} from './persona-auth.ts'
import { PersonaRateLimitedError } from './persona-auth-types.ts'
import { stillGoodAt } from './persona-role-refusal.ts'
import { NOTHING_TYPED } from './login-observation.ts'
import { describeRateLimit, rateLimitAnswer } from './sign-in-rate-limit.ts'
import { calibrationForRequest, detectSessionExpiry } from './session-liveness.ts'
import { personaSignInFailureError } from './session-liveness-refusal.ts'
import type { SignInObservation } from './sign-in-seen.ts'
import { witnessPathsOn } from './signed-in-page-gets.ts'
import { madeUpAccountOf } from './made-up-account.ts'
import {
  checkAnswer,
  compareMadeUp,
  compareSignedOut,
  describeDifferential,
  describeMadeUp,
} from './signed-out-differential.ts'
import type {
  CheckAnswer,
  MadeUpDifferential,
  SignedOutDifferential,
} from './signed-out-differential.ts'
import { personaCompanionHeaders } from '../custody/vault-header-custody.ts'
import { personaSecrets, refreshPersonaSession, resolveRunPersonas } from '../custody/vault.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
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
  /** Seconds the server asked to wait on a `rate_limited` outcome; null when it named none, and on every other one. */
  retryAfterSec: number | null
  /** The session the check used: one Kovo already held, or a new sign-in's; null for a stored credential or no session. */
  session: Exclude<CheckedSession['kind'], 'stored'> | null
  /** How the signed-out answers compare; null when they were not asked for or could not be read. */
  signedOut: Exclude<SignedOutDifferential['kind'], 'unreadable'> | null
  /** How the answer to a made-up credential compares; null when it was not asked for or could not be read. */
  madeUp: Exclude<MadeUpDifferential['kind'], 'unreadable'> | null
  /** The page of the last good check, when it still answers a session the named page refused for its role; else null. */
  stillGoodAt: string | null
}

/** What a check sends: the persona's stored credential, or a sign-in's session (`hint` says how Kovo got it). */
type CheckedSession =
  | { readonly kind: 'stored' }
  | { readonly kind: 'reused' | 'signed_in'; readonly hint: string }

/** What the running check has learned so far, so a check that throws is still recorded with the request it sent. */
interface PendingCheck {
  request: PersonaCheckRequest
  accountKeys: string[]
  /** The request to save with the persona when the check passes; null for the default or already saved one. */
  save: PersonaCheckRequest | null
  /** `undecidedCheckKey` of the check; null until its request is known. */
  key: string | null
  /** The last sign-in made for this same check left it undecided, and nothing changed since. */
  undecidedBefore: boolean
}

/** Everything one check asks the app with: the persona, its page, and the one deadline and kill switch over it. */
interface CheckScope {
  readonly storage: Store
  readonly broker: RequestBroker
  readonly project: ReturnType<Store['project']>
  readonly resolved: ReturnType<typeof resolveRunPersonas>
  readonly persona: ResolvedPersona
  readonly origin: CanonicalOrigin
  readonly request: PersonaCheckRequest
  /** Who chose `request`: the caller or the one saved with the persona, or nobody (the app root). */
  readonly checkPage: 'named' | 'default'
  readonly signal: AbortSignal
  readonly check: PendingCheck
}

/** A fresh sign-in either holds a session (`hint` names its adapter) or is itself the verdict of the check. */
type FreshSignIn =
  | {
      readonly kind: 'signed_in'
      readonly hint: string
      /** `AuthenticateResult.pageGets` */
      readonly pageGets: readonly string[]
    }
  | { readonly kind: 'verdict'; readonly result: PersonaAuthTestResult }

/** What a check that never opened its page says of a session and the signed-out answers. */
const NOTHING_CHECKED = {
  ...{ session: null, signedOut: null, madeUp: null, stillGoodAt: null },
} as const

/**
 * How every request of a check is sent: as a session liveness probe whose rejection is the answer the check asked for.
 * The broker never signs in behind it, and a dead held session never fences the fresh one that replaces it.
 */
const CHECK_REQUEST = {
  followRedirects: false,
  hopCustody: 'shared_explore',
  egress: { plane: 'auth_handshake', roundId: null },
  probeClass: PERSONA_LIVENESS_PROBE_CLASS,
  disableAutoReauth: true,
} as const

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
    save: named ?? null,
    ...{ key: null, undecidedBefore: false },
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
      status,
      ...(check.request.method === 'POST' ? { request: check.request } : {}),
      checkedAt: Date.now(),
      accountKeys: outcome === 'ok' ? check.accountKeys : [],
      ...(undecided === null ? {} : { undecided }),
    })
  try {
    const result = await probePersonaAuth(storage, broker, input, named, check, personaAuth)
    if (result.stillGoodAt === null)
      record(result.outcome, result.path, result.status, stillUndecided(result, check))
    if (result.outcome === 'ok' && check.save !== null)
      saveCheckRequest(
        storage,
        input.projectId,
        input.personaId,
        requireCanonicalOrigin(result.origin),
        check.save,
      )
    return result
  } catch (err) {
    // A tripped kill switch says nothing about the account; any other error is a sign-in that did not work.
    if (!(err instanceof KillSwitchTrippedError)) record('failed', check.request.path, null, null)
    throw err
  }
}

/** The key of a check its own sign-in left undecided; a throttled look at that same session changes nothing. */
function stillUndecided(
  { outcome, session }: PersonaAuthTestResult,
  { key, undecidedBefore }: PendingCheck,
): string | null {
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
): Promise<PersonaAuthTestResult> {
  const project = storage.project(input.projectId)
  const tenantId = project.tenantId ?? null
  // The broker's injected kill switch (`BrokerOptions.killSwitch`, else the process-wide one) gates every probe request.
  const ks = broker.getKillSwitch()
  ks.assertAllowed(tenantId)

  const resolved = resolveRunPersonas(storage, project.id, [input.personaId])
  const persona = [...resolved.values()][0]
  if (!persona) throw new Error('Persona not found.')

  const checked =
    input.origin && persona.originAllowlist.includes(input.origin)
      ? input.origin
      : persona.originAllowlist[0]
  if (!checked) throw new Error('Persona has no allowlisted origin configured.')
  const origin = requireCanonicalOrigin(checked)

  const chosen = named ?? storedCheckRequestOf(storage, project.id, persona.id, origin)
  const request = chosen ?? APP_ROOT
  const checkPage = chosen === undefined ? 'default' : 'named'
  check.request = request
  check.key = undecidedCheckKey(new URL(origin), checkPage, request)
  check.undecidedBefore =
    storage.boundaryRows.findProjectPersona(project.id, persona.id)?.signInCheck?.undecided ===
    check.key
  if (request.method === 'POST' && !allowsLocalLab(project))
    return {
      ...{ ok: false, outcome: 'refused', origin, path: request.path, method: request.method },
      ...{ status: null, durationMs: 0, signIn: null, retryAfterSec: null, ...NOTHING_CHECKED },
      authHint: 'Kovo sends a POST sign-in check only to an app in a local lab: name a page here',
    }

  // Playwright / browser-form logins need more than 20 s for launch, hydration, and redirect: 60 s for each sign-in of a
  // pair (`sign-in-pair.ts`), and the 30 s time step a one-time code may have to wait for between them.
  const timeoutMs = persona.authKind === 'login' ? 150_000 : 20_000
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), timeoutMs)
  const ksBound = ks.bindSignal(controller.signal, tenantId)
  const scope: CheckScope = {
    ...{ storage, broker, project, resolved, persona, origin, request, check },
    checkPage,
    signal: ksBound.signal,
  }
  try {
    const judged = async (result: PersonaAuthTestResult, session: CheckedSession) =>
      named === undefined || result.outcome !== 'rejected' || result.status !== 403
        ? result
        : {
            ...result,
            stillGoodAt: await stillGoodAt(
              { ...scope, allowsPost: allowsLocalLab(project) },
              again => checkSession(again, session),
            ),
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
    return result.outcome === 'inconclusive' && scope.checkPage === 'default'
      ? ((await checkOnPageGet(scope, signIn, result)) ?? result)
      : await judged(result, signIn)
  } finally {
    ksBound.release()
    clearTimeout(timeout)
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
    if (result.outcome === 'inconclusive' && scope.check.undecidedBefore)
      return { ...result, authHint: `${result.authHint} · ${STILL_UNDECIDED}` }
    return result.outcome === 'ok' || result.outcome === 'rate_limited' ? result : null
  } catch (err) {
    broker.getKillSwitch().assertAllowed(project.tenantId ?? null)
    if (err instanceof KillSwitchTrippedError || signal.aborted) throw err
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

/** Sign the persona in afresh; a failure the app or Kovo's own policy explains is the check's typed verdict. */
async function signInAgain(
  scope: CheckScope,
  authManager: PersonaAuthManager,
): Promise<FreshSignIn> {
  const { storage, broker, project, resolved, persona, origin, request, signal } = scope
  const tenantId = project.tenantId ?? null
  const ks = broker.getKillSwitch()
  const verdict = (
    result: Omit<PersonaAuthTestResult, keyof typeof NOTHING_CHECKED>,
  ): FreshSignIn => ({ kind: 'verdict', result: { ...result, ...NOTHING_CHECKED } })
  try {
    ks.assertAllowed(tenantId)
    const custodyBefore = authManager.custodyTelemetry()
    const authRes = await authManager.authenticatePersona(storage, project.id, persona.id, signal)
    refreshPersonaSession(persona)
    const hint = describeLoginAdapter(
      authRes.adapterUsed,
      custodyBefore,
      authManager.custodyTelemetry(),
    )
    return { kind: 'signed_in', hint, pageGets: authRes.pageGets }
  } catch (err) {
    if (err instanceof KillSwitchTrippedError) throw err
    if (ks.isActive(tenantId)) ks.assertAllowed(tenantId)
    const safeSecrets = personaSecrets(resolved)
    const scrub = (message: string) => redact(message, safeSecrets)
    // An origin-policy refusal is a typed verdict (the secret never left the host), not a sign-in failure.
    if (err instanceof PersonaAuthError && err.code === 'ORIGIN_REFUSED') {
      return verdict({
        ok: false,
        outcome: 'refused',
        origin,
        path: request.path,
        method: request.method,
        status: null,
        durationMs: 0,
        authHint: scrub(err.message),
        signIn: null,
        retryAfterSec: null,
      })
    }
    // A throttled sign-in never judged the credentials: its verdict is the wait the server asked for.
    if (err instanceof PersonaRateLimitedError) {
      return verdict({
        ok: false,
        outcome: 'rate_limited',
        origin,
        path: request.path,
        method: request.method,
        status: null,
        durationMs: 0,
        authHint: scrub(err.message),
        signIn: err.observation,
        retryAfterSec: err.retryAfterSec,
      })
    }
    // The sign-in adapter's own structural refusal of the credentials (the form stayed on sign-in, no session was
    // minted, or the login API answered 401/403) is a typed `rejected` verdict, not an untyped sign-in failure.
    if (err instanceof PersonaAuthError && err.code === 'INVALID_CREDENTIALS') {
      return verdict({
        ok: false,
        outcome: 'rejected',
        origin,
        path: request.path,
        method: request.method,
        status: null,
        durationMs: 0,
        authHint: scrub(err.message),
        signIn: err.observation,
        retryAfterSec: null,
      })
    }
    // A browser sign-in that failed on a step reports what it saw there: a one-time-code or CAPTCHA step it may
    // not answer is the app blocking the sign-in, anything else a failed sign-in.
    if (err instanceof PersonaAuthError && err.observation !== null) {
      const blocked = err.code === 'MFA_REQUIRED' || err.code === 'CAPTCHA_DETECTED'
      return verdict({
        ok: false,
        outcome: blocked ? 'blocked' : 'failed',
        origin,
        path: request.path,
        method: request.method,
        status: null,
        durationMs: 0,
        authHint: scrub(err.message),
        signIn: err.observation,
        retryAfterSec: null,
      })
    }
    // Liveness refusals keep their typed code/verdict and carry an actionable, secret-free message.
    throw personaSignInFailureError(err, scrub)
  }
}

/**
 * Headers the app insists on that are no credential (`SignInHeaderCustody.companions`), sent signed in and signed out
 * alike, so the two answers differ by the session alone.
 */
const companions = ({ persona, origin }: CheckScope): Record<string, string> =>
  Object.fromEntries(personaCompanionHeaders(persona, new URL(origin)))

const allowsLocalLab = (project: ReturnType<Store['project']>) =>
  project.environment === 'local-lab' && isLocalLabEnvEnabled()

/** The broker grant of a check: this persona alone, on its own origins. */
function checkGrant({ project, resolved, persona, origin }: CheckScope) {
  return {
    origin,
    ...(project.tenantId != null ? { tenantId: project.tenantId } : {}),
    tier: 2 as const,
    maxRpsPerOrigin: 6,
    allowLocalLab: allowsLocalLab(project),
    personas: resolved,
    secrets: personaSecrets(resolved),
    canRead: (target: string) => persona.originAllowlist.includes(target),
    audit: () => {
      /* health check only */
    },
  }
}

/**
 * The verdict of an unnamed check whose default page proves no session (`signedOut`, `madeUp`: why), from the
 * signed-in page's own `GET`s: the first one that passes the comparison a named page must pass (`compareSignedOut`) is the
 * check page. Null when none does, the app throttles, or the check ran out of time.
 */
async function checkOnPageGet(
  scope: CheckScope,
  signIn: Extract<FreshSignIn, { kind: 'signed_in' }>,
  { signedOut, madeUp }: PersonaAuthTestResult,
): Promise<PersonaAuthTestResult | null> {
  const { broker, project, persona, origin, signal, check } = scope
  const initialPath = scope.request.path
  const { secrets } = checkGrant(scope)
  const paths = witnessPathsOn(
    signIn.pageGets,
    origin,
    initialPath,
    path => redact(path, secrets) === path,
  )
  for (const path of paths) {
    const request: PersonaCheckRequest = { method: 'GET', path }
    try {
      const result = await checkSession({ ...scope, request }, signIn)
      if (result.outcome === 'rate_limited') return null
      // A redirect the check followed is another page's answer, not this one's.
      if (result.outcome !== 'ok' || result.path !== path) continue
      check.request = request
      check.save = request
      const looks =
        signedOut === 'varies' || madeUp === 'varies'
          ? 'answers every request differently'
          : `looks the same ${madeUp === 'same' ? 'with a made-up session' : 'signed out'}`
      const why = `GET ${initialPath} ${looks}, so Kovo checked GET ${path}, which the signed-in page sent`
      return { ...result, authHint: `${why} · ${result.authHint}` }
    } catch (err) {
      broker.getKillSwitch().assertAllowed(project.tenantId ?? null)
      if (err instanceof KillSwitchTrippedError) throw err
      const reason = err instanceof Error ? err.message : String(err)
      console.info(
        JSON.stringify({
          type: 'auth.page_get_check.failed',
          persona: persona.handle,
          path,
          reason: redact(reason, secrets),
        }),
      )
      if (signal.aborted) return null
    }
  }
  return null
}

/**
 * Ask for the check page once more, as an account of `grant` (`persona`) or signed out, following a redirect only where the first
 * answer's led (`followed`).
 */
async function askAgain(
  scope: CheckScope,
  as: { readonly persona?: string },
  followed: string | null,
  grant: ReturnType<typeof checkGrant> = checkGrant(scope),
): Promise<CheckAnswer> {
  const { broker, origin, request, signal } = scope
  const send = (sent: PersonaCheckRequest) =>
    broker.executeHttp(
      { origin, ...checkWire(sent, new URL(origin), companions(scope)), ...as, ...CHECK_REQUEST },
      grant,
      signal,
    )
  let res = await send(request)
  const location = headerCI(res.respHeaders, 'location')
  const redirectPath =
    request.method === 'GET' && res.status >= 300 && res.status < 400 && location
      ? resolveSameOriginRedirectPath(origin, location)
      : null
  if (redirectPath !== null && redirectPath === followed)
    res = await send({ method: 'GET', path: redirectPath })
  return checkAnswer(res, redirectPath)
}

/** Ask for the check page with a made-up credential of the persona's own form, on the persona's own origin. */
function askMadeUp(scope: CheckScope, followed: string | null): Promise<CheckAnswer> {
  const made = madeUpAccountOf(scope.persona, scope.origin)
  if (made === null) throw new Error('the account sends no credential Kovo could make up')
  const { persona, secrets } = made
  const grant = checkGrant(scope)
  return askAgain(scope, { persona: persona.handle }, followed, {
    ...grant,
    ...{ personas: new Map([[persona.handle, persona]]), secrets: [...grant.secrets, ...secrets] },
  })
}

/** Open the check page with the persona's current session and compare it with signed-out requests. */
async function checkSession(
  scope: CheckScope,
  session: CheckedSession,
): Promise<PersonaAuthTestResult> {
  const { storage, broker, project, persona, origin, request, signal, check } = scope
  const { method, path: initialPath } = request
  const loginAdapterHint = session.kind === 'stored' ? null : session.hint
  const sent = checkWire(request, new URL(origin), companions(scope))
  const tenantId = project.tenantId ?? null
  const ks = broker.getKillSwitch()
  ks.assertAllowed(tenantId)
  const grant = checkGrant(scope)
  const { secrets } = grant

  // The projected headers scrub `WWW-Authenticate`; the expiry classifier reads its Bearer challenge from this capture.
  type RawCheck = Pick<BrokerRawCapture, 'headers'> & { readonly body: CapturedResponseBody }
  const raw: { check: RawCheck | null } = { check: null }
  const onRawResponse = (capture: BrokerRawCapture) => {
    raw.check = { headers: capture.headers, body: readCompleteBrokerBody(capture) }
  }
  const { loginUrl: ownPage, loginApiUrl } = loginTargetsOf(persona.loginConfig)
  const loginUrl = recordedLoginUrl(storage, project.id, ownPage, origin)
  const firstAuthRes = await broker.executeHttp(
    {
      origin,
      ...sent,
      persona: persona.handle,
      ...CHECK_REQUEST,
      onRawResponse,
    },
    grant,
    signal,
  )

  let res = firstAuthRes
  let effectivePath = initialPath
  let authRedirectPath: string | null = null
  let totalDurationMs = firstAuthRes.durationMs
  const firstLocation = headerCI(res.respHeaders, 'location')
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
  if (
    method === 'GET' &&
    !firstExpiry.expired &&
    res.status >= 300 &&
    res.status < 400 &&
    firstLocation
  ) {
    const sameOriginNext = resolveSameOriginRedirectPath(origin, firstLocation)
    if (sameOriginNext && sameOriginNext !== initialPath) {
      authRedirectPath = sameOriginNext
      effectivePath = sameOriginNext
      const hopped = await broker.executeHttp(
        {
          origin,
          ...checkWire({ method, path: sameOriginNext }, new URL(origin), companions(scope)),
          persona: persona.handle,
          ...CHECK_REQUEST,
          onRawResponse,
        },
        grant,
        signal,
      )
      res = hopped
      totalDurationMs += hopped.durationMs
    }
  }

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

  let limited = rateLimitAnswer(res.status, Object.entries(res.respHeaders), Date.now())
  const hints: string[] = []
  if (limited !== null)
    hints.push(
      describeRateLimit(
        ...(['The app', `${method} ${origin}${effectivePath}`, limited, res.body] as const),
        NOTHING_TYPED,
      ),
    )
  if (authRedirectPath) {
    hints.push(`redirect -> ${redact(authRedirectPath, secrets).slice(0, 80)}`)
  }
  const location = headerCI(res.respHeaders, 'location')
  if (res.status >= 300 && res.status < 400 && location) {
    hints.push(`redirect -> ${redact(location, secrets).slice(0, 80)}`)
  }
  if (finalExpiry.expired && finalExpiry.redirectTarget) {
    hints.push('Session expired (redirected to login)')
  } else if (finalExpiry.reason === 'http_403_session_expired') {
    hints.push('Session expired (HTTP 403)')
  } else if (finalExpiry.expired && res.status >= 200 && res.status < 300) {
    // A signed-out 2xx (RPC login redirect, protocol denial, anonymous shell); 401/403 keep their hint.
    hints.push(`Session expired (${finalExpiry.reason})`)
  }

  // Signed-out signals (status, login redirects, RPC redirects) are `classifyAuthState`'s
  // alone, read through `detectSessionExpiry`; this probe never re-derives them.
  const successfulStatus = res.status >= 200 && res.status < 300
  let inconclusive = successfulStatus && Boolean(finalExpiry.inconclusive)
  let ok = successfulStatus && !finalExpiry.expired && !inconclusive
  if (inconclusive) hints.push(`Session verification inconclusive (${finalExpiry.inconclusive})`)

  // Compare the answer with the identical signed-out request, so a public shell or an always-different page is flagged
  // inconclusive instead of returning a false-green sign-in verification. A target-supplied
  // `signed-in` status header is untrusted and never skips the differential.
  let signedOut: PersonaAuthTestResult['signedOut'] = null
  let madeUp: PersonaAuthTestResult['madeUp'] = null
  if (ok) {
    const settle = (compared: SignedOutDifferential | MadeUpDifferential) => {
      ok = compared.kind === 'differs'
      // The page was answered with the session, but the app throttled the comparison: a wait settles it, not a new request.
      if (compared.kind === 'unreadable' && compared.why === 'throttled') limited = compared.limit
      inconclusive = !ok && limited === null
      return compared.kind === 'unreadable' ? null : compared.kind
    }
    try {
      const answered = checkAnswer(res, authRedirectPath)
      const signedIn = () => askAgain(scope, { persona: persona.handle }, authRedirectPath)
      const compared = await compareSignedOut(answered, {
        ...{ signedIn, signedOut: () => askAgain(scope, {}, authRedirectPath) },
      })
      signedOut = settle(compared)
      hints.push(
        describeDifferential(compared, {
          ...{ method, app: new URL(origin), initialPath, effectivePath, status: res.status },
          mediaType: res.mediaType,
          signedInHere: session.kind !== 'stored',
          scrub: text => redact(text, secrets),
        }),
      )
      if (compared.kind === 'differs') {
        const nobody = await compareMadeUp(answered, compared.signedOut, {
          ...{ signedIn, madeUp: () => askMadeUp(scope, authRedirectPath) },
        })
        madeUp = settle(nobody)
        const page = `${origin}${effectivePath}`
        hints.push(...[describeMadeUp(nobody, method, page)].filter(hint => hint !== null))
      }
    } catch (err) {
      if (err instanceof KillSwitchTrippedError || ks.isActive(tenantId)) {
        ks.assertAllowed(tenantId)
        throw err
      }
      // Fail closed: without the anonymous differential a public 200 shell is indistinguishable from signed-in.
      ok = false
      inconclusive = true
      const reason = err instanceof Error ? err.message : String(err)
      const which = signedOut === null ? 'anonymous' : 'made-up credential'
      hints.push(`Inconclusive: ${which} comparison request failed (${redact(reason, secrets)})`)
    }
  }

  if (!hints.length) {
    if (res.status >= 200 && res.status < 300) {
      hints.push(
        loginAdapterHint
          ? 'signed-in'
          : `Authenticated ${method} accepted (${res.mediaType || 'ok'})`,
      )
    } else if (res.status === 401 || res.status === 403) {
      hints.push('Rejected with auth error — verify credentials or session freshness')
    } else {
      hints.push(`HTTP ${res.status} (${res.mediaType || 'response'})`)
    }
  }
  if (loginAdapterHint) {
    hints.push(loginAdapterHint)
  }

  const rejected = res.status === 401 || res.status === 403
  const outcome: PersonaAuthTestOutcome = ok
    ? 'ok'
    : inconclusive
      ? 'inconclusive'
      : limited !== null
        ? 'rate_limited'
        : finalExpiry.expired
          ? 'expired'
          : rejected
            ? 'rejected'
            : 'failed'
  return {
    ok,
    outcome,
    origin,
    path: effectivePath,
    method,
    status: res.status,
    durationMs: totalDurationMs,
    authHint: redact(hints.join(' · '), secrets),
    signIn: null,
    retryAfterSec: outcome === 'rate_limited' ? (limited?.retryAfterSec ?? null) : null,
    session: session.kind === 'stored' ? null : session.kind,
    signedOut,
    madeUp,
    stillGoodAt: null,
  }
}
