/**
 * Persona session refresh: the run-scoped refresher bootstrap that seeds the `PersonaSessionPool`
 * (see `persona-auth-pool.ts` for its single-flight refresh coordination).
 */

import {
  err,
  isErr,
  ok,
  type Result,
  tryResult,
  unwrapOr,
  unwrapOrThrow,
} from '../../core/fx/result.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { SignInFailure } from './sign-in-failure.ts'
import { signInError } from './sign-in-failure-outcome.ts'
import type {
  AuthenticateResult,
  AfterSignIn,
  PersonaAuthStore,
  PersonaSessionRegistration,
  RefreshTrigger,
  Renewal,
  RenewalError,
  RenewedSession,
  RequestAsks,
  RunRefresherControllerEntry,
  RunRefresherStopScope,
} from './persona-auth-types.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { personaSecrets, resolveRunPersonas } from '../custody/vault.ts'
import type { MintedPersonaSession, ResolvedPersona } from '../custody/vault.ts'
import { hideSecrets, type HiddenText } from '../../core/redact/hidden-text.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { StepAttempt, type LoginRequest } from '../../observability/run-timeline-tracer.ts'
import { TEXT_WITHHELD } from '../../observability/step-record.ts'
import { LoginRequestLog } from './login-request-log.ts'
import { isPersonaRefreshCancellation, throwIfRefreshAborted } from './refresh-abort.ts'
import {
  resolveStartupConcurrency,
  runBoundedParallel,
  settledValuesOrThrow,
} from '../../run-safety-budgets.ts'
import type { PersonaSessionPool } from './persona-auth-pool.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import type { ChangeTurns } from '../egress/lab-firestore-turns.ts'
import { isVerifyPathModifiedByRun } from './browser-session-auth-refresh.ts'
import { resolveBrowserRefresherHostInputs } from './browser-refresher-inputs.ts'

/** Manager state + primitives the run refreshers drive (late-bound to `PersonaAuthManager`). */
export interface PersonaRunRefresherHost {
  readonly killSwitch: GlobalKillSwitch
  readonly sessionPool: PersonaSessionPool
  readonly runControllers: Map<string, RunRefresherControllerEntry>
  readonly runTimers: Map<string, NodeJS.Timeout[]>
  authenticatePersona(
    storage: PersonaAuthStore,
    projectId: string,
    personaId: string,
    signal?: AbortSignal,
    runId?: string,
    options?: {
      readonly requestLog?: LoginRequestLog
      readonly afterSignIn?: AfterSignIn
      readonly changeTurns?: ChangeTurns
    },
  ): Promise<Result<AuthenticateResult, SignInFailure>>
  /** The turns of what a page of a sign-in changes while the run goes on; before the run's session there are none. */
  changeTurnsOf(runId: string, requestAsks: RequestAsks): ChangeTurns
  registerSession(handle: string, registration: PersonaSessionRegistration, runId?: string): void
  stopRunRefreshers(runId: string, scope: RunRefresherStopScope): void
}

/** The longest a Node timer waits; one set for longer fires at once. */
const NODE_TIMER_MAX_DELAY_MS = 2 ** 31 - 1

const abortError = (signal: AbortSignal): Error =>
  signal.reason instanceof Error
    ? signal.reason
    : new PersonaAuthError('AUTH_FAILED', 'Run authentication aborted.')

const textOf = (error: unknown): string => (error instanceof Error ? error.message : String(error))

function wordsOf(why: RenewalError): string {
  if (why.kind === 'threw') return textOf(why.error)
  return why.kind === 'grant_unanswered' ? why.why.message : why.message
}

/** Whether it goes on until somebody answers again, or another run ends: then it is told once, not at each request. */
function isToldOnce(why: RenewalError): boolean {
  switch (why.kind) {
    case 'unreachable':
    case 'session_unchecked':
    case 'renewal_held':
      return true
    case 'threw':
    case 'rate_limited':
    case 'no_turn':
    case 'credentials_refused':
    case 'blocked':
    case 'origin_refused':
    case 'headers_unproven':
    case 'not_completed':
    case 'session_ended':
    case 'session_undecided':
      return false
    case 'grant_unanswered':
      break
    default:
      return assertNever(why)
  }
  switch (why.why.kind) {
    case 'not_connected':
    case 'cut_off':
      return true
    case 'refused_by_policy':
    case 'unreadable_answer':
      return false
    default:
      return assertNever(why.why)
  }
}

/** The timeline's sign-in facts. */
const loginDetail = (
  persona: ResolvedPersona,
  result: AuthenticateResult | null,
  requests: LoginRequest[],
) => ({
  kind: 'persona_login' as const,
  handle: persona.handle,
  adapter: result?.adapterUsed ?? persona.loginConfig?.adapter ?? null,
  signInOrigin: persona.originAllowlist[0] ?? null,
  refreshIntervalSec: result?.refreshIntervalSec ?? null,
  requests: { kind: 'recorded' as const, requests },
})

const renewsHow = ({ refresh, refreshIntervalSec }: AuthenticateResult): string => {
  if (refresh?.nextRenewalAtMs) return ' (its open page renews the session)'
  return refreshIntervalSec ? ` (auto-refresh ${refreshIntervalSec}s)` : ''
}

/** The run's approved personas, recorded as the timeline's "load configured test personas" step. */
export function loadRunPersonas(
  timeline: StepAttempt<'persona_auth'>,
  storage: PersonaAuthStore,
  projectId: string,
  approvedPersonaIds: readonly string[],
): Map<string, ResolvedPersona> {
  return timeline.trace({
    atom: { kind: 'personas_loaded' },
    run: () => resolveRunPersonas(storage, projectId, approvedPersonaIds),
    succeeded: personas => ({
      kind: 'personas_loaded',
      personas: [...personas.values()].map(({ handle, authKind }) => ({
        handle,
        authKind,
        signsIn: authKind === 'login',
      })),
    }),
    failed: () => null,
  })
}

export async function startPersonaRunRefreshers(
  host: PersonaRunRefresherHost,
  storage: PersonaAuthStore,
  runId: string,
  projectId: string,
  approvedPersonaIds: readonly string[],
  signal?: AbortSignal,
): Promise<AuthenticateResult[]> {
  host.stopRunRefreshers(runId, 'run') // a new start supersedes any predecessor's refreshers
  if (!approvedPersonaIds.length) return []

  const project = storage.project(projectId)
  const tenantId = project.tenantId ?? null
  host.killSwitch.assertAllowed(tenantId)
  if (signal?.aborted) {
    throw abortError(signal)
  }

  /**
   * The accounts by credential file; an edit gives an account another file, and the old one's secrets stay hidden too.
   * Empty until they are loaded, as no secret was read before: why an account cannot be loaded still shows.
   */
  const accounts = new Map<string, ResolvedPersona>()
  const fileOf = ({ id, credentialId }: ResolvedPersona) => `${id}:${credentialId}`
  /** Each text reads the session files again, so it also hides what a renewal stored. Throws when it cannot read them. */
  const hide = (text: string): HiddenText => hideSecrets(text, personaSecrets(accounts))
  /** For a record that is stored in any case. */
  const shown = (text: string): string =>
    unwrapOr(
      tryResult(
        () => hide(text),
        () => null,
      ),
      TEXT_WITHHELD,
    )
  const timeline = new StepAttempt(storage, runId, 'persona_auth', hide)
  const resolved = loadRunPersonas(timeline, storage, projectId, approvedPersonaIds)
  for (const account of resolved.values()) accounts.set(fileOf(account), account)
  const loginPersonas = [...resolved.values()].filter(p => p.authKind === 'login')
  if (!loginPersonas.length) return []

  const runController = new AbortController()
  // Every stop below is owner-scoped: once superseded, this call must never tear down its successor's refreshers.
  const owner = signal ?? runController.signal
  const stopOwn = () => host.stopRunRefreshers(runId, owner)
  const releaseKillSwitch = host.killSwitch.registerAbortController(runController, tenantId)
  let releaseOuterSignal: (() => void) | undefined
  if (signal) {
    if (signal.aborted) {
      releaseKillSwitch()
      runController.abort(signal.reason)
      throw abortError(signal)
    }
    const onOuterAbort = () => {
      runController.abort(signal.reason)
      stopOwn()
    }
    signal.addEventListener('abort', onOuterAbort, { once: true })
    releaseOuterSignal = () => signal.removeEventListener('abort', onOuterAbort)
  }
  const onRunAbort = stopOwn
  runController.signal.addEventListener('abort', onRunAbort, { once: true })
  host.runControllers.set(runId, {
    controller: runController,
    owner,
    releaseKillSwitch,
    releaseOuterSignal: () => {
      releaseOuterSignal?.()
      runController.signal.removeEventListener('abort', onRunAbort)
    },
    personas: new Map(loginPersonas.map(p => [p.handle, { storage, projectId, personaId: p.id }])),
  })

  const results: AuthenticateResult[] = [],
    timers: NodeJS.Timeout[] = []

  try {
    // Personas log in concurrently (bounded; SPEEDUP-DYAD d); the first failure in persona order still fails the run.
    results.push(
      ...settledValuesOrThrow(
        await runBoundedParallel(
          loginPersonas,
          resolveStartupConcurrency('authConcurrency'),
          async persona => {
            host.killSwitch.assertAllowed(tenantId)
            if (runController.signal.aborted) {
              throw abortError(runController.signal)
            }
            const requestLog = new LoginRequestLog(liveHostRuntime)
            const sentRequests = () =>
              requestLog.close().map(sent => ({ ...sent, path: shown(sent.path) }))
            const { signal: runSignal } = runController
            // Read before each opening: the run goes on writing.
            const changedByRun = ({ pathname, search, origin }: URL): boolean => {
              const inputs = [storage, projectId, persona, undefined, runId] as const
              const { modifiedPaths } = resolveBrowserRefresherHostInputs(...inputs)
              return isVerifyPathModifiedByRun(pathname + search, origin, modifiedPaths)
            }
            /** The sign-in whose session the run uses: how it is renewed, and what closes its page. */
            let renewer: AuthenticateResult['refresh']
            /** The file that sign-in stores its session in. */
            let signedInFile: string | undefined
            const accountNow = () => {
              const now = resolveRunPersonas(storage, projectId, [persona.id]).get(persona.handle)
              if (now && !accounts.has(fileOf(now))) accounts.set(fileOf(now), now)
              return now
            }
            let inUse = new AbortController()
            /** One sign-in by the form. Once it worked, its page replaces the one before. */
            const signIn = async (
              requestAsks: RequestAsks,
              watched: { readonly requestLog?: LoginRequestLog } = {},
            ): Promise<Result<AuthenticateResult, SignInFailure>> => {
              const sessionFile = accountNow()?.sessionPath
              const next = new AbortController()
              const until = next.signal
              runSignal.addEventListener('abort', () => next.abort(runSignal.reason), {
                ...{ once: true, signal: until },
              })
              const signedIn = await host.authenticatePersona(
                ...([storage, projectId, persona.id, runSignal, runId] as const),
                {
                  ...watched,
                  afterSignIn: { kind: 'keep_open', until, changedByRun },
                  changeTurns: host.changeTurnsOf(runId, requestAsks),
                },
              )
              if (isErr(signedIn)) return signedIn
              inUse.abort()
              inUse = next
              renewer = signedIn.value.refresh
              signedInFile = sessionFile
              return signedIn
            }
            const result = await timeline.trace({
              atom: { kind: 'persona_login', handle: persona.handle },
              // The run begins with it: no request waits yet.
              run: async () =>
                unwrapOrThrow(
                  await signIn(new AbortController().signal, { requestLog }),
                  signInError,
                ),
              succeeded: signedIn => loginDetail(persona, signedIn, sentRequests()),
              failed: () => loginDetail(persona, null, sentRequests()),
            })
            // A login that ignored abort and resolved after supersession must not register over the successor.
            if (runController.signal.aborted) throw abortError(runController.signal)
            /** What the renewal stored. No session is a failure, which the pool reports (`persona.refresh_failed`). */
            const renewedSession = (): MintedPersonaSession => {
              const session = accountNow()?.session
              if (session) return session
              const why = 'was renewed, but the account holds no session: it was changed meanwhile'
              throw new PersonaAuthError('AUTH_FAILED', `The session of ${persona.handle} ${why}.`)
            }
            /** What {@link isToldOnce} said since the session was last renewed. */
            const toldOnce = new Set<string>()
            const onRefreshError = (why: RenewalError) => {
              if (runController.signal.aborted) return
              if (why.kind === 'threw') {
                const { error } = why
                if (error instanceof KillSwitchTrippedError || isPersonaRefreshCancellation(error))
                  return
              }
              const said = wordsOf(why)
              if (isToldOnce(why)) {
                if (toldOnce.has(said)) return
                toldOnce.add(said)
              }
              const safeMsg = shown(said).slice(0, 320)
              try {
                storage.event(
                  runId,
                  'persona.refresh_failed',
                  `Session refresh warning for persona ${persona.handle}: ${safeMsg}`,
                  { personaId: persona.id, handle: persona.handle, adapter: result.adapterUsed },
                )
              } catch (storageErr) {
                // Storage may have closed during shutdown.
                reportCustodyFailure('event_sink')(storageErr)
              }
            }
            // Bound to the run alone: a refresh caller that gives up waiting never cancels a renewal on the wire.
            const runRefresh = async (
              trigger: RefreshTrigger,
              requestAsks: RequestAsks,
            ): Promise<RenewedSession> => {
              host.killSwitch.assertAllowed(tenantId)
              throwIfRefreshAborted(runSignal, 'before it ran')
              // An edit that gave the account another file ended the old sign-in: its renewal would write to the old one.
              const renew = accountNow()?.sessionPath === signedInFile ? renewer : undefined
              let renewed: Result<Renewal, SignInFailure> | null = null
              try {
                const ended = renew ? await renew(runSignal, trigger) : null
                if (ended === null || !isErr(ended)) renewed = ended
                // Told like a rejected grant below, and followed by the sign-in as well.
                else if (ended.error.kind === 'grant_unanswered') onRefreshError(ended.error)
                else renewed = err(ended.error)
              } catch (error) {
                // Kill-switch trips, cancellations and renewers that already ARE the login (`recovery: 'none'`)
                // propagate: the pool emits their single persona.refresh_failed without a duplicate attempt.
                if (
                  error instanceof KillSwitchTrippedError ||
                  isPersonaRefreshCancellation(error, runSignal) ||
                  renew?.recovery === 'none'
                )
                  throw error
                // A rejected distinct grant (e.g. a revoked refresh token) is recorded with its cause BEFORE the
                // credential login fallback; a failed relogin then surfaces its own refresh_failed via the pool.
                onRefreshError({ kind: 'threw', error })
              }
              const ended: Result<AuthenticateResult | Renewal, SignInFailure> =
                renewed ?? (await signIn(requestAsks))
              // No other sign-in is tried after a renewal that names its failure: the pool waits as long as a throttled grant
              // asked, and the password never reaches that server; an address that cannot be reached is the form's too; and
              // a credential refused here is the login itself.
              if (isErr(ended)) return ended
              if (ended.value === 'unchanged') return ok('unchanged')
              toldOnce.clear()
              return ok(renewedSession())
            }
            const seeded = accountNow()?.session ?? result.session ?? null
            if (seeded) {
              // H-23: PersonaSessionPool is the SOLE single-flight refresh owner (shared by both
              // periodic timers and on-demand 401/403/login-redirect reauths), keyed by `${runId}:${handle}`.
              host.registerSession(
                persona.handle,
                {
                  session: seeded,
                  allowlist: persona.originAllowlist,
                  refresh: runRefresh,
                  runId,
                  tenantId,
                  onRefreshError,
                },
                runId,
              )
              // A warm / imported snapshot already past its `expiresAt` refreshes NOW, not as a mid-scan expiry.
              if (host.sessionPool.isExpired(persona.handle, runId)) {
                const outcome = await host.sessionPool.refresh(
                  persona.handle,
                  { kind: 'forced_remint', reason: 'preflight_expired' },
                  runId,
                )
                storage.event(
                  runId,
                  'persona.session_expired_preflight',
                  `Persona ${persona.handle} session was expired at run start; refresh ${outcome}.`,
                  { personaId: persona.id, handle: persona.handle, outcome },
                )
              }
            }
            storage.event(
              runId,
              'persona.authenticated',
              `Authenticated persona ${persona.handle} via ${result.adapterUsed}${renewsHow(result)}.`,
              {
                personaId: persona.id,
                handle: persona.handle,
                adapter: result.adapterUsed,
                headerType: result.headerType,
                refreshIntervalSec: result.refreshIntervalSec ?? null,
              },
            )

            // A login without a distinct renewer (`refresh` absent) re-runs its login on the interval (`runRefresh`).
            if (result.refreshIntervalSec && result.refreshIntervalSec > 0) {
              const intervalMs = result.refreshIntervalSec * 1000
              const renewByTime = async (): Promise<void> => {
                if (runController.signal.aborted || host.killSwitch.isActive(tenantId)) {
                  stopOwn()
                  return
                }
                // Route periodic refresh through PersonaSessionPool single-flight so a concurrent
                // 401 reauth and timer tick NEVER replay the same rotating refresh token.
                await host.sessionPool
                  .refresh(
                    persona.handle,
                    { kind: 'forced_remint', reason: 'periodic_cadence' },
                    runId,
                  )
                  .catch(err => {
                    if (err instanceof KillSwitchTrippedError) {
                      stopOwn()
                      return
                    }
                    onRefreshError({ kind: 'threw', error: err })
                  })
              }
              /** Waits for the next renewal by an open page; undefined while one is under way. */
              let timer: NodeJS.Timeout | undefined
              const arm = (delayMs: number): void => {
                if (runSignal.aborted) return
                timer = setTimeout(
                  () => {
                    const due = dueAtMs()
                    if (due !== undefined && due > Date.now()) arm(due - Date.now())
                    else void renewAndArm()
                  },
                  Math.min(Math.max(0, delayMs), NODE_TIMER_MAX_DELAY_MS),
                )
                timer.unref?.()
              }
              const renewAndArm = async (): Promise<void> => {
                clearTimeout(timer)
                timer = undefined
                const due = dueAtMs()
                await renewByTime()
                const next = dueAtMs()
                const now = Date.now()
                // After a renewal that failed, the next try waits as long as it does without a page.
                const failed = next === undefined || (next === due && next <= now)
                arm(failed ? intervalMs : next - now)
              }
              const lookNow = (): void => {
                if (timer !== undefined && !runSignal.aborted) void renewAndArm()
              }
              const dueAtMs = () => renewer?.nextRenewalAtMs?.(lookNow)
              const firstDue = dueAtMs()
              if (firstDue === undefined) {
                const interval = setInterval(() => void renewByTime(), intervalMs)
                interval.unref?.()
                timers.push(interval)
              } else {
                // The token in use says when.
                runSignal.addEventListener('abort', () => clearTimeout(timer), { once: true })
                arm(firstDue - Date.now())
              }
            }
            return result
          },
        ),
      ),
    )
  } catch (err) {
    for (const t of timers) clearInterval(t)
    stopOwn()
    throw err
  }

  if (timers.length > 0) {
    if (runController.signal.aborted || host.killSwitch.isActive(tenantId)) {
      for (const t of timers) clearInterval(t)
      stopOwn()
    } else {
      host.runTimers.set(runId, timers)
    }
  }
  return results
}
