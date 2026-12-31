/**
 * Persona session refresh: the run-scoped refresher bootstrap that seeds the `PersonaSessionPool`
 * (see `persona-auth-pool.ts` for its single-flight refresh coordination).
 */

import {
  PersonaAuthError,
  PersonaRateLimitedError,
  PersonaUnreachableError,
} from './persona-auth-types.ts'
import type {
  AuthenticateResult,
  AfterSignIn,
  PersonaAuthStore,
  PersonaSessionRegistration,
  RefreshTrigger,
  RunRefresherControllerEntry,
  RunRefresherStopScope,
} from './persona-auth-types.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { personaSecrets, resolveRunPersonas } from '../custody/vault.ts'
import type { MintedPersonaSession, ResolvedPersona } from '../custody/vault.ts'
import { redact } from '../../redact.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { StepAttempt, type LoginRequest } from '../../observability/run-timeline-tracer.ts'
import { LoginRequestLog } from './login-request-log.ts'
import { isPersonaRefreshCancellation, throwIfRefreshAborted } from './refresh-abort.ts'
import {
  resolveStartupConcurrency,
  runBoundedParallel,
  settledValuesOrThrow,
} from '../../run-safety-budgets.ts'
import { sanitizeErrorText } from './auth-credential-codec.ts'
import type { PersonaSessionPool } from './persona-auth-pool.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import type { SignInAsker } from '../browser/lab-data-turns.ts'
import type { ChangeTurns } from '../egress/lab-firestore-turns.ts'
import { assertNever } from '../../../shared/run-status.ts'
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
  ): Promise<AuthenticateResult>
  /** The turns of what a page of a sign-in changes while the run goes on; before the run's session there are none. */
  changeTurnsOf(runId: string, asker: SignInAsker): ChangeTurns
  registerSession(handle: string, registration: PersonaSessionRegistration, runId?: string): void
  stopRunRefreshers(runId: string, scope: RunRefresherStopScope): void
}

/** The longest a Node timer waits; one set for longer fires at once. */
const NODE_TIMER_MAX_DELAY_MS = 2 ** 31 - 1

const abortError = (signal: AbortSignal): Error =>
  signal.reason instanceof Error
    ? signal.reason
    : new PersonaAuthError('AUTH_FAILED', 'Run authentication aborted.')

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

/** Who waits for a sign-in that `trigger` asks for. */
function askerOf(trigger: RefreshTrigger): SignInAsker {
  if (trigger.kind === 'expiry') return 'request'
  switch (trigger.reason) {
    case 'preflight_expired':
    case 'periodic_cadence':
      return 'clock'
    case 'state_restore_invalidation':
      return 'request'
    default:
      return assertNever(trigger.reason, 'RefreshTrigger')
  }
}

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
    scrub: redact,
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

  const timeline = new StepAttempt(storage, runId, 'persona_auth')
  const resolved = loadRunPersonas(timeline, storage, projectId, approvedPersonaIds)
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
            const scrub = (text: string) => redact(text, personaSecrets(resolved))
            const sentRequests = () =>
              requestLog.close().map(sent => ({ ...sent, path: scrub(sent.path) }))
            const { signal: runSignal } = runController
            // Read before each opening: the run goes on writing.
            const changedByRun = ({ pathname, search, origin }: URL): boolean => {
              const inputs = [storage, projectId, persona, undefined, runId] as const
              const { modifiedPaths } = resolveBrowserRefresherHostInputs(...inputs)
              return isVerifyPathModifiedByRun(pathname + search, origin, modifiedPaths)
            }
            /** The sign-in whose session the run uses: how it is renewed, and what closes its page. */
            let renewer: AuthenticateResult['refresh']
            let inUse = new AbortController()
            /** One sign-in by the form. Once it worked, its page replaces the one before. */
            const signIn = async (
              asker: SignInAsker,
              watched: { readonly requestLog?: LoginRequestLog } = {},
            ): Promise<AuthenticateResult> => {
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
                  changeTurns: host.changeTurnsOf(runId, asker),
                },
              )
              inUse.abort()
              inUse = next
              renewer = signedIn.refresh
              return signedIn
            }
            const result = await timeline.trace({
              atom: { kind: 'persona_login', handle: persona.handle },
              run: () => signIn('clock', { requestLog }),
              succeeded: signedIn => loginDetail(persona, signedIn, sentRequests()),
              failed: () => loginDetail(persona, null, sentRequests()),
              scrub,
            })
            // A login that ignored abort and resolved after supersession must not register over the successor.
            if (runController.signal.aborted) throw abortError(runController.signal)
            // Post-refresh reloads surface unexpected errors so PersonaSessionPool reports them through
            // `onRefreshError` (persona.refresh_failed) instead of a silent `null` failure.
            const reloadSession = (surfaceErrors = false): MintedPersonaSession | null => {
              try {
                return (
                  resolveRunPersonas(storage, projectId, [persona.id]).get(persona.handle)
                    ?.session ?? null
                )
              } catch (err) {
                if (surfaceErrors && !isPersonaRefreshCancellation(err, runController.signal))
                  throw err
                return null
              }
            }
            /** What was said of an address that cannot be reached: once until the session is renewed, not at each request. */
            let saidUnreachable: string | null = null
            const onRefreshError = (err: unknown) => {
              if (
                err instanceof KillSwitchTrippedError ||
                isPersonaRefreshCancellation(err, runController.signal)
              )
                return
              if (err instanceof PersonaUnreachableError) {
                if (saidUnreachable === err.message) return
                saidUnreachable = err.message
              }
              const safeMsg = sanitizeErrorText(err instanceof Error ? err.message : String(err), [
                persona.secret,
              ])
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
            ): Promise<MintedPersonaSession | 'unchanged' | null> => {
              host.killSwitch.assertAllowed(tenantId)
              throwIfRefreshAborted(runSignal, 'before it ran')
              const renew = renewer
              if (!renew) await signIn(askerOf(trigger))
              else {
                try {
                  if ((await renew(runSignal, trigger)) === 'unchanged') return 'unchanged'
                } catch (err) {
                  // Kill-switch trips, cancellations and renewers that already ARE the login (`recovery: 'none'`)
                  // propagate: the pool emits their single persona.refresh_failed without a duplicate attempt. So does a
                  // throttled grant: the pool waits as long as it asked, and the password never reaches that server. And so does
                  // an address that cannot be reached: the form needs it too.
                  if (
                    err instanceof KillSwitchTrippedError ||
                    err instanceof PersonaRateLimitedError ||
                    err instanceof PersonaUnreachableError ||
                    isPersonaRefreshCancellation(err, runSignal) ||
                    renew.recovery === 'none'
                  )
                    throw err
                  // A rejected distinct grant (e.g. a revoked refresh token) is recorded with its cause BEFORE the
                  // credential login fallback; a failed relogin then surfaces its own refresh_failed via the pool.
                  onRefreshError(err)
                  await signIn(askerOf(trigger))
                }
              }
              saidUnreachable = null
              return reloadSession(true)
            }
            const seeded = reloadSession() ?? result.session ?? null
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
                    onRefreshError(err)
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
