/**
 * Council 15 C15-2A app-level composition root: the ONE place `Execution`'s long-lived services are constructed.
 *
 * `Execution` (orchestration) never `new`s its collaborators: it asks its `AppRuntime` to compose them
 * (`AppRuntime.composeExecutionServices`), which resolves every caller override exactly once here — the runtime-owned
 * `CanaryBroker`, the persona auth manager, the egress broker (wired to persona re-auth + isolated-session minting
 * when owned), the scoped browser pool, the sandbox worker backend and the shared lab runner — and reports which ones
 * this engine owns (so `Execution.stop()` closes only those).
 */
import { PersonaAuthManager } from '../../boundary/auth/persona-auth.ts'
import { ScopedBrowser } from '../../boundary/browser/scoped-browser.ts'
import type { RequestBroker } from '../../boundary/transport/broker.ts'
import type { BrokerReauthHandler } from '../../boundary/transport/broker-types.ts'
import { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import { type HostRuntime, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { defaultRuntimeEnv } from '../../core/fx/runtime-env.ts'
import { getSharedLabRunner, type LabRunner } from '../../lab-runner.ts'
// Fills the port through which an account that signs in by mail reads the lab's catcher.
import '../../runtime/lab/lab-mail.ts'
import { ownServerPlace, type ServerPlace } from '../../runtime/lab/lab-shared-names.ts'
import { LinuxWorkerBackend, type WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'
import type { Store } from '../../store.ts'

/** Caller-injected collaborators (tests, CLI, harness); anything absent is composed here. */
export interface ExecutionServiceOverrides {
  readonly broker?: RequestBroker
  readonly browser?: ScopedBrowser
  readonly canaryBroker?: CanaryBroker
  readonly backend?: WorkerBackend
  readonly personaAuth?: PersonaAuthManager
  readonly labRunner?: LabRunner
  readonly serverPlace?: ServerPlace
  /** Clock + timer source of the broker composed here (default: `liveHostRuntime`); an injected `broker` brings its own. */
  readonly hostRuntime?: HostRuntime
}

export interface ExecutionServices {
  readonly canaryBroker: CanaryBroker
  readonly personaAuth: PersonaAuthManager
  readonly broker: RequestBroker
  readonly browser: ScopedBrowser
  /** True when the browser was composed here, so `Execution.stop()` must close its Chromium pool + loopback proxy. */
  readonly ownsBrowser: boolean
  readonly ownsBroker: boolean
  readonly backend: WorkerBackend
  readonly labRunner: LabRunner
  /** Where this server looks container names up, and the Docker that knows whose they are. */
  readonly serverPlace: ServerPlace
  readonly ownsLabRunner: boolean
}

/** The runtime surface the composer needs (the live `AppRuntime`). */
interface ExecutionServiceRuntime {
  readonly isDisposed: boolean
  hasCanaryBroker(): boolean
  readonly canaryBroker: CanaryBroker
  attachCanaryBroker(broker: CanaryBroker): void
}

/** Production broker factory (`execution.ts:createBroker`: offline resolution / default egress). */
export type BrokerFactory = (options: {
  storage: Store
  canaryBroker: CanaryBroker
  runtime: HostRuntime
}) => RequestBroker

/** ONE canary broker per runtime: an injected broker is attached to a runtime without one; otherwise the runtime's own. */
function resolveCanaryBroker(
  storage: Store,
  runtime: ExecutionServiceRuntime,
  injected: CanaryBroker | undefined,
): CanaryBroker {
  if (injected) {
    if (!runtime.isDisposed && !runtime.hasCanaryBroker()) runtime.attachCanaryBroker(injected)
    return injected
  }
  if (!runtime.isDisposed && runtime.hasCanaryBroker()) return runtime.canaryBroker
  const composed = new CanaryBroker({ storage })
  if (!runtime.isDisposed) runtime.attachCanaryBroker(composed)
  return composed
}

/**
 * The ONE broker-wide re-auth of a run's personas: through the session pool, the run's own entry first.
 * The caller's signal bounds only its wait; the trigger names the generation the rejected request carried.
 * Typed outcomes keep `no_handler` (no replayable refresh) distinct from a failed refresh for the persona custody.
 */
export const poolReauthOf =
  (personaAuth: PersonaAuthManager): BrokerReauthHandler =>
  (personaHandle, runId, _origin, { trigger, signal }) => {
    const scope = personaAuth.sessions.has(personaHandle, runId) ? runId : undefined
    return personaAuth.requestReauthOutcome(personaHandle, trigger, scope, signal)
  }

/** An engine-owned broker re-authenticates personas (run-scoped first, unscoped fallback) and mints isolated sessions. */
function wireOwnedBroker(
  broker: RequestBroker,
  storage: Store,
  personaAuth: PersonaAuthManager,
): RequestBroker {
  broker.setReauth(poolReauthOf(personaAuth))
  broker.setMintIsolatedSession(({ personaHandle, runId, askedBy, ...asked }) => {
    const { origin, universe, waiting } = asked
    const options = { storage, universe, waiting, ...(origin !== undefined ? { origin } : {}) }
    return askedBy.kind === 'round'
      ? personaAuth.mintRoundPersonaSession(askedBy, personaHandle, runId, options)
      : personaAuth.mintIsolatedPersonaSession(personaHandle, runId, options)
  })
  return broker
}

/** Compose `Execution`'s long-lived services from `overrides` (each default resolved exactly once). */
export function composeExecutionServices(
  storage: Store,
  runtime: ExecutionServiceRuntime,
  overrides: ExecutionServiceOverrides,
  createBroker: BrokerFactory,
): ExecutionServices {
  const canaryBroker = resolveCanaryBroker(storage, runtime, overrides.canaryBroker)
  const personaAuth = overrides.personaAuth ?? new PersonaAuthManager()
  const hostRuntime = overrides.hostRuntime ?? liveHostRuntime
  const broker =
    overrides.broker ??
    wireOwnedBroker(
      createBroker({ storage, canaryBroker, runtime: hostRuntime }),
      storage,
      personaAuth,
    )
  return {
    canaryBroker,
    personaAuth,
    broker,
    // `storage` activates second-order canary scanning inside the browser context too.
    browser: overrides.browser ?? new ScopedBrowser(broker, { storage }),
    ownsBrowser: !overrides.browser,
    ownsBroker: !overrides.broker,
    backend:
      overrides.backend ??
      new LinuxWorkerBackend({
        workspace: { id: storage.workspace.id, directory: storage.directory },
      }),
    labRunner: overrides.labRunner ?? getSharedLabRunner(),
    ownsLabRunner: Boolean(overrides.labRunner),
    serverPlace: overrides.serverPlace ?? ownServerPlace(defaultRuntimeEnv().env),
  }
}
