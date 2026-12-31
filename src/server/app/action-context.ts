/**
 * App-layer dependency bundle for TanStack Start server-function handlers (`src/actions*.ts`).
 *
 * The actions files stay thin RPC shims (validator + one-line delegation); every handler body lives in
 * `src/server/app/rpc/**` and reaches server state only through an `ActionContext` instead of ad-hoc
 * module singletons. Members are plain functions (never `this`-bound) so handlers may destructure them.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { execution } from '../execution.ts'
import type { Execution } from '../execution.ts'
import { licenseRequiresTeam, readLicense } from '../license.ts'
import type { LicenseOptions } from '../license.ts'
import { GITHUB_VCS_PROVIDER } from '../remediation/index.ts'
import type { VcsProvider } from '../remediation/index.ts'
import { findingsRepo } from '../storage/repos/findings.ts'
import type { FindingsRepo } from '../storage/repos/findings.ts'
import { runsRepo } from '../storage/repos/runs.ts'
import type { RunsRepo } from '../storage/repos/runs.ts'
import { store } from '../store.ts'
import type { Store } from '../store.ts'
import type { RequestActor } from './rbac.ts'

export interface ActionContext {
  /** Workspace store (SQLite-backed repositories). */
  store(): Store
  /** Run execution engine (wake-ups, supervised background tasks, broker, LabRunner). */
  execution(): Execution
  /** Narrow run-repository port (run lookup, run commands, approval previews, run labels). */
  runs(): RunsRepo
  /** Narrow findings-repository port (operator triage + patch proposal review). */
  findings(): FindingsRepo
  /** Source-control provider seam (auth status, device flow, token, repo listing + sync). */
  vcs: VcsProvider
}

/** Build a context over the process singletons, optionally overriding individual dependencies. */
export function createActionContext(overrides: Partial<ActionContext> = {}): ActionContext {
  const ctx: ActionContext = {
    store: overrides.store ?? store,
    execution: overrides.execution ?? execution,
    runs: overrides.runs ?? (() => runsRepo(ctx.store())),
    findings: overrides.findings ?? (() => findingsRepo(ctx.store())),
    vcs: overrides.vcs ?? GITHUB_VCS_PROVIDER,
  }
  return ctx
}

/** The signed-in user (or open-source owner) behind one HTTP request, set by `scripts/serve.ts`. */
export interface RequestScope {
  readonly actor: RequestActor
  readonly license: LicenseOptions
  /** The handlers' dependencies as this actor may use them. */
  readonly bind: (base: ActionContext) => ActionContext
  /** Sign the browser out. */
  readonly endSession: () => void
}

const REQUEST_SCOPE = Symbol.for('kovo.requestScope')

/** Process-wide, because `scripts/serve.ts` and the SSR bundle each load their own copy of this module. */
function requestScopes(): AsyncLocalStorage<RequestScope> {
  const g = globalThis as Record<symbol, AsyncLocalStorage<RequestScope> | undefined>
  return (g[REQUEST_SCOPE] ??= new AsyncLocalStorage<RequestScope>())
}

export function runInRequestScope<T>(scope: RequestScope, run: () => T): T {
  return requestScopes().run(scope, run)
}

export function currentRequestScope(): RequestScope | undefined {
  return requestScopes().getStore()
}

let defaultActionContext: ActionContext | undefined

/**
 * The context of the current request. Without a request scope (the Vite dev server) it is the plain singletons in
 * open-source mode, and an error once a team license is configured: nobody would be checking roles.
 */
export function actionContext(): ActionContext {
  const base = (defaultActionContext ??= createActionContext())
  const scope = currentRequestScope()
  if (scope) return scope.bind(base)
  if (licenseRequiresTeam(readLicense(base.store()))) {
    throw new Error(
      'This workspace requires team sign-in, which only the Kovo server (npm start) provides.',
    )
  }
  return base
}
