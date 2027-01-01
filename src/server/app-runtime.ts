/**
 * Option 2 — Move 2: Single `AppRuntime` Composition Root.
 *
 * Consolidates process-wide runtime ownership across Vite SSR (`src/server.ts`) and the local
 * HTTP server (`scripts/serve.ts`) into one typed composition root:
 *  - `store`: lazily initialized once per data directory (zero dual SQLite locks)
 *  - `killSwitch`: active `GlobalKillSwitch` whose `trigger()`/`trip()` immediately aborts ALL
 *    active `RunContext` `AbortController`s and broadcasts SSE revocation callbacks
 *  - `runs`: mandatory per-run `RunContext` registry (`createRunContext`, `getRunContext`,
 *    `requireRunContext`, `disposeRunContext`)
 *  - `oob` / `canaryBroker`: optional/lazy OOB subsystem automatically unsubscribed per run and
 *    closed deterministically on `dispose()`
 *  - `dispose()`: deterministic graceful shutdown of all active runs, OOB relay/broker, and store.
 */
import { resolve } from 'node:path'
import { loadKovoConfig } from './app/config/index.ts'
import { runtimeConfigEnv } from './core/config/index.ts'
import { isErr, tryResult, tryResultAsync, unwrapOrThrow, type Result } from './core/fx/result.ts'
import {
  composeExecutionServices,
  type BrokerFactory,
  type ExecutionServiceOverrides,
  type ExecutionServices,
} from './app/compose/compose-app.ts'
import { composeRun, type RunComposeDeps } from './app/compose/compose-run.ts'
import type { LiveRunGraph } from './engine/live-adapters.ts'
import type { KovoConfig } from './app/config/index.ts'
import { loadExportRedactionPolicy } from './app/export/export-redaction-policy.ts'
import { CanaryBroker } from './boundary/transport/canary-broker.ts'
import {
  configureGlobalKillSwitch,
  GlobalKillSwitch,
  globalKillSwitch,
  KillSwitchTrippedError,
} from './kill-switch.ts'
import type { KillSwitchOptions, KillSwitchState } from './kill-switch.ts'
import type { LabRecoveryResult } from './runtime/sandbox/container-supervisor.ts'
import { resolveRunScratchParent } from './runtime/sandbox/worker-backend-mounts.ts'
import { getSharedLabRunner, type LabRunner } from './lab-runner.ts'
import {
  consumeStoreStartupReclaimedContainers,
  isStoreStartupRecovered,
  recordStoreStartupReclaimedContainers,
  type ReclaimedLabContainerRef,
} from './lifecycle.ts'
import { licenseAllows, readLicense, type LicenseOptions } from './license.ts'
import { assertNever } from '../shared/run-status.ts'
import { ProjectScheduler, type LaunchScan } from './scheduler/project-scheduler.ts'
import { OobRelay } from './storage/oob-relay.ts'
import { assertValidRunId, InvalidRunIdError, RunContext } from './run-context.ts'
import type { RunContextOptions, RunDrainReport } from './run-context.ts'
import { StorageMaintenanceController } from './storage/storage-maintenance.ts'
import type { StorageMaintenanceOptions } from './storage/storage-maintenance.ts'
import { dataDirectory, describeStoreCloseFailure, Store, store as legacyStore, type RecoveryReport, type Run } from './store.ts'

export interface AppRuntimeOptions {
  /** Resolved data directory for SQLite store, OOB relay, and kill-switch backing file. */
  dataDir?: string
  /** Optional pre-built Store instance (DI / tests). */
  store?: Store
  /** Optional lazy Store factory override. */
  storeFactory?: (dataDir: string) => Store
  /** Optional pre-built GlobalKillSwitch instance. */
  killSwitch?: GlobalKillSwitch
  /** Optional KillSwitch configuration applied to `killSwitch`. */
  killSwitchOptions?: KillSwitchOptions
  /** Convenience shorthand for `killSwitchOptions.filePath`. */
  killSwitchFilePath?: string
  /** Optional pre-built OobRelay instance. */
  oobRelay?: OobRelay
  /** Optional pre-built CanaryBroker instance. */
  canaryBroker?: CanaryBroker
  /** When true (used by `getAppRuntime()`), shares the process-wide Store registry slot. */
  useSharedStoreRegistry?: boolean
  /** Default drain timeout (ms) used by `RunContext.drainAndDispose()`. */
  defaultDrainTimeoutMs?: number
  /** Move S3: StorageMaintenanceController configuration, or `false` to disable automatic background maintenance. */
  maintenance?: Omit<StorageMaintenanceOptions, 'store' | 'dataDir' | 'getActiveRunIds'> | false
  /** Whether to auto-start `.unref()` maintenance timers once `store` is materialized. Default true. */
  autoStartMaintenance?: boolean
  /**
   * When `false`, opening the lazily-owned `Store` defers SQLite recovery until
   * `AppRuntime.startupRecover()` is invoked explicitly (used by server/CLI boot & crash-DB tests).
   * Default `true` so standalone/test runtimes recover pre-crash rows at Store open before seeding new runs.
   */
  autoRecoverStore?: boolean
  /** Replaces the pinned license signing keys that unlock the project scheduler (tests). */
  licensePublicKeys?: LicenseOptions['publicKeys']
  /** Origin the dashboard is reached at, for links in outbound alerts. Default: the local port 8000. */
  dashboardOrigin?: () => string
}

export interface AppRuntimeDisposeReport {
  dataDir: string
  runsDisposed: number
  runReports: RunDrainReport[]
  oobClosed: boolean
  maintenanceStopped: boolean
  storeClosed: boolean
  errors: string[]
  alreadyDisposed: boolean
}

export interface StartupRecoveryLabRunner {
  recoverOnStartup?: LabRunner['recoverOnStartup']
  ensureStartupRecovery?: LabRunner['supervisor']['ensureStartupRecovery']
}

export interface AppRuntimeStartupRecoveryOptions {
  /** LabRunner (or ContainerSupervisor) instance to hand reclaimed `lab_containers` to (defaults to `getSharedLabRunner()`). */
  labRunner?: StartupRecoveryLabRunner
  /** Injectable clock for deterministic crash-recovery tests. */
  now?: number
  /** Forwarded to `labRunner.recoverOnStartup(...)` / `ensureStartupRecovery(...)`. */
  includeLiveOwners?: boolean
  /** Re-run recovery even if this `AppRuntime` already completed startup recovery once. */
  force?: boolean
}

export interface AppRuntimeStartupRecoveryReport {
  storeReport: RecoveryReport
  reclaimedContainers: ReclaimedLabContainerRef[]
  /** A lab clean-up that failed leaves containers behind; the store is recovered all the same. */
  labResults: Result<LabRecoveryResult[], { kind: 'lab_reap_failed'; cause: unknown }>
  alreadyRecovered: boolean
}

/** Runs a dead process left `running` are still `running`: nothing may be scheduled over this store. */
export interface StoreRecoveryFailure {
  kind: 'store_recovery_failed'
  cause: unknown
}

const NOTHING_TO_RECOVER: RecoveryReport = {
  pausedRuns: 0,
  requeuedAssignments: 0,
  canceledAssignments: 0,
  resetBoardMembers: 0,
  expiredApprovals: 0,
  reclaimedContainers: [],
  changed: false,
}

const APP_RUNTIME_SYMBOL = Symbol.for('kovo.appRuntime')
const STORE_SINGLETON_SYMBOL = Symbol.for('kovo.storeSingleton')

function getAppRuntimeRegistry(): Map<string, AppRuntime> {
  const g = globalThis as Record<symbol, Map<string, AppRuntime> | undefined>
  let registry = g[APP_RUNTIME_SYMBOL]
  if (!registry) {
    registry = new Map<string, AppRuntime>()
    g[APP_RUNTIME_SYMBOL] = registry
  }
  return registry
}

function getSharedStoreSlot(dir: string, autoRecover = true): Store {
  const resolvedDir = resolve(dir)
  if (resolvedDir === resolve(dataDirectory()) && autoRecover) {
    return legacyStore()
  }
  const g = globalThis as Record<symbol, Map<string, Store> | undefined>
  let registry = g[STORE_SINGLETON_SYMBOL]
  if (!registry) {
    registry = new Map<string, Store>()
    g[STORE_SINGLETON_SYMBOL] = registry
  }
  let existing = registry.get(resolvedDir)
  if (!existing) {
    existing = new Store(resolvedDir, { autoRecover })
    registry.set(resolvedDir, existing)
  }
  return existing
}

/** A part built on first use. */
type Lazy<T> = { readonly kind: 'none' } | { readonly kind: 'built'; readonly value: T }
const NONE = { kind: 'none' } as const

/** A maintenance controller exists only together with the Store it was made for. */
type StoreSlot =
  | typeof NONE
  | { readonly kind: 'bare'; readonly store: Store }
  | { readonly kind: 'maintained'; readonly store: Store; readonly maintenance: StorageMaintenanceController }

/** The relay of a `broker` is its own; `split` is a broker beside a different relay that the caller handed in. */
type OobSlot =
  | typeof NONE
  | { readonly kind: 'relay'; readonly relay: OobRelay }
  | { readonly kind: 'broker'; readonly broker: CanaryBroker }
  | { readonly kind: 'split'; readonly broker: CanaryBroker; readonly relay: OobRelay }

interface Parts {
  readonly store: StoreSlot
  readonly oob: OobSlot
  readonly scheduler: Lazy<ProjectScheduler>
  readonly recovery: Lazy<Promise<AppRuntimeStartupRecoveryReport>>
}

/** `closing` can still build parts. `closed` keeps the OOB part, as one built after `dispose()` took the first stays open. */
type RuntimeState =
  | ({ readonly phase: 'live' } & Parts)
  | ({ readonly phase: 'closing'; readonly report: Promise<AppRuntimeDisposeReport> } & Parts)
  | { readonly phase: 'closed'; readonly report: Promise<AppRuntimeDisposeReport>; readonly oob: OobSlot }

function oobSlot(broker: CanaryBroker | undefined, relay: OobRelay | undefined): OobSlot {
  if (!broker) return relay ? { kind: 'relay', relay } : NONE
  return !relay || relay === broker.oob ? { kind: 'broker', broker } : { kind: 'split', broker, relay }
}

export class AppRuntime {
  readonly dataDir: string
  /** C15: deeply frozen typed `KovoConfig`, loaded once per runtime at the composition root. */
  readonly config: Readonly<KovoConfig> = loadKovoConfig()
  readonly killSwitch: GlobalKillSwitch
  readonly runs = new Map<string, RunContext>()

  private readonly useSharedStoreRegistry: boolean
  private readonly storeFactory?: (dataDir: string) => Store
  private readonly defaultDrainTimeoutMs?: number
  private readonly maintenanceEnabled: boolean
  private readonly autoStartMaintenance: boolean
  private readonly autoRecoverStore: boolean
  private readonly maintenanceOptions: Omit<StorageMaintenanceOptions, 'store' | 'dataDir' | 'getActiveRunIds'>
  private readonly licenseOptions: LicenseOptions
  private readonly dashboardOrigin: () => string
  private readonly disposers = new Map<string, () => void | Promise<void>>()
  private state: RuntimeState = { phase: 'live', store: NONE, oob: NONE, scheduler: NONE, recovery: NONE }

  constructor(options: AppRuntimeOptions = {}) {
    this.dataDir = resolve(options.dataDir ?? this.config.safety.dataDir)
    this.useSharedStoreRegistry = options.useSharedStoreRegistry ?? false
    this.storeFactory = options.storeFactory
    this.defaultDrainTimeoutMs = options.defaultDrainTimeoutMs
    this.maintenanceEnabled = options.maintenance !== false
    this.autoStartMaintenance = options.autoStartMaintenance ?? true
    this.autoRecoverStore = options.autoRecoverStore ?? true
    this.maintenanceOptions = options.maintenance || { ttlRetention: { kind: 'from_env' } }
    this.licenseOptions = options.licensePublicKeys ? { publicKeys: options.licensePublicKeys } : {}
    this.dashboardOrigin = options.dashboardOrigin ?? (() => 'http://127.0.0.1:8000')
    this.update({ oob: oobSlot(options.canaryBroker, options.oobRelay) })

    const ksOpts: KillSwitchOptions = {
      ...(options.killSwitchOptions ?? {}),
      ...(options.killSwitchFilePath !== undefined ? { filePath: options.killSwitchFilePath } : {}),
    }
    const hasKsConfig = Object.keys(ksOpts).length > 0
    if (options.killSwitch) {
      this.killSwitch = options.killSwitch
      if (hasKsConfig) this.killSwitch.configure(ksOpts)
    } else {
      this.killSwitch = new GlobalKillSwitch(ksOpts)
    }
    if (options.store) this.adoptStore(options.store)
  }

  /** Lazily initialized Store instance owned by this runtime. */
  get store(): Store {
    const slot = this.open().store
    const isShared = this.useSharedStoreRegistry && !this.storeFactory
    if (slot.kind === 'none') {
      if (isShared) return this.adoptStore(getSharedStoreSlot(this.dataDir, this.autoRecoverStore))
      return this.adoptStore(
        this.storeFactory ? this.storeFactory(this.dataDir) : new Store(this.dataDir, { autoRecover: this.autoRecoverStore }),
      )
    }
    // If an external caller closed the shared Store directly, re-acquire cleanly. An open one is kept even when it is in
    // no registry: `kovo scan` hands its own in, and a second Store over that directory is refused.
    if (isShared && slot.store.isClosed) {
      const shared = getSharedStoreSlot(this.dataDir, this.autoRecoverStore)
      if (slot.kind === 'maintained') slot.maintenance.stop()
      return this.adoptStore(shared)
    }
    return slot.store
  }

  /** Make `store` this runtime's Store and start its maintenance timers unless they are switched off. */
  private adoptStore(store: Store): Store {
    this.update({ store: { kind: 'bare', store } })
    if (this.maintenanceEnabled && this.autoStartMaintenance) this.addMaintenance(store).start()
    return store
  }

  private addMaintenance(store: Store): StorageMaintenanceController {
    const maintenance = this.createMaintenanceController(store)
    this.update({ store: { kind: 'maintained', store, maintenance } })
    return maintenance
  }

  /** Lazily initialized StorageMaintenanceController owned by this runtime. */
  get maintenance(): StorageMaintenanceController {
    const slot = this.open().store
    return slot.kind === 'maintained' ? slot.maintenance : this.addMaintenance(this.store)
  }

  /** Whether a StorageMaintenanceController has been materialized. */
  hasMaintenance(): boolean {
    return this.storeSlot.kind === 'maintained'
  }

  /** Start the runtime-owned StorageMaintenanceController with `.unref()` timers. */
  startMaintenance(): StorageMaintenanceController | null {
    this.open()
    if (!this.maintenanceEnabled) return null
    const controller = this.maintenance
    controller.start()
    return controller
  }

  /** Stop the runtime-owned StorageMaintenanceController timers if initialized. */
  stopMaintenance(): boolean {
    const slot = this.storeSlot
    if (slot.kind !== 'maintained') return false
    slot.maintenance.stop()
    return true
  }

  private createMaintenanceController(storeInstance: Store): StorageMaintenanceController {
    return new StorageMaintenanceController({
      ...this.maintenanceOptions,
      store: storeInstance,
      dataDir: this.dataDir,
      // The DooD run-scratch parent (`<containerScratchDir>/runs`) is off the data dir: sweep + retain it too.
      scratchDirs: [
        ...(this.maintenanceOptions.scratchDirs ?? []),
        resolveRunScratchParent(this.dataDir, this.maintenanceOptions.env ?? runtimeConfigEnv()),
      ],
      getActiveRunIds: () => this.activeRunIds(),
      // Required production sink: every WAL checkpoint / GC failure is logged (structured) + counted in `health()`.
      onError: (stage, error, health) => {
        const { code, errorName } = health.lastMaintenanceError ?? {}
        const fields = { stage, code, errorName, errorCount: health.errorCount }
        console.warn(`[kovo] storage-maintenance error ${JSON.stringify(fields)}`)
        this.maintenanceOptions.onError?.(stage, error, health)
      },
    })
  }

  /**
   * The per-project scan scheduler, started on the first call. The caller hands in `launchScan`, because starting a
   * scan needs `Execution`, which sits above this module. `dispose()` stops the scheduler before the Store closes.
   * The license is read on every check, so activating, renewing or losing one takes effect without a restart.
   */
  startProjectScheduler(launchScan: LaunchScan): ProjectScheduler {
    const existing = this.open().scheduler
    if (existing.kind === 'built') return existing.value
    const scheduler = new ProjectScheduler({
      client: () => this.store.client,
      launchScan,
      isSchedulerEnabled: () =>
        !this.killSwitch.isActive() && licenseAllows(readLicense(this.store, this.licenseOptions), 'scheduler'),
      dashboardOrigin: this.dashboardOrigin,
      webhookPolicy: { allowLoopback: this.config.safety.allowLoopbackSlackWebhook },
      redactionPolicy: run =>
        loadExportRedactionPolicy(this.store, run, { zdr: undefined, extraSecrets: [], context: 'Slack alert' }),
      now: Date.now,
    })
    this.registerDisposer('project-scheduler', () => scheduler.stop())
    scheduler.start()
    this.update({ scheduler: { kind: 'built', value: scheduler } })
    return scheduler
  }

  /** Whether `store` has been materialized yet (useful for lazy-init assertions). */
  hasStore(): boolean {
    return this.storeSlot.kind !== 'none'
  }

  /** Whether an OobRelay instance has been materialized or attached. */
  hasOobRelay(): boolean {
    return this.state.oob.kind !== 'none'
  }

  /** Whether a CanaryBroker instance has been materialized or attached. */
  hasCanaryBroker(): boolean {
    return 'broker' in this.state.oob
  }

  /** Attach an externally constructed Store if none is attached yet. */
  attachStore(storeInstance: Store): void {
    if (this.open().store.kind === 'none') this.adoptStore(storeInstance)
  }

  /**
   * Authoritative startup crash-recovery contract (`R3-20`):
   *  1. Reconciles persisted SQLite state across ALL 7 `RunStatus` values via `store.recover()`.
   *  2. Combines any stashed pre-attached reclaimed `lab_containers` rows with those reclaimed now.
   *  3. Hands every reclaimed container row to `labRunner.ensureStartupRecovery(store, { persistedContainers })`
   *     so web, CLI, and test entry points never leak Docker lab containers after a crash.
   * Coalesces concurrent calls and is idempotent across restarts (pass `{ force: true }` to re-run).
   * Rejects when the store cannot be recovered, and then the next call tries again.
   */
  startupRecover(options: AppRuntimeStartupRecoveryOptions = {}): Promise<AppRuntimeStartupRecoveryReport> {
    const { recovery } = this.open()
    if (!options.force && recovery.kind === 'built') {
      return recovery.value.then(report => ({ ...report, alreadyRecovered: true }))
    }
    const task = this.performStartupRecover(options)
    const slot = { kind: 'built', value: task } as const
    this.update({ recovery: slot })
    task.catch(() => {
      if (this.state.phase !== 'closed' && this.state.recovery === slot) this.update({ recovery: NONE })
    })
    return task
  }

  /** Step 1 of `startupRecover()`, once per Store. Reclaimed containers wait for the lab step. */
  recoverStore(
    options: Pick<AppRuntimeStartupRecoveryOptions, 'now' | 'force'> = {},
  ): Result<RecoveryReport, StoreRecoveryFailure> {
    this.open()
    return tryResult(
      () => {
        const storeInstance = this.store
        if (!options.force && isStoreStartupRecovered(storeInstance)) return NOTHING_TO_RECOVER
        const report = storeInstance.recover(options.now)
        recordStoreStartupReclaimedContainers(storeInstance, report.reclaimedContainers)
        return report
      },
      cause => ({ kind: 'store_recovery_failed', cause }),
    )
  }

  private async performStartupRecover(
    options: AppRuntimeStartupRecoveryOptions,
  ): Promise<AppRuntimeStartupRecoveryReport> {
    const storeReport = unwrapOrThrow(this.recoverStore(options), storeRecoveryError)
    const storeInstance = this.store
    const dedup = new Map<string, ReclaimedLabContainerRef>()
    for (const ref of consumeStoreStartupReclaimedContainers(storeInstance)) {
      dedup.set(`${ref.runId}\0${ref.containerName}`, ref)
    }
    const reclaimedContainers = [...dedup.values()]
    const labResults = await tryResultAsync(
      () => this.handToLab(storeInstance, reclaimedContainers, options),
      cause => ({ kind: 'lab_reap_failed' as const, cause }),
    )
    return { storeReport, reclaimedContainers, labResults, alreadyRecovered: false }
  }

  /**
   * Hand off any unconsumed startup-reclaimed `lab_containers` (stashed at `Store` open)
   * to `labRunner` WITHOUT re-running `store.recover()`, so live runs created after startup
   * are never paused by `Execution.start()`.
   */
  async reapStartupLabContainers(
    options: Pick<AppRuntimeStartupRecoveryOptions, 'labRunner' | 'includeLiveOwners'> = {},
  ): Promise<LabRecoveryResult[]> {
    const slot = this.storeSlot
    if (slot.kind === 'none') return []
    const stashed = consumeStoreStartupReclaimedContainers(slot.store)
    if (stashed.length === 0) return []
    return await this.handToLab(slot.store, stashed, options)
  }

  private async handToLab(
    storeInstance: Store,
    persistedContainers: ReclaimedLabContainerRef[],
    { labRunner = getSharedLabRunner(), includeLiveOwners }: AppRuntimeStartupRecoveryOptions,
  ): Promise<LabRecoveryResult[]> {
    const labOpts = { persistedContainers, ...(includeLiveOwners !== undefined ? { includeLiveOwners } : {}) }
    if (labRunner.recoverOnStartup) return await labRunner.recoverOnStartup(storeInstance, labOpts)
    if (labRunner.ensureStartupRecovery) return await labRunner.ensureStartupRecovery(storeInstance, labOpts)
    return []
  }

  /**
   * Register a shutdown disposer (e.g. `Execution.stop()`) executed during `AppRuntime.dispose()`
   * BEFORE active RunContexts, OOB relay/broker, and Store are closed.
   */
  registerDisposer(name: string, disposeFn: () => void | Promise<void>): () => void {
    const key = name.trim() || `disposer-${this.disposers.size + 1}`
    if (this.isDisposed) {
      try { void Promise.resolve(disposeFn()).catch(() => undefined) } catch { /* ignore */ }
      return () => {}
    }
    this.disposers.set(key, disposeFn)
    return () => {
      if (this.disposers.get(key) === disposeFn) {
        this.disposers.delete(key)
      }
    }
  }

  /** Lazily initialized durable OOB relay owned by this runtime. */
  get oob(): OobRelay {
    const slot = this.open().oob
    switch (slot.kind) {
      case 'none': {
        const relay = new OobRelay({ directory: this.dataDir })
        this.update({ oob: { kind: 'relay', relay } })
        return relay
      }
      case 'broker':
        return slot.broker.oob
      case 'relay':
      case 'split':
        return slot.relay
      default:
        return assertNever(slot)
    }
  }

  /** Lazily initialized CanaryBroker owned by this runtime. */
  get canaryBroker(): CanaryBroker {
    const { store, oob } = this.open()
    if ('broker' in oob) return oob.broker
    const broker = new CanaryBroker({
      ...(store.kind === 'none' ? {} : { storage: store.store }),
      ...(oob.kind === 'relay' ? { oobRelay: oob.relay } : { oobDirectory: this.dataDir }),
    })
    this.update({ oob: { kind: 'broker', broker } })
    return broker
  }

  /** Attach an externally constructed OobRelay so `RunContext` and `dispose()` manage its lifecycle. */
  attachOobRelay(relay: OobRelay): void {
    const { oob } = this.open()
    this.update({ oob: oobSlot('broker' in oob ? oob.broker : undefined, relay) })
  }

  /** Attach an externally constructed CanaryBroker so `RunContext` and `dispose()` manage its lifecycle. */
  attachCanaryBroker(broker: CanaryBroker): void {
    this.update({ oob: { kind: 'broker', broker } })
  }

  /** Compose `Execution`'s long-lived services (composition root: `app/compose/compose-app.ts`). */
  composeExecutionServices(storage: Store, overrides: ExecutionServiceOverrides, createBroker: BrokerFactory): ExecutionServices {
    return composeExecutionServices(storage, this, overrides, createBroker)
  }

  /** Compose a run's ONE frozen `RunGraph` (composition root: `app/compose/compose-run.ts`). */
  composeRun(deps: RunComposeDeps, run: Run): LiveRunGraph {
    return composeRun(deps, run)
  }

  /** Register an SSE revocation callback fired synchronously when `killSwitch` trips. */
  registerSseRevocation(listener: (state: KillSwitchState) => void): () => void {
    return this.killSwitch.onSseRevocation(listener)
  }

  /** Create and register a mandatory per-run `RunContext` chained to `this.killSwitch`. */
  createRunContext(
    runId: string,
    opts: Omit<RunContextOptions, 'runId' | 'killSwitch' | 'onDispose'> = {},
  ): RunContext {
    this.open()
    const validRunId = assertValidRunId(runId, 'AppRuntime.createRunContext')
    if (this.runs.has(validRunId)) {
      throw new Error(`RunContext for runId "${validRunId}" already exists.`)
    }
    const ctx = new RunContext({
      ...opts,
      runId: validRunId,
      killSwitch: this.killSwitch,
      ...(opts.defaultDrainTimeoutMs === undefined && this.defaultDrainTimeoutMs !== undefined
        ? { defaultDrainTimeoutMs: this.defaultDrainTimeoutMs }
        : {}),
      onDispose: disposedRunId => {
        if (this.runs.get(disposedRunId) === ctx) {
          this.runs.delete(disposedRunId)
        }
      },
    })
    ctx.registerResource('oob:unsubscribe', () => {
      const { oob } = this.state
      if ('broker' in oob) oob.broker.unsubscribeRun(validRunId)
      else if (oob.kind === 'relay') oob.relay.unsubscribeRun(validRunId)
    })
    this.runs.set(validRunId, ctx)
    return ctx
  }

  /** Look up an active `RunContext` by `runId`, returning `undefined` if not registered. */
  getRunContext(runId: string): RunContext | undefined {
    if (typeof runId !== 'string') return undefined
    const trimmed = runId.trim()
    if (!trimmed || trimmed.toLowerCase() === 'default') return undefined
    return this.runs.get(trimmed)
  }

  /** Require an active `RunContext` for `runId` (throws on invalid/default or unregistered `runId`). */
  requireRunContext(runId: string): RunContext {
    const validRunId = assertValidRunId(runId, 'AppRuntime.requireRunContext')
    const ctx = this.runs.get(validRunId)
    if (!ctx) {
      throw new Error(`RunContext not found for runId "${validRunId}".`)
    }
    return ctx
  }

  /** Drain and dispose a single `RunContext` by `runId`, removing it from `this.runs`. */
  async disposeRunContext(runId: string, timeoutMs?: number): Promise<RunDrainReport | null> {
    const ctx = this.getRunContext(runId)
    if (!ctx) return null
    return await ctx.drainAndDispose(timeoutMs)
  }

  activeRunIds(): string[] {
    return [...this.runs.keys()]
  }

  get isDisposed(): boolean {
    return this.state.phase === 'closed'
  }

  /**
   * Deterministic graceful shutdown:
   *  1. Drain and dispose all active `RunContext`s via `Promise.allSettled`.
   *  2. Stop & close OOB listeners/relay if initialized.
   *  3. Close the owned `Store` if initialized.
   *  4. Remove this runtime from the process-wide registry if registered.
   */
  dispose(options: { timeoutMs?: number } = {}): Promise<AppRuntimeDisposeReport> {
    if (this.state.phase !== 'live') {
      return this.state.report.then(report => ({ ...report, alreadyDisposed: true }))
    }
    // Still `live` until the first wait: a run's abort listener that calls `dispose()` starts a second shutdown.
    const report = this.performDispose(options.timeoutMs)
    this.state = { ...this.open(), phase: 'closing', report }
    return report
  }

  private async performDispose(timeoutMs?: number): Promise<AppRuntimeDisposeReport> {
    const errors: string[] = []
    const registeredDisposers = [...this.disposers.entries()].reverse()
    this.disposers.clear()
    if (registeredDisposers.length > 0) {
      const disposerOutcomes = await Promise.allSettled(
        registeredDisposers.map(([, fn]) => Promise.resolve().then(() => fn())),
      )
      for (let i = 0; i < disposerOutcomes.length; i += 1) {
        const outcome = disposerOutcomes[i]!
        if (outcome.status === 'rejected') {
          const [name] = registeredDisposers[i]!
          errors.push(`disposer(${name}): ${outcome.reason instanceof Error ? outcome.reason.message : String(outcome.reason)}`)
        }
      }
    }

    const activeContexts = [...this.runs.values()]
    const runOutcomes = await Promise.allSettled(
      activeContexts.map(ctx => ctx.drainAndDispose(timeoutMs)),
    )
    const runReports: RunDrainReport[] = []
    for (const outcome of runOutcomes) {
      if (outcome.status === 'fulfilled') {
        runReports.push(outcome.value)
      } else {
        errors.push(`run-dispose: ${outcome.reason instanceof Error ? outcome.reason.message : String(outcome.reason)}`)
      }
    }
    this.runs.clear()

    let oobClosed = false
    const { oob } = this.state
    if (oob.kind !== 'none') {
      this.update({ oob: NONE })
      const oobTasks: Array<Promise<unknown>> = []
      if ('broker' in oob) {
        oobTasks.push(Promise.resolve().then(() => oob.broker.stop()))
        oobTasks.push(Promise.resolve().then(() => oob.broker.closeOob()))
      } else {
        oobTasks.push(Promise.resolve().then(() => oob.relay.close()))
      }
      const oobOutcomes = await Promise.allSettled(oobTasks)
      for (const outcome of oobOutcomes) {
        if (outcome.status === 'rejected') {
          errors.push(`oob-close: ${outcome.reason instanceof Error ? outcome.reason.message : String(outcome.reason)}`)
        }
      }
      oobClosed = true
    }

    let maintenanceStopped = false
    const slot = this.storeSlot
    if (slot.kind === 'maintained') {
      const { store, maintenance: maint } = slot
      this.update({ store: { kind: 'bare', store } })
      try {
        maint.stop()
        maintenanceStopped = true
        const { errorCount, lastMaintenanceError: last } = maint.health()
        if (last) errors.push(`maintenance: ${errorCount} background error(s); last ${last.stage}/${last.code} at ${last.at}`)
      } catch (err) {
        errors.push(`maintenance-stop: ${err instanceof Error ? err.message : String(err)}`)
      }
    }

    let storeClosed = false
    if (slot.kind !== 'none') {
      this.update({ store: NONE })
      try {
        const closed = slot.store.close()
        storeClosed = true
        if (isErr(closed)) errors.push(describeStoreCloseFailure(closed.error))
      } catch (err) {
        errors.push(`store-close: ${err instanceof Error ? err.message : String(err)}`)
      }
    }

    // A second shutdown (see `dispose()`) can find the runtime closed already.
    if (this.state.phase === 'closing') this.state = { phase: 'closed', report: this.state.report, oob: this.state.oob }
    const registry = getAppRuntimeRegistry()
    if (registry.get(this.dataDir) === this) {
      registry.delete(this.dataDir)
    }

    return {
      dataDir: this.dataDir,
      runsDisposed: runReports.length,
      runReports,
      oobClosed,
      maintenanceStopped,
      storeClosed,
      errors,
      alreadyDisposed: false,
    }
  }

  /** The Store part in any phase: a closed runtime has none. */
  private get storeSlot(): StoreSlot {
    return this.state.phase === 'closed' ? NONE : this.state.store
  }

  /** The state while parts may still be read and built: until `dispose()` has finished, not until it is called. */
  private open(): Exclude<RuntimeState, { phase: 'closed' }> {
    if (this.state.phase === 'closed') throw new Error('AppRuntime has been disposed.')
    return this.state
  }

  private update(parts: Partial<Parts>): void {
    this.state = { ...this.open(), ...parts }
  }
}

/**
 * Obtain the single shared `AppRuntime` composition root for `dataDir` (defaults to `dataDirectory()`).
 * Uses one process-wide registry (`Symbol.for('kovo.appRuntime')`) so Vite SSR (`src/server.ts`)
 * and Node ESM (`scripts/serve.ts`) share identical `AppRuntime`, `Store`, and `GlobalKillSwitch`.
 */
export function getAppRuntime(options: AppRuntimeOptions = {}): AppRuntime {
  const dir = resolve(options.dataDir ?? dataDirectory())
  const registry = getAppRuntimeRegistry()
  const existing = registry.get(dir)
  if (existing && !existing.isDisposed) {
    if (options.store && !existing.hasStore()) {
      existing.attachStore(options.store)
    }
    if (options.canaryBroker && !existing.hasCanaryBroker()) {
      existing.attachCanaryBroker(options.canaryBroker)
    } else if (options.oobRelay && !existing.hasOobRelay()) {
      existing.attachOobRelay(options.oobRelay)
    }
    const ksOpts: KillSwitchOptions = {
      ...(options.killSwitchOptions ?? {}),
      ...(options.killSwitchFilePath !== undefined ? { filePath: options.killSwitchFilePath } : {}),
    }
    if (Object.keys(ksOpts).length > 0) {
      existing.killSwitch.configure(ksOpts)
    }
    return existing
  }
  const created = new AppRuntime({
    ...options,
    dataDir: dir,
    killSwitch: options.killSwitch ?? globalKillSwitch,
    useSharedStoreRegistry: options.useSharedStoreRegistry ?? true,
  })
  registry.set(dir, created)
  return created
}

/** For callers that cannot go on without a recovered store. */
export function storeRecoveryError({ cause }: StoreRecoveryFailure): Error {
  const detail = cause instanceof Error ? cause.message : String(cause)
  return new Error(`Crash recovery of the store failed, so no scan can run: ${detail}`, { cause })
}

/** Thin backward-compatible delegate returning the active `AppRuntime`'s `Store`. */
export function store(): Store {
  return getAppRuntime().store
}

export {
  assertValidRunId,
  configureGlobalKillSwitch,
  GlobalKillSwitch,
  globalKillSwitch,
  InvalidRunIdError,
  KillSwitchTrippedError,
  RunContext,
  StorageMaintenanceController,
  Store,
}
export type { KillSwitchOptions, KillSwitchState, RunContextOptions, RunDrainReport, StorageMaintenanceOptions }
