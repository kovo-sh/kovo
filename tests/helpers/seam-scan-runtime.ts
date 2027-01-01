/**
 * The ONE test harness that drives a `KovoScanRuntime` over the PRODUCTION in-process spine (RETIRE-ARENA-FAKE-HOST
 * Stage 3): a real `createInProcessExecutionSeam` (fresh `$0` Store, real `RequestBroker`, `PersonaAuthManager` and
 * `CanaryBroker`, `local-lab` grant) bound through `buildCodingSwarmRuntimeFromSeam` — the exact runtime `runCell`
 * hands an engine. Tests that used the retired test-only shadow host (`app/kovo-scan-runtime*`) declare the same
 * persona header / cookie wires here; every persona's tenant and role are explicit (never inferred from its id).
 *
 * Lives under `tests/` (never `src/`): no production module may import a test factory.
 */
import type {
  ProveForkUniversePort,
  ProvePlaneCapturePort,
} from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { rmSync } from 'node:fs'
import { join } from 'node:path'
import { maxRpsPerOriginCeiling } from '../../src/domain/primitives.ts'
import {
  createInProcessExecutionSeam,
  type InProcessExecutionSeam,
  type InProcessExecutionSeamOptions,
  type InProcessPersonaConfig,
} from '../../src/server/app/in-process-execution-seam.ts'
import { poolReauthOf } from '../../src/server/app/compose/compose-app.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import type { ObservedCustodyManifest } from '../../src/server/boundary/custody/vault-types.ts'
import { ScopedBrowser } from '../../src/server/boundary/browser/scoped-browser.ts'
import { type BrokerOptions, RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import type { RuntimeWireTemplate } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import type { SeamFsSentinelBinding } from '../../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  buildCodingSwarmRuntimeFromSeam,
  type SeamCodingSwarmRuntime,
} from '../../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { WorkerShellPool } from '../../src/server/engine/worker-shell-pool.ts'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import { holdEnv } from './env-hold.ts'
import { Store } from '../../src/server/store.ts'
import { SOURCE_REPO_DIR } from './source-repo.ts'
import { storeScratchDir } from './store-scratch-root.ts'
import { openPrimedStore } from './store-template.ts'

/** Inert `$0` loopback profile: the seam requires one enabled model profile; no test turn ever reaches it. */
const INERT_PROFILE = {
  name: 'Seam-Scan-Inert',
  endpoint: 'http://127.0.0.1:9/v1',
  model: 'kovo-seam-scan-inert',
  protocol: 'responses' as const,
  key: 'sk-seam-scan-inert-0000000000000000',
  priority: 100,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

/** One declared persona: credential headers and / or cookies plus its attested principal. */
export interface SeamScanPersonaWire {
  readonly headers?: Readonly<Record<string, string>>
  readonly cookies?: Readonly<Record<string, string>>
  readonly tenant?: string | null
  readonly role?: string | null
  /** The operator's typed privilege the host attests on every hop; absent = a role label only (unattested). */
  readonly privilege?: InProcessPersonaConfig['privilege']
  /** How the persona gets a new credential when its session ended; absent = it cannot. */
  readonly mint?: Extract<InProcessPersonaConfig['reauth'], { kind: 'remint' }>['mint']
  /** The operator-declared identity a static credential stands for; absent = the host attests none. */
  readonly principalIdentifier?: string
  /** The page the persona's sign-in is checked on (`--verify-path`); absent = none. */
  readonly verifyPath?: string
  /** Grid privilege tier (default `mid`); the prove host reads only `tenant` + `role`. */
  readonly privilegeTier?: InProcessPersonaConfig['privilegeTier']
}

export interface SeamScanRuntimeOptions {
  readonly target: string
  readonly personas?: Readonly<Record<string, SeamScanPersonaWire>>
  /** The source checkout, CoW-mounted under the run's `/repos` root; absent => `SOURCE_REPO_DIR`. */
  readonly repoDir?: string
  /** `true`: the operator gave the run no source to read (only for a case about exactly that). */
  readonly withoutSource?: true
  readonly fsSentinel?: SeamFsSentinelBinding
  /** `host_process`: the target is a plain process of this host (no lab forks it); absent => the cell's `unattested`. */
  readonly targetHosting?: InProcessExecutionSeamOptions['targetHosting']
  /**
   * P5C: a test-owned lab fork universe (`kovo.fork` / a `kovo.sync` probe) layered onto the bridged seam, standing in for
   * the live session's `LabRunner.forkPortFor`; absent => the in-process cell's own `unavailable` binding.
   */
  readonly forkUniverse?: ProveForkUniversePort
  /** The run's lab ext capture planes (physical sensor journal + exec observer fence); default: the cell's own. */
  readonly planeCaptures?: ProvePlaneCapturePort
  readonly seedTemplates?: readonly RuntimeWireTemplate[]
  readonly capabilityTier?: 0 | 1 | 2 | 3
  readonly goal?: string
  readonly maxDurationMs?: number
  /** Shared listening canary broker (OOB custody tests); absent => a fresh per-cell broker. */
  readonly canaryBroker?: CanaryBroker
  /** Bind a real `ScopedBrowser` over the cell's broker (`kovo.browser`, live pages); absent => browser unbound. */
  readonly browser?: boolean
  /** More origins the operator approved for the run, beside `target`; absent => the target alone. */
  readonly siblingOrigins?: readonly string[]
  /** What each persona's sign-in capture recorded, by persona id; absent => no sign-in was captured. */
  readonly custodyManifests?: Readonly<Record<string, ObservedCustodyManifest>>
  /** Where the broker finds a host; absent => every host is 127.0.0.1. */
  readonly resolve?: BrokerOptions['resolve']
  /** The broker's upstream-login mint (session-ending rounds re-mint a persona per round); absent => none. */
  readonly mintIsolatedSession?: BrokerOptions['mintIsolatedSession']
  /** The run's money; absent => $1. */
  readonly budgetUsd?: number
  /** The Docker boundary of the run's worker containers; absent => every worker runs on host-only scratch. */
  readonly workerShellPool?: WorkerShellPool
}

export interface SeamScanRuntime extends SeamCodingSwarmRuntime {
  readonly cell: InProcessExecutionSeam
  /** The cell's session pool, which a hosted run's renewal clock drives. */
  readonly sessions: PersonaAuthManager['sessions']
  /** Bridge counters merged over the cell's `seam.in_process.*` counters (live until `dispose()`). */
  counters(): Readonly<Record<string, number>>
  /** Close the bridge, then the cell, its broker, Store and data dir (idempotent). */
  dispose(): Promise<void>
}

/**
 * A suite-shared Store (primed, inert profile saved once) + a started CanaryBroker, created once in `before()` and
 * reused by every `createSeamScanRuntimeOnHost({ kind: 'shared', host }, ...)` cell. Each cell still owns its own
 * project, run, RequestBroker, persona custody and bridge; `dispose()` here stops the listener and removes the Store.
 */
export interface SeamScanSharedHost {
  readonly storage: Store
  readonly canaryBroker: CanaryBroker
  dispose(): Promise<void>
}

/** Where a cell's Store + CanaryBroker come from: minted per call (and torn down with it), or a suite-shared host. */
export type SeamScanHostChoice =
  | { readonly kind: 'fresh' }
  | { readonly kind: 'shared'; readonly host: SeamScanSharedHost }

/** Loopback lab targets are admitted while any seam host or cell is live (released on its `dispose()`). */
const LOCAL_LAB_ENV = { KOVO_ALLOW_LOCAL_LAB: '1' } as const

/** Mint one shared host: a primed Store with the inert profile and a CanaryBroker whose listener is already running. */
export async function createSeamScanSharedHost(): Promise<SeamScanSharedHost> {
  const env = holdEnv(LOCAL_LAB_ENV)
  const dataDir = storeScratchDir('kovo-seam-scan-shared-')
  const storage = openPrimedStore(dataDir)
  const canaryBroker = new CanaryBroker({ storage })
  const dispose = async (): Promise<void> => {
    try {
      await canaryBroker.stopListener()
      canaryBroker.closeOob()
    } finally {
      storage.close()
      rmSync(dataDir, { recursive: true, force: true })
      env[Symbol.dispose]()
    }
  }
  try {
    await saveModelProfile(INERT_PROFILE, storage, { skipConnectionCheck: true })
    await canaryBroker.startListener({ host: '127.0.0.1', port: 0 })
  } catch (err) {
    await dispose()
    throw err
  }
  return { storage, canaryBroker, dispose }
}

/** The cell's Store + CanaryBroker for `choice`, and the teardown it owns (none for a shared host). */
async function cellHost(
  choice: SeamScanHostChoice,
  canaryOverride: CanaryBroker | undefined,
): Promise<{ storage: Store; canaryBroker: CanaryBroker; release: () => void }> {
  switch (choice.kind) {
    case 'shared':
      return { ...choice.host, release: () => {} }
    case 'fresh': {
      const dataDir = storeScratchDir('kovo-seam-scan-')
      const storage = openPrimedStore(dataDir)
      const release = (): void => {
        storage.close()
        rmSync(dataDir, { recursive: true, force: true })
      }
      try {
        await saveModelProfile(INERT_PROFILE, storage, { skipConnectionCheck: true })
      } catch (err) {
        release()
        throw err
      }
      return { storage, canaryBroker: canaryOverride ?? new CanaryBroker({ storage }), release }
    }
    default:
      return assertNever(choice, 'SeamScanHostChoice')
  }
}

function personaConfig(id: string, wire: SeamScanPersonaWire): InProcessPersonaConfig {
  const headers = Object.entries(wire.headers ?? {})
  const cookies = Object.entries(wire.cookies ?? {})
  const principal = {
    id,
    tenantId: wire.tenant ?? 'unresolved',
    role: wire.role ?? 'member',
    privilegeTier: wire.privilegeTier ?? 'mid',
    privilege: wire.privilege ?? null,
    ...(wire.principalIdentifier !== undefined
      ? { principalIdentifier: wire.principalIdentifier }
      : {}),
    ...(wire.verifyPath !== undefined ? { verifyPath: wire.verifyPath } : {}),
    ...(wire.mint !== undefined ? { reauth: { kind: 'remint' as const, mint: wire.mint } } : {}),
  } as const
  if (cookies.length > 0)
    return {
      ...principal,
      authKind: 'cookie',
      secret: cookies.map(([k, v]) => `${k}=${v}`).join('; '),
      ...(headers.length > 0 ? { extraHeaders: Object.fromEntries(headers) } : {}),
    }
  const [primary, ...extra] = headers
  if (!primary) throw new Error(`seam-scan-runtime: persona '${id}' declares no credential`)
  const [name, value] = primary
  const scheme =
    name.toLowerCase() === 'authorization' ? /^(bearer|basic)\s+(.+)$/i.exec(value) : null
  const extraHeaders = extra.length > 0 ? { extraHeaders: Object.fromEntries(extra) } : {}
  if (scheme?.[1]?.toLowerCase() === 'bearer')
    return { ...principal, authKind: 'bearer', secret: scheme[2]!, ...extraHeaders }
  if (scheme) return { ...principal, authKind: 'basic', secret: value, ...extraHeaders }
  return { ...principal, authKind: 'header', headerName: name, secret: value, ...extraHeaders }
}

/**
 * Open a cell whose project lists `seeds` beside its target. The cell creates its project before it first waits, so the
 * store is its own again once `open` has returned its promise.
 */
function withSeeds<T>(
  storage: Store,
  seeds: readonly string[],
  open: () => Promise<T>,
): Promise<T> {
  if (seeds.length === 0) return open()
  const createProject = storage.createProject.bind(storage)
  storage.createProject = input => createProject({ ...input, seeds: [...input.seeds, ...seeds] })
  try {
    return open()
  } finally {
    Reflect.deleteProperty(storage, 'createProject')
  }
}

/** Bind one real in-process seam + bridge runtime over `opts.target` on a fresh Store (callers MUST `dispose()` it). */
export async function createSeamScanRuntime(
  opts: SeamScanRuntimeOptions,
): Promise<SeamScanRuntime> {
  return await createSeamScanRuntimeOnHost({ kind: 'fresh' }, opts)
}

/** {@link createSeamScanRuntime} with an explicit Store / CanaryBroker source (callers MUST `dispose()` it). */
export async function createSeamScanRuntimeOnHost(
  choice: SeamScanHostChoice,
  opts: SeamScanRuntimeOptions,
): Promise<SeamScanRuntime> {
  if (choice.kind === 'shared' && opts.canaryBroker)
    throw new Error('seam-scan-runtime: a shared host already owns its CanaryBroker')
  const env = holdEnv(LOCAL_LAB_ENV)
  try {
    return await bindSeamScanRuntime(choice, opts, env)
  } catch (err) {
    env[Symbol.dispose]()
    throw err
  }
}

/** The cell behind {@link createSeamScanRuntimeOnHost}; its `dispose()` releases `env` last. */
async function bindSeamScanRuntime(
  choice: SeamScanHostChoice,
  opts: SeamScanRuntimeOptions,
  env: Disposable,
): Promise<SeamScanRuntime> {
  const { storage, canaryBroker, release: removeStore } = await cellHost(choice, opts.canaryBroker)
  const personaAuth = new PersonaAuthManager()
  let cell: InProcessExecutionSeam
  // Caller-composed (not cell-owned): the warm pooled Chromium lives until this runtime closes it.
  let browser: ScopedBrowser | null = null
  const closeBrowser = async (): Promise<void> => await browser?.close()
  try {
    const broker = new RequestBroker({
      storage,
      canaryBroker,
      resolve: opts.resolve ?? (async () => [{ address: '127.0.0.1', family: 4 }]),
      ...(opts.mintIsolatedSession ? { mintIsolatedSession: opts.mintIsolatedSession } : {}),
    })
    // As `Execution` wires its own broker: every re-login goes through the pool.
    broker.setReauth(poolReauthOf(personaAuth))
    cell = await withSeeds(storage, opts.siblingOrigins ?? [], () =>
      createInProcessExecutionSeam({
        storage,
        repo: opts.withoutSource
          ? { kind: 'blackbox' }
          : { kind: 'whitebox', repoDir: opts.repoDir ?? SOURCE_REPO_DIR },
        services: {
          broker,
          personaAuth,
          canaryBroker,
          ...(opts.browser ? { browser: (browser = new ScopedBrowser(broker, { storage })) } : {}),
        },
        target: opts.target,
        environment: 'local-lab',
        capabilityTier: opts.capabilityTier ?? 3,
        goal: opts.goal ?? 'Seam scan runtime test cell',
        personas: Object.entries(opts.personas ?? {}).map(([id, wire]) => personaConfig(id, wire)),
        budgetUsd: opts.budgetUsd ?? 1,
        maxRpsPerOrigin: maxRpsPerOriginCeiling,
        maxDurationMs: opts.maxDurationMs ?? 60_000,
        signal: new AbortController().signal,
        ...(opts.fsSentinel ? { fsSentinel: opts.fsSentinel } : {}),
        ...(opts.targetHosting ? { targetHosting: opts.targetHosting } : {}),
        ...(opts.seedTemplates ? { seedTemplates: opts.seedTemplates } : {}),
      }),
    )
  } catch (err) {
    await closeBrowser().finally(removeStore)
    throw err
  }
  let bridge: ReturnType<typeof buildCodingSwarmRuntimeFromSeam>
  try {
    const { swarmRuntime } = cell.seam
    for (const [id, custodyManifest] of Object.entries(opts.custodyManifests ?? {})) {
      const persona = swarmRuntime?.personas?.get(id)
      if (!persona)
        throw new Error(`seam-scan-runtime: no persona '${id}' to hold a sign-in capture`)
      persona.custodyManifest = custodyManifest
    }
    const seam =
      opts.forkUniverse || opts.planeCaptures || opts.workerShellPool
        ? {
            ...cell.seam,
            ...(opts.workerShellPool && swarmRuntime
              ? { swarmRuntime: { ...swarmRuntime, workerShellPool: opts.workerShellPool } }
              : {}),
            ...(opts.forkUniverse ? { v9ForkUniverse: opts.forkUniverse } : {}),
            ...(opts.planeCaptures ? { v9PlaneCaptures: opts.planeCaptures } : {}),
          }
        : cell.seam
    bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: cell.run.id })
  } catch (err) {
    await cell.dispose().finally(closeBrowser).finally(removeStore)
    throw err
  }
  let disposed: Promise<void> | null = null
  const dispose = (): Promise<void> =>
    (disposed ??= (async () => {
      try {
        await bridge.close()
      } finally {
        try {
          await cell.dispose()
        } finally {
          await closeBrowser()
            .finally(removeStore)
            .finally(() => env[Symbol.dispose]())
        }
      }
    })())
  const { broker } = bridge.runtime
  return Object.assign(Object.create(null) as object, bridge.runtime, {
    // The seam broker takes absolute URLs (the engine's own requests always are); tests may pass target-relative ones.
    broker: {
      ...broker,
      send: (persona, req) =>
        broker.send(persona, { ...req, url: new URL(req.url, opts.target).href }),
    } satisfies SeamCodingSwarmRuntime['broker'],
    cell,
    sessions: personaAuth.sessions,
    counters: () => ({ ...cell.counters(), ...bridge.snapshot().counters }),
    dispose,
  }) as SeamScanRuntime
}
