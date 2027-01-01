/**
 * In-process execution seam (Council #42 W0-04): ONE engine cell's real `V9Option7ExecutionSeam`, composed through the
 * SAME production spine `Execution` uses — never a second seam implementation:
 *
 *   declared personas + target -> `Store` project / persona vault / approved run (domain schemas, domain defaults)
 *     -> `composeRun` (run graph: broker, `FindingSink` slot, breaker, wire vault) -> `openRunSession` (grant, custody)
 *     -> `buildV9LiveSeam` (broker transport, kernel `verifyFinding`, fact log, durable transcript, browser / REPL ports)
 *
 * The one difference from a hosted run: persona privilege / tenant / role are the caller's DECLARED configuration. The
 * session's handle-classified principals (`projectV9Principals`) are replaced by the declared ones before the seam is
 * built, so the broker's principal tiers, the arm scope and the persona ledger never guess from a handle.
 *
 * Ports are bound exactly as a hosted run binds them (Council #43 W0-05): the white-box repo is mounted under the
 * project's `/repos` root (the session resolves it like any synced repo; black-box mounts none), and the run's ONE
 * `ScopedBrowser` is grant-bound by the shared `bindLiveSeamBrowser` (it backs the prove host's `kovo.browser`). `seam.browser_bound` / `seam.in_process.repo_*` report what was bound.
 *
 * A `local-lab` cell leases the canary broker's OOB listener (started here when no caller has started it, bound where
 * `KOVO_CANARY_HOST` / `KOVO_CANARY_PORT` / `KOVO_CANARY_PUBLIC_URL` say, else strict loopback `127.0.0.1:0`).
 * `dispose()` drains the run session + graph scope, releases the run's host-held state exactly as `Execution`'s
 * `RunActor` does ({@link releaseRunHostState}), removes the cell's repo mount and releases that listener lease
 * (idempotent); every per-cell counter lives on the returned handle.
 */
import { randomUUID } from 'node:crypto'
import { constants as fsConstants, cpSync, mkdirSync, rmSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import {
  createPersona,
  newProject,
  projectEnvironment,
  newRun,
  runCommand,
  type PersonaPlantedRow,
} from '../../domain.ts'
import type { PersonaPrivilege } from '../../domain/persona.ts'
import { maxRpsPerOriginCeiling } from '../../domain/primitives.ts'
import {
  basicAuthorizationValue,
  normalizePersonaExtraHeaders,
} from '../boundary/custody/persona-extra-headers.ts'
import type { PersonaReauth } from '../boundary/transport/persona-auth-custody.ts'
import { createProjectPersona } from '../boundary/custody/vault.ts'
import {
  assertNever,
  resolveCodingSwarmSeamContract,
  type CodingSwarmSeamContract,
} from '../engine/coding-swarm/seam-contracts.ts'
import { isReplaySafeReadMethod } from '../core/http/method-semantics.ts'
import { composeSafeCpFilter } from '../core/safe-cp-filter.ts'
import { leaseLocalLabCanaryListener } from './local-lab-canary-listener.ts'
import type { RuntimeWireTemplate } from '../core/ports/kovo-scan-runtime.ts'
import type { SeamFsSentinelBinding } from '../engine/coding-swarm/seam-kernel-port.ts'
import type { V9Option7ExecutionSeam } from '../engine/index.ts'
import { buildV9LiveSeam, type LiveSeamLlmBinding } from '../engine/live-adapters.ts'
import type { GridPersonaPrincipal, GridPrincipal, GridRoute } from '../engine/proxy-grid.ts'
import { wireTemplateIdentity } from '../protocol/operation-key.ts'
import { sealRunEgress } from '../orchestration/run-egress-seal.ts'
import { openRunSession, type RunSession } from '../orchestration/run-session.ts'
import {
  createLlmTurnSource,
  createNullTurnSource,
  sessionSeamRunFields,
} from '../orchestration/run-session-turn-sources.ts'
import { releaseScopedBrowserForRun } from '../orchestration/browser-lifecycle.ts'
import { disposePrincipalCustodyStore } from '../boundary/custody/principal.ts'
import { disposeRunScope } from '../run-disposers.ts'
import { noLabForkPort } from '../runtime/lab/lab-no-lab-fork-port.ts'
import { isAttachableOrigin } from '../runtime/lab/target-log-reader.ts'
import { listMountedRepos, projectReposDir } from '../remediation/github-connector.ts'
import { privateModelProfiles, selectProfilePool } from '../runtime/llm/model-settings.ts'
import { lookupRunTokenTelemetry, runLlmTelemetryCounters } from '../runtime/llm/token-telemetry.ts'
import type { Run, Store, StorePart } from '../store.ts'
import { composeRun, type RunComposeDeps } from './compose/compose-run.ts'
import { bindPoolRelogins, unrecoverableOf } from './in-process-relogin.ts'

/** One declared persona: credentials plus the operator-attested principal metadata (never inferred from `id`). */
export interface InProcessPersonaConfig {
  readonly id: string
  readonly tenantId: string
  readonly role: string
  readonly privilegeTier: Exclude<GridPrincipal['privilegeTier'], 'anon'>
  readonly multiTenant?: boolean
  /**
   * The operator's typed privilege, vaulted exactly as a hosted persona's: the host attests it on every hop this persona
   * sends. Absent resolves explicitly to unattested (the `role` label alone never attests one).
   */
  readonly privilege?: PersonaPrivilege | null
  /** `basic` is stored as the `Authorization` header persona (`user:pass` is encoded; a pre-encoded value passes). */
  readonly authKind: 'bearer' | 'cookie' | 'header' | 'basic'
  readonly headerName?: string
  readonly secret: string
  /** The operator-attested identity a static credential represents. */
  readonly principalIdentifier?: string
  /** The page this persona's sign-in is checked on (`--verify-path`); absent = none. */
  readonly verifyPath?: string
  /** Static headers sent beside the primary credential (validated by `normalizePersonaExtraHeaders`). */
  readonly extraHeaders?: Readonly<Record<string, string>>
  /**
   * How a dead session of this persona recovers (`remint` = sign in again through the session pool). Absent
   * resolves explicitly to `static_unrecoverable` ({@link personaReauth}): a declared static secret cannot re-mint.
   */
  readonly reauth?: PersonaReauth
  /**
   * The persona's host-attested DB-plant custody ({@link PersonaSeedCustody}). Absent resolves explicitly to
   * `unseeded` ({@link personaSeedCustody}): a declared static persona owns no planted row.
   */
  readonly seedCustody?: PersonaSeedCustody
}

/**
 * A persona's DB-plant custody: `db_planted` carries the canary `markers` the lab `DbPlant` inserted for it plus the
 * `{ plaintext, table, pk }` row handle of each (vaulted as the persona's `canaryMarkers` + `plantedRows` sidecar, the
 * pk the tenancy kernel binds as the planted object's id); `unseeded` plants nothing.
 */
export type PersonaSeedCustody =
  | { readonly kind: 'unseeded' }
  | {
      readonly kind: 'db_planted'
      readonly markers: readonly string[]
      readonly rows: readonly PersonaPlantedRow[]
    }

/** The persona's required seed-custody ADT: its declared `seedCustody`, else the explicit `unseeded` default. */
function personaSeedCustody(p: InProcessPersonaConfig): PersonaSeedCustody {
  return p.seedCustody ?? { kind: 'unseeded' }
}

/**
 * Vault inputs of a persona's seed custody. Fail fast (never a silent vault-side drop): a `db_planted` custody needs
 * >= 1 row, and every row must name exactly one of its own markers.
 */
function vaultSeedCustody(p: InProcessPersonaConfig): {
  readonly canaryMarkers: string[]
  readonly plantedRows: PersonaPlantedRow[]
} {
  const custody = personaSeedCustody(p)
  switch (custody.kind) {
    case 'unseeded':
      return { canaryMarkers: [], plantedRows: [] }
    case 'db_planted': {
      const markers = new Set(custody.markers)
      const named = custody.rows.map(r => r.plaintext)
      if (custody.rows.length === 0 || named.some(m => !markers.has(m)))
        throw new Error(
          `in-process cell persona '${p.id}': db_planted rows must name its own markers`,
        )
      if (new Set(named).size !== named.length)
        throw new Error(`in-process cell persona '${p.id}': db_planted rows name a marker twice`)
      return { canaryMarkers: [...markers], plantedRows: [...custody.rows] }
    }
    default:
      return assertNever(custody, 'PersonaSeedCustody')
  }
}

/** The persona's required recovery ADT: its declared `reauth`, else the explicit static-credential default. */
export function personaReauth(p: InProcessPersonaConfig): PersonaReauth {
  return (
    p.reauth ?? {
      kind: 'static_unrecoverable',
      reason: `declared static ${p.authKind} credential has no re-mint path`,
    }
  )
}

/** One declared persona's vault credential: primary (`basic` -> the `Authorization` header persona) + extra headers. */
interface VaultCredential {
  readonly persona: InProcessPersonaConfig
  readonly authKind: 'bearer' | 'cookie' | 'header'
  readonly headerName: string | null
  readonly secret: string
  readonly extraHeaders: Readonly<Record<string, string>>
}

function primaryCredential(
  p: InProcessPersonaConfig,
): Pick<VaultCredential, 'authKind' | 'headerName' | 'secret'> {
  switch (p.authKind) {
    case 'basic':
      return {
        authKind: 'header',
        headerName: 'Authorization',
        secret: basicAuthorizationValue(p.secret),
      }
    case 'bearer':
    case 'cookie':
    case 'header':
      return { authKind: p.authKind, headerName: p.headerName ?? null, secret: p.secret }
    default:
      return assertNever(p.authKind, 'InProcessPersonaConfig.authKind')
  }
}

/** Every persona's credential, validated before any project exists (a bad header throws, it is never dropped). */
function vaultCredentials(personas: readonly InProcessPersonaConfig[]): VaultCredential[] {
  return personas.map(persona => {
    const primary = primaryCredential(persona)
    try {
      return {
        persona,
        ...primary,
        extraHeaders: normalizePersonaExtraHeaders(persona.extraHeaders, primary),
      }
    } catch (err) {
      throw new Error(`in-process cell persona '${persona.id}': ${(err as Error).message}`, {
        cause: err,
      })
    }
  })
}

/** App-lifetime collaborators the caller composed (`AppRuntime.composeExecutionServices` in a hosted process). */
export type InProcessServices = Pick<
  RunComposeDeps,
  'broker' | 'personaAuth' | 'canaryBroker' | 'browser' | 'backend'
>

/**
 * The cell's source binding: `whitebox` mounts `repoDir` (a CoW clone, never the operator's checkout itself) under the
 * project's `/repos` root, where the session resolves it exactly like a synced repo; `blackbox` mounts nothing.
 */
export type InProcessRepoBinding =
  | { readonly kind: 'whitebox'; readonly repoDir: string }
  | { readonly kind: 'blackbox' }

/**
 * What the caller knows of how the target runs: `host_process`, a loopback server it started itself in no container
 * (nothing to fork: the standing `run_has_no_lab`), or `unattested`, which proves nothing of a lab target.
 */
export type CellTargetHosting = 'host_process' | 'unattested'

export interface InProcessExecutionSeamOptions {
  readonly storage: Store
  readonly repo: InProcessRepoBinding
  readonly services: InProcessServices
  /** Target origin (the run's ONE approved seed). */
  readonly target: string
  readonly environment: 'public' | 'local-lab'
  /** Operator-approved capability tier of the run (`newRun.capabilityTier`). */
  readonly capabilityTier: 0 | 1 | 2 | 3
  readonly goal: string
  readonly personas: readonly InProcessPersonaConfig[]
  /** `selectProfilePool` substring over the Store's model profiles; a filter matching 0 enabled profiles fails closed. */
  readonly profileFilter?: string
  readonly budgetUsd: number
  /**
   * Per-origin broker rate (`run.maxRpsPerOrigin`), clamped to `[1, maxRpsPerOriginCeiling]` (a clamp bumps
   * `seam.in_process.max_rps_clamped`; a non-finite value throws). Omitted keeps the domain default.
   */
  readonly maxRpsPerOrigin?: number
  readonly maxDurationMs: number
  readonly signal: AbortSignal
  /**
   * Where `kovo.mint('fsSentinel')` plants (`mounted_lab` + `labFsSentinelPortOf(mount)` for a containerized lab
   * target). Omitted declares the target host-colocated (`host_local_tmp`, counted `seam.in_process.fs_sentinel_*`).
   */
  readonly fsSentinel?: SeamFsSentinelBinding
  /** Omitted resolves explicitly to `unattested`: a lab target's live writes stay sealed. */
  readonly targetHosting?: CellTargetHosting
  /**
   * Operator wire templates (`--templates-json`) seeded as session routes on the target origin: the seam vault, the
   * `/surface/` read and the projection list them beside the broker-observed catalog. A malformed template throws.
   */
  readonly seedTemplates?: readonly RuntimeWireTemplate[]
}

/** A declared principal as bound into the seam (secret-free). */
export interface InProcessPrincipalSummary {
  readonly id: string
  readonly tenantId: string
  readonly role: string
  readonly privilegeTier: GridPrincipal['privilegeTier']
  readonly multiTenant: boolean
}

export interface InProcessExecutionSeam {
  readonly seam: V9Option7ExecutionSeam
  readonly run: Run
  readonly principals: readonly InProcessPrincipalSummary[]
  /** Structured `seam.in_process.*` counters merged over the run graph's `SeamTrace` snapshot. */
  counters(): Readonly<Record<string, number>>
  dispose(): Promise<void>
}

/** Mount segment of the cell repo (`/repos/cell/<name>`); a name `listMountedRepos` would skip falls back to `repo`. */
const mountName = (repoDir: string): string => {
  const name = basename(repoDir).replace(/[^A-Za-z0-9_.-]/g, '_')
  return /^[A-Za-z0-9_-][A-Za-z0-9_.-]*$/.test(name) && name.length <= 128 ? name : 'repo'
}

/** White-box: CoW-clone the repo under the project's repos root; returns the mount owner dir to remove at dispose. */
function mountCellRepo(
  storage: Store,
  projectId: string,
  repo: InProcessRepoBinding,
): string | null {
  switch (repo.kind) {
    case 'blackbox':
      return null
    case 'whitebox': {
      const source = resolve(repo.repoDir)
      const owner = join(projectReposDir(storage.directory, projectId), 'cell')
      mkdirSync(owner, { recursive: true })
      try {
        // COPYFILE_FICLONE reflinks where the filesystem supports it and copies otherwise; symlinks stay verbatim.
        cpSync(source, join(owner, mountName(source)), {
          recursive: true,
          verbatimSymlinks: true,
          mode: fsConstants.COPYFILE_FICLONE,
          filter: composeSafeCpFilter(source),
        })
      } catch (err) {
        rmSync(owner, { recursive: true, force: true })
        throw err
      }
      return owner
    }
    default:
      return assertNever(repo, 'InProcessRepoBinding')
  }
}

/**
 * Project (+ its repo mount) and an approved run; a failed mount or approval deletes the project (cascading its
 * personas / run rows) and removes the mount before the error propagates, so a cell that never bound leaves no rows.
 */
function createApprovedRun(
  opts: InProcessExecutionSeamOptions,
  credentials: readonly VaultCredential[],
  rate: CellRate,
): {
  run: Run
  repoMount: string | null
} {
  const { storage } = opts
  if (projectEnvironment({ seeds: [opts.target] }) !== opts.environment)
    throw new Error(`in-process cell target ${opts.target} is not a ${opts.environment} address`)
  const project = storage.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: `in-process-cell-${randomUUID().slice(0, 8)}`,
      seeds: [opts.target],
    }),
  )
  let repoMount: string | null = null
  try {
    repoMount = mountCellRepo(storage, project.id, opts.repo)
    return { run: approveRun(opts, credentials, project.id, rate), repoMount }
  } catch (err) {
    if (repoMount) rmSync(repoMount, { recursive: true, force: true })
    try {
      const { leftOnDisk } = storage.deleteProject(project.id)
      if (leftOnDisk.length > 0) throw new Error(`Still on disk: ${leftOnDisk.join(', ')}`)
    } catch (cleanupErr) {
      throw new AggregateError([err, cleanupErr], 'in-process cell setup failed', { cause: err })
    }
    throw err
  }
}

/** The run's per-origin rate: a finite request clamped into the domain's `[1, ceiling]`; omitted => domain default. */
type CellRate =
  | { readonly kind: 'default' }
  | { readonly kind: 'set'; readonly rps: number; readonly clamped: boolean }

function cellMaxRpsPerOrigin(requested: number | undefined): CellRate {
  if (requested === undefined) return { kind: 'default' }
  if (!Number.isFinite(requested))
    throw new Error(`in-process cell maxRpsPerOrigin must be finite (got ${requested})`)
  const rps = Math.min(maxRpsPerOriginCeiling, Math.max(1, Math.floor(requested)))
  return { kind: 'set', rps, clamped: rps !== requested }
}

/** Vault personas + an approved, scoped run, through the domain schemas (every default is the domain's). */
function approveRun(
  opts: InProcessExecutionSeamOptions,
  credentials: readonly VaultCredential[],
  projectId: string,
  rate: CellRate,
): Run {
  const { storage } = opts
  const project = { id: projectId }
  const seeds = storage.project(project.id).seeds
  const personaIds = credentials.map(cred => {
    const p = cred.persona
    const extraHeaders = { ...cred.extraHeaders }
    const seed = vaultSeedCustody(p)
    return createProjectPersona(
      storage,
      createPersona.parse({
        requestId: randomUUID(),
        projectId: project.id,
        handle: p.id,
        roleLabel: p.role,
        tenantRef: p.tenantId,
        privilege: p.privilege ?? null,
        originAllowlist: seeds,
        authKind: cred.authKind,
        ...(cred.headerName ? { headerName: cred.headerName } : {}),
        secret: cred.secret,
        ...(p.principalIdentifier !== undefined
          ? { principalIdentifier: p.principalIdentifier }
          : {}),
        ...(p.verifyPath !== undefined ? { verifyPath: p.verifyPath } : {}),
        canaryMarkers: seed.canaryMarkers,
      }),
      Object.keys(extraHeaders).length > 0 ? extraHeaders : undefined,
      undefined,
      seed.plantedRows,
    ).id
  })
  const created = storage.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: opts.goal,
      capabilityTier: opts.capabilityTier,
      approvedPersonaIds: personaIds,
      budgetUsd: opts.budgetUsd,
    }),
  )
  const command = (input: Record<string, unknown>): void =>
    void storage.command(runCommand.parse({ requestId: randomUUID(), runId: created.id, ...input }))
  command({ action: 'discover', consent: true })
  const assetIds = storage.run(created.id).candidates.map(c => c.id)
  command({
    action: 'scope',
    expectedScopeRevision: 0,
    assetIds,
    consent: true,
    approvedPersonaIds: personaIds,
    ...(rate.kind === 'set' ? { maxRpsPerOrigin: rate.rps } : {}),
  })
  return storage.run(created.id)
}

/** The cell's declared principals plus `anon` (no handle classifier). */
function declaredPrincipals(
  personas: readonly InProcessPersonaConfig[],
  origins: readonly string[],
): GridPrincipal[] {
  const auth: GridPersonaPrincipal[] = personas.map(p => ({
    id: p.id,
    tenantId: p.tenantId,
    role: p.role,
    privilegeTier: p.privilegeTier,
    authState: 'active',
    multiTenant: p.multiTenant ?? false,
    originAllowlist: [...origins],
  }))
  const anon: GridPrincipal = {
    id: 'anon',
    tenantId: 'public',
    role: 'unauthenticated',
    privilegeTier: 'anon',
    authState: 'active',
    multiTenant: false,
  }
  return [anon, ...auth]
}

/** `seam.browser_bound`, or the fail-closed unbound counter (every rendered visit then refuses). */
function boundBrowserCounter(port: CodingSwarmSeamContract['browser']): string {
  switch (port.kind) {
    case 'available':
      return 'seam.browser_bound'
    case 'unavailable':
      return 'seam.in_process.browser_unbound'
    default:
      return assertNever(port, 'RunBrowserPort')
  }
}

/** The cell's declared sentinel binding; omitted => the target shares the host filesystem (in-process fixture). */
function cellFsSentinel(opts: InProcessExecutionSeamOptions): SeamFsSentinelBinding {
  return opts.fsSentinel ?? { kind: 'host_local_tmp', reason: 'in_process_cell_host_colocated' }
}

/**
 * P5C: an in-process cell holds no LabRunner, so no fork universe (`kovo.fork` / `kovo.prove({ twins })` fail closed as
 * `fork_unavailable`; a live session checks out the run's LabRunner forks). The rule of `runForkUniverseBinding`: only
 * a remote target attests that it has no lab. A lab target (declared so, on loopback, or with a mounted sentinel) may
 * well be forkable, just not by this cell, so nothing is attested and its live writes stay sealed, unless the caller
 * runs the target itself as a plain host process ({@link CellTargetHosting}).
 */
function cellForkUniverse(
  opts: Pick<InProcessExecutionSeamOptions, 'environment' | 'target' | 'targetHosting'>,
  fsSentinel: SeamFsSentinelBinding,
): V9Option7ExecutionSeam['v9ForkUniverse'] {
  const reason = 'in_process_cell_no_lab_fork'
  const noLab = { kind: 'no_lab', reason, forkability: noLabForkPort().forkability } as const
  const hosting: CellTargetHosting = opts.targetHosting ?? 'unattested'
  switch (hosting) {
    case 'host_process':
      if (!isAttachableOrigin(opts.target) || fsSentinel.kind === 'mounted_lab')
        throw new Error(
          'in-process cell: a host_process target is a loopback origin without a mounted lab sentinel',
        )
      return noLab
    case 'unattested': {
      const labTarget =
        opts.environment === 'local-lab' ||
        isAttachableOrigin(opts.target) ||
        fsSentinel.kind === 'mounted_lab'
      return labTarget ? { kind: 'unavailable', reason } : noLab
    }
    default:
      return assertNever(hosting, 'CellTargetHosting')
  }
}

/** Seed templates as non-authoritative session routes on the target origin (fail fast on a malformed template). */
function seedTemplateRoutes(
  templates: readonly RuntimeWireTemplate[],
  target: string,
): readonly GridRoute[] {
  const origin = new URL(target).origin
  return templates.map(t => {
    const method = t.method.toUpperCase()
    if (!/^[A-Z]+$/.test(method) || !t.pathTemplate.startsWith('/'))
      throw new Error(`in-process cell seed template '${method} ${t.pathTemplate}' is malformed`)
    wireTemplateIdentity(t) // the vault's identity key (throws on a malformed operation key)
    return {
      routeKey: `${method} ${t.pathTemplate}`,
      origin,
      method,
      pathTemplate: t.pathTemplate,
      authSchemes: [],
      isMutation: !isReplaySafeReadMethod(method),
      isAuthInfra: false,
      authoritative: false,
      provenance: t.provenance, // the cell's recorded seed templates
      ...(t.opId !== undefined ? { operationKey: t.opId } : {}),
    }
  })
}

/** The cell's model pool (`selectProfilePool`, arena parity); a filter that matches nothing fails before any run exists. */
function cellProfilePool(storage: Store, profileFilter: string | undefined) {
  const pool = selectProfilePool(privateModelProfiles(storage), profileFilter ?? null)
  if (profileFilter !== undefined && pool.length === 0)
    throw new Error(
      `in-process cell profile filter '${profileFilter}' matched 0 enabled model profiles`,
    )
  return pool
}

/** Outcome of {@link releaseRunHostState}: steps that ran clean, and every step / run-scope disposer failure. */
export interface RunHostStateRelease {
  readonly released: number
  readonly errors: readonly unknown[]
}

/**
 * Release the run's host-held per-run state at cell end — the same set `Execution`'s `RunActor` disposes (ScopedBrowser
 * contexts, broker jars + persona custody, the principal custody store, the OOB canary
 * subscription, the sandbox warm pool and its `runsnap-*` staging) — then the run's native `RunScope` and its
 * `registerRunDisposer` registry (the graph scope is only a child of it). Every step runs even when one fails; failures
 * are returned, never swallowed.
 */
export async function releaseRunHostState(
  storage: StorePart<'directory'>,
  services: InProcessServices,
  runId: string,
): Promise<RunHostStateRelease> {
  const steps: readonly (() => unknown)[] = [
    () => releaseScopedBrowserForRun(services.browser, runId),
    () => services.broker.disposeRun(runId),
    () => disposePrincipalCustodyStore(runId, storage.directory),
    () => services.canaryBroker.unsubscribeRun(runId),
    () => services.backend?.evictRunWarmPool(runId),
  ]
  const errors: unknown[] = []
  let released = 0
  for (const step of steps) {
    try {
      await step()
      released += 1
    } catch (err) {
      errors.push(err)
    }
  }
  const scope = await disposeRunScope(runId)
  for (const { name, error } of scope.errors) errors.push(new Error(`run scope ${name}: ${error}`))
  return { released, errors }
}

/**
 * Build one engine cell's real execution seam over a freshly approved in-process run. `llm` is the seam's own port:
 * `disabled_no_llm` binds none and asks for no model profile (the caller serves every turn itself).
 */
export async function createInProcessExecutionSeam(
  opts: InProcessExecutionSeamOptions,
  llm: LiveSeamLlmBinding = { kind: 'live' },
): Promise<InProcessExecutionSeam> {
  const profiles = cellProfilePool(opts.storage, opts.profileFilter)
  const rate = cellMaxRpsPerOrigin(opts.maxRpsPerOrigin)
  const fsSentinel = cellFsSentinel(opts)
  const seedRoutes = seedTemplateRoutes(opts.seedTemplates ?? [], opts.target)
  const { run, repoMount } = createApprovedRun(opts, vaultCredentials(opts.personas), rate)
  const removeRepoMount = (): void => {
    if (repoMount) rmSync(repoMount, { recursive: true, force: true })
  }
  const counters = new Map<string, number>()
  const bump = (name: string, by = 1): void =>
    void counters.set(name, (counters.get(name) ?? 0) + by)
  const { storage, services } = opts
  // Run-scoped persona custody, as a hosted run binds it: a persona that can sign in again does so through the pool.
  const reauth = new Map(opts.personas.map(p => [p.id, personaReauth(p)] as const))
  for (const r of reauth.values()) bump(`seam.in_process.reauth_${r.kind}`)
  const unbindCustody = services.broker.bindRunPersonaCustody(run.id, {
    reauth: unrecoverableOf(reauth),
    pool: services.personaAuth.sessions,
  })
  let releaseRelogins = (): void => {}
  let releaseCanaryListener = async (): Promise<void> => {}
  const releaseCell = async (): Promise<void> => {
    unbindCustody()
    releaseRelogins()
    try {
      const host = await releaseRunHostState(storage, services, run.id)
      bump('seam.in_process.host_state_released', host.released)
      if (host.errors.length > 0) bump('seam.in_process.host_state_errors', host.errors.length)
    } finally {
      // A failed mount removal (e.g. EACCES under a cpSync-preserved 0555 dir) never skips the listener release.
      try {
        removeRepoMount()
      } finally {
        await releaseCanaryListener()
      }
    }
  }
  let graph: ReturnType<typeof composeRun>
  try {
    releaseCanaryListener = await leaseLocalLabCanaryListener(
      services.canaryBroker,
      opts.environment,
      { bump, event: (kind, message, detail) => void storage.event(run.id, kind, message, detail) },
    )
    graph = composeRun(
      {
        storage,
        ...services,
        profiles, // arena-runtime pool parity
        signal: opts.signal,
        maxDurationMs: opts.maxDurationMs,
        permitted: (r, origin) =>
          r.candidates.some(c => c.origin === origin && r.approved.includes(c.id)),
      },
      run,
    )
  } catch (err) {
    await releaseCell()
    throw err
  }
  // Workload scaling parity with `Execution`: the cell's real approved hosts + mounted repos (no operator override).
  const concurrency = {
    approvedHosts: () =>
      new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)).size,
    mountedRepos: () => listMountedRepos(projectReposDir(storage.directory, run.projectId)).length,
  }
  const source = llm.kind === 'live' ? createLlmTurnSource(concurrency) : createNullTurnSource()
  let session: RunSession | null = null
  try {
    session = openRunSession(graph, source.prepare(graph, run), source)
    releaseRelogins = bindPoolRelogins(
      ...([services.personaAuth.sessions, run.id, session.assignment.id] as const),
      ...([session.personas, reauth] as const),
    )
    const declared = declaredPrincipals(opts.personas, session.approvedOrigins)
    // The cell attests its own target (a declared lab off loopback included), so its seal reads that, not the session's.
    const forkUniverse = cellForkUniverse(opts, fsSentinel)
    const { primaryOrigin, approvedOrigins, personas } = session
    sealRunEgress(services.broker, run.id, {
      authority: 'run_session',
      approvedOrigins: [primaryOrigin, ...approvedOrigins],
      ...{ personas, forkUniverse: () => forkUniverse },
    })
    const bound = Object.create(session, {
      principals: { value: declared },
    }) as RunSession
    const live: V9Option7ExecutionSeam = {
      ...buildV9LiveSeam(bound, llm),
      ...sessionSeamRunFields(bound, concurrency),
    }
    const seam: V9Option7ExecutionSeam = {
      ...live,
      v9FsSentinel: fsSentinel,
      // DJ-DBDIFF: an in-process cell holds no lab DB custody of its own (a live session binds the run's lab DBs).
      v9DbSnapshot: { kind: 'unavailable', reason: 'in_process_cell_no_lab_db' },
      v9ForkUniverse: forkUniverse,
      ...(seedRoutes.length > 0 ? { routes: [...(live.routes ?? []), ...seedRoutes] } : {}),
    }
    // Fail closed: the seam must resolve exactly the declared source mode (a white-box cell never runs black-box).
    const contract = resolveCodingSwarmSeamContract(seam, opts.target)
    if ((opts.repo.kind === 'whitebox') !== (contract.repo.kind === 'mounted'))
      throw new Error(
        `in-process cell ${opts.repo.kind} repo binding did not resolve (repo port ${contract.repo.kind})`,
      )
    bump('seam.in_process.cells_bound')
    if (rate.kind === 'set' && rate.clamped) bump('seam.in_process.max_rps_clamped')
    bump('seam.in_process.declared_personas', opts.personas.length)
    bump(`seam.in_process.fs_sentinel_${fsSentinel.kind}`)
    // W0-C: the session's ONE lab sensor binding (its planes are the seam's `v9PlaneCaptures`; signed fact log).
    bump(`seam.in_process.lab_sensors_${session.labSensors.binding.kind}`)
    if (seedRoutes.length > 0) bump('seam.in_process.seed_templates', seedRoutes.length)
    bump(`seam.in_process.repo_${opts.repo.kind}`)
    bump('seam.in_process.profiles_selected', profiles.length)
    if (opts.profileFilter !== undefined) bump('seam.in_process.profile_filter_applied')
    bump(boundBrowserCounter(contract.browser))
    const principals = declared.map(p => ({
      id: p.id,
      tenantId: p.tenantId,
      role: p.role,
      privilegeTier: p.privilegeTier,
      multiTenant: p.multiTenant,
    }))
    const opened = session
    let disposing: Promise<void> | null = null
    return {
      seam,
      run: opened.run,
      principals,
      counters: () => ({ ...graph.trace.snapshot(), ...Object.fromEntries(counters) }),
      dispose: () =>
        (disposing ??= Promise.resolve()
          .then(() => {
            // Prod provider telemetry counters (canonical `LLM_COUNTERS` keys), captured before disposal purges them.
            const telemetry = lookupRunTokenTelemetry(opened.run.id)
            bump(`seam.in_process.llm_telemetry_${telemetry.kind}`)
            if (telemetry.kind === 'measured')
              for (const [key, n] of Object.entries(runLlmTelemetryCounters(telemetry.summary)))
                if (n > 0) bump(key, n)
            return opened.dispose()
          })
          .then(report => {
            bump('seam.in_process.scope_disposed', report.disposed)
            if (report.errors.length > 0)
              bump('seam.in_process.scope_dispose_errors', report.errors.length)
          })
          .finally(releaseCell)),
    }
  } catch (err) {
    // Fail closed: a cell that could not bind releases its run scope before the bind error propagates.
    const report = await (session ? session.dispose() : graph.scope.drainAndDispose()).finally(
      releaseCell,
    )
    if (report.errors.length > 0)
      throw new AggregateError([err, ...report.errors], 'cell bind failed')
    throw err
  }
}
