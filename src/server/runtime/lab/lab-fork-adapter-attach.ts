/**
 * The fork target of a stack Kovo attached to (`--local-lab --origin <url>`, `layer: runtime`, the attach side of
 * `lab-fork-coordinator.ts`): the run never booted it, so the template is read from the running stack itself, through the
 * same attach discovery the DB snapshot and the target log reader use.
 *
 *   - Template: one `inspect` of the container publishing the origin's port (`lab-attach-fork-template.ts`). A root
 *     primary forks as the unprivileged lab user, which cannot share a root-owned SQLite file (`sqlite_root_owned`).
 *   - Databases: the stack's live databases, each server expanded to its siblings; a discovery gap is unsettled, and so is
 *     a stack no database is found in (a label the target's own files stamp never lists an attached stack whole). That
 *     last answer is kept for the run while the stack's running topology (`lab-attach-topology.ts`) stays the same, and
 *     its reason (`attach_databaseless_settled`) says a retry of the unchanged stack is pointless; a stack whose topology
 *     could not be observed answers the retryable `db_discovery_incomplete`.
 *   - Data: a SQLite file on a writable named volume of the primary forks into a clone of that volume; one on a tmpfs, a
 *     bind or the rootfs is streamed out once, and copied into a private host dir each fork mounts (`lab-attach-sqlite-stage.ts`); one of
 *     another container stays `sqlite_tmpfs_unshareable`. Server engines keep the env verbatim.
 *   - Container: ONLY the fork's own `--internal` bridge, never the stack's network; no live alias, no compose label, no
 *     published port. The run's attach proxy (`lab-fork-ingress-proxy.ts`) carries its ingress.
 *   - A run is attached to one origin while its universe lives; another one is refused.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { originBootFactsOf } from '../../boundary/transport/origin-recovery-probe.ts'
import { DEFAULT_UNPRIVILEGED_LAB_USER } from '../../lab-proxy.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { attachPrimaryData, buildAttachForkRunArgs, liveDirOf } from './lab-attach-fork-launch.ts'
import type { AttachForkTemplate } from './lab-attach-fork-launch.ts'
import { resolveAttachForkNetwork } from './lab-attach-fork-network.ts'
import { readAttachForkTemplate } from './lab-attach-fork-template.ts'
import {
  ATTACH_SQLITE_FORK_MOUNT,
  attachDbPlacement,
  attachSqliteForkFile,
  cloneAttachSqliteFork,
  removeAttachSqliteFork,
} from './lab-attach-sqlite-stage.ts'
import { readAttachTopology } from './lab-attach-topology.ts'
import { attachUnresolvedFinding } from './lab-attach-unresolved.ts'
import { isHostProcessOrigin } from './lab-host-process-target.ts'
import { noLabForkPort } from './lab-no-lab-fork-port.ts'
import { checkSettledStackNotRediscovered } from './lab-fork-contracts.ts'
import { LabForkCoordinator } from './lab-fork-coordinator.ts'
import type {
  AttestedForkUniverse,
  ForkDbPlan,
  ForkDbStaging,
  ForkTarget,
  LabForkCoordinatorDeps,
  LabForkPort,
} from './lab-fork-coordinator.ts'
import { rewriteForkDbEnv, selectForkDbConnections } from './lab-fork-db-env.ts'
import { AttachRunIngress } from './lab-fork-ingress-proxy.ts'
import { discoverLabForkLiveDbs } from './lab-fork-universe-discovery.ts'
import type { LabForkLiveDbDiscovery } from './lab-fork-universe-discovery.ts'
import type { LabPrimaryData } from './lab-runner-base.ts'
import { mirrorContainerQuotas } from './lab-runner-boot.ts'
import {
  ambiguousDbFinding,
  canonicalOrigin,
  standingOnPrimary,
  unsettled,
} from './lab-s0-forkability.ts'
import type { RefusedFinding, StandingRefusal } from './lab-s0-forkability.ts'
import { isAttachableOrigin, resolveAttachContainersByOrigin } from './target-log-reader.ts'

/**
 * Which stack a run's fork / physical-sensor bindings target: the lab this runner booted or adopted for it (`lab`),
 * a running loopback target attached by `--origin` (`attach_origin`), or none (`no_lab`: a remote target, a fact of the
 * run's own binding). A booted lab always wins over an origin.
 */
export type LabRunAttachScope =
  | { readonly kind: 'lab' }
  | { readonly kind: 'attach_origin'; readonly origin: string }
  | { readonly kind: 'no_lab' }

/** `attach_origin` iff the run booted no lab and `origin` is an attachable loopback origin (the DB snapshot's rule). */
export function labRunAttachScope(booted: boolean, origin: string): LabRunAttachScope {
  if (booted) return { kind: 'lab' }
  return isAttachableOrigin(origin) ? { kind: 'attach_origin', origin } : { kind: 'no_lab' }
}

/**
 * The run's physical-sensor target containers: the booted lab's live ids, else (attach mode, none booted) the ONE
 * container publishing the attached origin's port. An unresolvable origin is `[]` (the eBPF sensor then reports
 * `cgroup_unmapped`, never a partial watch); an engine failure rejects.
 */
export async function labSensorContainers(
  exec: DbPlantExecutor,
  scope: LabRunAttachScope,
  booted: readonly string[],
  signal: AbortSignal,
): Promise<readonly string[]> {
  if (booted.length > 0) return booted
  switch (scope.kind) {
    case 'lab':
    case 'no_lab':
      return booted
    case 'attach_origin': {
      const resolved = await resolveAttachContainersByOrigin(exec, scope.origin, signal)
      return resolved.kind === 'resolved' ? [resolved.server] : []
    }
    default:
      return assertNever(scope)
  }
}

/**
 * The attached stack's candidate live DBs (the DB snapshot's `attach_origin` discovery), each server expanded
 * to its sibling databases; any discovery or listing gap makes the candidate set unattestable (refuse the fork).
 */
export function discoverAttachLiveDbs(
  exec: DbPlantExecutor,
  origin: string,
  signal: AbortSignal,
  bridgePeerIds: ReadonlySet<string>,
): Promise<LabForkLiveDbDiscovery> {
  return discoverLabForkLiveDbs(exec, { kind: 'attach_origin', origin }, signal, bridgePeerIds)
}

export interface AttachLabForkDeps extends LabForkCoordinatorDeps {
  /** The attached stack's candidate live DBs, its attested sidecars excluded (live: {@link discoverAttachLiveDbs}). */
  readonly discover: (
    origin: string,
    signal: AbortSignal,
    bridgePeerIds: ReadonlySet<string>,
  ) => Promise<LabForkLiveDbDiscovery>
  /** Fork container health wait; the live binding is the cold-boot ceiling (`LAB_COLD_BOOT_DISCOVERY_MAX_MS`). */
  readonly healthTimeoutMs: number
  /** Operator env: the fork limits' `KOVO_LAB_MAX_*` ceilings, the lab container user, the declared host process. */
  readonly env: NodeJS.ProcessEnv
}

/** What a run's start read of the attached stack. */
interface AttachFacts {
  readonly template: AttachForkTemplate
  readonly network: string
  readonly primaryData: LabPrimaryData
  /**
   * The path every fork of the run is health-probed on: the one the lab health check saw the origin answer on, or its
   * root when no check recorded one. Read once, so a later eviction of the process-wide boot facts changes nothing.
   */
  readonly healthPath: string
}

/** An attach run's standby key: the origin its stack was attached by (one per run). */
interface OriginKey {
  readonly id: string
}

/** Forks of attached stacks over the shared coordinator, with each run's origin and attested sidecars. */
export class AttachLabForks {
  readonly #deps: AttachLabForkDeps
  readonly #forks: LabForkCoordinator<AttachFacts, OriginKey>
  /** Each live run's attached origin; dropped with the run. */
  readonly #origins = new Map<string, string>()
  /** Each run's host-attested external bridge sidecar ids (`KOVO_LAB_SENSORS_FILE`); dropped with the run. */
  readonly #bridgePeers = new Map<string, ReadonlySet<string>>()

  /** The topology each run's last discovery settled "no database" on, with its excluded sidecars; dropped with the run. */
  readonly #databaseless = new Map<string, string>()

  constructor(deps: AttachLabForkDeps) {
    this.#deps = deps
    const ingress = new AttachRunIngress(deps, deps.relayImage, deps.env)
    this.#forks = new LabForkCoordinator<AttachFacts, OriginKey>(
      {
        label: 'lab attach fork',
        mode: 'attach',
        attest: (runId, signal) => this.#attest(runId, signal),
        originOf: runId => this.#origins.get(runId),
        primaryIdOf: () => undefined, // Kovo launched no primary of an attached stack
        keyOf: runId => {
          const origin = this.#origins.get(runId)
          return origin === undefined ? undefined : { id: origin }
        },
        targetOf: (runId, facts) => this.#target(runId, facts),
        memoryLimitOf: ({ template }) =>
          mirrorContainerQuotas(template.quotas, deps.env).memoryLimit,
        cpuLimitOf: ({ template }) => mirrorContainerQuotas(template.quotas, deps.env).cpus,
        ingress: (runId, _key, signal) => ingress.open(runId, signal),
        drop: runId => ingress.drop(runId),
      },
      deps,
    )
  }

  /** The run's port on the stack at `origin`; one its launcher declared a host process has no stack to fork. */
  portFor(runId: string, origin: string): LabForkPort {
    if (isHostProcessOrigin(this.#deps.env, origin)) return noLabForkPort()
    const port = this.#forks.portFor(runId)
    const pinned = async (): Promise<LabForkPort> => {
      this.#pin(runId, origin)
      return port
    }
    return {
      forkability: async signal => (await pinned()).forkability(signal),
      fork: async signal => (await pinned()).fork(signal),
      prewarm: async signal => (await pinned()).prewarm(signal),
    }
  }

  /** Record the run's host-attested external bridge sidecars (the sensors descriptor's `bridgePeers`; once per run). */
  attestBridgePeers(runId: string, ids: ReadonlySet<string>): void {
    if (this.#bridgePeers.has(runId))
      throw new Error(`lab attach fork: run ${runId} already has attested bridge peers`)
    this.#bridgePeers.set(runId, new Set(ids))
  }

  disposeRun(runId: string): Promise<void> {
    return this.#forks.disposeRun(runId).finally(() => this.#forget(runId))
  }

  disposeAll(): Promise<void> {
    return this.#forks.disposeAll().finally(() => {
      for (const runId of new Set([...this.#origins.keys(), ...this.#bridgePeers.keys()]))
        this.#forget(runId)
    })
  }

  /** Forget a run that has not started again meanwhile. */
  #forget(runId: string): void {
    if (this.#forks.isLive(runId)) return
    this.#origins.delete(runId)
    this.#bridgePeers.delete(runId)
    this.#databaseless.delete(runId)
  }

  /** Pin the run to `origin` (its first caller's): a live run attached to another origin throws. */
  #pin(runId: string, origin: string): void {
    const pinned = this.#origins.get(runId)
    if (pinned === undefined || !this.#forks.isLive(runId)) this.#origins.set(runId, origin)
    else if (canonicalOrigin(pinned) !== canonicalOrigin(origin))
      throw new Error(`lab attach fork: run ${runId} is already attached to another origin`)
  }

  /** The run's attested sidecars; unattested, only its own relays are ever bridged. */
  bridgePeersOf(runId: string): ReadonlySet<string> {
    return this.#bridgePeers.get(runId) ?? new Set<string>()
  }

  async #attest(
    runId: string,
    signal: AbortSignal,
  ): Promise<AttestedForkUniverse<AttachFacts> | RefusedFinding> {
    const { exec, discover } = this.#deps
    const origin = this.#origins.get(runId)
    if (origin === undefined)
      throw new Error(`lab attach fork: run ${runId} has no attached origin`)
    const resolved = await resolveAttachContainersByOrigin(exec, origin, signal)
    if (resolved.kind === 'unresolved') return attachUnresolvedFinding(exec, origin, signal)
    const bridgePeerIds = this.bridgePeersOf(runId)
    // Read before the discovery: a container that starts while it looks is already another topology.
    const topology = await readAttachTopology(exec, {
      primaryId: resolved.server,
      project: resolved.project,
      signal,
    })
    const stack =
      topology.kind === 'observed'
        ? JSON.stringify([origin, [...bridgePeerIds].sort(), topology.key])
        : null
    if (stack !== null && this.#databaseless.get(runId) === stack) return noForkableDatabase(stack)
    const read = await readAttachForkTemplate(exec, resolved.server, origin, signal)
    const discovery = await discover(origin, signal, bridgePeerIds)
    if (discovery.kind === 'gaps') return unsettled(discovery.reason, discovery.gaps.join('; '))
    const primary =
      read.kind === 'template' ? read.template.primaryContainer : read.primaryContainer
    const selected = selectForkDbConnections(discovery.conns)
    if (selected.kind === 'unavailable') {
      if (selected.reason === 'no_lab_db') {
        checkSettledStackNotRediscovered(this.#databaseless.get(runId), stack)
        if (stack !== null) this.#databaseless.set(runId, stack)
        return noForkableDatabase(stack)
      }
      const holders = discovery.conns.map(conn => conn.container)
      return ambiguousDbFinding(exec, { runId, primary, holders, signal })
    }
    const { live } = selected
    const standing = (
      reason: Extract<StandingRefusal, { readonly proof: 'primary' }>['reason'],
    ): Promise<RefusedFinding> =>
      standingOnPrimary(exec, { runId, primary, refusal: { proof: 'primary', reason }, signal })
    // Only once a database is attested: an attached stack without one is never a standing refusal.
    if (read.kind === 'unsupported_mounts') {
      const held = read.mounts.map(m => `${m.type} at ${m.target}`).join(', ')
      console.warn(`[lab] fork of ${primary.name} refused: no fork can own its mounts: ${held}`)
      return standing('engine_unforkable')
    }
    const { template } = read
    const joined = await resolveAttachForkNetwork(exec, {
      ...{ runId, template, live, bridgePeerIds, signal },
    })
    if (joined.kind === 'unsettled') return joined
    if (joined.kind === 'ambiguous') return standing('attach_network_ambiguous')
    if (live.some(conn => conn.engine === 'sqlite') && template.user.kind === 'root')
      return standing('sqlite_root_owned')
    const network = joined.name
    // Several selected DBs are all server engines (`selectForkDbConnections`): only a lone SQLite DB has primary data.
    const primaryData = attachPrimaryData(template, live[0])
    const healthPath = originBootFactsOf(origin)?.healthPath ?? '/'
    // An attached stack runs no kovo-db-tap: its servers answer their own names.
    return {
      ...{ kind: 'attested', live, networkName: network, primary, fronts: () => [] },
      facts: { template, network, primaryData, healthPath },
    }
  }

  #target(runId: string, facts: AttachFacts): ForkTarget {
    const { template, network, healthPath } = facts
    const forkUser =
      template.user.kind === 'non_root' ? template.user.user : DEFAULT_UNPRIVILEGED_LAB_USER
    return {
      kind: 'target',
      primary: template.primaryContainer,
      image: template.image,
      env: template.env,
      extraEnv: {},
      forkUser,
      mounts: template.mounts,
      networkName: network,
      otherNetworks: template.networks.filter(n => n !== network),
      externalBridgePeerIds: this.bridgePeersOf(runId),
      resolver: { kind: 'engine_internal' }, // no run sinkhole: the fork resolves as its live primary does
      originBase: template.originBase,
      internalPort: template.internalPort,
      healthPath,
      healthTimeoutMs: this.#deps.healthTimeoutMs,
      planDb: (pairs, forkId) => this.#planDb(facts, pairs, forkId),
      runArgs: ({ isolation, ...input }) =>
        buildAttachForkRunArgs({
          ...input,
          template,
          forkUser,
          forkNetwork: isolation.network,
          env: this.#deps.env,
        }),
    }
  }

  /**
   * How a fork reaches its own copy of the live SQLite DB: one decision for the `S_0` freeze, its survey and every
   * checkout, so a target attested forkable is one every checkout can rewrite.
   */
  #planDb(
    facts: AttachFacts,
    pairs: Parameters<ForkTarget['planDb']>[0],
    forkId: string,
  ): ForkDbPlan {
    const { template, primaryData } = facts
    const { env, primaryContainer } = template
    const base = { env, extraEnv: {}, primaryContainer }
    const [{ live, fork }] = pairs
    const placement = attachDbPlacement(facts, pairs, this.#deps.supervisor.stateDir, forkId)
    if (placement.kind === 'host_staged' && fork.engine === 'sqlite') {
      const { hostDir, s0HostFile } = placement
      const stagedFile = attachSqliteForkFile(fork.file)
      const rewrite = rewriteForkDbEnv({
        ...base,
        pairs: [{ live, fork: { ...fork, file: stagedFile } }],
        primaryData: {
          kind: 'host_staged',
          mountDir: ATTACH_SQLITE_FORK_MOUNT,
          liveDir: liveDirOf(template, live),
        },
      })
      if (rewrite.kind === 'refused') return rewrite
      if (rewrite.kind === 'cloned_server' || rewrite.kind === 'exact_volume_clone')
        return UNREWRITABLE
      // The staged file at the exact live path, or its dir at `/kovo-sqlite-fork` with the env rewritten to it.
      const exact = rewrite.kind === 'exact_file_mount' ? rewrite.targetFile : null
      const staging: ForkDbStaging = {
        ...{ kind: 'host_staged', rewrite, s0HostFile },
        stage: async container => {
          const hostFile = await cloneAttachSqliteFork(s0HostFile, hostDir)
          return {
            mount:
              exact === null
                ? { kind: 'dir', hostDir }
                : { kind: 'file', hostFile, targetFile: exact },
            connection: { engine: 'sqlite', container, file: exact ?? stagedFile },
            store: {
              ...{ kind: 'host_staged', hostFile, s0File: s0HostFile },
              journals: exact === null ? 'beside_file' : 'container_rootfs',
            },
          }
        },
        remove: () => removeAttachSqliteFork(hostDir),
      }
      return { kind: 'launch', staging }
    }
    const data =
      primaryData.kind === 'volume'
        ? ({ kind: 'volume_clone', volume: primaryData } as const)
        : primaryData
    const rewrite = rewriteForkDbEnv({ ...base, pairs, primaryData: data })
    switch (rewrite.kind) {
      case 'exact_volume_clone':
        return { kind: 'launch', staging: { kind: 'in_place', rewrite } }
      case 'refused':
        return rewrite
      // A server is cloned whole, never staged, and an unstaged file has nothing to mount: refuse them all the same.
      case 'rewritten':
      case 'cloned_server':
      case 'exact_file_mount':
        return UNREWRITABLE
      default:
        return assertNever(rewrite)
    }
  }
}

/**
 * Never a standing refusal: no label lists an attached stack whole, so no proof may run on its live primary. Settled only
 * for an observed `stack`: one the engine did not list may still be starting.
 */
const noForkableDatabase = (stack: string | null): RefusedFinding =>
  unsettled(
    stack === null ? 'db_discovery_incomplete' : 'attach_databaseless_settled',
    'attached stack has no attested forkable database',
  )

const UNREWRITABLE = { kind: 'refused', reason: 'db_env_unrewritable' } as const
