/**
 * The fork target of a stack Kovo attached to (`--local-lab --origin <url>`, `layer: runtime`, the attach side of
 * `lab-fork-coordinator.ts`): the run never booted it, so the template is read from the running stack itself, through the
 * same attach discovery the DB snapshot and the target log reader use.
 *
 *   - Template: one `inspect` of the container publishing the origin's port (`lab-attach-fork-template.ts`). A root
 *     primary forks as the unprivileged lab user, which cannot share a root-owned SQLite file (`sqlite_root_owned`).
 *   - Databases: the stack's live databases, each server expanded to its siblings, without a SQLite file private to a
 *     sibling (`lab-fork-private-sqlite.ts`); a discovery gap is unsettled. A stack
 *     no database is found in forks without one, but is never refused for good over its own mounts or networks: no label
 *     lists an attached stack whole, so a database may have been missed.
 *   - Data: a SQLite file on a writable named volume of the primary forks into a clone of that volume; one on a tmpfs, a
 *     bind or the rootfs is streamed out once, and copied into a private host dir each fork mounts (`lab-attach-sqlite-stage.ts`); one on a
 *     volume of a sibling is cloned with that sibling (`lab-fork-sibling-sqlite.ts`), and any other container's stays
 *     `sqlite_tmpfs_unshareable`. Server engines keep the env verbatim.
 *   - Container: ONLY the fork's own `--internal` bridge, never the stack's network; no live alias, no compose label, no
 *     published port. The run's attach proxy (`lab-fork-ingress-proxy.ts`) carries its ingress.
 *   - A run is attached to one origin while its universe lives; another one is refused.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { originBootFactsOf } from '../../boundary/transport/origin-recovery-probe.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { installedLabOf } from '../../core/ports/universe-dial.ts'
import { DEFAULT_UNPRIVILEGED_LAB_USER } from '../../lab-proxy.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { buildAttachForkRunArgs, liveDirOf } from './lab-attach-fork-launch.ts'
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
import { attachUnresolvedFinding } from './lab-attach-unresolved.ts'
import { isHostProcessOrigin } from './lab-host-process-target.ts'
import { noLabForkPort } from './lab-no-lab-fork-port.ts'
import { LabForkCoordinator } from './lab-fork-coordinator.ts'
import type {
  AttestedForkUniverse,
  ForkDbPlan,
  ForkDbStaging,
  ForkTarget,
  LabForkCoordinatorDeps,
  LabForkPort,
} from './lab-fork-coordinator.ts'
import { InstalledLabCopies, LAB_COPY_GATE_ENV } from './lab-fork-adapter-installed.ts'
import type { InstalledLab } from './lab-fork-adapter-installed.ts'
import { rewriteForkDbEnv, selectForkDbConnections } from './lab-fork-db-env.ts'
import { AttachRunIngress } from './lab-fork-ingress-proxy.ts'
import { withoutPrivateSiblingSqlite } from './lab-fork-private-sqlite.ts'
import { attachSqliteData } from './lab-fork-sibling-sqlite.ts'
import type { AttachSqliteData } from './lab-fork-sibling-sqlite.ts'
import { discoverLabForkLiveDbs } from './lab-fork-universe-discovery.ts'
import type { LabForkLiveDbDiscovery } from './lab-fork-universe-discovery.ts'
import { mirrorContainerQuotas } from './lab-runner-boot.ts'
import {
  ambiguousDbFinding,
  canonicalOrigin,
  checkoutFaultOf,
  standingOnPrimary,
  unsettled,
} from './lab-s0-forkability.ts'
import type { RefusedFinding, StandingRefusal } from './lab-s0-forkability.ts'
import { isAttachableOrigin, resolveAttachContainersByOrigin } from './target-log-reader.ts'

/**
 * Which stack a run's fork / physical-sensor bindings target: the lab this runner booted or adopted for it (`lab`),
 * a running loopback target attached by `--origin` (`attach_origin`), a lab `kovo lab boot` started beside a gate that
 * makes copies of it (`installed_lab`), or none (`no_lab`: a remote target or a lab without a gate, a fact of the
 * run's own binding). A booted lab always wins over an origin.
 */
export type LabRunAttachScope =
  | { readonly kind: 'lab' }
  | { readonly kind: 'attach_origin'; readonly origin: string }
  | ({ readonly kind: 'installed_lab' } & InstalledLab)
  | { readonly kind: 'no_lab' }

/**
 * `attach_origin` iff the run booted no lab and `origin` is an attachable loopback origin (the DB snapshot's rule).
 * `installed_lab` iff `origin` names the app of a lab `kovo lab boot` started and this server was given a gate; `reads` are
 * the harmless reads the run knows of it.
 */
export function labRunAttachScope(
  booted: boolean,
  origin: string,
  reads: readonly string[] = ['/'],
): LabRunAttachScope {
  if (booted) return { kind: 'lab' }
  if (isAttachableOrigin(origin)) return { kind: 'attach_origin', origin }
  const gate = runtimeConfigEnv()[LAB_COPY_GATE_ENV]?.trim() ?? ''
  const lab = gate === '' ? null : installedLabOf(origin)
  return lab === null ? { kind: 'no_lab' } : { kind: 'installed_lab', origin, lab, gate, reads }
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
    case 'installed_lab':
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
  readonly primaryData: AttachSqliteData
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
  /** The copies of labs `kovo lab boot` started: their gate makes them, so none of the engine work here applies. */
  readonly #installed: InstalledLabCopies

  constructor(deps: AttachLabForkDeps) {
    this.#deps = deps
    this.#installed = new InstalledLabCopies(deps.healthTimeoutMs, deps.supervisor.stateDir)
    const ingress = new AttachRunIngress(deps, deps.relayImage, deps.env)
    this.#forks = new LabForkCoordinator<AttachFacts, OriginKey>(
      {
        label: 'lab attach fork',
        mode: 'attach',
        attest: (runId, signal) => this.#attest(runId, signal),
        originOf: runId => this.#origins.get(runId),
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

  /** The run's port on the target of `scope`. */
  scopedPortFor(
    runId: string,
    scope: Extract<LabRunAttachScope, { readonly origin: string }>,
  ): LabForkPort {
    switch (scope.kind) {
      case 'attach_origin':
        return this.portFor(runId, scope.origin)
      case 'installed_lab':
        return this.#installed.portFor(runId, scope)
      default:
        return assertNever(scope)
    }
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
      fork: async (signal, need) => (await pinned()).fork(signal, need),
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
    return this.#forks
      .disposeRun(runId)
      .finally(() => this.#forget(runId))
      .finally(() => this.#installed.disposeRun(runId))
  }

  disposeAll(): Promise<void> {
    const attached = this.#forks.disposeAll().finally(() => {
      for (const runId of new Set([...this.#origins.keys(), ...this.#bridgePeers.keys()]))
        this.#forget(runId)
    })
    return attached.finally(() => this.#installed.disposeAll())
  }

  /** Forget a run that has not started again meanwhile. */
  #forget(runId: string): void {
    if (this.#forks.isLive(runId)) return
    this.#origins.delete(runId)
    this.#bridgePeers.delete(runId)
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
    const { live: engine, discover } = this.#deps
    const { exec } = engine
    const origin = this.#origins.get(runId)
    if (origin === undefined)
      throw new Error(`lab attach fork: run ${runId} has no attached origin`)
    const resolved = await resolveAttachContainersByOrigin(exec, origin, signal)
    if (resolved.kind === 'unresolved') return attachUnresolvedFinding(exec, origin, signal)
    const bridgePeerIds = this.bridgePeersOf(runId)
    const read = await readAttachForkTemplate(exec, resolved.server, origin, signal)
    const discovery = await discover(origin, signal, bridgePeerIds)
    if (discovery.kind === 'gaps') return unsettled(discovery.reason, discovery.gaps.join('; '))
    const primary =
      read.kind === 'template' ? read.template.primaryContainer : read.primaryContainer
    const candidates = { primary, conns: discovery.conns, signal }
    const live = await withoutPrivateSiblingSqlite(exec, candidates)
    const selected = selectForkDbConnections(live)
    if (selected.kind === 'unavailable') {
      const holders = live.conns.map(conn => conn.container)
      return ambiguousDbFinding(exec, { runId, primary, holders, signal })
    }
    const { sql } = selected
    const standing = (
      reason: Extract<StandingRefusal, { readonly proof: 'primary' }>['reason'],
      detail: string,
    ): Promise<RefusedFinding> =>
      sql.kind === 'none'
        ? Promise.resolve(unsettled(checkoutFaultOf(reason), detail))
        : standingOnPrimary(exec, { runId, primary, refusal: { proof: 'primary', reason }, signal })
    if (read.kind === 'unsupported_mounts') {
      const held = read.mounts.map(m => `${m.type} at ${m.target}`).join(', ')
      const detail = `no fork can own its mounts: ${held}`
      console.warn(`[lab] fork of ${primary.name} refused: ${detail}`)
      return standing('engine_unforkable', detail)
    }
    const { template } = read
    const joined = await resolveAttachForkNetwork(exec, {
      ...{ runId, template, sql, bridgePeerIds, signal },
    })
    if (joined.kind === 'unsettled') return joined
    if (joined.kind === 'ambiguous')
      return standing('attach_network_ambiguous', 'the primary joins several networks of its stack')
    const conns = sql.kind === 'none' ? [] : sql.connections
    const network = joined.name
    // Several selected DBs are all server engines (`selectForkDbConnections`): only a lone SQLite DB has primary data.
    const [conn] = conns
    const primaryData: AttachSqliteData =
      conn === undefined ? { kind: 'none' } : await attachSqliteData(exec, template, conn, signal)
    // A sibling's file is the sibling's user's, whoever the primary runs as: the freeze reads and judges that one.
    const rootOwned = template.user.kind === 'root' && primaryData.kind !== 'sibling_volume'
    if (rootOwned && conn?.engine === 'sqlite')
      return standing('sqlite_root_owned', 'its SQLite file is root-owned')
    const healthPath = originBootFactsOf(origin)?.healthPath ?? '/'
    // An attached stack runs no kovo-db-tap: its servers answer their own names.
    return {
      ...{ kind: 'attested', sql, networkName: network, primary, fronts: () => [] },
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
      primaryUser: template.user,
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
      if (rewrite.kind !== 'rewritten' && rewrite.kind !== 'exact_file_mount') return UNREWRITABLE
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
      case 'sibling_volume_clone':
        return { kind: 'launch', staging: { kind: 'in_sibling', rewrite } }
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

const UNREWRITABLE = { kind: 'refused', reason: 'db_env_unrewritable' } as const
