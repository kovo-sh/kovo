/**
 * The fork target of a lab Kovo booted itself (`layer: runtime`, the booted side of `lab-fork-coordinator.ts`): the fork
 * repeats the live primary's own launch input (already-built image, non-root `--user`, `--cap-drop ALL`,
 * `no-new-privileges`, `--read-only`) under a fresh name with no live service alias, on its own bridge.
 *
 *   - Databases: the run's own lab databases (`kovo_lab` scope, `dev.kovo.run` label), behind the run's `kovo-db-tap`
 *     fronts. A run whose template is away (startup, a patch swap) lists no container.
 *   - Data: a SQLite file on the primary's data volume forks into a clone of that volume; any other SQLite placement is
 *     `sqlite_tmpfs_unshareable`. Server engines keep the env verbatim.
 *   - Resolver: the fork bridge gets its own `kovo-net-sinkhole` when the live launch names the run's.
 *   - Ingress: the lab's own proxy.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { canonicalJson } from '../../core/scope/policy-manifest.ts'
import { LabForkCoordinator } from './lab-fork-coordinator.ts'
import type {
  AttestedForkUniverse,
  ForkDbPlan,
  ForkRunInput,
  ForkTarget,
  ForkTargetAdapter,
  LabForkCoordinatorDeps,
} from './lab-fork-coordinator.ts'
import { rewriteForkDbEnv, selectForkDbConnections } from './lab-fork-db-env.ts'
import { forkOriginBase } from './lab-fork-origin.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import { primaryMountsOfArgs } from './lab-fork-pg-route.ts'
import type { PgServerFronts } from './lab-fork-pg-route.ts'
import { bootedForkMountArgs, readonlyMountArgs } from './lab-fork-shared-mounts.ts'
import type { LabForkLiveDbDiscovery } from './lab-fork-universe-discovery.ts'
import type { LabServiceLaunch } from './lab-launch-profile.ts'
import { buildLabContainerRunArgs } from './lab-proxy-container-args.ts'
import type { LabContainerRunArgsInput } from './lab-proxy-container-args.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import type { LabPrimaryData } from './lab-runner-base.ts'
import { ambiguousDbFinding, noLabDbFinding, unsettled } from './lab-s0-forkability.ts'
import type { RefusedFinding, UnsettledFinding } from './lab-s0-forkability.ts'

/** The live primary's verbatim launch: the fork re-runs it (rewritten DB env, fresh name, no live alias). */
export type LabForkPrimaryLaunch =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'launched'
      readonly runArgs: LabContainerRunArgsInput
      readonly container: { readonly name: string; readonly id: string }
    }

/** Everything one fork launch needs from the live run (read at fork time: a patch swap refreshes it). */
export interface LabForkTemplate {
  readonly runArgs: LabContainerRunArgsInput
  readonly primaryContainer: { readonly name: string; readonly id: string }
  readonly primaryData: LabPrimaryData
  /** What every service container the run launched can keep. */
  readonly services: readonly LabServiceLaunch[]
  /** The run's proxy: its container, and the host dir of its sockets and target files. */
  readonly proxyContainer: string
  readonly proxyDir: string
  /** The live primary's own origin: a fork answers under its scheme and host. */
  readonly liveOrigin: string
  /** The port the live proxy target dials (discovered at boot, may differ from the launch `PORT`). */
  readonly internalPort: number
  readonly healthPath: string
  readonly healthTimeoutMs: number
}

/** The template a booted fork launches on, keyed by its launch-relevant content (health timeout aside). */
interface TemplateKey {
  readonly id: string
  readonly template: LabForkTemplate
}

export interface BootedLabForkDeps extends LabForkCoordinatorDeps {
  /** The run's candidate live DBs (live: `discoverLabForkLiveDbs`). */
  readonly discover: (runId: string, signal: AbortSignal) => Promise<LabForkLiveDbDiscovery>
  readonly templateFor: (runId: string) => LabForkTemplate | undefined
  /** The run's host-known fronts of a live server (its `kovo-db-tap`), by the server's attested names. */
  readonly dbFronts: (runId: string) => PgServerFronts
  /** An isolated fork bridge's own sinkhole plan from the run's armed sensors (live: `LabRunWireSensors`). */
  readonly forkResolverFor: (runId: string) => ForkPgResolverPlan
}

/**
 * The fork primary's `docker run` argv: the live launch under its own name, unaliased, labelled `role=fork`, only on its
 * own bridge (that bridge's resolver), every mount the fork's own; what it repeats of the live argv is a tmpfs.
 */
export function buildLabForkRunArgs(
  { runArgs }: Pick<LabForkTemplate, 'runArgs'>,
  input: Omit<ForkRunInput, 'runId' | 'staged' | 'owner'>,
): string[] {
  const { rewrite, isolation, volume, ownMounts, addedMounts, droppedMounts } = input
  const mounts = bootedForkMountArgs(runArgs.mountArgs, {
    clone: volume.kind === 'clone' ? volume : null,
    own: ownMounts,
    added: addedMounts,
    dropped: droppedMounts,
  })
  const [verb, detach, ...rest] = buildLabContainerRunArgs({
    ...runArgs,
    containerName: input.containerName,
    env: rewrite.env,
    extraEnv: rewrite.extraEnv,
    mountArgs: [...readonlyMountArgs(mounts.shared), ...mounts.own],
    networkAliases: [],
    networkIdentity: { kind: 'fork_unaliased' },
    networkName: isolation.network,
    resolver: isolation.resolver,
  })
  return [verb, detach, '--label', `${LAB_LABELS.role}=fork`, ...rest]
}

/** The fork engine over the labs this runner booted or adopted. */
export function bootedLabForks(deps: BootedLabForkDeps): LabForkCoordinator<null, TemplateKey> {
  return new LabForkCoordinator(bootedForkAdapter(deps), deps)
}

const retargeting = (runId: string): UnsettledFinding =>
  unsettled('template_retargeting', `run ${runId} has no live primary to fork now`)

function bootedForkAdapter(deps: BootedLabForkDeps): ForkTargetAdapter<null, TemplateKey> {
  return {
    label: 'lab fork',
    mode: 'booted',
    attest: (runId, signal) => attestBootedLab(deps, runId, signal),
    originOf: runId => deps.templateFor(runId)?.liveOrigin,
    primaryIdOf: runId => deps.templateFor(runId)?.primaryContainer.id,
    keyOf: runId => {
      const template = deps.templateFor(runId)
      if (template === undefined) return undefined
      const { healthTimeoutMs: _healthTimeoutMs, ...launch } = template
      return { id: createHash('sha256').update(canonicalJson(launch)).digest('hex'), template }
    },
    targetOf: (runId, _facts, { template }) => bootedTarget(deps, runId, template),
    memoryLimitOf: (_facts, { template }) => template.runArgs.memoryLimit,
    cpuLimitOf: (_facts, { template }) => template.runArgs.cpus,
    ingress: async (_runId, { template }) => ({
      kind: 'booted_run_proxy',
      proxyDir: template.proxyDir,
      proxyContainer: template.proxyContainer,
    }),
    drop: () => Promise.resolve(), // the lab owns its proxy, and stops it with its stack
  }
}

async function attestBootedLab(
  { live: { exec }, discover, templateFor, dbFronts }: BootedLabForkDeps,
  runId: string,
  signal: AbortSignal,
): Promise<AttestedForkUniverse<null> | RefusedFinding> {
  if (templateFor(runId) === undefined) return retargeting(runId)
  const discovery = await discover(runId, signal)
  if (discovery.kind === 'gaps') return unsettled(discovery.reason, discovery.gaps.join('; '))
  const template = templateFor(runId)
  if (template === undefined) return retargeting(runId)
  const { primaryContainer: primary, services, runArgs } = template
  const selected = selectForkDbConnections(discovery.conns)
  if (selected.kind === 'unavailable') {
    if (selected.reason === 'no_lab_db') {
      const rediscover = () => discover(runId, signal)
      return noLabDbFinding(exec, { runId, primary, services, signal, rediscover })
    }
    const holders = discovery.conns.map(conn => conn.container)
    return ambiguousDbFinding(exec, { runId, primary, holders, signal })
  }
  const { live } = selected
  const { networkName } = runArgs
  return { kind: 'attested', live, networkName, primary, fronts: dbFronts(runId), facts: null }
}

function bootedTarget(
  deps: Pick<BootedLabForkDeps, 'forkResolverFor'>,
  runId: string,
  template: LabForkTemplate,
): ForkTarget | UnsettledFinding {
  const { runArgs, primaryContainer: primary } = template
  // The fork mirrors the live launch's resolver: the run's sinkhole becomes the fork bridge's own one.
  const live = runArgs.resolver
  const resolver: ForkPgResolverPlan =
    live.kind === 'engine_internal' ? { kind: 'engine_internal' } : deps.forkResolverFor(runId)
  if (live.kind === 'lab_sinkhole' && resolver.kind !== 'fork_sinkhole')
    return unsettled('fork_peers_unattested', 'the sinkhole of the run is not armed')
  const booted = primaryMountsOfArgs(runArgs.mountArgs)
  if (booted.kind === 'unreadable') return unsettled('fork_mounts_unattested', booted.detail)
  return {
    kind: 'target',
    primary,
    image: runArgs.imageName,
    env: runArgs.env,
    extraEnv: runArgs.extraEnv,
    forkUser: runArgs.user,
    mounts: booted.mounts,
    networkName: runArgs.networkName,
    otherNetworks: [], // a booted lab's primary joins its run bridge only
    externalBridgePeerIds: new Set(), // a booted lab's bridge carries only its own relays
    resolver,
    originBase: forkOriginBase(template.liveOrigin),
    internalPort: template.internalPort,
    healthPath: template.healthPath,
    healthTimeoutMs: template.healthTimeoutMs,
    planDb: pairs => bootedDbPlan(template, pairs),
    runArgs: input => buildLabForkRunArgs(template, input),
  }
}

function bootedDbPlan(
  { runArgs, primaryData, primaryContainer }: LabForkTemplate,
  pairs: Parameters<ForkTarget['planDb']>[0],
): ForkDbPlan {
  const rewrite = rewriteForkDbEnv({
    env: runArgs.env,
    extraEnv: runArgs.extraEnv,
    pairs,
    primaryData:
      primaryData.kind === 'volume' ? { kind: 'volume_clone', volume: primaryData } : primaryData,
    primaryContainer,
  })
  switch (rewrite.kind) {
    case 'exact_volume_clone':
      return { kind: 'launch', staging: { kind: 'in_place', rewrite } }
    case 'refused':
      return rewrite
    // A booted lab primary is never host-staged, and a server is cloned whole: refuse them all the same.
    case 'rewritten':
    case 'exact_file_mount':
    case 'cloned_server':
      return { kind: 'refused', reason: 'db_env_unrewritable' }
    default:
      return assertNever(rewrite)
  }
}
