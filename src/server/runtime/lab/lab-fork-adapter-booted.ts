/**
 * The fork target of a lab Kovo booted itself (`layer: runtime`, the booted side of `lab-fork-coordinator.ts`): the fork
 * repeats the live primary's own launch input (already-built image, non-root `--user`, `--cap-drop ALL`,
 * `no-new-privileges`, `--read-only`) under a fresh name with no live service alias, on its own bridge.
 *
 *   - Databases: every one of the run's own lab databases (`kovo_lab` scope, `dev.kovo.run` label), a server behind the
 *     run's `kovo-db-tap` fronts; a lab without one forks its app, its mounts and its other services alone. The freeze says
 *     why no fork can have one (`lab-fork-db-rebind.ts`), and the env rides verbatim. A run whose template is away
 *     (startup, a patch swap) lists no container.
 *   - Resolver: the fork bridge gets its own `kovo-net-sinkhole` when the live launch names the run's.
 *   - Ingress: the lab's own proxy.
 */
import { labRunIds, textOf } from '../../core/ids/lab-ids.ts'
import { createHash } from 'node:crypto'
import { canonicalJson } from '../../core/json/canonical-json.ts'
import { LabForkCoordinator } from './lab-fork-coordinator.ts'
import type {
  AttestedForkUniverse,
  ForkRunInput,
  ForkTarget,
  ForkTargetAdapter,
  LabForkCoordinatorDeps,
  LabForkPort,
} from './lab-fork-coordinator.ts'
import { appImageOf, inheritedLabelArgs } from './lab-attach-fork-launch.ts'
import { forkOriginBase } from './lab-fork-origin.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import { primaryMountsOfArgs } from './lab-fork-mount-argv.ts'
import type { PgServerFronts } from './lab-fork-pg-route.ts'
import { bootedForkMountArgs, readonlyMountArgs } from './lab-fork-shared-mounts.ts'
import type { LabRunId } from '../../../shared/brands.ts'
import type { LabLaunchProfile } from './lab-launch-profile.ts'
import type { LabForkLiveDbDiscovery } from './lab-fork-universe-discovery.ts'
import { buildLabContainerRunArgs } from './lab-proxy-container-args.ts'
import type { LabContainerRunArgsInput } from './lab-proxy-container-args.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { unsettled } from './lab-s0-forkability.ts'
import type { RefusedFinding, UnsettledFinding } from './lab-s0-forkability.ts'

/** Everything one fork launch needs from the live run (read at fork time: a patch swap refreshes it). */
export interface LabForkTemplate {
  readonly runArgs: LabContainerRunArgsInput
  readonly primaryContainer: { readonly name: string; readonly id: string }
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

/** The run's fork template, or `undefined` while the run has no launch profile, live primary or proxy. */
export function labForkTemplateOf(input: {
  readonly profile: Pick<LabLaunchProfile, 'primaryLaunch'> | undefined
  readonly target:
    | { readonly origin: string; readonly internalPort: number; readonly healthPath: string }
    | undefined
  /** The active run's proxy container and handshake dir. */
  readonly proxy: { readonly proxyContainerName: string; readonly proxyDir: string } | undefined
  readonly healthTimeoutMs: number
}): LabForkTemplate | undefined {
  const { profile, target, proxy } = input
  if (profile === undefined || target === undefined || proxy === undefined) return undefined
  const { primaryLaunch: launch } = profile
  if (launch.kind !== 'launched') return undefined
  return {
    runArgs: launch.runArgs,
    primaryContainer: launch.container,
    proxyContainer: proxy.proxyContainerName,
    proxyDir: proxy.proxyDir,
    liveOrigin: target.origin,
    internalPort: target.internalPort,
    healthPath: target.healthPath,
    healthTimeoutMs: input.healthTimeoutMs,
  }
}

/** The template a booted fork launches on, keyed by its launch-relevant content (health timeout aside). */
interface TemplateKey {
  readonly id: string
  readonly template: LabForkTemplate
}

/** What the engine asks about a booted lab, each by the id the lab was started under. */
export interface BootedLabForkDeps extends LabForkCoordinatorDeps {
  /** The run's candidate live DBs (live: `discoverLabForkLiveDbs`). */
  readonly discover: (labRunId: LabRunId, signal: AbortSignal) => Promise<LabForkLiveDbDiscovery>
  readonly templateFor: (labRunId: LabRunId) => LabForkTemplate | undefined
  /** The run's host-known fronts of a live server (its `kovo-db-tap`), by the server's attested names. */
  readonly dbFronts: (labRunId: LabRunId) => PgServerFronts
  /** An isolated fork bridge's own sinkhole plan from the run's armed sensors (live: `LabRunWireSensors`). */
  readonly forkResolverFor: (labRunId: LabRunId) => ForkPgResolverPlan
}

/**
 * The fork primary's `docker run` argv: the live launch under its own name, unaliased, labelled `role=fork`, only on its
 * own bridge (that bridge's resolver), every mount the fork's own; what it repeats of the live argv is a tmpfs.
 */
export function buildLabForkRunArgs(
  { runArgs }: Pick<LabForkTemplate, 'runArgs'>,
  // A booted lab runs every service as one unprivileged user, so the fork's is the launch's own.
  // Its `--cpus` is the live launch's too, which an engine has admitted.
  input: Omit<ForkRunInput, 'runId' | 'owner' | 'forkUser' | 'engineCpus'>,
): string[] {
  const { rootfs, isolation, ownMounts, addedMounts, droppedMounts } = input
  const mounts = bootedForkMountArgs(runArgs.mountArgs, {
    own: ownMounts,
    added: addedMounts,
    dropped: droppedMounts,
  })
  const [verb, detach, ...rest] = buildLabContainerRunArgs({
    ...runArgs,
    containerName: input.containerName,
    imageName: appImageOf(rootfs, runArgs.imageName),
    mountArgs: [...readonlyMountArgs(mounts.shared), ...mounts.own],
    networkAliases: [],
    networkIdentity: { kind: 'fork_unaliased' },
    networkName: isolation.network,
    resolver: isolation.resolver,
  })
  // Emptied first: of two values of one label, the engine keeps the last.
  const emptied = inheritedLabelArgs(rootfs)
  return [verb, detach, ...emptied, '--label', `${LAB_LABELS.role}=fork`, ...rest]
}

/** The booted labs' forks as `LabRunner` asks for them: by the id the lab was booted under, never an adopter's. */
export interface BootedLabForks {
  readonly portFor: (labRunId: LabRunId) => LabForkPort
  readonly disposeRun: (labRunId: LabRunId) => Promise<void>
  readonly disposeAll: () => Promise<void>
}

/**
 * The fork engine over the labs this runner booted or adopted. The engine serves attached stacks too, whose runs are scans,
 * so a run is text to it: for a booted lab, the id its containers are labelled with.
 */
export function bootedLabForks(deps: BootedLabForkDeps): BootedLabForks {
  const engine = new LabForkCoordinator(bootedForkAdapter(deps), deps)
  return {
    portFor: lab => engine.portFor(textOf(lab)),
    disposeRun: lab => engine.disposeRun(textOf(lab)),
    disposeAll: () => engine.disposeAll(),
  }
}

const retargeting = (lab: LabRunId): UnsettledFinding =>
  unsettled('template_retargeting', `run ${textOf(lab)} has no live primary to fork now`)

function bootedForkAdapter(deps: BootedLabForkDeps): ForkTargetAdapter<null, TemplateKey> {
  /** The lab behind the engine's text, which `bootedLabForks` wrote. */
  const labOf = labRunIds.of
  return {
    label: 'lab fork',
    mode: 'booted',
    attest: (runId, signal) => attestBootedLab(deps, labOf(runId), signal),
    originOf: runId => deps.templateFor(labOf(runId))?.liveOrigin,
    keyOf: runId => {
      const template = deps.templateFor(labOf(runId))
      if (template === undefined) return undefined
      const { healthTimeoutMs: _healthTimeoutMs, ...launch } = template
      return { id: createHash('sha256').update(canonicalJson(launch)).digest('hex'), template }
    },
    targetOf: (runId, _facts, { template }) => bootedTarget(deps, labOf(runId), template),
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
  { discover, templateFor, dbFronts }: BootedLabForkDeps,
  lab: LabRunId,
  signal: AbortSignal,
): Promise<AttestedForkUniverse<null> | RefusedFinding> {
  if (templateFor(lab) === undefined) return retargeting(lab)
  const discovery = await discover(lab, signal)
  if (discovery.kind === 'gaps') return unsettled(discovery.reason, discovery.gaps.join('; '))
  const template = templateFor(lab)
  if (template === undefined) return retargeting(lab)
  const { primaryContainer: primary } = template
  const { conns: databases } = discovery
  return { kind: 'attested', databases, primary, fronts: dbFronts(lab), facts: null }
}

function bootedTarget(
  deps: Pick<BootedLabForkDeps, 'forkResolverFor'>,
  lab: LabRunId,
  template: LabForkTemplate,
): ForkTarget | UnsettledFinding {
  const { runArgs, primaryContainer: primary } = template
  // The fork mirrors the live launch's resolver: the run's sinkhole becomes the fork bridge's own one.
  const live = runArgs.resolver
  const resolver: ForkPgResolverPlan =
    live.kind === 'engine_internal' ? { kind: 'engine_internal' } : deps.forkResolverFor(lab)
  if (live.kind === 'lab_sinkhole' && resolver.kind !== 'fork_sinkhole')
    return unsettled('fork_peers_unattested', 'the sinkhole of the run is not armed')
  const booted = primaryMountsOfArgs(runArgs.mountArgs)
  if (booted.kind === 'unreadable') return unsettled('fork_mounts_unattested', booted.detail)
  return {
    kind: 'target',
    primary,
    image: runArgs.imageName,
    primaryUser: { kind: 'non_root', user: runArgs.user },
    mounts: booted.mounts,
    externalBridgePeerIds: new Set(), // a booted lab's bridge carries only its own relays
    resolver,
    originBase: forkOriginBase(template.liveOrigin),
    internalPort: template.internalPort,
    healthPath: template.healthPath,
    healthTimeoutMs: template.healthTimeoutMs,
    runArgs: input => buildLabForkRunArgs(template, input),
  }
}
