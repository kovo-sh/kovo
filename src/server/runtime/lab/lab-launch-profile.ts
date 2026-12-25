/**
 * What a `LabRunner` keeps of one run's launch (`layer: runtime`): the inputs every service was launched with, and what
 * each launched container can keep. A patch rebuild of the primary reuses it, and the run's fork template is read from
 * it alone ({@link labForkTemplateOf}): a run without a profile has no template.
 */
import { primaryMountsOfArgs } from './lab-fork-pg-route.ts'
import type { LabForkPrimaryLaunch, LabForkTemplate } from './lab-fork-adapter-booted.ts'
import type { LabContainerRunArgsInput } from './lab-proxy-container-args.ts'
import type { LabPrimaryData } from './lab-runner-base.ts'
import type { LabFsSentinelMount } from './lab-runner-types.ts'

/**
 * Where one launched service container can keep state, read from the `docker run` input Kovo launched it with (never
 * from its image name or env). The 64 MiB `/tmp` tmpfs every lab container gets is not listed.
 */
export interface LabServiceLaunch {
  readonly service: string
  readonly containerId: string
  readonly readOnlyRootfs: boolean
  /** In-container target of every writable mount (volume, bind, tmpfs) but the host's own `sentinelWriteDirs`. */
  readonly writableMounts: readonly string[]
  /** Write dirs of the host's own FS sentinel, at a random path the app is never told: no state of the app. */
  readonly sentinelWriteDirs: readonly string[]
}

export interface LabLaunchProfile {
  readonly fsSentinelMount: LabFsSentinelMount | undefined
  /** The `t=0` boot origins every service's env may name. */
  readonly bootOrigins: ReadonlyMap<string, string>
  primaryData: LabPrimaryData
  primaryLaunch: LabForkPrimaryLaunch
  /** The current container of every launched service, by service name. */
  readonly services: Map<string, LabServiceLaunch>
}

/** The profile of a run that launched nothing yet. */
export function newLabLaunchProfile(
  input: Pick<LabLaunchProfile, 'fsSentinelMount' | 'bootOrigins'>,
): LabLaunchProfile {
  return {
    ...input,
    primaryData: { kind: 'none' },
    primaryLaunch: { kind: 'none' },
    services: new Map(),
  }
}

const tmpfsTarget = (spec: string): string => spec.split(':', 1)[0] ?? spec

/**
 * Record container `container`, launched with `runArgs`, as its service's current one. A patch swap records its container
 * only once that is healthy: until then, and after a failed swap, the profile is still the previous container's.
 */
export function recordLabServiceLaunch(
  profile: LabLaunchProfile,
  runArgs: LabContainerRunArgsInput,
  container: { readonly name: string; readonly id: string },
  isPrimary: boolean,
): void {
  const { serviceName: service, mountArgs, writableTmpfs = [] } = runArgs
  const read = primaryMountsOfArgs(mountArgs)
  const mounted =
    read.kind === 'read'
      ? read.mounts.flatMap(mount => (mount.readOnly ? [] : [mount.target]))
      : [read.detail] // a mount nobody can read may be writable
  const tmpfs = mountArgs.filter((_arg, at) => mountArgs[at - 1] === '--tmpfs')
  const writable = [...mounted, ...[...tmpfs, ...writableTmpfs].map(tmpfsTarget)]
  const sentinelWriteDirs = profile.fsSentinelMount ? [profile.fsSentinelMount.writeDir] : []
  profile.services.set(service, {
    service,
    containerId: container.id,
    readOnlyRootfs: runArgs.readOnly !== false,
    writableMounts: writable.filter(target => !sentinelWriteDirs.includes(target)),
    sentinelWriteDirs,
  })
  if (isPrimary) profile.primaryLaunch = { kind: 'launched', runArgs, container }
}

/** The run's fork template, or `undefined` while the run has no launch profile, live primary or proxy. */
export function labForkTemplateOf(input: {
  readonly profile: Pick<LabLaunchProfile, 'primaryLaunch' | 'primaryData' | 'services'> | undefined
  readonly target:
    | { readonly origin: string; readonly internalPort: number; readonly healthPath: string }
    | undefined
  /** The active run's proxy container and handshake dir. */
  readonly proxy: { readonly proxyContainerName: string; readonly proxyDir: string } | undefined
  readonly healthTimeoutMs: number
}): LabForkTemplate | undefined {
  const { profile, target, proxy } = input
  if (profile === undefined || target === undefined || proxy === undefined) return undefined
  const { primaryLaunch: launch, primaryData, services } = profile
  if (launch.kind !== 'launched') return undefined
  return {
    runArgs: launch.runArgs,
    primaryContainer: launch.container,
    primaryData,
    services: [...services.values()],
    proxyContainer: proxy.proxyContainerName,
    proxyDir: proxy.proxyDir,
    liveOrigin: target.origin,
    internalPort: target.internalPort,
    healthPath: target.healthPath,
    healthTimeoutMs: input.healthTimeoutMs,
  }
}
