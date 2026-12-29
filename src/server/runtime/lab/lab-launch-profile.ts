/**
 * What a `LabRunner` keeps of one run's launch (`layer: runtime`): the inputs every service was launched with, and its
 * primary's launch. A patch rebuild of the primary reuses it, and the run's fork template is read from it alone
 * ({@link labForkTemplateOf}): a run without a profile has no template.
 */
import type { LabForkPrimaryLaunch, LabForkTemplate } from './lab-fork-adapter-booted.ts'
import type { LabPrimaryData } from './lab-runner-base.ts'
import type { LabFsSentinelMount } from './lab-runner-types.ts'

export interface LabLaunchProfile {
  readonly fsSentinelMount: LabFsSentinelMount | undefined
  /** The `t=0` boot origins every service's env may name. */
  readonly bootOrigins: ReadonlyMap<string, string>
  primaryData: LabPrimaryData
  primaryLaunch: LabForkPrimaryLaunch
}

/** The profile of a run that launched nothing yet. */
export function newLabLaunchProfile(
  input: Pick<LabLaunchProfile, 'fsSentinelMount' | 'bootOrigins'>,
): LabLaunchProfile {
  return {
    ...input,
    primaryData: { kind: 'none' },
    primaryLaunch: { kind: 'none' },
  }
}

/** The run's fork template, or `undefined` while the run has no launch profile, live primary or proxy. */
export function labForkTemplateOf(input: {
  readonly profile: Pick<LabLaunchProfile, 'primaryLaunch' | 'primaryData'> | undefined
  readonly target:
    | { readonly origin: string; readonly internalPort: number; readonly healthPath: string }
    | undefined
  /** The active run's proxy container and handshake dir. */
  readonly proxy: { readonly proxyContainerName: string; readonly proxyDir: string } | undefined
  readonly healthTimeoutMs: number
}): LabForkTemplate | undefined {
  const { profile, target, proxy } = input
  if (profile === undefined || target === undefined || proxy === undefined) return undefined
  const { primaryLaunch: launch, primaryData } = profile
  if (launch.kind !== 'launched') return undefined
  return {
    runArgs: launch.runArgs,
    primaryContainer: launch.container,
    primaryData,
    proxyContainer: proxy.proxyContainerName,
    proxyDir: proxy.proxyDir,
    liveOrigin: target.origin,
    internalPort: target.internalPort,
    healthPath: target.healthPath,
    healthTimeoutMs: input.healthTimeoutMs,
  }
}
