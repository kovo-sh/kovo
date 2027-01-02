/**
 * What a `LabRunner` keeps of one run's launch (`layer: runtime`): the inputs every service was launched with, and its
 * primary's launch. A patch rebuild of the primary reuses it, and the run's fork template is read from it alone
 * (`labForkTemplateOf`): a run without a profile has no template.
 */
import type { LabContainerRunArgsInput } from './lab-proxy-container-args.ts'
import type { LabProxyEgressSink } from './lab-proxy-egress-sink.ts'
import type { LabFsSentinelMount } from './lab-runner-types.ts'

/**
 * Where a run's primary service writes its DB state, recorded at primary launch. `volume` = per-run named volume
 * (`baselineVolume` is the frozen pre-patch volume once a patch rebuild ran); `tmpfs` = ephemeral data dir (dies with
 * its container); `none` = the primary holds no DB state (sidecar DBs are never swapped by a patch rebuild).
 */
export type LabPrimaryData =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'volume'
      readonly volumeName: string
      readonly volumeNonce: string
      readonly dataDir: string
      readonly baselineVolume: string | null
      /** Non-root uid:gid the primary runs as: it owns the volume's data, so a clone copies it as the same user. */
      readonly user: string
    }
  | { readonly kind: 'tmpfs'; readonly dataDir: string }

/** The live primary's verbatim launch: the fork re-runs it (its env verbatim, fresh name, no live alias). */
export type LabForkPrimaryLaunch =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'launched'
      readonly runArgs: LabContainerRunArgsInput
      readonly container: { readonly name: string; readonly id: string }
    }

export interface LabLaunchProfile {
  readonly fsSentinelMount: LabFsSentinelMount | undefined
  /** The `t=0` boot origins every service's env may name; known once the lab's port is bound. */
  readonly bootOrigins: Map<string, string>
  primaryData: LabPrimaryData
  primaryLaunch: LabForkPrimaryLaunch
  /** The listener that relays callbacks from the lab's containers (proxy-dir `egress.sock`). */
  egress: { readonly kind: 'none' } | { readonly kind: 'bound'; readonly sink: LabProxyEgressSink }
}

/** The profile of a run that launched nothing yet. */
export function newLabLaunchProfile(
  input: Pick<LabLaunchProfile, 'fsSentinelMount' | 'bootOrigins'>,
): LabLaunchProfile {
  return {
    ...input,
    primaryData: { kind: 'none' },
    primaryLaunch: { kind: 'none' },
    egress: { kind: 'none' },
  }
}

/** Closes the callback listener once; a lab without one has nothing to close. */
export async function closeLabEgress(profile: LabLaunchProfile): Promise<void> {
  const { egress } = profile
  profile.egress = { kind: 'none' }
  if (egress.kind === 'bound') await egress.sink.close()
}
