/**
 * What a `LabRunner` keeps of one run's launch (`layer: runtime`): the inputs every service was launched with, and what
 * the launches planned. A patch rebuild of the primary reuses it, and the run's fork template is read from it.
 */
import type { LabForkPrimaryLaunch } from './lab-fork-router.ts'
import type { LabDatabaseKind, PlannedLabDb } from './lab-proxy-container-args.ts'
import type { LabPrimaryData } from './lab-runner-base.ts'
import type { LabFsSentinelMount } from './lab-runner-types.ts'

export interface LabLaunchProfile {
  readonly fsSentinelMount: LabFsSentinelMount | undefined
  /** The `t=0` boot origins every service's env may name. */
  readonly bootOrigins: ReadonlyMap<string, string>
  primaryData: LabPrimaryData
  primaryLaunch: LabForkPrimaryLaunch
  /** Every service launched as a database, by service name (recorded before its container starts). */
  readonly plannedDbs: Map<string, LabDatabaseKind>
}

/** The profile of a run that launched nothing yet. */
export function newLabLaunchProfile(
  input: Pick<LabLaunchProfile, 'fsSentinelMount' | 'bootOrigins'>,
): LabLaunchProfile {
  return {
    ...input,
    primaryData: { kind: 'none' },
    primaryLaunch: { kind: 'none' },
    plannedDbs: new Map(),
  }
}

/** The database services of the run's launch plan (none while it has no profile, and so no fork template). */
export const plannedLabDbsOf = (profile: LabLaunchProfile | undefined): readonly PlannedLabDb[] =>
  [...(profile?.plannedDbs ?? [])].map(([service, kind]) => ({ service, kind }))
