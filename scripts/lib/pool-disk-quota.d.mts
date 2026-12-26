/** Type surface for `pool-disk-quota.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
/** Free disk + running containers of one node (`null` = unknown). */
export interface DiskAndContainers {
  readonly diskAvailGb: number | null
  readonly activeContainers: number | null
  readonly containerRssGb: number | null
}
/** The standing-vs-ephemeral container split of one node (`null` = unknown). */
export interface ContainerActivity {
  readonly standingWarmContainers: number | null
  readonly activeEphemeralContainers: number | null
}
export declare const REMOTE_DISK_PROBE_SH: readonly string[]
export declare const REMOTE_DISK_PROBE_FIELDS: string
export declare function probeLocalDiskAndContainers(deps?: {
  readonly env?: NodeJS.ProcessEnv
}): DiskAndContainers
export declare function probeLocalContainerActivity(): ContainerActivity
export declare function parseRemoteDiskFields(
  fields?: readonly number[],
): DiskAndContainers & Partial<ContainerActivity>
