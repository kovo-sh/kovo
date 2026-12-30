/**
 * A live SQLite file that is not the primary's but a sibling's (`layer: runtime`, read by `lab-fork-coordinator.ts` and its
 * attach adapter): a backend on `network_mode: "service:<front>"` keeps it on a named volume of its own.
 *
 *   - Every fork already holds a clone of each sibling on its own copy of the sibling's volumes
 *     (`lab-fork-opaque-sibling.ts`), so the database is frozen with its container, in the one instant the stack stands
 *     still: `S_0` is that copy, a file and its journals as a power cut leaves them, and no second copy is ever made.
 *   - Nothing of the primary changes: its env stays verbatim, and the fork's database is the one in the sibling's clone.
 *   - A file on anything but one writable volume of the sibling, and one of a container no fork holds a clone of, stays
 *     `sqlite_tmpfs_unshareable`.
 */
import { posix } from 'node:path'
import { z } from 'zod'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { attachPrimaryData, writableVolumeOf } from './lab-attach-fork-launch.ts'
import type { AttachForkTemplate, AttachMount } from './lab-attach-fork-launch.ts'
import type { ForkIsolation } from './lab-fork-cloned-server.ts'
import type { ForkDbStaging } from './lab-fork-coordinator.ts'
import type { LabForkSqliteSiblingVolume } from './lab-fork-db-env.ts'
import type { OpaqueSiblingS0 } from './lab-fork-opaque-sibling.ts'
import { contentDigestOf } from './lab-fork-opaque-volumes.ts'
import { sourceKeyOfMount } from './lab-fork-host-paths.ts'
import type { ClosedStackMember, FrozenSource, SourceKey } from './lab-fork-stack-closure.ts'
import type { FrozenSqliteS0, SqliteS0 } from './lab-fork-sqlite-s0.ts'
import type { LabPrimaryData } from './lab-runner-base.ts'
import { standingOnPrimary } from './lab-s0-forkability.ts'
import type { RefusedFinding } from './lab-s0-forkability.ts'
import type { ForkSqlState } from './lab-s0-universe.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

type InSibling = Extract<ForkDbStaging, { readonly kind: 'in_sibling' }>

/** Where the live SQLite file of an attached stack is kept; `none`: on nothing a fork can clone as a volume. */
export type AttachSqliteData = LabPrimaryData | LabForkSqliteSiblingVolume

const NOWHERE = { kind: 'none' } as const

/** What an `inspect` says of where a container keeps its files; its freeze reads the rest, and judges it. */
const holderDoc = z.object({
  Id: z.string(),
  Name: z.string(),
  Mounts: z
    .array(
      z.object({
        Type: z.string(),
        Destination: z.string(),
        Name: z.string().optional(),
        RW: z.boolean().optional(),
      }),
    )
    .nullish(),
  HostConfig: z.object({ Tmpfs: z.record(z.string(), z.unknown()).nullish() }).nullish(),
})

/** Every mount of a container, one that is no volume as a bind: whichever is deepest holds the files under it. */
function mountsIn({ Mounts, HostConfig }: z.infer<typeof holderDoc>): AttachMount[] {
  const other = (source: string, target: string): AttachMount => ({
    ...{ kind: 'bind', source, target, readOnly: true },
  })
  return [
    ...Object.keys(HostConfig?.Tmpfs ?? {}).map(target => other('tmpfs', target)),
    ...(Mounts ?? []).map(({ Type, Destination: target, Name: name, RW }): AttachMount =>
      Type === 'volume' && name !== undefined && name !== ''
        ? { kind: 'volume', name, target, readOnly: RW !== true }
        : other(Type, target),
    ),
  ]
}

/** Where `live` is kept: {@link attachPrimaryData} of the primary's own file, else the volume of the container holding it. */
export async function attachSqliteData(
  exec: Pick<DbPlantExecutor, 'run'>,
  template: AttachForkTemplate,
  live: DbConnection,
  signal: AbortSignal,
): Promise<AttachSqliteData> {
  const { id, name } = template.primaryContainer
  if (live.engine !== 'sqlite' || live.container === id || live.container === name)
    return attachPrimaryData(template, live)
  const argv = ['inspect', '--type', 'container', '--format', '{{json .}}', live.container]
  assertSandboxRuleArgv(argv, 'lab')
  const doc = holderDoc.safeParse(JSON.parse((await exec.run(argv, signal)).trim()))
  if (!doc.success) return NOWHERE
  const { Id, Name } = doc.data
  const container = { id: Id, name: Name.startsWith('/') ? Name.slice(1) : Name }
  if (live.container !== container.id && live.container !== container.name) return NOWHERE
  const volume = writableVolumeOf(mountsIn(doc.data), live.file)
  if (volume === null) return NOWHERE
  const dataDir = posix.normalize(volume.target)
  return { kind: 'sibling_volume', container, volumeName: volume.name, dataDir }
}

/** The refusal of a target whose SQLite file is in a container that is none of the `siblings` its forks clone, else `null`. */
export async function unclonedHolderOf(
  exec: Pick<DbPlantExecutor, 'run'>,
  input: {
    readonly runId: string
    readonly primary: { readonly name: string; readonly id: string }
    readonly staging: ForkDbStaging
    readonly siblings: readonly Pick<ClosedStackMember, 'id'>[]
    readonly signal: AbortSignal
  },
): Promise<RefusedFinding | null> {
  const { staging, siblings, runId, primary, signal } = input
  if (staging.kind !== 'in_sibling') return null
  const { sibling } = staging.rewrite
  if (siblings.some(({ id }) => id === sibling.container.id)) return null
  const refusal = { proof: 'primary', reason: 'sqlite_tmpfs_unshareable' } as const
  return standingOnPrimary(exec, { runId, primary, refusal, signal })
}

/** `s0` as the freeze of `siblings` already copied it; a sibling frozen without the volume at its place throws. */
export async function frozenInSibling(
  io: Parameters<typeof contentDigestOf>[0],
  input: Parameters<typeof contentDigestOf>[1] & {
    readonly s0: SqliteS0
    readonly staging: InSibling
    readonly siblings: readonly OpaqueSiblingS0[]
    readonly sources: ReadonlyMap<SourceKey, FrozenSource>
  },
): Promise<FrozenSqliteS0> {
  const { s0, siblings, sources } = input
  const { container, volumeName: liveVolume, dataDir } = input.staging.rewrite.sibling
  const holder = siblings.find(({ live }) => live.id === container.id)
  const mount = holder?.mounts.find(m => !m.readOnly && m.target === posix.join(dataDir, '.'))
  const copy = mount === undefined ? undefined : sources.get(sourceKeyOfMount(mount))
  if (copy?.kind !== 'copied_volume')
    throw new Error(`lab fork: S_0 holds no copy of ${dataDir} of ${container.name}`)
  const { s0Volume: volume, ownerUser: user } = copy
  const held = { name: volume, user, layout: 'clone_subpath' } as const
  const digest = await contentDigestOf(io, input, held)
  return { ...s0, copy: { kind: 'sibling_volume', liveVolume, volume }, digest }
}

/** A fork's databases while it launches: one in a sibling's clone has no container yet to be reached through. */
export type LaunchingForkSql =
  | ForkSqlState
  | {
      readonly kind: 'in_sibling'
      readonly live: LabForkSqliteSiblingVolume['container']
      readonly file: string
    }

/** The databases of a fork all of whose clones run. */
export function launchedForkSql(
  sql: LaunchingForkSql,
  { siblings }: Pick<ForkIsolation, 'siblings'>,
): ForkSqlState {
  if (sql.kind !== 'in_sibling') return sql
  const clone = siblings.find(({ live }) => live.id === sql.live.id)
  if (clone === undefined) throw new Error(`lab fork: no clone of ${sql.live.name} runs`)
  const { container } = clone
  return {
    ...{ kind: 'sql', gaps: [] },
    connections: [{ engine: 'sqlite', container, file: sql.file }],
  }
}
