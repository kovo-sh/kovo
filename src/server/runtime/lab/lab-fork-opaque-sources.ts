/**
 * What an opaque sibling freeze (`layer: runtime`, `lab-fork-opaque-sibling.ts`) copies: the volumes its siblings mount and
 * the host files and directories they bind read-only.
 *
 *   - No container writes through a read-only bind, but a host process still may, as it may under one of the app's own binds
 *     (`lab-fork-app-mounts.ts`): the pause does not cover it. Every fork starts from the one copy all the same.
 *   - A writable bind is refused, and so is one the sandbox rule admits no helper to mount (an engine socket, a
 *     directory that holds one): both before anything is paused.
 */
import { isSameMount } from './lab-attach-fork-launch.ts'
import type { AttachMount, LaunchedMount } from './lab-attach-fork-launch.ts'
import { checkMount } from './sandbox-rule-mounts.ts'

type BindMount = Extract<AttachMount, { readonly kind: 'bind' }>

/** One live mount source to copy, once however many siblings share the copy. */
interface LiveSource {
  /** Its {@link sourceKeyOf}. */
  readonly key: string
  /** Its `type=...,source=...`. */
  readonly source: string
  /** How an error names it. */
  readonly label: string
  /** Numeric `uid:gid` that owns the copy. */
  readonly user: string
}

/** One live volume to copy. */
export interface LiveVolume extends LiveSource {
  readonly kind: 'volume'
  readonly name: string
  readonly uid: number
  /** Some sibling writes it, so the clone must own every entry. */
  readonly writable: boolean
}

/** One host path to copy: never read as root, whatever its entries' modes. */
export interface LiveBind extends LiveSource {
  readonly kind: 'bind'
}

/** A sibling's mounts that `S_0` holds a copy of, or why it can hold none. */
export type SiblingMountsRead =
  | { readonly kind: 'copied'; readonly mounts: readonly LaunchedMount[] }
  | { readonly kind: 'refused'; readonly detail: string }

function bindRefusalOf({ source, target, readOnly }: BindMount): string | null {
  if (!readOnly) return `binds a host path at ${target}, which no container pause stops writes to`
  const refused = checkMount(`type=bind,source=${source},target=${target},readonly`)
  return refused === null ? null : `has a bind at ${target} no helper may copy: ${refused}`
}

/** The mounts to copy among a sibling's `mounts`: all but the host's own binds `hostOwned`, which no clone holds. */
export function siblingMountsToCopy(
  mounts: readonly LaunchedMount[],
  hostOwned: readonly AttachMount[],
): SiblingMountsRead {
  const copied = mounts.filter(mount => !hostOwned.some(own => isSameMount(own, mount)))
  for (const mount of copied) {
    const detail = mount.kind === 'bind' ? bindRefusalOf(mount) : null
    if (detail !== null) return { kind: 'refused', detail }
  }
  return { kind: 'copied', mounts: copied }
}

/**
 * What names the one copy of `mount`'s source. A volume has one user, whoever mounts it; a host path read by siblings of
 * several users is copied for each, since a clone may only read what its own user owns.
 */
export const sourceKeyOf = (mount: AttachMount, user: string): string =>
  JSON.stringify(mount.kind === 'volume' ? ['volume', mount.name] : ['bind', mount.source, user])

/** Every host path the siblings bind, once per user that reads it. */
export function bindSourcesOf(
  siblings: readonly { readonly user: string; readonly mounts: readonly AttachMount[] }[],
): LiveBind[] {
  const sources = new Map<string, LiveBind>()
  for (const { user, mounts } of siblings)
    for (const mount of mounts) {
      if (mount.kind !== 'bind') continue
      const key = sourceKeyOf(mount, user)
      const source = `type=bind,source=${mount.source}`
      const label = `host path ${mount.source}`
      sources.set(key, { kind: 'bind', key, source, label, user })
    }
  return [...sources.values()]
}
