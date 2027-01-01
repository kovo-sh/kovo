/**
 * The one classifier of who a lab container runs as (`layer: runtime`). Root means uid 0 and nothing else: a non-root uid
 * in group 0 keeps its uid, and so its file access as owner, and only the root group is replaced by an unprivileged one,
 * because SANDBOX-RULE admits neither id as 0.
 */

/** Dedicated unprivileged uid:gid (`nobody:nogroup`) that owns no Kovo host files. */
export const DEFAULT_UNPRIVILEGED_LAB_USER = '65534:65534'
const UNPRIVILEGED_GID = 65534

export interface ContainerIds {
  readonly uid: number
  readonly gid: number
}

/** `user` is a numeric `uid:gid`, neither of them 0. */
export type ContainerUser =
  | { readonly kind: 'root' }
  | { readonly kind: 'non_root'; readonly user: string }

/** `uid:gid` with group 0 replaced by `unprivilegedGid`. */
export const withoutRootGroup = ({ uid, gid }: ContainerIds, unprivilegedGid: number): string =>
  `${uid}:${gid === 0 ? unprivilegedGid : gid}`

export function classifyContainerUser(
  ids: ContainerIds,
  unprivilegedGid: number = UNPRIVILEGED_GID,
): ContainerUser {
  if (ids.uid === 0) return { kind: 'root' }
  return { kind: 'non_root', user: withoutRootGroup(ids, unprivilegedGid) }
}

export type DeclaredContainerUser =
  | ContainerUser
  | { readonly kind: 'absent' }
  | { readonly kind: 'not_numeric' }

/** A numeric id, or 0 for the name `root`; `null` for any other name. */
function declaredId(part: string): number | null {
  if (part.toLowerCase() === 'root') return 0
  return /^\d{1,10}$/.test(part) ? Number(part) : null
}

/**
 * Classify a compose `user:` / image `Config.User`. `""` is the engine's root default (absent here, so the caller
 * falls through). Names other than `root` cannot be resolved to the numeric `uid:gid` SANDBOX-RULE requires without
 * reading the image's account database, so they are `not_numeric`. A bare uid runs with the unprivileged gid (least
 * privilege; the engine would otherwise pick the image's primary group or 0).
 */
export function classifyDeclaredContainerUser(raw: string | undefined): DeclaredContainerUser {
  const value = raw?.trim() ?? ''
  if (value === '') return { kind: 'absent' }
  const [uidPart = '', gidPart, ...extra] = value.split(':')
  const uid = declaredId(uidPart)
  if (uid === 0) return { kind: 'root' }
  const gid = gidPart === undefined ? UNPRIVILEGED_GID : declaredId(gidPart)
  if (uid === null || gid === null || extra.length > 0) return { kind: 'not_numeric' }
  return classifyContainerUser({ uid, gid })
}
