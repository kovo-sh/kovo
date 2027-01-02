/**
 * Which of the containers that report a published port own it (`layer: runtime`). A container started with
 * `network_mode: "service:<front>"` (`HostConfig.NetworkMode` is `container:<id>`) has no network of its own: it runs in
 * the front's network namespace, and an engine may report the front's published ports for it too. The port then has one
 * owner, the container whose namespace it is. Read from engine facts alone; whatever does not lead to one listed owner
 * of the same port keeps its claim and is `unattested`, so its caller fails closed.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { shortId } from './lab-db-anchor.ts'

/** A listed container, as far as its network namespace goes. */
export interface NetnsMember {
  readonly id: string
  /** As the engine spells it (Docker with a leading slash). */
  readonly name: string
  /** `HostConfig.NetworkMode` as inspected. */
  readonly networkMode: unknown
}

/** Whose network namespace a live sibling runs in, when not its own: the primary's, or that of a sibling named `name`. */
export type JoinedNetnsOwner =
  | { readonly kind: 'primary' }
  | { readonly kind: 'sibling'; readonly name: string }

/** A container that claims a port: in a network namespace of its own, or in one whose owner is not known to claim it. */
export interface PortClaimant<T extends NetnsMember> {
  readonly container: T
  readonly netns: 'own' | 'unattested'
}

const JOINED = 'container:'
const NS_PATH = 'ns:'

/** Whether a `HostConfig.NetworkMode` runs its container in the network namespace of another. */
export const joinsNetns = (networkMode: unknown): networkMode is string =>
  typeof networkMode === 'string' && networkMode.startsWith(JOINED)

/** The container `ref` names by full id, name or short id (or a longer prefix); none or several is `null`. */
function namedBy<T extends NetnsMember>(ref: string, listed: readonly T[]): T | null {
  const [only, ...others] = listed.filter(
    ({ id, name }) =>
      ref !== '' &&
      (name === ref || name === `/${ref}` || (id.startsWith(ref) && ref.startsWith(shortId(id)))),
  )
  return only !== undefined && others.length === 0 ? only : null
}

/** Whose network namespace a container runs in, as far as the engine settles it. */
export type NetnsOwner<T extends NetnsMember> =
  /** Its own. */
  | { readonly kind: 'own' }
  /** That of listed container `owner`, which has one of its own. */
  | { readonly kind: 'joined'; readonly owner: T }
  /** The host's: one namespace, whichever containers run in it. `via` names it: the member, or the one it joined. */
  | { readonly kind: 'host'; readonly via: T }
  /** The one at `path` (Podman's `ns:<path>`), whose owner the engine does not name. */
  | { readonly kind: 'ns_path'; readonly path: string; readonly via: T }
  /** `listed` does not settle it: a mode that is no string, or an owner that is missing, ambiguous or part of a cycle. */
  | { readonly kind: 'unresolved' }

const UNRESOLVED = { kind: 'unresolved' } as const

/** Whose network namespace `member` runs in, followed through every container of `listed` it joined. */
export function netnsOwnerOf<T extends NetnsMember>(
  member: T,
  listed: readonly T[],
): NetnsOwner<T> {
  const seen = new Set<T>()
  let at: T | null = member
  while (at !== null && !seen.has(at)) {
    seen.add(at)
    // One the engine does not state (`null` once a `{{json}}` template printed it) joins nothing.
    const mode: unknown = at.networkMode ?? ''
    if (typeof mode !== 'string') return UNRESOLVED
    if (mode === 'host') return { kind: 'host', via: at }
    if (mode.startsWith(NS_PATH))
      return { kind: 'ns_path', path: mode.slice(NS_PATH.length), via: at }
    if (!joinsNetns(mode)) return at === member ? { kind: 'own' } : { kind: 'joined', owner: at }
    at = namedBy(mode.slice(JOINED.length), listed)
  }
  return UNRESOLVED
}

/** The claimants among `listed`, without each one that runs in the network namespace of another claimant. */
export function portClaimantsAmong<T extends NetnsMember>(
  listed: readonly T[],
  claims: (container: T) => boolean,
): readonly PortClaimant<T>[] {
  return listed.filter(claims).flatMap((container): PortClaimant<T>[] => {
    const unattested = [{ container, netns: 'unattested' }] as const
    const netns = netnsOwnerOf(container, listed)
    switch (netns.kind) {
      case 'own':
        return [{ container, netns: 'own' }]
      case 'joined':
        return claims(netns.owner) ? [] : [...unattested]
      // Whatever else runs in that namespace could hold the port as well.
      case 'host':
      case 'ns_path':
        return netns.via !== container && claims(netns.via) ? [] : [...unattested]
      case 'unresolved':
        return [...unattested]
      default:
        return assertNever(netns)
    }
  })
}
