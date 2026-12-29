/**
 * Which of the containers that report a published port own it (`layer: runtime`). A container started with
 * `network_mode: "service:<front>"` (`HostConfig.NetworkMode` is `container:<id>`) has no network of its own: it runs in
 * the front's network namespace, and an engine may report the front's published ports for it too. The port then has one
 * owner, the container whose namespace it is. Read from engine facts alone; whatever does not lead to one listed owner
 * of the same port keeps its claim and is `unattested`, so its caller fails closed.
 */
import { shortId } from './lab-db-anchor.ts'

/** A listed container, as far as its network namespace goes. */
export interface NetnsMember {
  readonly id: string
  /** As the engine spells it (Docker with a leading slash). */
  readonly name: string
  /** `HostConfig.NetworkMode` as inspected. */
  readonly networkMode: unknown
}

/** A container that claims a port: in a network namespace of its own, or in one whose owner is not known to claim it. */
export interface PortClaimant<T extends NetnsMember> {
  readonly container: T
  readonly netns: 'own' | 'unattested'
}

const JOINED = 'container:'

/** The container `ref` names by full id, name or short id (or a longer prefix); none or several is `null`. */
function namedBy<T extends NetnsMember>(ref: string, listed: readonly T[]): T | null {
  const [only, ...others] = listed.filter(
    ({ id, name }) =>
      ref !== '' &&
      (name === ref || name === `/${ref}` || (id.startsWith(ref) && ref.startsWith(shortId(id)))),
  )
  return only !== undefined && others.length === 0 ? only : null
}

/** The container whose network namespace `member` runs in; `null` when `listed` does not settle it. */
function netnsOwnerOf<T extends NetnsMember>(member: T, listed: readonly T[]): T | null {
  const seen = new Set<T>()
  let at: T | null = member
  while (at !== null && !seen.has(at)) {
    seen.add(at)
    const mode: unknown = at.networkMode
    if (typeof mode !== 'string' || !mode.startsWith(JOINED)) return at
    at = namedBy(mode.slice(JOINED.length), listed)
  }
  return null
}

/** The claimants among `listed`, without each one that runs in the network namespace of another claimant. */
export function portClaimantsAmong<T extends NetnsMember>(
  listed: readonly T[],
  claims: (container: T) => boolean,
): readonly PortClaimant<T>[] {
  return listed.filter(claims).flatMap((container): PortClaimant<T>[] => {
    const owner = netnsOwnerOf(container, listed)
    if (owner === container) return [{ container, netns: 'own' }]
    return owner !== null && claims(owner) ? [] : [{ container, netns: 'unattested' }]
  })
}
