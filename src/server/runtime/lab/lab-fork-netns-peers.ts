/**
 * Whose network namespace a sibling's clone runs in (`layer: runtime`, read by `lab-fork-opaque-sibling.ts`): its own, on
 * the fork bridges that mirror its live networks, or that of the clone of the container it joined
 * (`network_mode: "service:<front>"`), which no network lists. Which container that is, the closed stack already settled
 * (`lab-fork-stack-closure.ts`), through every container that only joined another's.
 *
 * {@link lostServicesOf} names those no fork bridge stands in for (read by `lab-fork-pg-route.ts`). Two that run in no
 * known namespace are left out, since neither can be the target's: a compose service of another project, and a container
 * Kovo itself launched (a fork's sibling clone outlives the fork app it joined for a moment of its teardown). One on the
 * host's network is lost only as a service of the primary's own compose project: anybody's container may run there. One
 * the operator's sensors descriptor attests by its full engine id is never lost: no bridge carries it, but it is known.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type {
  ClosedStack,
  ClosedStackMember,
  HostIdentity,
  StackEndpoint,
} from './lab-fork-stack-closure.ts'
import type { JoinedNetnsOwner } from './lab-netns-owner.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { composeProjectsOf } from './target-log-reader.ts'

/** The network namespace a clone runs in: its own on the fork's bridges, or that of the clone of its live owner. */
export type SiblingNetnsOwner =
  | {
      readonly kind: 'own'
      /** Each live network it is on, with every DNS name it answers there (none: `--network none`). */
      readonly endpoints: readonly StackEndpoint[]
      readonly hostIdentity: HostIdentity
    }
  | JoinedNetnsOwner

/** The member whose namespace no clone can join for `member`: a server's is cloned from a dump, by another path. */
export function unjoinableOwnerOf(
  { netns }: ClosedStackMember,
  { members }: ClosedStack,
): ClosedStackMember | null {
  if (netns.kind === 'segments') return null
  return members.find(({ id, role }) => id === netns.owner && role === 'server') ?? null
}

/** Whose namespace the clone of `member` runs in; one the survey had to refuse throws. */
export function siblingNetnsOf(member: ClosedStackMember, stack: ClosedStack): SiblingNetnsOwner {
  const { netns, name } = member
  if (netns.kind === 'segments') {
    const { endpoints, hostIdentity } = netns
    return { kind: 'own', endpoints, hostIdentity }
  }
  const owner = stack.members.find(({ id }) => id === netns.owner)
  if (owner === undefined || owner.role === 'server')
    throw new Error(`lab fork: ${name} runs in a network namespace no clone can join`)
  switch (owner.role) {
    case 'primary':
      return { kind: 'primary' }
    case 'sibling':
      return { kind: 'sibling', name: owner.name }
    default:
      return assertNever(owner.role)
  }
}

/**
 * What the app of `stack` may dial past every network the stack is on, by name and why: no fork carries any of it, and
 * the operator attests none of it (`externalBridgePeerIds`).
 */
export function lostServicesOf(
  { members: [primary], unplaced }: ClosedStack,
  externalBridgePeerIds: ReadonlySet<string>,
): string[] {
  const projects = composeProjectsOf(primary?.labels ?? {})
  return unplaced.flatMap(({ id, name, labels, netns }) => {
    if (externalBridgePeerIds.has(id) || labels[LAB_LABELS.lab] === '1') return []
    const named = composeProjectsOf(labels)
    const inStack = named.some(project => projects.includes(project))
    switch (netns) {
      case 'host':
        return inStack ? [`${name} (it runs in the network of the host)`] : []
      case 'unknown':
        return inStack || named.length === 0 || projects.length === 0
          ? [`${name} (the owner of its network is unknown)`]
          : []
      default:
        return assertNever(netns)
    }
  })
}
