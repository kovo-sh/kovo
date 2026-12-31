/**
 * Whose network namespace a sibling's clone runs in (`layer: runtime`, read by `lab-fork-opaque-sibling.ts`): its own, on
 * the fork bridges that mirror its live networks, or that of the clone of the container it joined
 * (`network_mode: "service:<front>"`), which no network lists. Which container that is, the closed stack already settled
 * (`lab-fork-stack-closure.ts`), through every container that only joined another's.
 *
 * {@link lostServicesOf} names those no fork bridge stands in for (read by `lab-fork-pg-route.ts`). Two that run in no
 * known namespace are left out, since neither can be the target's: a compose service of another project, and a helper or
 * a fork Kovo itself launched (a fork's sibling clone outlives the fork app it joined for a moment of its teardown). A lab
 * Kovo started says by its run label what belongs to it, so nothing else is ever lost to it. One on the host's network is
 * lost only as a service of the primary's own stack: anybody's container may run there. One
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

type Labels = Readonly<Record<string, unknown>>

/** The run of a lab service Kovo started with these labels, or null: its helpers and forks carry a role. */
function labServiceRunOf(labels: Labels): string | null {
  const { [LAB_LABELS.run]: run, [LAB_LABELS.service]: service, [LAB_LABELS.role]: role } = labels
  if (labels[LAB_LABELS.lab] !== '1' || typeof run !== 'string' || run === '') return null
  return service && !role ? run : null
}

/** Whether a container belongs to the stack of `primary`, by the labels of both; `unknown` when they cannot say. */
function membershipOf(labels: Labels, primary: Labels): 'stack' | 'stranger' | 'unknown' {
  const run = primary[LAB_LABELS.lab] === '1' ? primary[LAB_LABELS.run] : undefined
  if (labels[LAB_LABELS.lab] === '1')
    return run !== undefined && labServiceRunOf(labels) === run ? 'stack' : 'stranger'
  if (run !== undefined) return labels[LAB_LABELS.run] === run ? 'stack' : 'stranger'
  const [projects, named] = [composeProjectsOf(primary), composeProjectsOf(labels)]
  if (named.some(project => projects.includes(project))) return 'stack'
  return named.length === 0 || projects.length === 0 ? 'unknown' : 'stranger'
}

/**
 * What the app of `stack` may dial past every network the stack is on, by name and why: no fork carries any of it, and
 * the operator attests none of it (`externalBridgePeerIds`).
 */
export function lostServicesOf(
  { members: [primary], unplaced }: ClosedStack,
  externalBridgePeerIds: ReadonlySet<string>,
): string[] {
  return unplaced.flatMap(({ id, name, labels, netns }) => {
    if (externalBridgePeerIds.has(id)) return []
    const membership = membershipOf(labels, primary?.labels ?? {})
    switch (netns) {
      case 'host':
        return membership === 'stack' ? [`${name} (it runs in the network of the host)`] : []
      case 'unknown':
        return membership === 'stranger' ? [] : [`${name} (the owner of its network is unknown)`]
      default:
        return assertNever(netns)
    }
  })
}
