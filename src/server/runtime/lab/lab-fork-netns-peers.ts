/**
 * The live peers of a fork's primary that no network lists (`layer: runtime`, asked by `lab-fork-pg-peers.ts`): a
 * container started with `network_mode: "service:<front>"` has no endpoint of its own, yet it serves whoever dials the
 * container whose network namespace it runs in. Of every running container the network does not list, one
 * whose `HostConfig.NetworkMode` leads to the primary, or to a sibling a clone stands in for, is frozen and cloned with
 * it. One that leads to a listed container no clone can join, to no single running container, or to a namespace only a
 * path names (Podman's `ns:<path>`), is unattested.
 *
 * Two that lead nowhere are left out, since neither can be the target's: a compose service of another project, and a
 * container Kovo itself launched (a fork's sibling clone outlives the fork app it joined for a moment of its teardown).
 * One on the host's network is unattested only as a service of the primary's own compose project: anybody's container
 * may run there, and it is in no namespace of the target. A primary on the host's network, or on one a path names, is
 * itself unattested: no fork bridge stands in for that network.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { isPaused, isUp, labelsOfDoc, standingServiceOf } from './lab-container-lifecycle.ts'
import { shortId } from './lab-db-anchor.ts'
import { listThenInspect } from './lab-engine-list.ts'
import type { ListedContainer } from './lab-engine-list.ts'
import type { ImmutableContainerFacts, LabForkMountCache } from './lab-fork-mount-cache.ts'
import type {
  InspectedMember,
  PgForkFreezablePeer,
  PgForkPeerAttestation,
} from './lab-fork-pg-peers.ts'
import { netnsOwnerOf } from './lab-netns-owner.ts'
import type { NetnsMember } from './lab-netns-owner.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { composeProjectsOf } from './target-log-reader.ts'

type Doc = Record<string, unknown>
type InspectAll = (
  ids: readonly string[],
) => Promise<readonly (readonly [string, InspectedMember])[]>

interface JoinedPeersInput {
  readonly runId: string
  readonly primary: ListedContainer
  /** Every container the network lists: each has a network namespace of its own. */
  readonly members: readonly ListedContainer[]
  readonly mountCache: LabForkMountCache
  readonly inspect: InspectAll
  /** Whether a container is the primary, replaced by a clone already, or a sidecar the operator attests. */
  readonly isKnown: (id: string, name: string) => boolean
  /** The name of member `id` when a clone stands in for it as a sibling. */
  readonly siblingNamed: (id: string) => string | undefined
  /** Whether member `id` already refuses the fork, so whatever joined it adds nothing. */
  readonly isRefused: (id: string) => boolean
  readonly signal: AbortSignal
}

async function runningContainers(
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<readonly ListedContainer[]> {
  const argv = ['ps', '--quiet', '--no-trunc']
  assertSandboxRuleArgv(argv, 'lab')
  const ids = (await exec.run(argv, signal)).split('\n').map(line => line.trim())
  return ids.filter(id => id !== '').map(id => ({ id, name: '' }))
}

const networkModeOf = ({ HostConfig: host }: Doc): unknown =>
  typeof host === 'object' && host !== null && 'NetworkMode' in host ? host.NetworkMode : undefined

const nameOf = ({ Name: name }: Doc): string =>
  typeof name === 'string' ? name.slice(name.startsWith('/') ? 1 : 0) : ''

type PrimaryFacts = Pick<ImmutableContainerFacts, 'labels' | 'networkMode'>

/**
 * Why no fork bridge stands in for the network the primary runs in, or null. One the engine lists no longer has no
 * `facts`: that it moved is for `primaryMountDrift` to say.
 */
function unbridgeable(
  primary: ListedContainer,
  facts: PrimaryFacts | undefined,
  running: readonly NetnsMember[],
): string | null {
  if (facts === undefined) return null
  const label = primary.name || shortId(primary.id)
  const netns = netnsOwnerOf({ ...primary, networkMode: facts.networkMode }, running)
  switch (netns.kind) {
    case 'host':
      return `${label} (it runs in the network of the host)`
    case 'ns_path':
    case 'unresolved':
      return `${label} (the owner of its network is unknown)`
    case 'own':
    case 'joined':
      return null
    default:
      return assertNever(netns)
  }
}

/** The running containers in the network namespace of the primary or of a member of its network. */
export async function joinedNetnsPeers(
  exec: DbPlantExecutor,
  input: JoinedPeersInput,
): Promise<Pick<PgForkPeerAttestation, 'freezable' | 'unattested'>> {
  const { runId, primary, members, mountCache, signal } = input
  const listedIds = new Set([primary.id, ...members.map(({ id }) => id)])
  /** A container known to have a network namespace of its own: that never changes, so it is not inspected again. */
  const apart = ({ id }: ListedContainer): NetnsMember[] => {
    const facts = mountCache.get(id)
    if (listedIds.has(id) || facts === undefined) return []
    const member = { id, name: facts.name, networkMode: facts.networkMode }
    return netnsOwnerOf(member, []).kind === 'own' ? [member] : []
  }
  let primaryFacts: PrimaryFacts | undefined = mountCache.get(primary.id)
  const isWanted = (c: ListedContainer): boolean =>
    c.id === primary.id ? primaryFacts === undefined : !listedIds.has(c.id) && apart(c).length === 0
  const { listed, read, unsettled } = await listThenInspect({
    list: () => runningContainers(exec, signal),
    select: all => all.filter(isWanted).map(({ id }) => id),
    inspect: input.inspect,
    afterRefusal: 'fresh_listing',
    isProtected: () => false,
    signal,
  })
  const unattested = [...unsettled].map(([id, why]) => `${shortId(id)} (uninspectable: ${why})`)
  const beside: (NetnsMember & { readonly doc: Doc })[] = []
  for (const [id, member] of read)
    if (member.kind === 'inspected' && id === primary.id)
      primaryFacts = { labels: labelsOfDoc(member.doc), networkMode: networkModeOf(member.doc) }
    else if (member.kind === 'inspected')
      beside.push({
        id,
        name: nameOf(member.doc),
        networkMode: networkModeOf(member.doc),
        doc: member.doc,
      })
    else unattested.push(`${shortId(id)} (uninspectable: ${member.detail})`)
  const projects = composeProjectsOf(primaryFacts?.labels ?? {})
  const own = [primary, ...members.filter(({ id }) => id !== primary.id)]
  const running: NetnsMember[] = [
    ...own.map(c => ({ ...c, networkMode: 'own' })),
    ...listed.flatMap(apart),
    ...beside,
  ]
  const lost = unbridgeable(primary, primaryFacts, running)
  if (lost !== null) unattested.push(lost)
  const freezable: PgForkFreezablePeer[] = []
  for (const peer of beside) {
    const { id, name, doc } = peer
    const netns = netnsOwnerOf<NetnsMember>(peer, running)
    if (netns.kind === 'own' || input.isKnown(id, name)) continue
    // In a namespace this network does not reach.
    if (netns.kind === 'joined' && !listedIds.has(netns.owner.id)) continue
    const labels = labelsOfDoc(doc)
    const label = name === '' ? shortId(id) : name
    const kovo = labels[LAB_LABELS.lab] === '1'
    const ours = kovo && labels[LAB_LABELS.run] === runId
    if (kovo && (netns.kind !== 'joined' || (ours && labels[LAB_LABELS.service] === undefined)))
      continue
    if (netns.kind !== 'joined') {
      const named = composeProjectsOf(labels)
      const inStack = named.some(project => projects.includes(project))
      switch (netns.kind) {
        case 'host':
          if (inStack) unattested.push(`${label} (it runs in the network of the host)`)
          break
        case 'ns_path':
        case 'unresolved':
          if (inStack || named.length === 0 || projects.length === 0)
            unattested.push(`${label} (the owner of its network is unknown)`)
          break
        default:
          assertNever(netns)
      }
      continue
    }
    const { owner } = netns
    if (input.isRefused(owner.id)) continue
    if (kovo && !ours) {
      unattested.push(`${label} (another Kovo run)`)
      continue
    }
    // A paused one is frozen like the others: the freeze refuses it as `s0_quiesce_broken`.
    if (name === '' || !(isUp(doc) || isPaused(doc))) {
      unattested.push(`${label} (${name === '' ? 'it has no name' : 'it is restarting'})`)
      continue
    }
    const found = { name, containerId: id, service: standingServiceOf(doc) }
    if (owner.id === primary.id) {
      freezable.push({ ...found, netnsOwner: { kind: 'primary' } })
      continue
    }
    const sibling = input.siblingNamed(owner.id)
    if (sibling === undefined || sibling === '')
      unattested.push(
        `${label} (no clone can join the network of ${owner.name || shortId(owner.id)})`,
      )
    else freezable.push({ ...found, netnsOwner: { kind: 'sibling', name: sibling } })
  }
  return { freezable, unattested }
}
