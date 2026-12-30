/**
 * Live-network peer attestation of an isolated PostgreSQL fork (`layer: runtime`, asked by
 * `lab-fork-pg-route.ts`). A cloned-server fork joins its own `--internal` bridge, which carries a clone of every frozen
 * live server answering each name the server and its fronts answer. Every other peer the live primary can dial on the
 * live network is classified from engine facts alone (`docker network inspect` / `docker inspect`; no name list, only
 * the host's own `dev.kovo.*` launch labels):
 *
 *   - exempt (nothing to carry): the primary itself, a frozen server, a container every one of whose engine-attested
 *     names a clone answers (a server's `kovo-db-tap` front), or an alias-free container of this run (host-stamped
 *     `dev.kovo.lab` / `dev.kovo.run` labels: the run's relays, sinkhole and other forks; nothing dials them by a service
 *     name; never a `db-tap`, which forwards to a live server).
 *   - {@link PgForkBridgePeer bridgeable}: ONLY this run's own host-stamped infrastructure answering service names: a
 *     container labelled `dev.kovo.lab=1`, `dev.kovo.run=<runId>` AND a relay role the host itself stamps at launch
 *     (`LAB_RELAY_ROLES`: the lab proxy's `kovo-egress` sink, the `kovo-ext` pipes), none of
 *     whose names a clone answers, OR an external sidecar whose full 64-hex engine id the operator's 0600
 *     `KOVO_LAB_SENSORS_FILE` descriptor attests (`bridgePeers`, `externalBridgePeerIds`; a label or a container name
 *     never attests anything: a target compose file can stamp either). Either way it fronts no cloned server, is no
 *     `db-tap`, is named, and answers only plain host aliases. The fork bridge carries it, dual-homed under exactly those names
 *     (`lab-fork-pg-bridge.ts`); a container never forwards packets between its networks, so no live server becomes
 *     L3-reachable through it. The egress sink attributes peers across every network the proxy is attached to
 *     (`lab-proxy-egress-sink.ts`), so a fork primary's tunnel through the bridged `kovo-egress` keeps its wire witness.
 *   - {@link PgForkPeerAttestation.freezable freezable}: every other container answering a name, labelled or not (a
 *     connection pooler, an API, a worker, a cache, a second database server no discovery named). Any of them can forward
 *     a fork's application-layer writes into a live server, so none ever joins the fork bridge: it is frozen into `S_0`
 *     and a clone of it answers its names there (`lab-fork-opaque-sibling.ts`). Once frozen it counts as replaced. So is
 *     a container that runs in the network namespace of the primary or of such a sibling: the network lists no endpoint
 *     of it, so it is found by its `HostConfig.NetworkMode` (`lab-fork-netns-peers.ts`).
 *   - unreachable (the caller refuses `fork_peers_unreachable`): a front
 *     answering some but not every name of a cloned server, a peer on any OTHER network the primary joins that this
 *     run neither stamped, froze nor attested ({@link refusedOtherNetworkPeers}), or ANY host `db-tap` (`dev.kovo.role=db-tap`) not wholly
 *     covered by clones (it fronts a live server no clone replaces; never bridged nor exempt), or one answering a
 *     name no `network connect --alias` can carry. Only a running service of the primary's own compose project is the
 *     target's own topology, where every checkout answers the same (`lab-container-lifecycle.ts`): a fork refused only
 *     by others (an unlabelled `docker run` peer, another project's, a one-off, a `db-tap`) is `fork_peers_unattested`.
 *   - unattested (the caller refuses `fork_peers_unattested`): a member this attestation could not settle, which proves
 *     nothing standing about the target: one the engine could not inspect, one with no endpoint on the network it was
 *     just listed on, one whose endpoint names are no list of strings, a container of another Kovo run (it leaves with that
 *     run), or one that joined a network namespace whose owner is unknown or has no clone a clone could join.
 *
 * Every member but the replaced ones is inspected in one batch, each document matched by its own `Id`. An engine rejects
 * the whole batch when one member is gone, so only then is each member inspected on its own ({@link listThenInspect}).
 *
 * A member can vanish between the listing and its own inspect (another fork's relay being reaped). It is skipped only
 * when the engine answers that no such container exists AND one fresh listing of the network holds neither its id nor
 * its name; one still listed, any other inspect failure, or a vanished live server stays uninspectable.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { standingServiceOf } from './lab-container-lifecycle.ts'
import type { SurveyedContainer } from './lab-container-lifecycle.ts'
import { shortId } from './lab-db-anchor.ts'
import { containerGone, listThenInspect, readEngineStrings } from './lab-engine-list.ts'
import type { ListedContainer } from './lab-engine-list.ts'
import type { ClonedServerS0 } from './lab-fork-cloned-server-contracts.ts'
import type { LabForkMountCache } from './lab-fork-mount-cache.ts'
import { joinedNetnsPeers } from './lab-fork-netns-peers.ts'
import type { JoinedNetnsOwner } from './lab-netns-owner.ts'
import { parseNetworkInspectContainers } from './lab-network-inspect.ts'
import type { NetworkInspectMember } from './lab-network-inspect.ts'
import { LAB_LABELS, LAB_RELAY_ROLES } from './lab-proxy-spec.ts'
import { isPlainHostAlias } from './sandbox-rule-add-host.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** A live-network peer the fork bridge carries: its engine id and every service name it answers on the live network. */
export interface PgForkBridgePeer {
  /** The engine's full container id (`docker network inspect` key). */
  readonly container: string
  readonly name: string
  /** Engine-attested names beyond its own name / id (sorted, plain host aliases). */
  readonly aliases: readonly string[]
  /** What attests it: the role the host stamped on the run's relay, or its engine id in the operator's descriptor. */
  readonly attestedBy: 'run_egress_sink' | 'run_ext_sidecar' | 'sensors_descriptor'
}

/** A live peer the fork bridge never carries, by the name it is reported under. */
export interface PgForkUnreachablePeer extends SurveyedContainer {
  readonly name: string
}

/** A live sibling a clone could stand in for, and whose network namespace it runs in. */
export interface PgForkFreezablePeer extends PgForkUnreachablePeer {
  readonly netnsOwner: { readonly kind: 'own' } | JoinedNetnsOwner
}

/** What an isolated fork's bridge must carry, and every live peer it never could (non-empty: refuse the fork). */
export interface PgForkPeerAttestation {
  readonly bridgeable: readonly PgForkBridgePeer[]
  /** Live siblings a clone could stand in for that `S_0` does not hold (none is ever carried live). */
  readonly freezable: readonly PgForkFreezablePeer[]
  readonly unreachable: readonly PgForkUnreachablePeer[]
  /** Members no answer of the engine settled now (non-empty: refuse this checkout, never call the target unforkable). */
  readonly unattested: readonly string[]
}

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asString = (value: unknown): string => (typeof value === 'string' ? value : '')

async function inspectJson(
  exec: DbPlantExecutor,
  argv: string[],
  signal: AbortSignal,
): Promise<unknown> {
  assertSandboxRuleArgv(argv, 'lab')
  return JSON.parse((await exec.run(argv, signal)).trim() || 'null') as unknown
}

/** Every container the engine lists on `networkName`; an answer the codec cannot read throws. */
async function networkMembers(
  exec: DbPlantExecutor,
  networkName: string,
  signal: AbortSignal,
): Promise<readonly NetworkInspectMember[]> {
  const argv = ['network', 'inspect', '--format', '{{json .Containers}}', networkName]
  assertSandboxRuleArgv(argv, 'lab')
  const listed = parseNetworkInspectContainers(await exec.run(argv, signal))
  if (listed.kind === 'malformed')
    throw new Error(`network inspect ${networkName}: ${listed.detail}`)
  return listed.members
}

/** One member's inspect document, or why the engine could not attest it. */
export type InspectedMember =
  | { readonly kind: 'inspected'; readonly doc: Record<string, unknown> }
  | { readonly kind: 'uninspectable'; readonly detail: string }

const errDetail = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/**
 * Every member of `ids` as one inspect answers it, by id. A document counts only for the `Id` it names, never for its
 * position, and an id answered by none or by several is uninspectable. Only the engine's answer that a container is gone
 * rejects (it names no other member's state), as an abort does; any other failure settles none of them.
 */
async function inspectMembers(
  exec: DbPlantExecutor,
  ids: readonly string[],
  signal: AbortSignal,
): Promise<readonly (readonly [string, InspectedMember])[]> {
  const all = (detail: string) => ids.map(id => [id, { kind: 'uninspectable', detail }] as const)
  const [only, ...more] = ids
  let docs: unknown
  try {
    if (only !== undefined && more.length === 0)
      docs = [
        await inspectJson(
          exec,
          ['inspect', '--type', 'container', '--format', '{{json .}}', only],
          signal,
        ),
      ]
    else docs = await inspectJson(exec, ['inspect', '--type', 'container', ...ids], signal)
  } catch (err) {
    signal.throwIfAborted()
    if (containerGone(err)) throw err
    return all(errDetail(err))
  }
  if (!Array.isArray(docs)) return all('inspect answered no list of containers')
  const byId = Map.groupBy(docs.map(asRecord), doc => asString(doc.Id))
  return ids.map((id): readonly [string, InspectedMember] => {
    const [doc, ...others] = byId.get(id) ?? []
    return doc !== undefined && others.length === 0
      ? [id, { kind: 'inspected', doc }]
      : [id, { kind: 'uninspectable', detail: 'inspect did not answer its id exactly once' }]
  })
}

/**
 * The member's endpoint on `networkName`: keyed by network name (Docker, Podman) or, when the caller holds the network's
 * id, the one endpoint whose `NetworkID` is it. None, or several, is `missing` (the member's live names are unknown).
 */
export function networkEndpoint(
  doc: Record<string, unknown>,
  networkName: string,
):
  | { readonly kind: 'endpoint'; readonly ep: Record<string, unknown> }
  | { readonly kind: 'missing' } {
  const networks = asRecord(asRecord(doc.NetworkSettings).Networks)
  const byName = networks[networkName]
  if (byName !== null && typeof byName === 'object' && !Array.isArray(byName))
    return { kind: 'endpoint', ep: asRecord(byName) }
  const byId = Object.values(networks)
    .map(asRecord)
    .filter(ep => asString(ep.NetworkID) === networkName)
  const [only] = byId
  return byId.length === 1 && only !== undefined
    ? { kind: 'endpoint', ep: only }
    : { kind: 'missing' }
}

/** The engine's own container name (Docker answers `/name`, Podman `name`). */
const inspectedName = (doc: Record<string, unknown>): string => {
  const raw = asString(doc.Name)
  return raw.startsWith('/') ? raw.slice(1) : raw
}

/** Classify every live-network member an isolated fork of `primary` over `servers` would otherwise lose. */
export async function attestPgForkPeers(
  exec: DbPlantExecutor,
  input: {
    readonly runId: string
    readonly networkName: string
    readonly primary: { readonly name: string; readonly id: string }
    readonly servers: readonly Pick<ClonedServerS0, 'spec'>[]
    /** Full engine ids of the live siblings `S_0` holds, each replaced by its clone. */
    readonly siblings: ReadonlySet<string>
    /** Full engine ids the host-only sensors descriptor attests as external bridge sidecars (booted mode: empty). */
    readonly externalBridgePeerIds: ReadonlySet<string>
    /** The engine's immutable container facts: whatever it knows is not inspected for its network mode again. */
    readonly mountCache: LabForkMountCache
    readonly signal: AbortSignal
  },
): Promise<PgForkPeerAttestation> {
  const { networkName, primary, signal } = input
  const cloned = new Set(
    input.servers.flatMap(s0 => s0.spec.networks.flatMap(({ aliases }) => aliases)),
  )
  const servers = new Set(input.servers.map(s0 => s0.spec.live.container))
  const liveIds = new Set(input.servers.map(s0 => s0.spec.liveId))
  // The primary itself, or a frozen server or sibling (each replaced by its clone on the fork bridge).
  const replaced = (known: readonly string[]): boolean =>
    known.includes(primary.id) ||
    known.includes(primary.name) ||
    known.some(n => servers.has(n) || input.siblings.has(n))
  const bridgeable: PgForkBridgePeer[] = []
  const freezable: PgForkFreezablePeer[] = []
  const unreachable: PgForkUnreachablePeer[] = []
  const unattested: string[] = []
  const membersOf = (all: readonly ListedContainer[]): readonly ListedContainer[] =>
    all.filter(({ id, name }) => !replaced([id, name, shortId(id)]))
  const { listed, read, unsettled } = await listThenInspect({
    list: () => networkMembers(exec, networkName, signal),
    select: all => membersOf(all).map(({ id }) => id),
    inspect: ids => inspectMembers(exec, ids, signal),
    // One listing newer than every inspect confirms all that answered gone.
    afterRefusal: 'same_listing',
    isProtected: id => liveIds.has(id),
    signal,
  })
  const inspections = new Map(read)
  for (const member of membersOf(listed)) {
    const { id } = member
    const inspected = inspections.get(id)
    if (inspected?.kind !== 'inspected') {
      const detail = inspected?.detail ?? unsettled.get(id)
      if (detail === undefined) continue // gone, and no longer listed
      const label = member.name === '' ? shortId(id) : member.name
      unattested.push(`${label} (uninspectable: ${detail})`)
      continue
    }
    const { doc } = inspected
    // An engine whose member map omits the name still names the container in its own inspect.
    const name = member.name === '' ? inspectedName(doc) : member.name
    const known = [id, name, shortId(id)]
    if (name !== member.name && replaced(known)) continue
    const label = name === '' ? shortId(id) : name
    const endpoint = networkEndpoint(doc, networkName)
    if (endpoint.kind === 'missing') {
      unattested.push(`${label} (no endpoint on ${networkName})`)
      continue
    }
    const { ep } = endpoint
    const labels = asRecord(asRecord(doc.Config).Labels)
    const kovo = labels[LAB_LABELS.lab] === '1'
    const ours = kovo && labels[LAB_LABELS.run] === input.runId
    const refused = { name: label, containerId: id, service: standingServiceOf(doc) }
    const own = new Set(known)
    const aliases = readEngineStrings(ep.Aliases, 'Aliases')
    const dnsNames = readEngineStrings(ep.DNSNames, 'DNSNames')
    if (aliases.kind === 'malformed' || dnsNames.kind === 'malformed') {
      unattested.push(`${label} (its names on ${networkName} are no list of strings)`)
      continue
    }
    const served = [
      ...new Set([...aliases.items, ...dnsNames.items].filter(n => !own.has(n))),
    ].sort()
    if ([...served, name, shortId(id)].every(n => n === '' || cloned.has(n))) continue
    // A host db tap forwards to a live server: one any of whose names no clone answers (a server no adapter froze)
    // is never exempt, whatever names it serves.
    if (kovo && labels[LAB_LABELS.role] === 'db-tap') {
      unreachable.push(refused)
      continue
    }
    if (ours && served.length === 0) continue
    if (kovo && !ours) {
      unattested.push(`${label} (another Kovo run)`)
      continue
    }
    const frontsLive = known.some(n => cloned.has(n)) || served.some(n => cloned.has(n))
    // The absolute invariant: only this run's host-stamped bridge relays ever join a fork bridge, never a live sibling.
    const role = labels[LAB_LABELS.role]
    const egressSink = ours && role === LAB_RELAY_ROLES.proxy
    const extSidecar = ours && role === LAB_RELAY_ROLES.extSidecar
    // A host-attested external sidecar: only its exact engine id in the descriptor counts, never its labels or name.
    const attested = input.externalBridgePeerIds.has(id)
    const carried = (egressSink || extSidecar || attested) && role !== 'db-tap'
    if (frontsLive || name === '' || !served.every(isPlainHostAlias)) {
      unreachable.push(refused)
      continue
    }
    if (!carried) {
      // One of this run's own containers that is no service of the lab is Kovo's: it holds nothing of the target.
      const sibling = !kovo || labels[LAB_LABELS.service] !== undefined
      if (sibling) freezable.push({ ...refused, netnsOwner: { kind: 'own' } })
      else unreachable.push(refused)
      continue
    }
    const attestedBy = egressSink
      ? 'run_egress_sink'
      : extSidecar
        ? 'run_ext_sidecar'
        : 'sensors_descriptor'
    bridgeable.push({ container: id, name, aliases: served, attestedBy })
  }
  const joined = await joinedNetnsPeers(exec, {
    ...{ runId: input.runId, primary, members: listed, mountCache: input.mountCache, signal },
    inspect: ids => inspectMembers(exec, ids, signal),
    isKnown: (id, name) => replaced([id, name, shortId(id)]) || input.externalBridgePeerIds.has(id),
    siblingNamed: id =>
      freezable.find(peer => peer.containerId === id)?.name ??
      (input.siblings.has(id) ? listed.find(member => member.id === id)?.name : undefined),
    isRefused: id => unreachable.some(peer => peer.containerId === id),
  })
  freezable.push(...joined.freezable)
  unattested.push(...joined.unattested)
  bridgeable.sort((a, b) => a.container.localeCompare(b.container))
  for (const refused of [unreachable, freezable])
    refused.sort((a, b) => a.name.localeCompare(b.name))
  return { bridgeable, freezable, unreachable, unattested: unattested.sort() }
}

/**
 * The peers the primary dials on its networks other than the one its fork mirrors: the fork joins none of them, so each
 * one that is not the primary, a cloned server, a frozen sibling, this run's own infrastructure or a host-attested sidecar (whose network
 * `resolveAttachForkNetwork` drops on purpose) would silently resolve to nothing. Either list non-empty: refuse the fork.
 */
export async function refusedOtherNetworkPeers(
  exec: DbPlantExecutor,
  input: Omit<Parameters<typeof attestPgForkPeers>[1], 'networkName'> & {
    readonly otherNetworks: readonly string[]
  },
): Promise<Pick<PgForkPeerAttestation, 'unreachable' | 'unattested'>> {
  const unreachable: PgForkUnreachablePeer[] = []
  const unattested: string[] = []
  for (const networkName of input.otherNetworks) {
    const attested = await attestPgForkPeers(exec, { ...input, networkName })
    // What runs in the primary's own network namespace is on each of its networks, and is cloned with the mirrored one.
    const lost = attested.freezable.filter(({ netnsOwner }) => netnsOwner.kind !== 'primary')
    for (const peer of [...attested.unreachable, ...lost])
      unreachable.push({ ...peer, name: `${networkName}: ${peer.name}` })
    unattested.push(...attested.unattested.map(peer => `${networkName}: ${peer}`))
  }
  return { unreachable, unattested }
}
