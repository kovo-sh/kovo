/**
 * Live-network peer attestation of an isolated PostgreSQL fork (`layer: runtime`, shared by `lab-fork-router.ts` and
 * `lab-attach-fork.ts`). A cloned-server fork joins its own `--internal` bridge, which carries a clone of every frozen
 * live server answering each name the server and its fronts answer. Every other peer the live primary can dial on the
 * live network is classified from engine facts alone (`docker network inspect` / `docker inspect`; no name list, only
 * the host's own `dev.kovo.*` launch labels):
 *
 *   - exempt (nothing to carry): the primary itself, a frozen server, a container every one of whose engine-attested
 *     names a clone answers (a server's `kovo-db-tap` front), or an alias-free container of this run (host-stamped
 *     `dev.kovo.lab` / `dev.kovo.run` labels: the run's relays, sinkhole and other forks; nothing dials them by a service
 *     name).
 *   - {@link PgForkBridgePeer bridgeable}: ONLY this run's own host-stamped infrastructure answering service names: a
 *     container labelled `dev.kovo.lab=1`, `dev.kovo.run=<runId>` AND a bridge role the host itself stamps at launch
 *     (`dev.kovo.role` = `proxy`, the lab proxy's `kovo-egress` sink; `ext-sidecar`, the `kovo-ext` pipes), none of
 *     whose names a clone answers. The fork bridge carries it, dual-homed under exactly those names
 *     (`lab-fork-pg-bridge.ts`); a container never forwards packets between its networks, so no live server becomes
 *     L3-reachable through it.
 *   - unreachable (the caller refuses `fork_peers_unreachable`): EVERY other container answering a name, above all a
 *     live application or compose sibling, labelled or not (a connection pooler, an API, a worker, a cache, a second
 *     database server no discovery named: any of them can forward a fork's application-layer writes into a live
 *     server, so none ever joins the fork bridge); a container of another Kovo run, an uninspectable member, a front
 *     answering some but not every name of a live server (a `kovo-db-tap` front is never bridged), or one answering a
 *     name no `network connect --alias` can carry.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { shortId } from './lab-db-anchor.ts'
import type { PgServerS0 } from './lab-fork-pg-server.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { isPlainHostAlias } from './sandbox-rule-add-host.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/**
 * The `dev.kovo.role` values of this run's own relays the fork bridge may carry: the lab proxy (`kovo-egress` sink) and
 * the `kovo-ext` sidecar. Each is stamped by the host at launch (`lab-proxy.ts`, `lab-external-sidecar.ts`) and
 * forwards only to host-owned sinks, never to a live database.
 */
const PG_FORK_BRIDGE_ROLES: ReadonlySet<string> = new Set(['proxy', 'ext-sidecar'])

/** A live-network peer the fork bridge carries: its engine id and every service name it answers on the live network. */
export interface PgForkBridgePeer {
  /** The engine's full container id (`docker network inspect` key). */
  readonly container: string
  readonly name: string
  /** Engine-attested names beyond its own name / id (sorted, plain host aliases). */
  readonly aliases: readonly string[]
}

/** What an isolated fork's bridge must carry, and every live peer it never could (non-empty: refuse the fork). */
export interface PgForkPeerAttestation {
  readonly bridgeable: readonly PgForkBridgePeer[]
  readonly unreachable: readonly string[]
}

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asStrings = (raw: unknown): string[] =>
  Array.isArray(raw) ? raw.filter((s): s is string => typeof s === 'string' && s !== '') : []
const asString = (value: unknown): string => (typeof value === 'string' ? value : '')

async function inspectJson(
  exec: DbPlantExecutor,
  argv: string[],
  signal: AbortSignal,
): Promise<unknown> {
  assertSandboxRuleArgv(argv, 'lab')
  return JSON.parse((await exec.run(argv, signal)).trim() || 'null') as unknown
}

/** One member's inspect document, or why the engine could not attest it (an abort still rejects). */
async function inspectMember(
  exec: DbPlantExecutor,
  id: string,
  signal: AbortSignal,
): Promise<
  | { readonly kind: 'inspected'; readonly doc: Record<string, unknown> }
  | { readonly kind: 'uninspectable'; readonly detail: string }
> {
  try {
    const doc = asRecord(await inspectJson(exec, ['inspect', '--format', '{{json .}}', id], signal))
    return asString(doc.Id) === id
      ? { kind: 'inspected', doc }
      : { kind: 'uninspectable', detail: `inspect answered id ${JSON.stringify(doc.Id)}` }
  } catch (err) {
    signal.throwIfAborted()
    return { kind: 'uninspectable', detail: err instanceof Error ? err.message : String(err) }
  }
}

/** Classify every live-network member an isolated fork of `primary` over `servers` would otherwise lose. */
export async function attestPgForkPeers(
  exec: DbPlantExecutor,
  input: {
    readonly runId: string
    readonly networkName: string
    readonly primary: { readonly name: string; readonly id: string }
    readonly servers: readonly PgServerS0[]
    readonly signal: AbortSignal
  },
): Promise<PgForkPeerAttestation> {
  const { networkName, primary, signal } = input
  const members = asRecord(
    await inspectJson(
      exec,
      ['network', 'inspect', '--format', '{{json .Containers}}', networkName],
      signal,
    ),
  )
  const cloned = new Set(input.servers.flatMap(s0 => s0.spec.aliases))
  const servers = new Set(input.servers.map(s0 => s0.spec.live.container))
  const bridgeable: PgForkBridgePeer[] = []
  const unreachable: string[] = []
  for (const [id, raw] of Object.entries(members)) {
    const name = asString(asRecord(raw).Name)
    const known = [id, name, shortId(id)]
    if (known.includes(primary.id) || known.includes(primary.name)) continue
    if (known.some(n => servers.has(n))) continue
    const label = name === '' ? shortId(id) : name
    const inspected = await inspectMember(exec, id, signal)
    if (inspected.kind === 'uninspectable') {
      unreachable.push(`${label} (uninspectable: ${inspected.detail})`)
      continue
    }
    const { doc } = inspected
    const labels = asRecord(asRecord(doc.Config).Labels)
    const kovo = labels[LAB_LABELS.lab] === '1'
    const ours = kovo && labels[LAB_LABELS.run] === input.runId
    const ep = asRecord(asRecord(asRecord(doc.NetworkSettings).Networks)[networkName])
    const own = new Set(known)
    const served = [
      ...new Set([...asStrings(ep.Aliases), ...asStrings(ep.DNSNames)].filter(n => !own.has(n))),
    ].sort()
    if (ours && served.length === 0) continue
    if ([...served, name, shortId(id)].every(n => n === '' || cloned.has(n))) continue
    const frontsLive = known.some(n => cloned.has(n)) || served.some(n => cloned.has(n))
    // The absolute invariant: only this run's host-stamped bridge relays ever join a fork bridge, never a live sibling.
    const relay = ours && PG_FORK_BRIDGE_ROLES.has(asString(labels[LAB_LABELS.role]))
    if (!relay || frontsLive || name === '' || !served.every(isPlainHostAlias)) {
      unreachable.push(label)
      continue
    }
    bridgeable.push({ container: id, name, aliases: served })
  }
  bridgeable.sort((a, b) => a.container.localeCompare(b.container))
  return { bridgeable, unreachable: unreachable.sort() }
}
