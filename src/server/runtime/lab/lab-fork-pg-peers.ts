/**
 * Live-network peer attestation of an isolated PostgreSQL fork (`layer: runtime`, shared by `lab-fork-router.ts` and
 * `lab-attach-fork.ts`). A cloned-server fork joins its own `--internal` bridge, which carries a clone of every frozen
 * live server answering each name the server and its fronts answer. Every other peer the live primary can dial on the
 * live network is classified from engine facts alone (`docker network inspect` / `docker inspect`, no role or name list):
 *
 *   - exempt (nothing to carry): the primary itself, a frozen server, a container every one of whose engine-attested
 *     names a clone answers (a server's `kovo-db-tap` front), or an alias-free container of this run (host-stamped
 *     `dev.kovo.lab` / `dev.kovo.run` labels: the run's relays, sinkhole and other forks; nothing dials them by a service
 *     name).
 *   - {@link PgForkBridgePeer bridgeable}: a container of this run answering service names (the lab proxy's
 *     `kovo-egress` sink, a `kovo-ext` pipe, a booted compose sidecar) or an unlabelled compose sibling, none of whose
 *     names a clone answers. The fork bridge carries it, dual-homed under exactly those names
 *     (`lab-fork-pg-bridge.ts`); a container never forwards packets between its networks, so no live server becomes
 *     L3-reachable through it. The egress sink attributes peers across every network the proxy is attached to
 *     (`lab-proxy-egress-sink.ts`), so a fork primary's tunnel through the bridged `kovo-egress` keeps its wire witness.
 *   - unreachable (the caller refuses `fork_peers_unreachable`): a container of another Kovo run, an uninspectable
 *     member, a front answering some but not every name of a live server (a clone cannot replace it and the fork
 *     bridge must never carry a live-server front), or one answering a name no `network connect --alias` can carry.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { shortId } from './lab-db-anchor.ts'
import type { PgServerS0 } from './lab-fork-pg-server.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { isPlainHostAlias } from './sandbox-rule-add-host.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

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
    if ((kovo && !ours) || frontsLive || name === '' || !served.every(isPlainHostAlias)) {
      unreachable.push(label)
      continue
    }
    bridgeable.push({ container: id, name, aliases: served })
  }
  bridgeable.sort((a, b) => a.container.localeCompare(b.container))
  return { bridgeable, unreachable: unreachable.sort() }
}
