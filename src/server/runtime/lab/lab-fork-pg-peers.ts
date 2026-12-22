/**
 * Live-network peers an isolated PostgreSQL fork could not reach (`layer: runtime`, shared by `lab-fork-router.ts` and
 * `lab-attach-fork.ts`). A cloned-server fork joins ONLY its own `--internal` bridge, which carries a clone of every
 * frozen live server answering each name the server and its fronts answer, and nothing else. Any other peer the live
 * primary can dial on the live network (a compose sibling, the lab proxy's `kovo-egress` sink, a `kovo-ext` capture
 * pipe) is absent there, so the fork would boot against a different stack than the live run and silently lose that
 * peer or its wire witness: the caller refuses it instead.
 *
 * A live-network member is carried when it is the primary itself, a frozen server, a container every one of whose
 * engine-attested DNS names a clone answers (a server's `kovo-db-tap` front), or a container of this run (host-stamped
 * `dev.kovo.lab` / `dev.kovo.run` labels) that answers no name but its own container name and id (the run's relays,
 * other forks: nothing dials them by a service name). Facts come only from `docker network inspect` / `docker inspect`.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { shortId } from './lab-db-anchor.ts'
import type { PgServerS0 } from './lab-fork-pg-server.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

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

/**
 * The names of every live-network member an isolated fork of `primary` over `servers` could not reach (`[]`: the fork
 * bridge carries everything the primary can dial).
 */
export async function pgForkUnreachablePeers(
  exec: DbPlantExecutor,
  input: {
    readonly runId: string
    readonly networkName: string
    readonly primary: { readonly name: string; readonly id: string }
    readonly servers: readonly PgServerS0[]
    readonly signal: AbortSignal
  },
): Promise<readonly string[]> {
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
  const unreachable: string[] = []
  for (const [id, raw] of Object.entries(members)) {
    const name = asString(asRecord(raw).Name)
    const known = [id, name, shortId(id)]
    if (known.includes(primary.id) || known.includes(primary.name)) continue
    if (known.some(n => servers.has(n))) continue
    const doc = asRecord(await inspectJson(exec, ['inspect', '--format', '{{json .}}', id], signal))
    const labels = asRecord(asRecord(doc.Config).Labels)
    const ours = labels[LAB_LABELS.lab] === '1' && labels[LAB_LABELS.run] === input.runId
    const ep = asRecord(asRecord(asRecord(doc.NetworkSettings).Networks)[networkName])
    const own = new Set([id, name, shortId(id)])
    const served = [...asStrings(ep.Aliases), ...asStrings(ep.DNSNames)].filter(n => !own.has(n))
    if (ours && served.length === 0) continue
    if ([...served, name, shortId(id)].every(n => n === '' || cloned.has(n))) continue
    unreachable.push(name === '' ? shortId(id) : name)
  }
  return unreachable.sort()
}
