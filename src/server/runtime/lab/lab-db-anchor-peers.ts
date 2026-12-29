/**
 * Outside-container DSN peers (`layer: runtime`, `lab-db-anchor.ts` sibling): a DB container outside the compose
 * project (a separate stack, an external network) that a project container's env names by one of its DNS aliases on a
 * network both are attached to. An env value names a container only through the host of its DSN wire syntax
 * (`readDsn`): a URL authority's host(s), or a value that is wholly `host[:port]`, so `HOST=db`,
 * `postgres://u:p@db:5432/x` and `jdbc:postgresql://db/x` anchor `db`, while the scheme, user, password, database path
 * and query of a DSN anchor nothing, nor does a value whose query names another host or socket. Such a value is never
 * dropped silently when it may dial an outside container (`mayDialOutside`): it is the typed `dsn_unread` gap. An alias
 * some project container also answers anchors nothing new (the project already owns it); one answered by two or more
 * outside containers is the typed `alias_ambiguous` gap (fail closed: the engine DNS may answer either, so no candidate
 * is guessed). Only a sidecar the host attests by its exact engine id (`excludeContainerIds`) is no DB of the lab: it
 * never anchors nor counts as an answering container. A `dev.kovo.*` label attests nothing (a target compose file can
 * stamp it), so a labelled container still anchors and still counts towards `alias_ambiguous`.
 *
 * A gap names env KEYS and container short ids only, never an env value.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import {
  type ContainerMeta,
  dbUnreachable,
  inspectContainerMeta,
  type LabDbGap,
  type NetworkEndpoint,
  parseEndpoints,
  shortId,
} from './lab-db-anchor.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

const listed = (exec: DbPlantExecutor, argv: string[], signal: AbortSignal): Promise<string> => {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

const isHostnameChar = (ch: string): boolean =>
  (ch >= 'a' && ch <= 'z') ||
  (ch >= 'A' && ch <= 'Z') ||
  (ch >= '0' && ch <= '9') ||
  ch === '-' ||
  ch === '.' ||
  ch === '_'

/** `host[:port]` → `host` when `host` is one non-empty hostname-grammar run; anything else names no host. */
function hostOfHostPort(raw: string): string | null {
  const colon = raw.lastIndexOf(':')
  const port = colon < 0 ? '' : raw.slice(colon + 1)
  const host =
    colon >= 0 && port.length > 0 && [...port].every(ch => ch >= '0' && ch <= '9')
      ? raw.slice(0, colon)
      : raw
  return host.length > 0 && [...host].every(isHostnameChar) ? host : null
}

/** Podman's DNS answers `<name>` as `<name>.dns.podman` too. */
const PODMAN_DNS_SUFFIX = '.dns.podman'

/** `host` as the engine's DNS compares it: lower case, without the root dot or the engine's own domain. */
function engineDnsName(host: string): string {
  const lower = host.toLowerCase()
  const name = lower.endsWith('.') ? lower.slice(0, -1) : lower
  return name.endsWith(PODMAN_DNS_SUFFIX) ? name.slice(0, -PODMAN_DNS_SUFFIX.length) : name
}

/**
 * What an env value dials, by wire syntax only. `read`: the whole value was understood, and these hosts are all it
 * names. `unread`: what it dials is not known.
 */
export type DsnReading =
  | { readonly kind: 'read'; readonly hosts: ReadonlySet<string> }
  | { readonly kind: 'unread' }

/**
 * Query parameters that say where a client connects instead of the authority: libpq's host, address and service name,
 * and the socket path of the MySQL clients. Compared in lower case: some clients take a key in any case.
 */
// @syntactic-regex: wire-grammar libpq connection-URI and MySQL client DSN parameter keywords — not a semantic wordlist
const DIAL_PARAMS = ['host', 'hostaddr', 'service', 'socket', 'unix_socket'] as const

/** Whether the query of URL-form `value` says where the client connects. */
function dialsByQuery(value: string): boolean {
  if (!value.includes('://') || !value.includes('?')) return false
  const query = new URLSearchParams(value.slice(value.indexOf('?') + 1))
  const keys = new Set([...query.keys()].map(k => k.toLowerCase()))
  return DIAL_PARAMS.some(name => keys.has(name))
}

/** Every hostname-grammar run of an `unread` value of any form (`u:p@tcp(db:3306)/app`), as the engine's DNS compares it. */
function hostRunsOf(value: string): ReadonlySet<string> {
  const runs = [...value].map(ch => (isHostnameChar(ch) ? ch : ' ')).join('')
  return new Set(runs.split(' ').flatMap(host => (host === '' ? [] : [engineDnsName(host)])))
}

const isSpace = (ch: string): boolean => ch.trim() === ''

/**
 * Read an env value by DSN wire syntax: a URL form (`scheme://[userinfo@]host[:port][,host2…][/path][?query]`, incl.
 * `jdbc:postgresql://`) names only its authority's hosts, never its scheme, user, password, database path or query; a
 * value that is wholly `host[:port]` (`DB_HOST=db`, `db:5432`) names that host. Any
 * other value (a path, a libpq `host=pg port=5432`, a URL without a host or with a host, service or socket in
 * its query, several URLs) is `unread`.
 */
export function readDsn(value: string): DsnReading {
  const v = value.trim()
  const hosts = new Set<string>()
  if (v === '') return { kind: 'read', hosts }
  const sep = v.indexOf('://')
  if (sep < 0) {
    const host = hostOfHostPort(v)
    return host === null
      ? { kind: 'unread' }
      : { kind: 'read', hosts: hosts.add(engineDnsName(host)) }
  }
  const scheme = v.slice(0, sep)
  const rest = v.slice(sep + 3)
  let end = rest.length
  for (const delim of ['/', '?', '#']) {
    const at = rest.indexOf(delim)
    if (at >= 0 && at < end) end = at
  }
  const authority = rest.slice(0, end)
  const tail = rest.slice(end)
  let whole =
    [...scheme].every(ch => ch === '+' || ch === ':' || isHostnameChar(ch)) &&
    !tail.includes('://') &&
    ![...tail].some(isSpace) &&
    !dialsByQuery(v)
  for (const part of authority.slice(authority.lastIndexOf('@') + 1).split(',')) {
    const host = hostOfHostPort(part)
    if (host === null) whole = false
    else hosts.add(engineDnsName(host))
  }
  return whole ? { kind: 'read', hosts } : { kind: 'unread' }
}

/**
 * The DB containers outside the compose project that a project container's env names by a DNS alias on a shared
 * network (module doc), each inspected in full, plus the typed `alias_ambiguous` and `dsn_unread` gaps. Lists each project network's
 * containers by ONE `ps --filter network=<id>` and reads the outside ones' endpoints by ONE batched `inspect`; an
 * unreadable listing refuses every outside anchor (fail closed) as the transient `neighbours_unread` gap, and an anchored
 * container that cannot be inspected is a `db_unreachable` one. `excludeContainerIds` are the host-attested bridge
 * sidecars (`KOVO_LAB_SENSORS_FILE` `bridgePeers`; the engine's full ids, or their 12-char short form).
 */
export async function dsnAliasAnchors(
  exec: DbPlantExecutor,
  project: readonly ContainerMeta[],
  signal: AbortSignal,
  excludeContainerIds: ReadonlySet<string> = new Set(),
): Promise<{ readonly anchored: ContainerMeta[]; readonly gaps: LabDbGap[] }> {
  const projectIds = new Set(project.map(m => m.id))
  const networks = [...new Set(project.flatMap(m => m.endpoints.map(e => e.network)))].sort()
  const outside = new Set<string>()
  for (const network of networks) {
    const argv = ['ps', '-q', '--no-trunc', '--filter', `network=${network}`]
    for (const line of (await listed(exec, argv, signal)).split('\n')) {
      const id = line.trim()
      if (id.length === 0 || projectIds.has(id)) continue
      if (!excludeContainerIds.has(id) && !excludeContainerIds.has(shortId(id))) outside.add(id)
    }
  }
  if (outside.size === 0) return { anchored: [], gaps: [] }
  const ids = [...outside].sort()
  const format = '[{{json .Id}},{{json .NetworkSettings.Networks}}]'
  let neighbours: { readonly id: string; readonly endpoints: readonly NetworkEndpoint[] }[]
  try {
    const out = await listed(
      exec,
      ['inspect', '--type', 'container', '--format', format, ...ids],
      signal,
    )
    neighbours = out
      .split('\n')
      .filter(line => line.trim().length > 0)
      .map(line => {
        const [id, nets] = JSON.parse(line) as [unknown, unknown]
        if (typeof id !== 'string' || !outside.has(id))
          throw new Error('container engine: an inspected network neighbour has no listed Id')
        return { id, endpoints: parseEndpoints(nets) }
      })
  } catch (err) {
    signal.throwIfAborted()
    const detail = `shared-network endpoints of ${ids.length} outside container(s) unreadable: ${errText(err)}`
    const gap = { permanence: 'transient', reason: 'neighbours_unread', detail } as const
    return { anchored: [], gaps: [gap] }
  }
  const holdersOf = (meta: ContainerMeta, token: string): string[] => {
    const holders = new Set<string>()
    for (const { network } of meta.endpoints)
      for (const c of [...project, ...neighbours])
        if (
          c.id !== meta.id &&
          c.endpoints.some(
            e => e.network === network && e.names.some(n => n.toLowerCase() === token),
          )
        )
          holders.add(c.id)
    return [...holders].sort()
  }
  /** Whether an `unread` value may dial an outside container: its query says where it connects, or it names one. */
  const mayDialOutside = (meta: ContainerMeta, value: string): boolean =>
    dialsByQuery(value) ||
    [...hostRunsOf(value)].some(token => {
      const holders = holdersOf(meta, token)
      return holders.length > 0 && !holders.some(h => projectIds.has(h))
    })
  const anchors = new Set<string>()
  const gaps: LabDbGap[] = []
  for (const meta of project)
    for (const [key, value] of [...meta.env].sort(([a], [b]) => a.localeCompare(b))) {
      const reading = readDsn(value)
      if (reading.kind === 'unread') {
        // The authority it shows may not be what it dials: nothing is anchored, and the caller is told.
        const detail = `${key} of ${shortId(meta.id)} may dial an outside container: its DSN is not understood`
        if (mayDialOutside(meta, value))
          gaps.push({ permanence: 'standing', reason: 'dsn_unread', detail })
        continue
      }
      for (const token of reading.hosts) {
        const holders = holdersOf(meta, token)
        // A project container answering the alias already anchors it through the compose labels.
        if (holders.length === 0 || holders.some(h => projectIds.has(h))) continue
        if (holders.length === 1) anchors.add(holders[0]!)
        else
          gaps.push({
            permanence: 'standing',
            reason: 'alias_ambiguous',
            detail:
              `${key} of ${shortId(meta.id)} names ${holders.length} outside containers on a shared network ` +
              `(${holders.map(shortId).join(', ')})`,
          })
      }
    }
  const anchored: ContainerMeta[] = []
  for (const id of [...anchors].sort()) {
    const read = await inspectContainerMeta(exec, id, signal)
    if (read.kind === 'inspected') anchored.push(read.meta)
    else gaps.push(dbUnreachable(read.detail))
  }
  return { anchored, gaps }
}
