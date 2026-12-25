/**
 * One wire codec for `network inspect --format '{{json .Containers}}'` (`layer: runtime`), shared by every lab sensor
 * that reads a network's member map (`lab-fork-pg-peers.ts`, `lab-proxy-egress-sink.ts`). The engines disagree on the
 * member shape:
 *
 *   - Docker: `{ "<id>": { "Name": "app-a-1", "IPv4Address": "172.18.0.2/16", "IPv6Address": "" } }`
 *   - Podman 5.8+ / 6.x: `{ "<id>": { "name": "app-a-1", "interfaces": { "eth0": { "subnets": [{ "ipnet":
 *     "10.89.0.2/24", "gateway": "10.89.0.1" }] } } } }`
 *
 * Both decode to the same {@link NetworkInspectMember}. Go renders an empty (nil) member map as `null`: no members. Any
 * other non-object answer, a member whose two spellings name different containers, or an address field of the wrong
 * type is `malformed` (the caller fails closed) rather than read as "no name" / "no address".
 */

/** One network member: its engine id, engine name (`''` when the engine omits it) and every address it holds. */
export interface NetworkInspectMember {
  readonly id: string
  readonly name: string
  /** Every IPv4 / IPv6 address the member holds on this network (prefix length stripped, engine order). */
  readonly ips: readonly string[]
}

/** Whether an engine failure says the named network does not exist (Docker and Podman wordings). */
export function isMissingNetworkError(err: unknown): boolean {
  return /no such network|network \S+ not found|network not found/i.test(
    err instanceof Error ? err.message : String(err),
  )
}

export type NetworkInspectContainers =
  | { readonly kind: 'parsed'; readonly members: readonly NetworkInspectMember[] }
  | { readonly kind: 'malformed'; readonly detail: string }

type MemberDecode =
  | { readonly kind: 'member'; readonly member: NetworkInspectMember }
  | { readonly kind: 'malformed'; readonly detail: string }

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** `addr/prefix` (or a bare `addr`) to its address; `''` stays absent. */
const cidrAddress = (cidr: string): string => cidr.split('/')[0] ?? ''

/** Every `interfaces.<if>.subnets[].ipnet` of a Podman member, or why the shape is not one. */
function podmanAddresses(
  interfaces: unknown,
): { kind: 'ips'; ips: string[] } | { kind: 'malformed'; detail: string } {
  if (interfaces === undefined || interfaces === null) return { kind: 'ips', ips: [] }
  if (!isRecord(interfaces)) return { kind: 'malformed', detail: 'interfaces is not an object' }
  const ips: string[] = []
  for (const [ifName, iface] of Object.entries(interfaces)) {
    if (!isRecord(iface))
      return { kind: 'malformed', detail: `interface ${ifName} is not an object` }
    const subnets = iface.subnets ?? []
    if (!Array.isArray(subnets))
      return { kind: 'malformed', detail: `interface ${ifName} subnets is not an array` }
    for (const subnet of subnets) {
      if (!isRecord(subnet) || typeof subnet.ipnet !== 'string')
        return { kind: 'malformed', detail: `interface ${ifName} has a subnet without ipnet` }
      const ip = cidrAddress(subnet.ipnet)
      if (ip !== '') ips.push(ip)
    }
  }
  return { kind: 'ips', ips }
}

function decodeMember(id: string, raw: unknown): MemberDecode {
  // A member the engine lists without any detail is still a member (callers inspect it by id).
  if (!isRecord(raw)) return { kind: 'member', member: { id, name: '', ips: [] } }
  const names = [raw.Name, raw.name].filter((n): n is string => typeof n === 'string' && n !== '')
  if (new Set(names).size > 1)
    return { kind: 'malformed', detail: `member ${id} names both ${JSON.stringify(names)}` }
  const ips: string[] = []
  for (const field of ['IPv4Address', 'IPv6Address'] as const) {
    const value = raw[field]
    if (value === undefined || value === null) continue
    if (typeof value !== 'string')
      return { kind: 'malformed', detail: `member ${id} ${field} is not a string` }
    const ip = cidrAddress(value)
    if (ip !== '') ips.push(ip)
  }
  const podman = podmanAddresses(raw.interfaces)
  if (podman.kind === 'malformed')
    return { kind: 'malformed', detail: `member ${id}: ${podman.detail}` }
  return {
    kind: 'member',
    member: { id, name: names[0] ?? '', ips: [...new Set([...ips, ...podman.ips])] },
  }
}

/** Decode the raw stdout of `network inspect --format '{{json .Containers}}' <network>` (Docker or Podman). */
export function parseNetworkInspectContainers(stdout: string): NetworkInspectContainers {
  const text = stdout.trim()
  if (text === '') return { kind: 'malformed', detail: 'network inspect printed nothing' }
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch (err) {
    return {
      kind: 'malformed',
      detail: `network inspect is not JSON: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
  if (doc === null) return { kind: 'parsed', members: [] }
  if (!isRecord(doc)) return { kind: 'malformed', detail: 'network inspect has no container map' }
  const members: NetworkInspectMember[] = []
  for (const [id, raw] of Object.entries(doc)) {
    const decoded = decodeMember(id, raw)
    if (decoded.kind === 'malformed') return decoded
    members.push(decoded.member)
  }
  return { kind: 'parsed', members }
}
