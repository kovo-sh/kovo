/**
 * SANDBOX-RULE host-name admission: `--add-host <alias>:127.0.0.1` pins one plain DNS alias to the container's own
 * loopback (every role). Everything else is refused: `host-gateway` (the engine host), `0.0.0.0`, RFC 1918 bridge
 * addresses (a fork reaches its own databases by network isolation, never by `/etc/hosts` pins), link-local
 * `169.254.0.0/16` (cloud metadata), any public or other special-purpose IPv4, any IPv6 form, and any non-canonical
 * spelling. `network connect --alias` admits plain host aliases only ({@link checkNetworkAlias}).
 * `--hostname` / `--domainname` name the container itself, in the same plain spelling ({@link checkHostName}).
 * {@link isRfc1918Ipv4} attests that an engine-reported endpoint is a private bridge address;
 * {@link isPeerBridgeIpv4} also takes the TEST-NET blocks, for the live peers a clone is relayed to.
 */
import { parseDottedQuad } from './sandbox-rule-dns.ts'
import type { SandboxRuleRole } from './sandbox-rule.ts'

/** RFC 1918 private IPv4 blocks as `[base, prefix length]` (RFC 1918 section 3). */
const RFC1918_BLOCKS: readonly (readonly [string, number])[] = [
  ['10.0.0.0', 8],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
]

/** The documentation blocks TEST-NET-1, -2 and -3, which no public host has (RFC 5737 section 3). */
const TEST_NET_BLOCKS: readonly (readonly [string, number])[] = [
  ['192.0.2.0', 24],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
]

const inBlock = (address: number, [base, prefix]: readonly [string, number]): boolean => {
  const start = parseDottedQuad(base) ?? Number.NaN
  return address >= start && address < start + 2 ** (32 - prefix)
}

const isAliasChar = (ch: string, edge: boolean): boolean =>
  (ch >= 'a' && ch <= 'z') ||
  (ch >= 'A' && ch <= 'Z') ||
  (ch >= '0' && ch <= '9') ||
  (!edge && (ch === '.' || ch === '-' || ch === '_'))

/** A plain host alias: letters / digits, with `.` / `-` / `_` only between them (never `:`, `=` or whitespace). */
export function isPlainHostAlias(alias: string): boolean {
  const chars = [...alias]
  return (
    chars.length > 0 && chars.every((ch, i) => isAliasChar(ch, i === 0 || i === chars.length - 1))
  )
}

/** Whether `ip` is a canonical dotted-quad IPv4 inside an RFC 1918 private block. */
export function isRfc1918Ipv4(ip: string): boolean {
  const address = parseDottedQuad(ip)
  return address !== null && RFC1918_BLOCKS.some(block => inBlock(address, block))
}

/**
 * Whether `ip` is a canonical dotted-quad IPv4 that a live peer's bridge may have: RFC 1918, or TEST-NET, where an operator
 * puts a callback relay whose app refuses to fetch from private addresses.
 */
export function isPeerBridgeIpv4(ip: string): boolean {
  const address = parseDottedQuad(ip)
  if (address === null) return false
  return isRfc1918Ipv4(ip) || TEST_NET_BLOCKS.some(block => inBlock(address, block))
}

/** `--add-host` value check (SANDBOX-RULE grammar): `null` when admitted, else why it is refused. */
export function checkLabAddHost(value: string, role: SandboxRuleRole): string | null {
  const parts = value.split(':')
  const [alias = '', ip = ''] = parts
  if (parts.length !== 2 || !isPlainHostAlias(alias))
    return `--add-host "${value}" must map one plain alias to one IPv4 address`
  return ip === '127.0.0.1' ? null : `--add-host "${value}" must target 127.0.0.1 for role ${role}`
}

/** `network connect --alias` value check: `null` for a plain host alias, else why it is refused. */
export function checkNetworkAlias(value: string): string | null {
  return isPlainHostAlias(value) ? null : `--alias "${value}" must be a plain host alias`
}

/** `--hostname` / `--domainname` value check: the engine writes it into `/etc/hosts`, so whitespace could add an entry. */
export function checkHostName(value: string): string | null {
  return isPlainHostAlias(value) ? null : `host name "${value}" must be a plain host name`
}
