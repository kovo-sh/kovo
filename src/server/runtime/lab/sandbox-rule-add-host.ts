/**
 * SANDBOX-RULE `--add-host` admission: `<alias>:<ipv4>` pins one plain DNS alias in the container's `/etc/hosts`.
 * Admitted targets are the container's own loopback (`127.0.0.1`) and RFC 1918 private IPv4 (`10.0.0.0/8`,
 * `172.16.0.0/12`, `192.168.0.0/16`), the address space container-engine bridge networks carve endpoints from (a
 * per-fork wire proxy answering a database alias on the fork's bridge). Everything else is refused: `host-gateway`
 * (the engine host), `0.0.0.0`, link-local `169.254.0.0/16` (cloud metadata), any public or other special-purpose
 * IPv4, any IPv6 form, and any non-canonical dotted-quad spelling (`parseDottedQuad`, so the engine can never read a
 * different address than this check read).
 */
import { parseDottedQuad } from './sandbox-rule-dns.ts'

/** RFC 1918 private IPv4 blocks as `[base, prefix length]` (RFC 1918 section 3). */
const RFC1918_BLOCKS: readonly (readonly [string, number])[] = [
  ['10.0.0.0', 8],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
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
  return chars.length > 0 && chars.every((ch, i) => isAliasChar(ch, i === 0 || i === chars.length - 1))
}

/** Whether `ip` is a canonical dotted-quad IPv4 inside an RFC 1918 private block. */
export function isRfc1918Ipv4(ip: string): boolean {
  const address = parseDottedQuad(ip)
  return address !== null && RFC1918_BLOCKS.some(block => inBlock(address, block))
}

/** `--add-host` value check (SANDBOX-RULE grammar): `null` when admitted, else why it is refused. */
export function checkLabAddHost(value: string): string | null {
  const parts = value.split(':')
  const [alias = '', ip = ''] = parts
  if (parts.length !== 2 || !isPlainHostAlias(alias))
    return `--add-host "${value}" must map one plain alias to one IPv4 address`
  return ip === '127.0.0.1' || isRfc1918Ipv4(ip)
    ? null
    : `--add-host "${value}" must target 127.0.0.1 or an RFC 1918 container-bridge IPv4`
}
