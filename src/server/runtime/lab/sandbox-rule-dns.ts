/**
 * SANDBOX-RULE `--dns` / `--ip` admission: a lab container may name exactly one kind of resolver, the run's own
 * `kovo-net-sinkhole` sidecar on its `--internal` lab bridge. The bridge pool (`LAB_BRIDGE_POOL_CIDR`, carved by the
 * lab subnet allocator) is the only address space admitted; every public, loopback, link-local, RFC 1918 address
 * outside the pool, the pool's own network / broadcast address, and every non-dotted-quad spelling is refused. The
 * same pool bound admits the sinkhole's own pinned `--ip` (the engine further requires it inside the run's block).
 *
 * Parsing is RFC 791 dotted-quad only: exactly four decimal octets, no leading zeros (`010` is octal to `inet_aton`),
 * no hex / short forms (`10.220.1` / `0x0a.0xdc.0.1`), so the engine can never read a different address than this
 * check read.
 */

/** The lab bridge address pool every per-run `--internal` bridge is carved from (`lab-proxy-container-args.ts`). */
export const LAB_BRIDGE_POOL_CIDR = '10.220.0.0/18'

/** A dotted-quad IPv4 address proven to sit inside the lab bridge pool (never constructed any other way). */
export type LabBridgeIpv4 = string & { readonly __brand: 'LabBridgeIpv4' }

type LabBridgeIpv4Parse =
  | { readonly kind: 'admitted'; readonly ip: LabBridgeIpv4 }
  | { readonly kind: 'rejected'; readonly reason: string }

/** RFC 791 dotted-quad (module doc) as its 32-bit value, else null. */
export function parseDottedQuad(value: string): number | null {
  const parts = value.split('.')
  if (parts.length !== 4) return null
  let address = 0
  for (const part of parts) {
    if (part.length === 0 || part.length > 3 || (part.length > 1 && part.startsWith('0')))
      return null
    for (const ch of part) if (ch < '0' || ch > '9') return null
    const octet = Number(part)
    if (octet > 255) return null
    address = address * 256 + octet
  }
  return address
}

const [POOL_BASE_TEXT = '', POOL_PREFIX_TEXT = ''] = LAB_BRIDGE_POOL_CIDR.split('/')
const POOL_BASE = parseDottedQuad(POOL_BASE_TEXT) ?? Number.NaN
const POOL_SIZE = 2 ** (32 - Number(POOL_PREFIX_TEXT))

/** Admit `value` only as a host address inside the lab bridge pool. */
export function parseLabBridgeIpv4(value: string): LabBridgeIpv4Parse {
  const address = parseDottedQuad(value)
  if (address === null)
    return { kind: 'rejected', reason: `"${value}" is not a canonical dotted-quad IPv4 address` }
  const offset = address - POOL_BASE
  if (offset < 0 || offset >= POOL_SIZE)
    return {
      kind: 'rejected',
      reason: `${value} is outside the ${LAB_BRIDGE_POOL_CIDR} lab bridge pool`,
    }
  if (offset === 0 || offset === POOL_SIZE - 1)
    return { kind: 'rejected', reason: `${value} is the lab bridge pool network/broadcast address` }
  return { kind: 'admitted', ip: value as LabBridgeIpv4 }
}

/** `--dns` value check (SANDBOX-RULE grammar): `null` when admitted, else why it is refused. */
export function checkLabDnsServer(value: string): string | null {
  const parsed = parseLabBridgeIpv4(value)
  return parsed.kind === 'admitted'
    ? null
    : `--dns only names the run's lab-bridge sinkhole: ${parsed.reason}`
}

/** `--ip` value check (SANDBOX-RULE grammar): a pinned address must sit inside the lab bridge pool. */
export function checkLabBridgeIp(value: string): string | null {
  const parsed = parseLabBridgeIpv4(value)
  return parsed.kind === 'admitted' ? null : `--ip only pins a lab-bridge address: ${parsed.reason}`
}
