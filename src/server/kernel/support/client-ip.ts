/**
 * Client IP addresses as a proxy-aware app reads them: one canonical form per address, and whether that address is an
 * ordinary public one (pure, no I/O).
 */
import { CONTROL_OR_SPACE_RE } from './host-exchange-witness.ts'

const IPV4_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/
const IPV6_HEX_GROUP_RE = /^[0-9a-f]{1,4}$/i

/** An address in the one form `canonicalizeIp` returns, so raw header text can never be classified or compared as one. */
export type CanonicalIp = string & { readonly __brand: 'CanonicalIp' }

function parseIpv4Bytes(raw: string): readonly [number, number, number, number] | null {
  const parts = raw.split('.')
  if (parts.length !== 4) return null
  const nums: number[] = []
  for (const part of parts) {
    if (!IPV4_OCTET_RE.test(part)) return null
    const n = Number(part)
    if (n < 0 || n > 255) return null
    nums.push(n)
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!]
}

/** Canonical dotted IPv4 or fully expanded lower-case IPv6 of `raw` (IPv4-mapped IPv6 folds to IPv4), else `null`. */
export function canonicalizeIp(raw: unknown): CanonicalIp | null {
  const s = typeof raw === 'string' ? raw.trim() : ''
  if (!s || CONTROL_OR_SPACE_RE.test(s) || /[\[\]%/]/.test(s)) return null
  const v4 = parseIpv4Bytes(s)
  if (v4) return v4.join('.') as CanonicalIp
  if (!s.includes(':')) return null
  const halves = s.split('::')
  if (halves.length > 2) return null
  const parseHalf = (half: string, allowV4Tail: boolean): number[] | null => {
    if (!half) return []
    const groups = half.split(':'),
      out: number[] = []
    for (let i = 0; i < groups.length; i += 1) {
      const g = groups[i]!
      if (allowV4Tail && i === groups.length - 1 && g.includes('.')) {
        const tail = parseIpv4Bytes(g)
        if (!tail) return null
        out.push((tail[0] << 8) | tail[1], (tail[2] << 8) | tail[3])
      } else {
        if (!IPV6_HEX_GROUP_RE.test(g)) return null
        out.push(Number.parseInt(g, 16))
      }
    }
    return out
  }
  let words: number[]
  if (halves.length === 2) {
    const left = parseHalf(halves[0]!, false),
      right = parseHalf(halves[1]!, true)
    if (!left || !right) return null
    const fill = 8 - (left.length + right.length)
    if (fill < 1) return null
    words = [...left, ...new Array<number>(fill).fill(0), ...right]
  } else {
    const full = parseHalf(s, true)
    if (!full || full.length !== 8) return null
    words = full
  }
  if (words.slice(0, 5).every(w => w === 0) && words[5] === 0xffff) {
    return `${(words[6]! >> 8) & 0xff}.${words[6]! & 0xff}.${(words[7]! >> 8) & 0xff}.${words[7]! & 0xff}` as CanonicalIp
  }
  return words.map(w => w.toString(16).padStart(4, '0')).join(':') as CanonicalIp
}

/**
 * IPv4 blocks that standard "is this address public?" checks (for example Python's `ipaddress.is_private` and
 * `is_global`) do not count as public: the IANA special-purpose registry, multicast (224/4) and reserved (240/4) space.
 * Each row is `[first address, prefix length]`.
 */
const NON_PUBLIC_IPV4: readonly (readonly [number, number])[] = [
  [0x00000000, 8], // 0.0.0.0/8 this network
  [0x0a000000, 8], // 10.0.0.0/8 private
  [0x64400000, 10], // 100.64.0.0/10 shared address space
  [0x7f000000, 8], // 127.0.0.0/8 loopback
  [0xa9fe0000, 16], // 169.254.0.0/16 link-local
  [0xac100000, 12], // 172.16.0.0/12 private
  [0xc0000000, 24], // 192.0.0.0/24 IETF protocol assignments
  [0xc0000200, 24], // 192.0.2.0/24 documentation (RFC 5737)
  [0xc0586300, 24], // 192.88.99.0/24 former 6to4 relay anycast
  [0xc0a80000, 16], // 192.168.0.0/16 private
  [0xc6120000, 15], // 198.18.0.0/15 benchmarking
  [0xc6336400, 24], // 198.51.100.0/24 documentation (RFC 5737)
  [0xcb007100, 24], // 203.0.113.0/24 documentation (RFC 5737)
  [0xe0000000, 3], // 224.0.0.0/4 multicast and 240.0.0.0/4 reserved
]

/**
 * An address that is not ordinary public unicast, given in `canonicalizeIp` form (IPv4-mapped IPv6 is already IPv4). A
 * safe app may skip any such hop as if it were a proxy, so none of them can stand for an untrusted public hop.
 */
export function isPrivateOrLocalIp(ip: CanonicalIp): boolean {
  const v4 = parseIpv4Bytes(ip)
  if (v4) {
    const address = ((v4[0] << 24) | (v4[1] << 16) | (v4[2] << 8) | v4[3]) >>> 0
    return NON_PUBLIC_IPV4.some(([first, bits]) => (address ^ first) >>> (32 - bits) === 0)
  }
  const [w0, w1] = ip.split(':').map(w => Number.parseInt(w, 16)) as [number, number]
  // Only 2000::/3 is allocated as global unicast: loopback, NAT64, discard, unique-local, link-local and multicast
  // all lie outside it.
  if ((w0 & 0xe000) !== 0x2000) return true
  return (
    // 2001::/23 protocol assignments. Its few global sub-blocks count too: older standard libraries call them private.
    (w0 === 0x2001 && w1 < 0x0200) ||
    (w0 === 0x2001 && w1 === 0x0db8) || // 2001:db8::/32 documentation
    w0 === 0x2002 || // 2002::/16 6to4
    (w0 === 0x3fff && w1 < 0x1000) // 3fff::/20 documentation (RFC 9637)
  )
}
