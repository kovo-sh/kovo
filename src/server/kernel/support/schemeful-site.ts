/**
 * Pure schemeful-site relation of two recorded http(s) origins (HTML "same site", Fetch `Sec-Fetch-Site`), for the
 * cross-site request-forgery sendability gates. Sync, zero I/O, no `node:url`: the WHATWG `URL` global canonicalises
 * every host (IPv4 shorthand → dotted quad, IPv6 → compressed lower-case literal, IDNA → ASCII) before comparison.
 *
 * No public-suffix list ships in the kernel, so the relation is proven only where the list cannot change it:
 *   - `same-origin`: equal scheme, host and port;
 *   - `same-site`:   equal scheme and equal host (ports differ);
 *   - `cross-site`:  hosts whose sites provably differ (any scheme): two distinct IP literals, an IP literal and a
 *                    domain, or two domains whose last two labels differ (every registrable domain keeps at least its
 *                    last two labels and a host with none is its own site, so differing last-two keys never share one);
 *   - `indeterminate`: anything else, fail closed: an opaque / non-http(s) / credentialed / malformed URL, a trailing-dot
 *                    host, a scheme-only difference (schemeful vs schemeless browsers disagree), or two domains sharing
 *                    their last two labels (a shared registrable domain or a public suffix such as a hosting zone).
 * An IPv4 literal is its own site, never keyed by its last two octets (`10.0.1.5` vs `10.9.1.5` are cross-site).
 */

/** Relation of two origins; only `cross-site` licences a cross-site request-forgery verdict. */
export type SchemefulSiteRelation =
  | { readonly kind: 'same-origin' }
  | { readonly kind: 'same-site' }
  | { readonly kind: 'cross-site' }
  | { readonly kind: 'indeterminate'; readonly reason: string }

type SiteHost =
  | { readonly kind: 'ip'; readonly host: string }
  | { readonly kind: 'domain'; readonly host: string; readonly lastTwo: string }

interface ParsedOrigin {
  readonly scheme: 'http:' | 'https:'
  readonly origin: string
  readonly site: SiteHost
}

const allDigits = (s: string): boolean => s.length > 0 && [...s].every(c => c >= '0' && c <= '9')

/** Canonical http(s) origin + site host of an absolute URL, else the fail-closed reason. */
function parseOrigin(raw: string | null | undefined): ParsedOrigin | string {
  const text = typeof raw === 'string' ? raw.trim() : ''
  if (text.length === 0) return 'no recorded origin'
  let u: URL
  try {
    u = new URL(text)
  } catch {
    return `"${text.slice(0, 64)}" is not an absolute URL (opaque or malformed origin)`
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return `non-http(s) scheme ${u.protocol}`
  if (u.username !== '' || u.password !== '') return 'URL carries userinfo'
  const host = u.hostname
  if (host.length === 0 || host.endsWith('.')) return `host "${host}" has no canonical site`
  const labels = host.split('.')
  // WHATWG: a host whose last label is numeric parses as IPv4 and serialises as a dotted quad.
  const ip = host.startsWith('[') || allDigits(labels[labels.length - 1]!)
  const site: SiteHost = ip
    ? { kind: 'ip', host }
    : { kind: 'domain', host, lastTwo: labels.slice(-2).join('.') }
  return { scheme: u.protocol, origin: u.origin, site }
}

/** Schemeful-site relation of `a` and `b` (absolute http(s) URLs or serialised origins); fail-closed `indeterminate`. */
export function compareSchemefulSite(
  a: string | null | undefined,
  b: string | null | undefined,
): SchemefulSiteRelation {
  const pa = parseOrigin(a)
  if (typeof pa === 'string') return { kind: 'indeterminate', reason: pa }
  const pb = parseOrigin(b)
  if (typeof pb === 'string') return { kind: 'indeterminate', reason: pb }
  if (pa.origin === pb.origin) return { kind: 'same-origin' }
  const [sa, sb] = [pa.site, pb.site]
  let distinctSites: boolean
  if (sa.host === sb.host) distinctSites = false
  else if (sa.kind === 'ip' || sb.kind === 'ip') distinctSites = true
  else if (sa.lastTwo !== sb.lastTwo) distinctSites = true
  else {
    return {
      kind: 'indeterminate',
      reason: `hosts ${sa.host} and ${sb.host} share the suffix ${sa.lastTwo}, which may be one registrable domain`,
    }
  }
  if (pa.scheme !== pb.scheme) {
    return distinctSites
      ? { kind: 'cross-site' }
      : { kind: 'indeterminate', reason: 'origins differ only by scheme (schemeless same-site)' }
  }
  return distinctSites ? { kind: 'cross-site' } : { kind: 'same-site' }
}
