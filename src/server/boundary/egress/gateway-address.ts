/**
 * `EgressGateway` address classification (IPv4 + IPv6 via ipaddr.js), single-resolution pinned
 * DNS lookup, and pre-dial scope/denylist/SSRF validation (`resolveAndValidateHost`).
 */
import { lookup as dnsLookup } from 'node:dns/promises'
import ipaddr from 'ipaddr.js'
import { resolveSafetyConfig } from '../../core/config/index.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import { err, ok, type Err, type Result } from '../../core/fx/result.ts'
import {
  isLocalLabAutoApprovalOrigin,
  isLoopbackLiteral,
  labAppsOf,
  secureLabAppOf,
  stripBracketsAndZone,
  type CanonicalOrigin,
  requireCanonicalOrigin,
} from '../../core/ports/floor-and-load.ts'
import { isIpLiteralHost, normalizeHostname } from '../../public-suffix.ts'
import { EgressDeniedError } from './gateway-types.ts'
import type {
  AddressRefusal,
  DetailedAddressClass,
  AddressClass,
  EgressDenyCode,
  EgressRefusal,
  PinnedAddress,
} from './gateway-types.ts'
import type { EgressPolicy } from './gateway.ts'

export { stripBracketsAndZone }

// ---------------------------------------------------------------------------
// Constants & Address Classification (IPv4 + IPv6 via ipaddr.js)
// ---------------------------------------------------------------------------

/** Cloud metadata endpoints that are NEVER permitted — even under `allowLocalLab` or `allowedPrivateHosts`. */
const CLOUD_METADATA_IPS: Readonly<Record<string, true>> = {
  '169.254.169.254': true, // AWS / GCP / Azure / DigitalOcean IMDSv1 & v2
  '169.254.170.2': true, // AWS ECS task metadata
  '100.100.100.200': true, // Alibaba Cloud metadata
  'fd00:ec2::254': true, // AWS IPv6 IMDS
}

/**
 * Fine-grained IPv4/IPv6 classification using `ipaddr.js`.
 * `ipaddr.process()` automatically unmaps IPv4-mapped IPv6 addresses (`::ffff:169.254.169.254`,
 * `::ffff:127.0.0.1`, `::ffff:10.0.0.1`) so dual-stack smuggling cannot bypass SSRF checks.
 */
export function classifyDetailedAddress(address: string): DetailedAddressClass {
  const bare = stripBracketsAndZone(address)
  if (!bare) return 'blocked'
  if (bare.toLowerCase() === 'localhost') return 'loopback'
  try {
    const ip = ipaddr.process(bare)
    const normalized = ip.toString().toLowerCase()
    if (Object.hasOwn(CLOUD_METADATA_IPS, normalized)) return 'metadata_or_link_local'
    const range = ip.range()
    if (range === 'linkLocal') return 'metadata_or_link_local'
    if (range === 'loopback') return 'loopback'
    if (range === 'private' || range === 'uniqueLocal' || range === 'carrierGradeNat') {
      return 'private'
    }
    if (range === 'unicast') {
      // For IPv6, restrict `public` to global unicast `2000::/3` (matching `EgressGateway.isPublicIpAddress`).
      if (ip.kind() === 'ipv4' || (ip.toByteArray()[0] ?? 0) >> 5 === 1) {
        return 'public'
      }
      return 'blocked'
    }
    return 'blocked'
  } catch {
    return 'blocked'
  }
}

/** Coarse address class (`'public' | 'loopback' | 'blocked'`) compatible with `persona-auth.ts`. */
export function classifyAddress(address: string): AddressClass {
  const detailed = classifyDetailedAddress(address)
  if (detailed === 'public') return 'public'
  if (detailed === 'loopback') return 'loopback'
  return 'blocked'
}

/**
 * Address class a URL host names WITHOUT a DNS lookup: `localhost` / `*.localhost` (RFC 6761, loopback by definition)
 * and IP literals in any bracket / zone / IPv4-mapped form go through {@link classifyDetailedAddress}. A lab's secure name
 * (`secureLabAppOf`) is `private`: it names a container of its own on the lab's network, never this computer. Any other DNS
 * name is `null` (its resolved addresses are classified by the pinned lookup at dial time).
 */
export function classifyHostLiteral(host: string): DetailedAddressClass | null {
  const bare = stripBracketsAndZone(host).toLowerCase().replace(/\.$/, '')
  if (secureLabAppOf(bare) !== null) return 'private'
  if (bare === 'localhost' || bare.endsWith('.localhost')) return 'loopback'
  return isIpLiteralHost(bare) ? classifyDetailedAddress(bare) : null
}

export function isPublicIpAddress(address: string): boolean {
  return classifyDetailedAddress(address) === 'public'
}

export function isMetadataOrLinkLocalAddress(address: string): boolean {
  return classifyDetailedAddress(address) === 'metadata_or_link_local'
}

// ---------------------------------------------------------------------------
// DNS Resolution & Pinned Lookup
// ---------------------------------------------------------------------------

const dnsCodeOf = (err: unknown): unknown =>
  err instanceof Error && 'code' in err ? err.code : null

/** What the system's lookup says of `host`: no address only when nobody has the name; rejects when the lookup failed. */
async function systemAddresses(host: string): Promise<string[]> {
  try {
    return (await dnsLookup(host, { all: true, order: 'verbatim' })).map(entry => entry.address)
  } catch (err) {
    if (dnsCodeOf(err) === 'ENOTFOUND') return []
    throw err
  }
}

/**
 * Kovo's one lookup, asked at every connection, which then goes to its answer. A lab's name (`labAppsOf`) must lead into the
 * lab, to a private address of its containers' network: for a stopped service Docker passes the name on, and whatever answers
 * then, on this computer or elsewhere, would get what is meant for the lab. One other address among the answers refuses them all.
 * A lookup that failed is refused as `dns_failed`. `EAI_AGAIN` for a name only a lab has is no failure but "no address": Docker's
 * DNS says it of a stopped service, and answers for a running one by itself, whatever the servers it asks for other names do.
 */
export async function defaultResolveHost(hostname: string): Promise<string[]> {
  const bare = stripBracketsAndZone(hostname)
  if (!bare) return []
  if (isIpLiteralHost(bare)) return [bare]
  if (bare.toLowerCase() === 'localhost') return ['127.0.0.1', '::1']
  const host = normalizeHostname(bare)
  let addresses: string[]
  try {
    addresses = await systemAddresses(bare)
  } catch (err) {
    if (dnsCodeOf(err) === 'EAI_AGAIN' && isLocalLabAutoApprovalOrigin(host)) return []
    const cause = err instanceof Error ? err.message : String(err)
    throw new EgressDeniedError('dns_failed', `Refused ${host}: its name lookup failed (${cause}).`)
  }
  if (labAppsOf(host).length === 0) return addresses
  const outside = addresses.find(address => classifyDetailedAddress(address) !== 'private')
  if (outside === undefined) return addresses
  const where = classifyDetailedAddress(outside) === 'loopback' ? 'this computer' : outside
  throw new EgressDeniedError(
    'lab_not_running',
    `Refused ${host}: the lab is not running (its name leads to ${where}).`,
  )
}

function toPinnedAddresses(addresses: readonly (string | PinnedAddress)[]): PinnedAddress[] {
  const out: PinnedAddress[] = []
  const seen = new Set<string>()
  for (const item of addresses) {
    const raw = typeof item === 'string' ? item : item.address
    const clean = stripBracketsAndZone(raw)
    if (!clean || seen.has(clean)) continue
    let family: 4 | 6 = 4
    if (typeof item !== 'string' && (item.family === 4 || item.family === 6)) {
      family = item.family
    } else if (ipaddr.isValid(clean)) {
      family = ipaddr.parse(clean).kind() === 'ipv6' ? 6 : 4
    }
    seen.add(clean)
    out.push({ address: clean, family })
  }
  return out
}

/**
 * Custom Node `dns.lookup` pinned strictly to the addresses validated for `expectedHost`.
 * Refuses any other hostname and never falls back to the system resolver.
 */
export function createPinnedLookup(
  expectedHost: string,
  addresses: readonly (string | PinnedAddress)[],
): (hostname: string, options: unknown, callback: (...args: unknown[]) => void) => void {
  const host = normalizeHostname(stripBracketsAndZone(expectedHost))
  const pinned = toPinnedAddresses(addresses)
  return (hostname, options, callback) => {
    const asked = normalizeHostname(stripBracketsAndZone(String(hostname)))
    if (!host || !pinned.length || asked !== host) {
      callback(
        new Error(
          `Pinned resolver refused ${asked || '<empty>'} (validated host: ${host || '<none>'}).`,
        ),
      )
      return
    }
    const opts = (options && typeof options === 'object' ? options : {}) as {
      family?: number
      all?: boolean
    }
    const wanted =
      opts.family === 4 || opts.family === 6
        ? pinned.filter(entry => entry.family === opts.family)
        : pinned
    if (!wanted.length) {
      callback(
        new Error(`Pinned resolver has no address for family ${String(opts.family)} on ${host}.`),
      )
      return
    }
    if (opts.all) {
      callback(null, wanted)
      return
    }
    callback(null, wanted[0]!.address, wanted[0]!.family)
  }
}

// ---------------------------------------------------------------------------
// Docker control-plane endpoint denylist (unconditional, even under `allowLocalLab`)
// ---------------------------------------------------------------------------

/** Default Compose socket-proxy endpoint (README topology) — never a legitimate egress target. */
const DEFAULT_DOCKER_PROXY_ENDPOINT = { host: 'docker-proxy', port: 2375 } as const
const DOCKER_TCP_DEFAULT_PORT = 2375

export interface DockerControlEndpoint {
  host: string
  port: number
}

/**
 * Docker daemon / socket-proxy endpoints that egress must NEVER reach: the default
 * `docker-proxy:2375` plus the configured `DOCKER_HOST` when it is a `tcp://` / `http(s)://` URL.
 */
export function dockerControlEndpoints(env?: ConfigEnv): DockerControlEndpoint[] {
  const out: DockerControlEndpoint[] = [{ ...DEFAULT_DOCKER_PROXY_ENDPOINT }]
  const raw = resolveSafetyConfig(env).dockerHost
  if (!raw || !/^(?:tcp|https?):\/\//i.test(raw)) return out
  try {
    const parsed = new URL(raw.replace(/^tcp:/i, 'http:'))
    const host = normalizeHostname(stripBracketsAndZone(parsed.hostname))
    if (!host) return out
    const isTcp = /^tcp:/i.test(raw)
    const port = parsed.port
      ? Number(parsed.port)
      : isTcp
        ? DOCKER_TCP_DEFAULT_PORT
        : parsed.protocol === 'https:'
          ? 443
          : 80
    if (!out.some(e => e.host === host && e.port === port)) out.push({ host, port })
  } catch {
    // Malformed DOCKER_HOST: the default docker-proxy endpoint is still denied.
  }
  return out
}

function effectivePort(url: URL): number {
  if (url.port) return Number(url.port)
  return url.protocol === 'https:' ? 443 : 80
}

/** Whether two IP literals are one address (IPv4-mapped IPv6 unmapped); `false` when either is none. */
export function sameIpAddress(a: string, b: string): boolean {
  try {
    return ipaddr.process(a).toString() === ipaddr.process(b).toString()
  } catch {
    return false
  }
}

type DockerControlVerdict =
  | { readonly kind: 'clear' }
  | { readonly kind: 'hit'; readonly endpoint: DockerControlEndpoint }
  /** The endpoint's own name could not be looked up, so no address can be told apart from it. */
  | {
      readonly kind: 'undecided'
      readonly endpoint: DockerControlEndpoint
      readonly cause: string
    }

/**
 * Addresses of a Docker control host; rejects when the lookup failed. An empty answer from the policy's resolver may hide a
 * failure (`defaultResolveHost` answers `[]` for `EAI_AGAIN` of a one-label name), so the system is asked too: only its "no such name" means no address.
 */
async function dockerControlAddresses(host: string, policy: EgressPolicy): Promise<string[]> {
  if (isIpLiteralHost(host)) return [host]
  const answered = policy.resolveHost ? await policy.resolveHost(host) : []
  return answered.length > 0 ? answered : await systemAddresses(host)
}

/** Whether `host:port` (or any of its pinned addresses on `port`) is a Docker control endpoint. */
async function hitsDockerControlEndpoint(
  hostname: string,
  port: number,
  pinned: readonly PinnedAddress[] | null,
  policy: EgressPolicy,
): Promise<DockerControlVerdict> {
  for (const endpoint of dockerControlEndpoints()) {
    if (endpoint.port !== port) continue
    if (endpoint.host === hostname) return { kind: 'hit', endpoint }
    if (!pinned) continue
    let endpointAddrs: string[]
    try {
      endpointAddrs = await dockerControlAddresses(endpoint.host, policy)
    } catch (err) {
      return {
        kind: 'undecided',
        endpoint,
        cause: err instanceof Error ? err.message : String(err),
      }
    }
    const loopbackEndpoint = isLoopbackLiteral(endpoint.host)
    for (const entry of pinned) {
      if (
        endpointAddrs.some(addr => sameIpAddress(addr, entry.address)) ||
        (loopbackEndpoint && classifyDetailedAddress(entry.address) === 'loopback')
      )
        return { kind: 'hit', endpoint }
    }
  }
  return { kind: 'clear' }
}

// ---------------------------------------------------------------------------
// Policy Evaluation & Pre-Dial Validation
// ---------------------------------------------------------------------------

function normalizeHostEntry(entry: string): string {
  const trimmed = entry.trim()
  if (!trimmed) return ''
  if (trimmed.includes('://')) {
    try {
      return normalizeHostname(stripBracketsAndZone(new URL(trimmed).hostname))
    } catch {
      return ''
    }
  }
  return normalizeHostname(stripBracketsAndZone(trimmed))
}

function matchesHostList(host: string, entries: readonly string[] | undefined): boolean {
  if (!entries || entries.length === 0) return false
  for (const raw of entries) {
    const pattern = raw.trim().toLowerCase()
    if (!pattern) continue
    if (pattern.startsWith('*.')) {
      const suffix = normalizeHostname(pattern.slice(2))
      if (suffix && host !== suffix && host.endsWith(`.${suffix}`)) return true
      continue
    }
    const normalized = normalizeHostEntry(raw)
    if (normalized && host === normalized) return true
  }
  return false
}

export function matchesOriginList(
  origin: CanonicalOrigin,
  entries: readonly string[] | undefined,
): boolean {
  if (!entries || entries.length === 0) return false
  for (const entry of entries) {
    try {
      if (new URL(entry).origin === origin) return true
    } catch {
      // Ignore malformed allowlist entries.
    }
  }
  return false
}

/**
 * Exact-origin loopback grant (scheme + host + port) for a loopback LITERAL host via `allowedOrigins` or
 * `allowLoopbackOrigin`: admits plaintext HTTP and a loopback-only dial for THAT origin. A DNS name resolving to
 * loopback never qualifies, and sibling ports, RFC1918/ULA, metadata, and Docker control endpoints stay refused.
 */
export function isLoopbackOriginGranted(
  policy: Pick<EgressPolicy, 'allowedOrigins' | 'allowLoopbackOrigin'>,
  origin: CanonicalOrigin,
): boolean {
  let url: URL
  try {
    url = new URL(origin)
  } catch {
    return false
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false
  if (!isLoopbackLiteral(url.hostname)) return false
  return (
    matchesOriginList(origin, policy.allowedOrigins) ||
    policy.allowLoopbackOrigin?.(origin) === true
  )
}

/** Audits one refusal and returns it. */
export function denyWithAudit<C extends EgressDenyCode>(
  policy: EgressPolicy,
  destination: URL | { readonly unparsed: string },
  code: C,
  reason: string,
): Err<EgressRefusal<C>> {
  const { url, origin } =
    destination instanceof URL
      ? { url: destination.href, origin: destination.origin }
      : { url: destination.unparsed, origin: '' }
  policy.onDenied?.({ url, origin, code, reason })
  return err({ code, reason })
}

/**
 * Validate scheme, userinfo, denylist, origin scope, DNS resolution, and every resolved IP
 * address against `policy`. Returns the pinned address list that MUST be dialed verbatim,
 * or why no connection may be made.
 */
export async function resolveAndValidateHost(
  urlInput: string | URL,
  policy: EgressPolicy = {},
  method = 'GET',
): Promise<Result<{ url: URL; hostname: string; addresses: PinnedAddress[] }, AddressRefusal>> {
  let url: URL
  try {
    url = urlInput instanceof URL ? new URL(urlInput.toString()) : new URL(urlInput)
  } catch {
    return denyWithAudit(
      policy,
      { unparsed: String(urlInput) },
      'invalid_url',
      'Egress destination is not a valid URL.',
    )
  }

  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return denyWithAudit(
      policy,
      url,
      'scheme_blocked',
      `Unsupported egress URL scheme ${url.protocol}.`,
    )
  }
  if (url.username || url.password) {
    return denyWithAudit(
      policy,
      url,
      'userinfo_blocked',
      'Egress URL must not contain embedded credentials.',
    )
  }

  const hostname = normalizeHostname(stripBracketsAndZone(url.hostname))
  if (!hostname) {
    return denyWithAudit(policy, url, 'invalid_url', 'Egress URL is missing a valid hostname.')
  }

  if (matchesHostList(hostname, policy.deniedHosts)) {
    return denyWithAudit(
      policy,
      url,
      'host_denied',
      `Egress destination host "${hostname}" is denied by policy.`,
    )
  }

  // Docker daemon / socket-proxy endpoints are denied unconditionally (even `allowLocalLab`).
  const port = effectivePort(url)
  const dockerRefusal = async (
    pinned: readonly PinnedAddress[] | null,
  ): Promise<Err<AddressRefusal> | null> => {
    const verdict = await hitsDockerControlEndpoint(hostname, port, pinned, policy)
    if (verdict.kind === 'clear') return null
    const endpoint = `${verdict.endpoint.host}:${verdict.endpoint.port}`
    return denyWithAudit(
      policy,
      url,
      'host_denied',
      verdict.kind === 'hit'
        ? `Egress destination "${hostname}:${port}" is a Docker control endpoint (${endpoint}); never permitted.`
        : `Egress destination "${hostname}:${port}" could not be told apart from the Docker control endpoint ` +
            `(${endpoint}), whose name lookup failed (${verdict.cause}); refusing the connection.`,
    )
  }
  const byName = await dockerRefusal(null)
  if (byName !== null) return byName

  const origin = requireCanonicalOrigin(url.origin)
  const allowLocalLab = Boolean(policy.allowLocalLab)
  const privateHostAllowed = matchesHostList(hostname, policy.allowedPrivateHosts)
  const loopbackOnlyHostAllowed = matchesHostList(hostname, policy.allowedLoopbackOnlyHosts)
  const exactOriginAllowed = matchesOriginList(origin, policy.allowedOrigins)

  // H10-egress: intersect `allowedOrigins` AND `allowOrigin` (never OR) when both are specified.
  if (policy.allowedOrigins !== undefined && !exactOriginAllowed) {
    return denyWithAudit(
      policy,
      url,
      'scope_denied',
      `Egress origin "${origin}" is outside the allowed origins.`,
    )
  }
  if (policy.allowOrigin) {
    const verdict = policy.allowOrigin(origin, method.toUpperCase(), url)
    const allowed = typeof verdict === 'boolean' ? verdict : verdict.allowed
    if (!allowed) {
      const detail =
        typeof verdict === 'object' && verdict.reason
          ? verdict.reason
          : `Egress origin "${origin}" is outside scope.`
      return denyWithAudit(policy, url, 'scope_denied', detail)
    }
  }

  const loopbackHost = isLoopbackLiteral(hostname)
  // One exact-origin loopback grant for BOTH the plaintext gate and the resolved-address loop below.
  const loopbackOriginGranted = isLoopbackOriginGranted(policy, origin)
  const httpPermitted =
    policy.allowHttp === true ||
    (policy.allowHttp !== false &&
      (allowLocalLab ||
        loopbackOriginGranted ||
        (loopbackHost && (privateHostAllowed || loopbackOnlyHostAllowed))))
  if (url.protocol === 'http:' && !httpPermitted) {
    return denyWithAudit(
      policy,
      url,
      'scheme_blocked',
      `Plaintext HTTP egress to "${hostname}" is not permitted; use HTTPS.`,
    )
  }

  // B5 rebind guard: `allowLocalLab` admits non-public dials only for IP literals / `localhost` (no DNS to rebind)
  // or an explicitly granted origin; an arbitrary DNS name (third-party script/asset) must resolve publicly.
  const localLabGranted =
    allowLocalLab &&
    (isIpLiteralHost(hostname) ||
      isLoopbackLiteral(hostname) ||
      exactOriginAllowed ||
      policy.allowLocalLabOrigin?.(origin) === true)

  const labTarget = policy.labTargetOrigin?.(origin) === true

  let rawAddresses: readonly string[]
  if (policy.pinnedAddresses && policy.pinnedAddresses.length > 0) {
    rawAddresses = policy.pinnedAddresses
  } else {
    try {
      rawAddresses = await (policy.resolveHost ?? defaultResolveHost)(hostname)
    } catch (cause) {
      // The two refusals of `defaultResolveHost`, which still throws them: sign-ins and the build proxy share it.
      if (
        cause instanceof EgressDeniedError &&
        (cause.code === 'dns_failed' || cause.code === 'lab_not_running')
      )
        return denyWithAudit(policy, url, cause.code, cause.message)
      throw cause
    }
  }
  const pinned = toPinnedAddresses(rawAddresses)
  if (pinned.length === 0) {
    return denyWithAudit(
      policy,
      url,
      'dns_empty',
      `Egress host "${hostname}" did not resolve; refusing unpinned connection.`,
    )
  }

  const byAddress = await dockerRefusal(pinned)
  if (byAddress !== null) return byAddress

  for (const entry of pinned) {
    const kind = classifyDetailedAddress(entry.address)
    if (kind === 'metadata_or_link_local') {
      return denyWithAudit(
        policy,
        url,
        'metadata_blocked',
        `Egress host "${hostname}" resolved to link-local/cloud-metadata address (${entry.address}); never permitted.`,
      )
    }
    if (kind === 'public') {
      if (!labTarget) continue
      return denyWithAudit(
        policy,
        url,
        'public_ip_blocked',
        `Lab target "${hostname}" resolved to public address (${entry.address}); a lab is only on this computer.`,
      )
    }
    if (kind === 'loopback') {
      if (localLabGranted || privateHostAllowed || loopbackOnlyHostAllowed || loopbackOriginGranted)
        continue
      return denyWithAudit(
        policy,
        url,
        'loopback_blocked',
        `Egress host "${hostname}" resolved to loopback address (${entry.address}) without local-lab or explicit loopback allowlist.`,
      )
    }
    if (kind === 'private') {
      if (localLabGranted || privateHostAllowed) continue
      return denyWithAudit(
        policy,
        url,
        'private_ip_blocked',
        `Egress host "${hostname}" resolved to private/ULA address (${entry.address}); refused by SSRF policy.`,
      )
    }
    return denyWithAudit(
      policy,
      url,
      'private_ip_blocked',
      `Egress host "${hostname}" resolved to non-public address (${entry.address}); refused by SSRF policy.`,
    )
  }

  return ok({ url, hostname, addresses: pinned })
}
