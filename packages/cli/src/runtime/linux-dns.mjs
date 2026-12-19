// DNS for Kovo's rootless dockerd. RootlessKit runs dockerd in its own network namespace (default 10.0.2.0/24). Left
// alone, dockerd hands containers (BuildKit build containers included) the HOST's resolver addresses, which are not
// reachable from inside that namespace: a loopback stub (systemd-resolved) is the namespace's own loopback, and a
// resolver inside the sandbox subnet (QEMU / VirtualBox NAT's 10.0.2.3) is shadowed by the sandbox network itself. So
// Kovo derives the sandbox subnet from the host's resolvers (the first /24 none of them lives in) and points dockerd at
// that subnet's own forwarder with `--dns`, which reaches the host's resolvers through RootlessKit's NAT.
// The forwarder's address depends on the RootlessKit network driver (gvisor-tap-vsock answers DNS on the gateway .1,
// slirp4netns and pasta on .3), and dockerd-rootless.sh picks the driver from what the host has installed. Kovo pins
// the driver instead (gvisor-tap-vsock is built into rootlesskit, so every host has it) and derives the forwarder from
// that one driver: the address `--dns` names is then the forwarder on every host.

/** RootlessKit's default sandbox subnet third octet (`--cidr` default 10.0.2.0/24) and the scan range above it. */
const SANDBOX_PREFIX = '10.0'
const SANDBOX_FIRST_OCTET = 2
const SANDBOX_LAST_OCTET = 254
/** The RootlessKit network driver Kovo pins (dockerd-rootless.sh's DOCKERD_ROOTLESS_ROOTLESSKIT_NET). */
const SANDBOX_NET_DRIVER = 'gvisor-tap-vsock'
/** Host offset of {@link SANDBOX_NET_DRIVER}'s DNS forwarder inside its sandbox subnet (its gateway). */
const SANDBOX_DNS_HOST = 1
const HOST_RESOLV_CONF = '/etc/resolv.conf'
/** systemd-resolved's upstream list, read when /etc/resolv.conf only names its loopback stub. */
const RESOLVED_UPSTREAM_CONF = '/run/systemd/resolve/resolv.conf'

/**
 * @typedef {{ cidr: string, dns: string }} SandboxNetwork
 * @typedef {{ args: string[], env: Record<string, string> }} DockerdDns extra dockerd args + dockerd-rootless.sh env
 * @typedef {{ fs: { readFile(path: string, enc: 'utf8'): Promise<string> } }} DnsCtx
 */

/** IPv4 `nameserver` entries of a resolv.conf (resolv.conf(5): keyword, whitespace, address). @returns {string[]} */
export function resolvNameservers(text) {
  const out = []
  for (const raw of text.split('\n')) {
    const [keyword, address] = raw.trim().split(/\s+/)
    if (keyword === 'nameserver' && address !== undefined && ipv4Octets(address) !== null) out.push(address)
  }
  return out
}

/** @param {string} address @returns {number[] | null} */
function ipv4Octets(address) {
  const parts = address.split('.')
  if (parts.length !== 4 || !parts.every(p => /^\d{1,3}$/.test(p))) return null
  const octets = parts.map(Number)
  return octets.every(o => o <= 255) ? octets : null
}

/**
 * The first RootlessKit sandbox /24 that holds none of the host's resolvers, and its DNS forwarder.
 * @param {string[]} nameservers host IPv4 resolvers @returns {SandboxNetwork}
 */
export function sandboxNetwork(nameservers) {
  const taken = new Set(
    nameservers
      .map(ipv4Octets)
      .filter(o => o !== null && `${o[0]}.${o[1]}` === SANDBOX_PREFIX)
      .map(o => o[2]),
  )
  for (let octet = SANDBOX_FIRST_OCTET; octet <= SANDBOX_LAST_OCTET; octet++) {
    if (taken.has(octet)) continue
    return { cidr: `${SANDBOX_PREFIX}.${octet}.0/24`, dns: `${SANDBOX_PREFIX}.${octet}.${SANDBOX_DNS_HOST}` }
  }
  throw new Error(`every ${SANDBOX_PREFIX}.x.0/24 sandbox subnet holds a host resolver; cannot place the sandbox network`)
}

/**
 * dockerd `--dns` + the pinned RootlessKit network driver and `--cidr` (through dockerd-rootless.sh's DOCKERD_ROOTLESS_ROOTLESSKIT_FLAGS) for
 * this host's resolvers. A missing resolv.conf means no host resolvers to avoid.
 * @param {DnsCtx} ctx @returns {Promise<DockerdDns>}
 */
export async function dockerdDns(ctx) {
  const host = resolvNameservers((await readOrEmpty(ctx, HOST_RESOLV_CONF)) ?? '')
  // A loopback stub forwards to upstreams the sandbox subnet must also avoid.
  const stub = host.some(ns => ns.startsWith('127.'))
  const upstream = stub ? resolvNameservers((await readOrEmpty(ctx, RESOLVED_UPSTREAM_CONF)) ?? '') : []
  const net = sandboxNetwork([...host, ...upstream])
  return {
    args: ['--dns', net.dns],
    env: { DOCKERD_ROOTLESS_ROOTLESSKIT_NET: SANDBOX_NET_DRIVER, DOCKERD_ROOTLESS_ROOTLESSKIT_FLAGS: `--cidr=${net.cidr}` },
  }
}

/** @returns {Promise<string | null>} null when the file is missing or unreadable (no resolvers to avoid) */
async function readOrEmpty(ctx, path) {
  try {
    return await ctx.fs.readFile(path, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'EACCES') return null
    throw error
  }
}
