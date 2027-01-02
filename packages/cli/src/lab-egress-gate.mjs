// What Kovo's egress gate is, in either phase (`lab-egress.mjs` tells what the gate does for a lab): its names and ports, the
// config its program reads (`assets/lab-egress/gate.mjs`), with the package registries a build may reach, and its container.
import { readFileSync } from 'node:fs'
import { GATE_IMAGE } from './node-image.mjs'

/**
 * @typedef {import('./lab-repo-config.mjs').ExternalService} ExternalService
 * @typedef {import('./lab-build-hosts.mjs').BuildReach} BuildReach
 */

/** Compose service Kovo adds to every lab; a lab file may not use its name. */
export const EGRESS_SERVICE = 'kovo-egress'
/** The gate's proxy port inside its container. */
export const GATE_PORT = 3128
/** The gate's name server and forwarders: the standard DNS, HTTPS and HTTP ports, forwarded to the same port. */
const GATE_DNS_PORT = 53
const GATE_FORWARDS = Object.freeze({ tls: { port: 443, upstreamPort: 443 }, http: { port: 80, upstreamPort: 80 } })
/** Lets the gate (non-root, no capabilities) listen on ports below 1024 inside its own network namespace. */
const LOW_PORTS_SYSCTL = 'net.ipv4.ip_unprivileged_port_start'
const GATE_SOURCE = readFileSync(new URL('../assets/lab-egress/gate.mjs', import.meta.url), 'utf8')
const GATE_CONFIG_ENV = 'KOVO_EGRESS_GATE'
/**
 * Package registries a build may reach without listing them: the default registry of each common package manager
 * and the OS package mirrors of the common base images. A build that needs another host lists it in `.kovo/lab.json`
 * `buildHosts` (build only) or `externalServices` (runtime too). Base images are not pulled through here: the engine
 * pulls them before the build (`lab-base-images.mjs`).
 */
const BUILD_REGISTRY_HOSTS = Object.freeze([
  'registry.npmjs.org',
  'registry.yarnpkg.com',
  'repo.yarnpkg.com',
  'pypi.org',
  'files.pythonhosted.org',
  'proxy.golang.org',
  'sum.golang.org',
  'index.crates.io',
  'static.crates.io',
  'rubygems.org',
  'index.rubygems.org',
  'repo.packagist.org',
  'repo.maven.apache.org',
  'repo1.maven.org',
  'plugins.gradle.org',
  'services.gradle.org',
  'api.nuget.org',
  'deb.debian.org',
  'security.debian.org',
  'archive.ubuntu.com',
  'security.ubuntu.com',
  'ports.ubuntu.com',
  'dl-cdn.alpinelinux.org',
  'cdn.alpinelinux.org',
  // Where those registries serve the files their index points at (documented download and CDN hosts).
  'plugins-artifacts.gradle.org',
  'downloads.gradle.org',
  'globalcdn.nuget.org',
  // proxy.golang.org redirects module downloads here over HTTPS, which the gate's redirect rule cannot read.
  'storage.googleapis.com',
  // BuildKit itself pulls the Dockerfile frontend a `# syntax=` line names (docker/dockerfile, on Docker Hub), which no
  // named build context can replace. Docker Hub serves image layers from its CDN hosts, not from the registry host.
  'registry-1.docker.io',
  'auth.docker.io',
  'production.cloudflare.docker.com',
  'production.cloudfront.docker.com',
  'docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com',
])
export const PROXY_VARS = Object.freeze(['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'])

/** A compose value Kovo writes: `$` doubled so interpolation keeps it literal. @param {string} s */
export const literal = s => s.replaceAll('$', '$$$$')
export const sortedUnique = names => [...new Set(names)].sort()

/**
 * The gate's config (`GateConfig` in `assets/lab-egress/gate.mjs`) for a phase: it forwards to `allow` and its name
 * servers on `addresses` resolve the outside names (registries while building, listed hosts) to the gate.
 * @param {{ kind: 'build', reach: BuildReach, fakedHosts: string[] } | { kind: 'runtime' }} phase `reach`: what only the
 *   build may reach; `fakedHosts`: hosts neither a redirect nor a learning build opens
 * @param {ExternalService[]} external @param {string[]} internal lab names (runtime)
 * @param {string[]} addresses the gate's fixed addresses @param {{ listen: number, address: string | null, host: string, port: number }[]}
 *   relays
 * @param {{ name: string, host: string, port: number }[]} fakes faked vendor hosts and their sidecar's HTTPS front: they
 *   resolve to the gate and are never forwarded to the real host
 */
export function gateConfig(phase, external, internal, addresses, relays, fakes) {
  const faked = new Set(fakes.map(f => f.name))
  const buildOnly = phase.kind === 'build' ? [...BUILD_REGISTRY_HOSTS, ...phase.reach.hosts] : []
  const outside = sortedUnique([...buildOnly, ...external.map(s => s.host)])
  return {
    phase: phase.kind,
    port: GATE_PORT,
    allow: sortedUnique([...outside, ...internal]).filter(h => !faked.has(h)),
    resolve: sortedUnique([...outside, ...faked]),
    dns: addresses.map(address => ({ address, port: GATE_DNS_PORT })),
    ...GATE_FORWARDS,
    relays,
    fakes,
    beyond: phase.kind === 'build' ? beyondAllowed(phase.reach, phase.fakedHosts) : { kind: 'refuse' },
  }
}

/** What a build gate opens beyond its allow list (`GateBeyond`). @param {BuildReach} reach @param {string[]} except */
function beyondAllowed(reach, except) {
  switch (reach.kind) {
    case 'locked':
      return { kind: 'follow', except }
    case 'learn':
      return { kind: 'learn', except, hostAddresses: reach.hostAddresses }
    default:
      throw new Error(`unexpected build reach ${JSON.stringify(reach)}`)
  }
}

/**
 * What every gate container is, in either phase, as a compose service. Compose reads it on stdin: the program and a config with
 * many hosts are longer than a command line may be on Windows (`windows-command-line.mjs`).
 * @param {ReturnType<typeof gateConfig>} config
 */
export const gateContainer = config => ({
  image: GATE_IMAGE,
  init: true,
  user: 'node',
  read_only: true,
  cap_drop: ['ALL'],
  security_opt: ['no-new-privileges:true'],
  sysctls: { [LOW_PORTS_SYSCTL]: '0' },
  entrypoint: ['node', '--input-type=module', '-e', literal(GATE_SOURCE)],
  environment: { [GATE_CONFIG_ENV]: literal(JSON.stringify(config)) },
})
