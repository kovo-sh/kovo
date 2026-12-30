// Lab image builds on a sealed network. BuildKit's default builder runs build steps on the engine's default bridge, with
// a direct route out, so Kovo builds lab images with its own buildx builder instead:
//
//   network  `<project>_kovo-build`, `internal: true` (no route out) on the lab's fixed build /24 (`lab-dns.mjs`), where the
//            computer has no address; proven before the builder starts (`lab-host-wall.mjs`)
//   gate     Kovo's build egress gate at the network's fixed address (`lab-egress.mjs`): package registries,
//            `buildHosts` and listed hosts only (any public host in a lab's one learning build,
//            `lab-build-hosts.mjs`), both as a proxy and as the name server
//   builder  `docker buildx create --driver docker-container` attached to that network, BuildKit pinned by digest:
//            build steps share the builder's network (`--oci-worker-net=host`) and look names up at the gate
//            (`[dns]` in its buildkitd config, a private temp file buildx reads at create and Kovo then removes: not
//            `/dev/stdin`, which Node hands the child as a socket on Linux and buildx cannot read); base images come
//            from the engine as named build contexts (`lab-base-images.mjs`), never through the gate
//
// If buildx cannot set this up, the boot fails with a clear message and the relevant Docker output (a missing buildx
// plugin is checked with `docker buildx version` first, so only a client without one is told to install it): Kovo
// never builds with open network access.
// Everything is removed after the builds except the builder's cache volume, so a later build reuses the finished steps
// (their layers, never a route out: every boot creates the network, gate and builder anew). `kovo lab down` keeps it too;
// `kovo lab down --purge` and `kovo uninstall` remove it.
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { BUILD_LABEL, buildGateName, gateEvents, startBuildGate, stopBuildGate } from './lab-egress.mjs'
import { EGRESS_SERVICE } from './lab-egress-gate.mjs'
import { buildNetworkArgs, checkHostClosed } from './lab-host-wall.mjs'
import { boundedLogTail, lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { checkBuildx, updateDockerTool } from './runtime/docker-tools.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {import('./lab-dns.mjs').LabNet} LabNet
 * @typedef {import('./lab-egress.mjs').BuildEgressReport} BuildEgressReport
 * @typedef {import('./lab-repo-config.mjs').ExternalService} ExternalService
 * @typedef {Extract<import('./lab-egress.mjs').BuildGate, { kind: 'started' }>} StartedBuildGate
 * @typedef {import('./lab-build-progress.mjs').Downloads} Downloads
 * @typedef {{ kind: 'started', builder: string, network: string, gate: StartedBuildGate, buildArgs: string[] }
 *   | { kind: 'failed', fixBy: 'kovo' | 'this_computer', reason: string, logTail: string[] }} LabBuild `buildArgs`: the
 *   `compose build` flags (builder and proxy build args) to put before the service name; `fixBy`: `this_computer` when the
 *   user's Docker is too old; `logTail`: the Docker output behind a failure
 */

/** moby/buildkit v0.35.2, by multi-arch index digest. */
export const BUILDKIT_IMAGE = 'moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c'
const PROXY_ENV = Object.freeze(['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'])
const NO_OPEN_BUILD =
  'Kovo builds lab images only on the sealed lab network (a Docker buildx builder with the docker-container driver ' +
  'attached to it) and never with open network access. This is not a problem in your lab file: show the user this ' +
  'message and the logs, then retry `kovo lab boot --json`.'
/**
 * Advice for a client without buildx. On macOS `kovo setup --json` installs Kovo's pinned buildx for any engine's
 * client (`runtime/macos.mjs`); elsewhere it repairs only Kovo's own engine.
 * @param {string} platform `process.platform`
 */
const noBuildx = platform =>
  'Kovo builds lab images only with Docker buildx, on the sealed lab network. ' +
  (platform === 'darwin'
    ? 'Run `kovo setup --json`: it installs Kovo\'s pinned buildx plugin for the docker client Kovo runs. '
    : 'For Kovo\'s own sandbox engine, run `kovo setup --json` to repair it; for a Docker engine the user runs ' +
      'themselves, ask the user to install its buildx plugin. ') +
  'Then retry `kovo lab boot --json`.'
/** Docker's closing pointer to its usage text, which says nothing about the failure. */
const DOCKER_HELP_POINTER = /^(?:Run|See) '?docker\b.*--help/

/** The Docker output of a failed call, its usage pointer dropped. @param {RunResult} res @returns {string[]} */
const dockerErrorLines = res => boundedLogTail(`${res.stderr ?? ''}\n${res.stdout ?? ''}`).filter(l => !DOCKER_HELP_POINTER.test(l))
/** @param {RunResult} res */
const dockerError = res => dockerErrorLines(res).join(' ') || `exit ${res.code}`

const buildNetwork = project => `${project}_kovo-build`
/** The builder's name; buildx keeps its cache in the `buildx_buildkit_<name>0_state` volume. */
const builderName = project => `${project}-build`
const builderVolume = project => `buildx_buildkit_${builderName(project)}0_state`
/** The lab project a build cache volume belongs to. */
const BUILDER_VOLUME = /^buildx_buildkit_(.+)-build0_state$/

/**
 * buildkitd config for the builder: build steps look names up at the gate.
 * @param {LabNet} net
 */
const buildkitdConfig = net => `[dns]\n  nameservers = [${JSON.stringify(net.gate)}]\n`

/**
 * Create the sealed build network, its gate and the builder. On failure nothing is left running.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string }} ctx @param {LabEngine} engine
 * @param {{ project: string, externalServices: ExternalService[], reach: import('./lab-build-hosts.mjs').BuildReach,
 *   fakedHosts: string[], net: LabNet, deadline: number, composeVersion: string,
 *   files: import('./lab-client-files.mjs').ClientFiles }} where `net`: the build /24
 *   (`planLabSubnets`); `reach`: what only the build may reach; `fakedHosts`: hosts the build gate blocks (`startBuildGate`);
 *   `composeVersion`: what the Compose that will run the build says its version is
 * @returns {Promise<LabBuild>}
 */
export async function startLabBuild(ctx, engine, { project, externalServices, reach, fakedHosts, net, deadline, composeVersion, files }) {
  const network = buildNetwork(project)
  const builder = builderName(project)
  const buildx = await engine.docker(['buildx', 'version'])
  if (buildx.code !== 0) {
    const reason = `The Docker client Kovo drives has no working buildx plugin (\`docker buildx version\`: ${dockerError(buildx)}).`
    return { kind: 'failed', fixBy: 'kovo', reason: `${reason} ${noBuildx(ctx.platform)}`, logTail: dockerErrorLines(buildx) }
  }
  const fit = checkBuildx(buildx.stdout, composeVersion)
  if (fit.kind === 'too_old') {
    const reason = `${fit.reason} ${updateDockerTool('buildx', ctx.platform)} Then retry \`kovo lab boot --json\`.`
    return { kind: 'failed', fixBy: 'this_computer', reason, logTail: [] }
  }
  // Leftovers of a boot that stopped mid-build; each is absent on a clean engine, so their failures say nothing.
  await engine.docker(['buildx', 'rm', '--keep-state', builder])
  await engine.docker(['rm', '-f', buildGateName(project)])
  await engine.docker(['network', 'rm', network])
  const create = bridge => engine.docker([
    'network', 'create', '--driver', 'bridge', '--internal', ...bridge, '--subnet', net.subnet, '--ip-range', net.ipRange,
    '--gateway', net.gateway, '--label', `${PROJECT_LABEL}=${project}`, '--label', `${BUILD_LABEL}=${project}`, network,
  ])
  const [best, ...others] = await buildNetworkArgs(engine)
  let created = await create(best)
  for (const bridge of others) if (created.code !== 0) created = await create(bridge)
  if (created.code !== 0) {
    const reason = `Kovo could not create the sealed build network ${network}: ${dockerError(created)}`
    return { kind: 'failed', fixBy: 'kovo', reason, logTail: dockerErrorLines(created) }
  }
  const gate = await startBuildGate(ctx, engine, { project, externalServices, reach, fakedHosts, network, net, deadline })
  if (gate.kind === 'failed') {
    await engine.docker(['network', 'rm', network])
    return { kind: 'failed', fixBy: 'kovo', reason: gate.reason, logTail: [] }
  }
  const checked = await checkHostClosed(ctx, engine, { project, networks: [{ network, gate: EGRESS_SERVICE }], deadline })
  if (checked.kind === 'open') {
    await stopBuildGate(engine, gate)
    await engine.docker(['network', 'rm', network])
    return { kind: 'failed', fixBy: 'kovo', reason: checked.reason, logTail: [] }
  }
  // No `default-load`: buildx knows it only from 0.14 on, and every Compose loads the image it built into the engine by itself.
  // buildx reads the config file itself (client side) while it creates the builder, so it can go right after.
  const dir = mkdtempSync(join(tmpdir(), 'kovo-buildkitd-'))
  const config = join(dir, 'buildkitd.toml')
  let made
  try {
    try {
      writeFileSync(config, buildkitdConfig(net), { mode: 0o600 })
      const given = await files.give(dir)
      if (given.kind === 'failed') throw new Error(given.reason)
    } catch (err) {
      made = { code: 1, stdout: '', stderr: `could not write its buildkitd config in ${dir}: ${err.message}` }
    }
    made ??= await engine.docker([
      'buildx', 'create', '--name', builder, '--driver', 'docker-container',
      '--driver-opt', `network=${network}`, '--driver-opt', `image=${BUILDKIT_IMAGE}`,
      ...PROXY_ENV.flatMap(v => ['--driver-opt', `env.${v}=${gate.proxy}`]),
      '--buildkitd-flags=--oci-worker-net=host', '--buildkitd-config', config, '--bootstrap',
    ])
  } finally {
    await files.clear(dir)
  }
  if (made.code !== 0) {
    await engine.docker(['buildx', 'rm', '--keep-state', builder])
    await stopBuildGate(engine, gate)
    await engine.docker(['network', 'rm', network])
    const reason = `Kovo could not set up its lab builder (\`docker buildx create\`): ${dockerError(made)}. ${NO_OPEN_BUILD}`
    return { kind: 'failed', fixBy: 'kovo', reason, logTail: dockerErrorLines(made) }
  }
  return { kind: 'started', builder, network, gate, buildArgs: ['--builder', builder, ...gate.buildArgs] }
}

/**
 * After `compose build` failed: is Kovo's builder (the build environment) at fault rather than the lab file? Asked of
 * the engine, through the same client and DOCKER_CONFIG compose ran with: `docker buildx inspect --bootstrap <builder>`
 * fails when the builder is gone or broken, and buildx's own `no builder "<name>" found` lookup error names Kovo's
 * builder when compose could not see it. Run before {@link stopLabBuild} removes the builder.
 * @param {LabEngine} engine @param {Extract<LabBuild, { kind: 'started' }>} build @param {string} service
 * @param {RunResult} built the failed `compose build`
 * @returns {Promise<{ kind: 'builder_ok' } | { kind: 'builder_failed', reason: string, logTail: string[] }>}
 */
export async function diagnoseBuilder(engine, build, service, built) {
  const notFound = `no builder ${JSON.stringify(build.builder)} found`
  const lookup = dockerErrorLines(built).filter(line => line.includes(notFound))
  const inspect = await engine.docker(['buildx', 'inspect', '--bootstrap', build.builder])
  if (lookup.length === 0 && inspect.code === 0) return { kind: 'builder_ok' }
  const logTail = [...lookup, ...(inspect.code === 0 ? [] : dockerErrorLines(inspect))]
  const reason =
    `Building ${service} failed in Kovo's build environment, not in the lab file: Kovo's lab builder ${build.builder} ` +
    `${lookup.length > 0 ? 'was not found by `docker compose build`' : 'is not usable'} (${logTail.join(' ') || `exit ${inspect.code}`}). ` +
    'Run `kovo doctor --json` and `kovo setup --json` to repair the sandbox engine, show the user this message and the ' +
    'logs, then retry `kovo lab boot --json`.'
  return { kind: 'builder_failed', reason, logTail }
}

/** Data that came this recently counts as still arriving: a download pauses between two packages. */
const ARRIVING_MS = 60_000

/**
 * Reads how the downloads of a running build go, from the traffic its gate last recorded. A gate that recorded nothing new
 * since the read before is stuck or gone, so its old numbers are not told again.
 * @param {LabEngine} engine @param {{ gate: { name: string } }} build @returns {() => Promise<Downloads>}
 */
export function buildDownloads(engine, build) {
  let seen = 0
  return async () => {
    const logs = await engine.docker(['logs', build.gate.name])
    const last = logs.code === 0 ? gateEvents(logs.stdout).findLast(e => e.kovoEgress === 'traffic') : undefined
    if (last === undefined || !Array.isArray(last.hosts) || !(last.n > seen)) return { kind: 'unread' }
    /** @type {import('../assets/lab-egress/gate.mjs').GateTraffic} */
    const { n, open, hosts, openMs, receivedMs } = last
    seen = n
    if (receivedMs !== null && receivedMs < ARRIVING_MS) return { kind: 'arriving' }
    if (openMs === null) return { kind: 'none' }
    return { kind: 'silent', open, hosts, ms: Math.min(openMs, receivedMs ?? openMs) }
  }
}

/**
 * Remove the builder (keeping its cache), read what the build gate blocked and let out, remove the gate and the build network.
 * @param {LabEngine} engine @param {Extract<LabBuild, { kind: 'started' }>} build @returns {Promise<BuildEgressReport>}
 */
export async function stopLabBuild(engine, build) {
  await engine.docker(['buildx', 'rm', '--keep-state', build.builder])
  const report = await stopBuildGate(engine, build.gate)
  await engine.docker(['network', 'rm', build.network])
  return report
}

/**
 * @typedef {'keep' | 'remove'} BuildCacheFate what taking a lab down does with its build cache
 * @typedef {{ kind: 'read', volumes: string[] } | { kind: 'failed', reason: string }} BuildCaches
 */

/**
 * The build cache volumes on the engine whose name contains `part`. They carry no lab label, only a name.
 * @param {LabEngine} engine @param {string} part @returns {Promise<BuildCaches>}
 */
async function buildCaches(engine, part) {
  const res = await engine.docker(['volume', 'ls', '-q', '--filter', `name=${part}`])
  if (res.code !== 0) return { kind: 'failed', reason: `Could not list the lab build caches: ${lastLine(res)}` }
  return { kind: 'read', volumes: res.stdout.split(/\s+/).filter(name => BUILDER_VOLUME.test(name)) }
}

/**
 * The lab projects that have a build cache, a lab already taken down included.
 * @param {LabEngine} engine @param {string} prefix of the project names
 * @returns {Promise<{ kind: 'read', projects: string[] } | { kind: 'failed', reason: string }>}
 */
export async function buildCacheProjects(engine, prefix) {
  const caches = await buildCaches(engine, `buildx_buildkit_${prefix}`)
  if (caches.kind === 'failed') return caches
  return { kind: 'read', projects: caches.volumes.map(name => name.replace(BUILDER_VOLUME, '$1')).filter(p => p.startsWith(prefix)) }
}

/**
 * Remove what lab builds leave behind (`kovo lab down`): the builder, a build gate a crashed boot left and, with
 * `cache` `remove`, the build cache. The build network carries the lab's compose project label, so `labDown` removes it
 * with the others.
 * @param {LabEngine} engine @param {string} project @param {BuildCacheFate} cache
 * @returns {Promise<{ kind: 'removed', cache: boolean } | { kind: 'failed', reason: string }>} `cache`: whether a build
 *   cache was deleted
 */
export async function removeLabBuilder(engine, project, cache) {
  // Absent unless a boot built images; buildx reports a missing builder as a failure.
  await engine.docker(['buildx', 'rm', '--keep-state', builderName(project)])
  const gates = await engine.docker(['ps', '-aq', '--filter', `label=${BUILD_LABEL}=${project}`])
  if (gates.code !== 0) return { kind: 'failed', reason: `Could not list the lab's build gate: ${lastLine(gates)}` }
  const ids = gates.stdout.split(/\s+/).filter(Boolean)
  if (ids.length > 0) {
    const res = await engine.docker(['rm', '-f', ...ids])
    if (res.code !== 0) return { kind: 'failed', reason: `Could not remove the lab's build gate: ${lastLine(res)}` }
  }
  if (cache === 'keep') return { kind: 'removed', cache: false }
  const caches = await buildCaches(engine, builderVolume(project))
  if (caches.kind === 'failed') return caches
  if (!caches.volumes.includes(builderVolume(project))) return { kind: 'removed', cache: false }
  const volume = await engine.docker(['volume', 'rm', '-f', builderVolume(project)])
  if (volume.code !== 0)
    return { kind: 'failed', reason: `Could not remove the lab's build cache: ${lastLine(volume)}` }
  return { kind: 'removed', cache: true }
}
