// Lab image builds on a sealed network. BuildKit's default builder runs build steps on the engine's default bridge, with
// a direct route out, so Kovo builds lab images with its own buildx builder instead:
//
//   network  `<project>_kovo-build`, `internal: true` (no route out) on the lab's fixed build /24 (`lab-dns.mjs`)
//   gate     Kovo's build egress gate at the network's fixed address (`lab-egress.mjs`): package registries and listed
//            hosts only, both as a proxy and as the name server
//   builder  `docker buildx create --driver docker-container` attached to that network, BuildKit pinned by digest:
//            build steps share the builder's network (`--oci-worker-net=host`) and look names up at the gate
//            (`[dns]` in its buildkitd config, a private temp file buildx reads at create and Kovo then removes: not
//            `/dev/stdin`, which Node hands the child as a socket on Linux and buildx cannot read); BuildKit itself pulls
//            base images through the gate's proxy
//
// If buildx cannot set this up, the boot fails with a clear message: Kovo never builds with open network access.
// Everything is removed after the builds except the builder's cache volume, which `kovo lab down` removes.
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { BUILD_LABEL, startBuildGate, stopBuildGate } from './lab-egress.mjs'
import { lastLine, PROJECT_LABEL } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-dns.mjs').LabNet} LabNet
 * @typedef {import('./lab-egress.mjs').EgressReport} EgressReport
 * @typedef {import('./lab-repo-config.mjs').ExternalService} ExternalService
 * @typedef {Extract<import('./lab-egress.mjs').BuildGate, { kind: 'started' }>} StartedBuildGate
 * @typedef {{ kind: 'started', builder: string, network: string, gate: StartedBuildGate, buildArgs: string[] }
 *   | { kind: 'failed', reason: string }} LabBuild `buildArgs`: the `compose build` flags (builder and proxy build
 *   args) to put before the service name
 */

/** moby/buildkit v0.35.2, by multi-arch index digest. */
const BUILDKIT_IMAGE = 'moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c'
const PROXY_ENV = Object.freeze(['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'])
const NO_OPEN_BUILD =
  'Kovo builds lab images only on the sealed lab network (a Docker buildx builder with the docker-container driver ' +
  'attached to it) and never with open network access. This is not a problem in your lab file. If the error says ' +
  'the sandbox engine has no Docker buildx, install buildx there; otherwise show the user this message. Then retry ' +
  '`kovo lab boot --json`.'

const buildNetwork = project => `${project}_kovo-build`
/** The builder's name; buildx keeps its cache in the `buildx_buildkit_<name>0_state` volume. */
const builderName = project => `${project}-build`
const builderVolume = project => `buildx_buildkit_${builderName(project)}0_state`

/**
 * buildkitd config for the builder: build steps look names up at the gate.
 * @param {LabNet} net
 */
const buildkitdConfig = net => `[dns]\n  nameservers = [${JSON.stringify(net.gate)}]\n`

/**
 * Create the sealed build network, its gate and the builder. On failure nothing is left running.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine
 * @param {{ project: string, externalServices: ExternalService[], fakedHosts: string[], net: LabNet, deadline: number }}
 *   where `net`: the build /24 (`planLabSubnets`); `fakedHosts`: hosts the build gate blocks (`startBuildGate`)
 * @returns {Promise<LabBuild>}
 */
export async function startLabBuild(ctx, engine, { project, externalServices, fakedHosts, net, deadline }) {
  const network = buildNetwork(project)
  const builder = builderName(project)
  // Leftovers of a boot that stopped mid-build; each is absent on a clean engine, so their failures say nothing.
  await engine.docker(['buildx', 'rm', '--keep-state', builder])
  await engine.docker(['rm', '-f', `${project}-kovo-egress-build`])
  await engine.docker(['network', 'rm', network])
  const created = await engine.docker([
    'network', 'create', '--driver', 'bridge', '--internal', '--subnet', net.subnet, '--ip-range', net.ipRange,
    '--gateway', net.gateway, '--label', `${PROJECT_LABEL}=${project}`, '--label', `${BUILD_LABEL}=${project}`, network,
  ])
  if (created.code !== 0)
    return { kind: 'failed', reason: `Kovo could not create the sealed build network ${network}: ${lastLine(created)}` }
  const gate = await startBuildGate(ctx, engine, { project, externalServices, fakedHosts, network, net, deadline })
  if (gate.kind === 'failed') {
    await engine.docker(['network', 'rm', network])
    return gate
  }
  // buildx reads the config file itself (client side) while it creates the builder, so it can go right after.
  const dir = mkdtempSync(join(tmpdir(), 'kovo-buildkitd-'))
  const config = join(dir, 'buildkitd.toml')
  let made
  try {
    try {
      writeFileSync(config, buildkitdConfig(net), { mode: 0o600 })
    } catch (err) {
      made = { code: 1, stdout: '', stderr: `could not write its buildkitd config in ${dir}: ${err.message}` }
    }
    made ??= await engine.docker([
      'buildx', 'create', '--name', builder, '--driver', 'docker-container',
      '--driver-opt', `network=${network}`, '--driver-opt', `image=${BUILDKIT_IMAGE}`, '--driver-opt', 'default-load=true',
      ...PROXY_ENV.flatMap(v => ['--driver-opt', `env.${v}=${gate.proxy}`]),
      '--buildkitd-flags=--oci-worker-net=host', '--buildkitd-config', config, '--bootstrap',
    ])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
  if (made.code !== 0) {
    await engine.docker(['buildx', 'rm', '--keep-state', builder])
    await stopBuildGate(engine, gate)
    await engine.docker(['network', 'rm', network])
    return { kind: 'failed', reason: `Kovo could not set up its lab builder: ${lastLine(made)}. ${NO_OPEN_BUILD}` }
  }
  return { kind: 'started', builder, network, gate, buildArgs: ['--builder', builder, ...gate.buildArgs] }
}

/**
 * Remove the builder (keeping its cache), read what the build gate blocked, remove the gate and the build network.
 * @param {LabEngine} engine @param {Extract<LabBuild, { kind: 'started' }>} build @returns {Promise<EgressReport>}
 */
export async function stopLabBuild(engine, build) {
  await engine.docker(['buildx', 'rm', '--keep-state', build.builder])
  const report = await stopBuildGate(engine, build.gate)
  await engine.docker(['network', 'rm', build.network])
  return report
}

/**
 * Remove what lab builds leave behind (`kovo lab down`): the builder and its cache volume, and a build gate a crashed
 * boot left. The build network carries the lab's compose project label, so `labDown` removes it with the others.
 * @param {LabEngine} engine @param {string} project
 * @returns {Promise<{ kind: 'removed' } | { kind: 'failed', reason: string }>}
 */
export async function removeLabBuilder(engine, project) {
  // Absent unless a boot built images; buildx reports a missing builder as a failure.
  await engine.docker(['buildx', 'rm', builderName(project)])
  const gates = await engine.docker(['ps', '-aq', '--filter', `label=${BUILD_LABEL}=${project}`])
  if (gates.code !== 0) return { kind: 'failed', reason: `Could not list the lab's build gate: ${lastLine(gates)}` }
  const ids = gates.stdout.split(/\s+/).filter(Boolean)
  if (ids.length > 0) {
    const res = await engine.docker(['rm', '-f', ...ids])
    if (res.code !== 0) return { kind: 'failed', reason: `Could not remove the lab's build gate: ${lastLine(res)}` }
  }
  const volume = await engine.docker(['volume', 'rm', '-f', builderVolume(project)])
  if (volume.code !== 0)
    return { kind: 'failed', reason: `Could not remove the lab's build cache: ${lastLine(volume)}` }
  return { kind: 'removed' }
}
