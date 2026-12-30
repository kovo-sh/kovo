// The build gate: the egress gate of a lab's image builds, the only way out of the sealed build network (`lab-build.mjs`).
// Starting it, and reading what it blocked before it is removed.
import { startOwn } from './lab-engine.mjs'
import { EGRESS_SERVICE, GATE_PORT, gateConfig, gateContainer, PROXY_VARS, sortedUnique } from './lab-egress-gate.mjs'
import { egressReport, gateEvents } from './lab-egress-report.mjs'
import { lastLine, LAB_PROBE_PAUSE_MS } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-repo-config.mjs').ExternalService} ExternalService
 * @typedef {import('./lab-egress-report.mjs').EgressReport} EgressReport
 * @typedef {EgressReport & { reached: import('./lab-build-hosts.mjs').ReachedHosts }} BuildEgressReport
 * @typedef {import('./lab-build-hosts.mjs').BuildReach} BuildReach
 * @typedef {import('./lab-dns.mjs').LabNet} LabNet
 * @typedef {{ kind: 'started', name: string, proxy: string, allow: string[], buildArgs: string[] }
 *   | { kind: 'failed', reason: string }} BuildGate `name`: its container; `proxy`: the gate's proxy URL on the build network;
 *   `allow`: the hosts it lets out by name
 */

/** Loopback names a build step reaches without any proxy. */
const LOOPBACK_NAMES = Object.freeze(['localhost', '127.0.0.1', '::1'])
const NO_PROXY_VARS = Object.freeze(['NO_PROXY', 'no_proxy'])

/** The build gate's container name. Too long for a DNS label (63) in some repos: on the build network it is `EGRESS_SERVICE`. */
export const buildGateName = project => `${project}-${EGRESS_SERVICE}-build`
/** Label on Kovo's build gate container: the lab project it serves (`lab-build.mjs` removes it with the lab). */
export const BUILD_LABEL = 'sh.kovo.lab-build'
/** The gate's own compose project. In the lab's, whatever lists the lab's containers by project would find the gate too. */
const buildGateProject = project => `kovo-gate-${project}`

/**
 * Start the build gate on the sealed build network at its fixed address, give it a route out on the engine's default
 * bridge, and wait until it listens. `proxy` is its proxy URL on the build network; `buildArgs` are the `compose build`
 * flags pointing the predefined proxy build args at it (the builder's name lookups go to the gate as well).
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine
 * @param {{ project: string, externalServices: ExternalService[], reach: BuildReach, fakedHosts: string[],
 *   network: string, net: LabNet, deadline: number }} where `network`: the build network's name, on `net`;
 *   `reach`: what only the build may reach; `fakedHosts`: every host of a vendor the lab fakes (`fakedVendorHosts`)
 * @returns {Promise<BuildGate>}
 */
export async function startBuildGate(ctx, engine, { project, externalServices, reach, fakedHosts, network, net, deadline }) {
  const name = buildGateName(project)
  // Builds never reach the fakes: Emulate is not running while images build, so a faked host is never allowed out
  // (even if listed) and every call to it is blocked and reported.
  const outside = externalServices.filter(s => !fakedHosts.includes(s.host))
  const open = { ...reach, hosts: reach.hosts.filter(h => !fakedHosts.includes(h)) }
  const phase = { kind: /** @type {const} */ ('build'), reach: open, fakedHosts }
  const config = gateConfig(phase, outside, [], [net.gate], [], [])
  await engine.docker(['rm', '-f', name])
  const service = {
    ...gateContainer(config),
    container_name: name,
    labels: { [BUILD_LABEL]: project },
    networks: { build: { ipv4_address: net.gate } },
  }
  const file = { services: { [EGRESS_SERVICE]: service }, networks: { build: { external: true, name: network } } }
  const started = await startOwn(engine, buildGateProject(project), file)
  if (started.code !== 0) {
    await engine.docker(['rm', '-f', name])
    return { kind: 'failed', reason: `Kovo could not start its build egress gate: ${lastLine(started)}` }
  }
  const out = await engine.docker(['network', 'connect', 'bridge', name])
  if (out.code !== 0) {
    await engine.docker(['rm', '-f', name])
    return { kind: 'failed', reason: `Kovo could not give its build egress gate a route out: ${lastLine(out)}` }
  }
  for (let attempt = 0; ; attempt++) {
    const logs = await engine.docker(['logs', name])
    if (gateEvents(logs.stdout).some(e => e.kovoEgress === 'listening')) break
    const running = await engine.docker(['inspect', '--format', '{{.State.Running}}', name])
    if (running.stdout.trim() !== 'true' || (attempt > 0 && deadline - ctx.now() <= 0)) {
      await engine.docker(['rm', '-f', name])
      return { kind: 'failed', reason: `Kovo's build egress gate did not start: ${lastLine(logs)}` }
    }
    await ctx.sleep(LAB_PROBE_PAUSE_MS)
  }
  const proxy = `http://${net.gate}:${GATE_PORT}`
  const vars = [
    ...PROXY_VARS.map(v => `${v}=${proxy}`),
    ...NO_PROXY_VARS.map(v => `${v}=${LOOPBACK_NAMES.join(',')}`),
    // Node's built-in http, https and fetch honour the proxy variables only with this set (Node 22.21+, 24.5+).
    'NODE_USE_ENV_PROXY=1',
  ]
  return { kind: 'started', name, proxy, allow: config.allow, buildArgs: vars.flatMap(v => ['--build-arg', v]) }
}

/**
 * Read what the build gate blocked and which hosts a learning build reached, then remove it.
 * @param {LabEngine} engine @param {Extract<BuildGate, { kind: 'started' }>} gate @returns {Promise<BuildEgressReport>}
 */
export async function stopBuildGate(engine, gate) {
  const logs = await engine.docker(['logs', gate.name])
  await engine.docker(['rm', '-f', gate.name])
  const reached = gateEvents(logs.stdout).filter(e => e.kovoEgress === 'reached' && typeof e.host === 'string')
  const hosts = sortedUnique(reached.map(e => e.host))
  return { ...egressReport(logs, 'build'), reached: logs.code === 0 ? { kind: 'read', hosts } : { kind: 'unread' } }
}
