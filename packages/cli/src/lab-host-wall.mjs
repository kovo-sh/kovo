// An app under test must not reach the computer it runs on. `internal: true` only removes the route out: Docker still gives
// every bridge an address on the engine's machine, and whatever listens there on all addresses (ssh, a dev server, another
// container's published port) answers a lab container on it. On Kovo's own engines firewall rules close that too
// (`runtime/lab-wall.mjs`); on a Docker the user runs Kovo has no rights to add any, so the lab networks themselves must
// leave the machine without an address. The one rule, for every engine kind Kovo runs on:
//
//   IPv4  the bridge option `inhibit_ipv4` (`NO_HOST_IPV4`): "Prevent Docker from assigning an IP address to the
//         bridge" (https://docs.docker.com/engine/network/drivers/bridge/#options). `setupBridgeIPv4` in moby skips the
//         address for it in every release Kovo accepts (26.0+; read in v20.10.27 to v28.5.0, and seen on 26.1.4, 27.5.1 and
//         29.10). `gateway_mode_ipv4=isolated` does the same, but only since 28.0.0
//         (https://github.com/moby/moby/pull/49262), where older engines refuse or ignore it: so it is not used. The
//         server's own lab bridges carry the same option (`buildLabNetworkCreateArgs`), pinned equal by
//         `tests/lab-no-host-address.test.mjs`: this package cannot import server TypeScript.
//   IPv6  lab networks have none (`enable_ipv6: false`, whatever the engine's default is), and Docker turns IPv6 off inside
//         their containers. The machine's bridge device still keeps the link-local address the kernel gives it: moby removes
//         that one only on a network WITH IPv6 in `gateway_mode_ipv6=isolated` (`setupBridgeIPv6`, 28.0.0+). An app would
//         need raw frames to talk to it, so app services lose NET_RAW (`closeToHost`), and the lab file may not turn
//         IPv6 back on (`lab-compose-policy.mjs`). Lab networks do not get IPv6 for this: every service name would then
//         also resolve to an IPv6 address, where an app listening on 0.0.0.0 does not answer.
//         A build step keeps NET_RAW (BuildKit has no setting for it), so the build network, which holds only Kovo's gate and
//         builder, does get IPv6 in isolated mode where the engine has it ({@link buildNetworkArgs}). Left open: on Docker 26
//         and 27 a build step that writes its own raw frames can still use the link-local address.
//
// Settings are what Kovo asks for; {@link closeLabToHost} proves what the engine did, before any app code runs: Kovo opens a
// listener on every address of the engine's machine and tries exactly that port from a container on each lab network.
import { EGRESS_SERVICE, GATE_IMAGE, GATE_PORT } from './lab-egress.mjs'
import {
  containerNetworks, kovoContainer, lastLine, LAB_PROBE_ATTEMPT_TIMEOUT_MS, LAB_PROBE_PAUSE_MS, NO_HOST_IPV4, PROJECT_LABEL,
} from './lab-network.mjs'
import { ISOLATED_SINCE } from './runtime/reused-docker.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void> }} Clock
 * @typedef {{ name: string, internal: boolean, ipv6: boolean, options: Record<string, string> | null }} NetworkFacts what
 *   `docker network inspect` says
 * @typedef {{ kind: 'read', networks: NetworkFacts[] } | { kind: 'failed', reason: string }} NetworkRead
 * @typedef {{ network: string, gate: string }} CheckedNetwork a network and the name Kovo's gate has on it
 * @typedef {{ kind: 'closed' } | { kind: 'open', reason: string }} HostCheck `open`: a path to the machine, or no proof
 *   that there is none
 * @typedef {{ kind: 'kept' } | { kind: 'moved', kovoOn: string[] } | { kind: 'failed', reason: string }} NetworkMove
 *   `moved`: networks were removed for compose to make anew; `kovoOn`: those the Kovo server was on
 * @typedef {{ kind: 'listening', id: string, port: number, addresses: string[] } | { kind: 'failed', reason: string }} HostListener
 */

/** One JSON object per network. */
const FACTS_FORMAT =
  '{"name":{{json .Name}},"internal":{{json .Internal}},"ipv6":{{json .EnableIPv6}},"options":{{json .Options}}}'
const JOINS_FORMAT = '{{.HostConfig.NetworkMode}} {{len .NetworkSettings.Networks}}'
/** The listener ends by itself should Kovo stop half way through a check. */
const LISTENER_LIFE_MS = 60_000

/** @param {LabEngine} engine @param {string[]} names @returns {Promise<NetworkRead>} */
async function readNetworkFacts(engine, names) {
  const res = await engine.docker(['network', 'inspect', '--format', FACTS_FORMAT, ...names])
  if (res.code !== 0) return { kind: 'failed', reason: lastLine(res) }
  return { kind: 'read', networks: res.stdout.split('\n').filter(l => l.trim() !== '').map(l => JSON.parse(l)) }
}

/** Whether a network's settings leave the engine's machine an address on it. @param {NetworkFacts} net */
const hasHostAddress = net =>
  net.ipv6 || Object.entries(NO_HOST_IPV4).some(([option, value]) => net.options?.[option] !== value)

/**
 * `docker network create` arguments of the sealed build network's bridge, best first. The second form is for an engine that
 * cannot make an IPv6 network (one without IPv6 in its kernel, or older than {@link ISOLATED_SINCE}).
 * @param {LabEngine} engine @returns {Promise<string[][]>}
 */
export async function buildNetworkArgs(engine) {
  const opts = options => Object.entries(options).flatMap(([name, value]) => ['--opt', `${name}=${value}`])
  const ipv4Only = ['--ipv6=false', ...opts(NO_HOST_IPV4)]
  const version = await engine.docker(['version', '--format', '{{.Server.Version}}'])
  const major = version.code === 0 ? Number.parseInt(version.stdout.trim(), 10) : Number.NaN
  if (!(major >= ISOLATED_SINCE)) return [ipv4Only]
  return [['--ipv6', ...opts({ ...NO_HOST_IPV4, 'com.docker.network.bridge.gateway_mode_ipv6': 'isolated' })], ipv4Only]
}

/**
 * Remove the lab networks an older Kovo made with an address on the machine (compose keeps a network it finds, or fails to
 * replace it because the Kovo server is on it). Their containers stay, detached: `compose up --force-recreate` replaces them
 * and keeps their volumes. A move that stopped before that left detached containers, so those alone count as moved too.
 * @param {LabEngine} engine @param {string} project @param {string[]} names the lab's networks @returns {Promise<NetworkMove>}
 */
async function moveOpenNetworks(engine, project, names) {
  const failed = (what, res) => ({ kind: /** @type {const} */ ('failed'), reason: `Kovo could not ${what}: ${lastLine(res)}.` })
  const listed = await engine.docker(['network', 'ls', '--filter', `label=${PROJECT_LABEL}=${project}`, '--format', '{{.Name}}'])
  if (listed.code !== 0) return failed("list the lab's networks", listed)
  const existing = listed.stdout.split(/\s+/).filter(name => names.includes(name))
  const read = existing.length === 0 ? { kind: /** @type {const} */ ('read'), networks: [] } : await readNetworkFacts(engine, existing)
  if (read.kind === 'failed') return { kind: 'failed', reason: `Kovo could not read the lab's networks: ${read.reason}.` }
  const open = read.networks.filter(net => !net.internal || hasHostAddress(net)).map(net => net.name)
  if (open.length === 0) {
    const ids = await engine.docker(['ps', '-aq', '--filter', `label=${PROJECT_LABEL}=${project}`])
    if (ids.code !== 0) return failed("list the lab's containers", ids)
    const containers = ids.stdout.split(/\s+/).filter(Boolean)
    if (containers.length === 0) return { kind: 'kept' }
    const joins = await engine.docker(['inspect', '--type', 'container', '--format', JOINS_FORMAT, ...containers])
    if (joins.code !== 0) return failed("read the lab's containers", joins)
    // A container in another one's network namespace (`network_mode: service:x`) has no network of its own.
    const detached = joins.stdout.split('\n').some(line => /^(?!container:)\S+ 0$/.test(line.trim()))
    return detached ? { kind: 'moved', kovoOn: [] } : { kind: 'kept' }
  }
  const kovo = await kovoContainer(engine)
  const joined = kovo.kind === 'found' ? Object.keys((await containerNetworks(engine, kovo.id)) ?? {}) : []
  for (const name of open) {
    // Stopped containers too: one that still names a removed network never starts again.
    const attached = await engine.docker(['ps', '-aq', '--filter', `network=${name}`])
    if (attached.code !== 0) return failed(`list what is on the lab network ${name}`, attached)
    for (const id of attached.stdout.split(/\s+/).filter(Boolean)) {
      const left = await engine.docker(['network', 'disconnect', '-f', name, id])
      if (left.code !== 0) return failed(`empty the lab network ${name}`, left)
    }
    const removed = await engine.docker(['network', 'rm', name])
    if (removed.code !== 0) return failed(`remove the lab network ${name}`, removed)
  }
  return { kind: 'moved', kovoOn: open.filter(name => joined.includes(name)) }
}

/** Listens on every address of the machine, says where, and closes each connection at once. Argument: its life in ms. */
const LISTENER_SCRIPT = [
  "const net = process.getBuiltinModule('node:net')",
  "const os = process.getBuiltinModule('node:os')",
  'const server = net.createServer(socket => socket.destroy())',
  'server.listen(0, () => {',
  '  const addresses = Object.values(os.networkInterfaces()).flat().filter(a => !a.internal).map(a => a.address)',
  '  console.log(JSON.stringify({ port: server.address().port, addresses: [...new Set(addresses)] }))',
  '})',
  'setTimeout(() => process.exit(0), Number(process.argv[1]))',
].join('\n')

/**
 * Connects to the gate (which must answer, or the check proves nothing) and to the listener on each address of the machine. A
 * refused connection is an answer too: something at that address sent it.
 */
const PROBE_SCRIPT = [
  "const net = process.getBuiltinModule('node:net')",
  "const os = process.getBuiltinModule('node:os')",
  'const { gate, port, addresses, waitMs } = JSON.parse(process.argv[1])',
  "const nic = Object.keys(os.networkInterfaces()).find(name => name !== 'lo')",
  'const answers = (host, port) => new Promise(done => {',
  '  const socket = net.connect({ host, port })',
  '  const end = yes => { socket.destroy(); done(yes) }',
  '  socket.setTimeout(waitMs, () => end(false))',
  "  socket.on('connect', () => end(true))",
  "  socket.on('error', error => end(error.code === 'ECONNREFUSED'))",
  '})',
  "const from = address => (address.startsWith('fe80:') ? address + '%' + nic : address)",
  'Promise.all([answers(gate.host, gate.port), ...addresses.map(a => answers(from(a), port))]).then(([seen, ...open]) =>',
  '  console.log(JSON.stringify({ gate: seen, open: addresses.filter((_, i) => open[i]) })))',
].join('\n')

const LOCKED_DOWN = Object.freeze(['--init', '--user', 'node', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'])

/** @param {Clock} ctx @param {LabEngine} engine @param {string} name @param {number} deadline @returns {Promise<HostListener>} */
async function openListener(ctx, engine, name, deadline) {
  await engine.docker(['rm', '-f', name])
  const started = await engine.docker([
    'run', '-d', '--rm', '--name', name, '--network', 'host', ...LOCKED_DOWN, '--entrypoint', 'node', GATE_IMAGE,
    '-e', LISTENER_SCRIPT, String(LISTENER_LIFE_MS),
  ])
  const id = started.stdout.trim()
  if (started.code !== 0 || id === '') return { kind: 'failed', reason: lastLine(started) }
  for (let attempt = 0; ; attempt++) {
    const logs = await engine.docker(['logs', id])
    const said = jsonLine(logs.stdout)
    if (Number.isInteger(said?.port) && Array.isArray(said.addresses) && said.addresses.length > 0)
      return { kind: 'listening', id, port: said.port, addresses: said.addresses.map(String) }
    if (logs.code !== 0 || (attempt > 0 && deadline - ctx.now() <= 0)) {
      await engine.docker(['rm', '-f', id])
      return { kind: 'failed', reason: `its listener did not start (${lastLine(logs)})` }
    }
    await ctx.sleep(LAB_PROBE_PAUSE_MS)
  }
}

/** The last line of `text` as JSON, null when it is none. @param {string} text @returns {any} */
function jsonLine(text) {
  try {
    return JSON.parse(String(text).trim().split('\n').at(-1) ?? '')
  } catch {
    return null
  }
}

/**
 * Prove from a container on each network that the engine's machine does not answer there. No scan: the only port tried is the
 * one of the listener Kovo opens for this. Anything but a clear "no answer" is `open`.
 * @param {Clock} ctx @param {LabEngine} engine
 * @param {{ project: string, networks: CheckedNetwork[], deadline: number }} what @returns {Promise<HostCheck>}
 */
export async function checkHostClosed(ctx, engine, { project, networks, deadline }) {
  if (networks.length === 0) return { kind: 'closed' }
  const unproven = why => ({
    kind: /** @type {const} */ ('open'),
    reason: `Kovo could not check that the lab cannot reach this computer: ${why}. It never runs an app without that proof.`,
  })
  const listener = await openListener(ctx, engine, `${project}-kovo-host-check`, deadline)
  if (listener.kind === 'failed') return unproven(listener.reason)
  const { port, addresses } = listener
  try {
    const probes = await Promise.all(networks.map(async ({ network, gate }) => {
      const asked = { gate: { host: gate, port: GATE_PORT }, port, addresses, waitMs: LAB_PROBE_ATTEMPT_TIMEOUT_MS }
      const res = await engine.docker([
        'run', '--rm', '--network', network, ...LOCKED_DOWN, '--entrypoint', 'node', GATE_IMAGE, '-e', PROBE_SCRIPT, JSON.stringify(asked),
      ])
      return { network, res, said: res.code === 0 ? jsonLine(res.stdout) : null }
    }))
    const blind = probes.find(p => p.said?.gate !== true || !Array.isArray(p.said.open))
    const open = probes.filter(p => p.said?.open?.length > 0)
    if (open.length > 0) {
      const paths = open.map(p => `${p.network} (${p.said.open.join(', ')})`).join('; ')
      return {
        kind: 'open',
        reason:
          `This computer answers on the lab network(s) ${paths}, so the app under test could reach the services that run on ` +
          'it. The Docker engine did not apply the network settings Kovo asked for. This is not a problem in your lab file.',
      }
    }
    if (blind !== undefined) return unproven(blind.said === null ? lastLine(blind.res) : `nothing answers on ${blind.network}`)
    return { kind: 'closed' }
  } finally {
    await engine.docker(['rm', '-f', listener.id])
  }
}

/** The names of the lab's own networks. @param {any} model normalized compose model */
export const labNetworkNames = model =>
  Object.values(model?.networks ?? {})
    .map(n => n?.name)
    .filter(n => typeof n === 'string')
    .sort()

/**
 * Fail closed when a lab network still has a route out, or the computer an address on it (e.g. compose kept the network of an
 * earlier boot): the gate would not be the only way out.
 * @param {LabEngine} engine @param {any} model @returns {Promise<{ kind: 'sealed' } | { kind: 'open', reason: string }>}
 */
async function checkLabNetworksSealed(engine, model) {
  const names = labNetworkNames(model)
  if (names.length === 0) return { kind: 'sealed' }
  const read = await readNetworkFacts(engine, names)
  const retry = 'Run `kovo lab down --json`, then `kovo lab boot --json`, so Kovo recreates them without a route out.'
  if (read.kind === 'failed')
    return { kind: 'open', reason: `Kovo could not check that the lab networks have no route out: ${read.reason}. ${retry}` }
  const facts = new Map(read.networks.map(net => [net.name, net]))
  const routed = names.filter(n => facts.get(n)?.internal !== true)
  if (routed.length > 0)
    return { kind: 'open', reason: `The lab network(s) ${routed.join(', ')} still have a direct route out of the lab. ${retry}` }
  const onHost = names.filter(n => hasHostAddress(/** @type {NetworkFacts} */ (facts.get(n))))
  if (onHost.length === 0) return { kind: 'sealed' }
  return { kind: 'open', reason: `This computer still has an address on the lab network(s) ${onHost.join(', ')}. ${retry}` }
}

/**
 * Before any app code runs: replace the networks an older Kovo left open to the machine, start Kovo's gate alone (which makes
 * every lab network), and prove that nothing on them reaches the machine.
 * @param {Clock} ctx @param {LabEngine} engine
 * @param {{ project: string, model: any, lab: import('./lab-egress.mjs').LabCompose, override: string, deadline: number }} what
 *   `model`: the lab file's, whose networks are the lab's
 * @returns {Promise<{ kind: 'closed', moved: Exclude<NetworkMove, { kind: 'failed' }> } | { kind: 'open', reason: string }
 *   | { kind: 'gate_failed', up: import('./lab-egress.mjs').LabComposeResult }>}
 */
export async function closeLabToHost(ctx, engine, { project, model, lab, override, deadline }) {
  const names = labNetworkNames(model)
  const moved = await moveOpenNetworks(engine, project, names)
  if (moved.kind === 'failed') return { kind: 'open', reason: moved.reason }
  const seconds = String(Math.max(1, Math.ceil((deadline - ctx.now()) / 1000)))
  const fresh = moved.kind === 'moved' ? ['--force-recreate'] : []
  const up = await lab(['-f', '-', 'up', '-d', '--no-build', '--wait', '--wait-timeout', seconds, ...fresh, EGRESS_SERVICE], {
    input: Buffer.from(override), model,
  })
  if (up.code !== 0) return { kind: 'gate_failed', up }
  const seal = await checkLabNetworksSealed(engine, model)
  if (seal.kind === 'open') return seal
  const networks = names.map(network => ({ network, gate: EGRESS_SERVICE }))
  const checked = await checkHostClosed(ctx, engine, { project, networks, deadline })
  return checked.kind === 'open' ? checked : { kind: 'closed', moved }
}
