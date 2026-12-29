// Fixed lab subnets, so the lab's name lookups can go through Kovo's egress gate. Compose `dns:` takes only an IP
// address, so the gate needs a fixed address on every lab network (and on the build network): each gets its own /24
// in 10.0.0.0/8, picked deterministically from the lab's compose project and network name. A pick that overlaps an
// existing Docker network (other than this lab's own), a route of the engine's host or of this machine (Windows' own
// route table on Windows), or WSL's DNS-tunnel /24 is skipped for the next /24. The picks are recorded in `<kovoHome>/labs/<project>.net.json`, so a reboot or restart reuses
// them while they stay free.
//
// Every /24 is laid out the same way: .1 reserved as the network's gateway, which nothing has (`lab-host-wall.mjs`), containers Docker places in .0/25, and the gate at
// .254, outside that range, so no container started first can take the gate's address.
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { GATE_IMAGE } from './lab-egress.mjs'
import { lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { getGateImage } from './lab-own-images.mjs'
import { dockerFailure } from './stack.mjs'
import { windowsExe } from './windows-exe.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ subnet: string, ipRange: string, gateway: string, gate: string }} LabNet one fixed lab /24: CIDR, the
 *   range Docker places containers in, the gateway, and the gate's address
 * @typedef {{ lab: Record<string, LabNet>, build: LabNet }} LabSubnets `lab`: per compose network key
 * @typedef {{ kind: 'planned', subnets: LabSubnets }
 *   | { kind: 'failed', fixBy: 'kovo' | 'network' | 'this_computer', reason: string }} SubnetPlan
 * @typedef {{ base: number, bits: number }} Cidr an IPv4 prefix as an unsigned 32-bit base and prefix length
 * @typedef {{ kind: 'read', routes: Cidr[] } | { kind: 'failed', reason: string }} HostRouteRead
 * @typedef {() => HostRouteRead} HostRoutes this machine's IPv4 routes (none where Kovo has no reader, e.g. macOS)
 */

/** Every /24 of 10.0.0.0/8: the pool lab subnets come from. */
const POOL_SLOTS = 1 << 16
const POOL_BASE = 10 << 24
/**
 * WSL's DNS tunnel answers on 10.255.255.254, an address on the distro's loopback that no route table lists; a lab
 * /24 over it would shadow name lookups of a Windows engine, so its /24 is never picked.
 */
const WSL_DNS_TUNNEL = { base: ((10 << 24) | (255 << 16) | (255 << 8)) >>> 0, bits: 24 }
const RETRY = 'Check that the sandbox engine runs (`kovo doctor --json`), then retry `kovo lab boot --json`.'

const dotted = n => [24, 16, 8, 0].map(shift => (n >>> shift) & 255).join('.')
const mask = bits => (bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0)

/** @param {string} text @returns {Cidr | null} */
function parseCidr(text) {
  const [ip, bitsText] = String(text).split('/')
  const octets = String(ip).split('.').map(Number)
  const bits = Number(bitsText)
  if (octets.length !== 4 || octets.some(o => !Number.isInteger(o) || o < 0 || o > 255)) return null
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return null
  const n = octets.reduce((acc, o) => acc * 256 + o, 0)
  return { base: (n & mask(bits)) >>> 0, bits }
}

/** @param {Cidr} a @param {Cidr} b */
const overlaps = (a, b) => {
  const m = mask(Math.min(a.bits, b.bits))
  return (a.base & m) >>> 0 === (b.base & m) >>> 0
}

/** The fixed layout of one lab /24. @param {number} slot index into the pool @returns {LabNet} */
function labNet(slot) {
  const base = (POOL_BASE + slot * 256) >>> 0
  return {
    subnet: `${dotted(base)}/24`,
    ipRange: `${dotted(base)}/25`,
    gateway: dotted(base + 1),
    gate: dotted(base + 254),
  }
}

/** The pool slot of a recorded subnet, null when it is not a pool /24. @param {unknown} subnet */
function slotOf(subnet) {
  const cidr = parseCidr(String(subnet))
  if (cidr === null || cidr.bits !== 24 || cidr.base >>> 24 !== 10) return null
  return (cidr.base - POOL_BASE) >>> 8
}

/**
 * IPv4 routes of a `/proc/net/route` text, without default routes (a default route overlaps every subnet and is not
 * a network a lab could shadow). Addresses there are little-endian hex.
 * @param {string} text @returns {Cidr[]}
 */
export function procRoutes(text) {
  const out = []
  for (const line of String(text).split('\n').slice(1)) {
    const cols = line.trim().split(/\s+/)
    if (cols.length < 8 || !/^[0-9A-Fa-f]{8}$/.test(cols[1]) || !/^[0-9A-Fa-f]{8}$/.test(cols[7])) continue
    const le = hex => Buffer.from(hex, 'hex').readUInt32LE(0)
    const maskBits = le(cols[7]).toString(2).replaceAll('0', '').length
    if (maskBits === 0) continue
    out.push({ base: (le(cols[1]) & mask(maskBits)) >>> 0, bits: maskBits })
  }
  return out
}

/** @param {string} text a dotted IPv4 address @returns {number | null} */
function ipv4(text) {
  const octets = text.split('.')
  if (octets.length !== 4 || octets.some(o => !/^\d{1,3}$/.test(o) || Number(o) > 255)) return null
  return octets.reduce((acc, o) => acc * 256 + Number(o), 0) >>> 0
}

/**
 * IPv4 routes of a Windows `route print -4` text, without default routes: every row whose first two columns are a
 * destination and a contiguous netmask (the active and the persistent route tables alike).
 * @param {string} text @returns {Cidr[]}
 */
export function windowsRoutes(text) {
  const out = []
  for (const line of String(text).split(/\r?\n/)) {
    const [dest, netmask] = line.trim().split(/\s+/)
    const base = ipv4(dest ?? '')
    const m = ipv4(netmask ?? '')
    if (base === null || m === null) continue
    const bits = m.toString(2).replaceAll('0', '').length
    if (bits === 0 || mask(bits) !== m) continue
    out.push({ base: (base & mask(bits)) >>> 0, bits })
  }
  return out
}

/**
 * Production {@link HostRoutes}: `/proc/net/route` on Linux (WSL included), `route print -4` on Windows (whose routes
 * a WSL engine's own table does not show), nothing elsewhere. Fails closed when Windows' table cannot be read.
 * @type {HostRoutes}
 */
export function readHostRoutes() {
  if (process.platform === 'win32') {
    const res = spawnSync(windowsExe('route.exe'), ['print', '-4'], { encoding: 'utf8', windowsHide: true })
    if (res.error || res.status !== 0) {
      const why = res.error?.message ?? lastLine({ code: res.status, stdout: res.stdout ?? '', stderr: res.stderr ?? '' })
      return { kind: 'failed', reason: `Kovo could not read this machine's routes (route print -4): ${why}` }
    }
    return { kind: 'read', routes: windowsRoutes(res.stdout) }
  }
  const text = existsSync('/proc/net/route') ? readFileSync('/proc/net/route', 'utf8') : ''
  return { kind: 'read', routes: procRoutes(text) }
}

const recordPath = (home, project) => join(home, 'labs', `${project}.net.json`)

/** @returns {{ lab: Record<string, unknown>, build: unknown }} */
function readRecord(home, project) {
  const file = recordPath(home, project)
  if (!existsSync(file)) return { lab: {}, build: null }
  const parsed = JSON.parse(readFileSync(file, 'utf8'))
  const lab = parsed?.lab && typeof parsed.lab === 'object' ? parsed.lab : {}
  return { lab, build: parsed?.build ?? null }
}

/**
 * `what` failed, with Docker's own error lines: its last line alone can be a usage hint.
 * @param {string} what @param {string} command @param {import('./lab-network.mjs').RunResult} res
 */
const dockerReason = (what, command, res) => `${what}: ${dockerFailure(`\`docker ${command}\``, res).message}`

/**
 * Subnets taken on the engine: every other Docker network's IPv4 subnets, and the subnets of this lab's own networks
 * (whose routes the engine host carries and which must not count as taken).
 * @param {LabEngine} engine @param {string} project
 * @returns {Promise<{ kind: 'read', others: Cidr[], own: Cidr[] } | { kind: 'failed', reason: string }>}
 */
async function dockerSubnets(engine, project) {
  const ids = await engine.docker(['network', 'ls', '--quiet'])
  if (ids.code !== 0) return { kind: 'failed', reason: dockerReason("Kovo could not list the engine's networks", 'network ls', ids) }
  const list = ids.stdout.split(/\s+/).filter(Boolean)
  if (list.length === 0) return { kind: 'read', others: [], own: [] }
  const res = await engine.docker(['network', 'inspect', '--format', '{{json .}}', ...list])
  if (res.code !== 0) return { kind: 'failed', reason: dockerReason("Kovo could not read the engine's networks", 'network inspect', res) }
  const others = []
  const own = []
  for (const line of res.stdout.split('\n').filter(l => l.trim() !== '')) {
    const net = JSON.parse(line)
    const mine = net?.Labels?.[PROJECT_LABEL] === project
    for (const cfg of Array.isArray(net?.IPAM?.Config) ? net.IPAM.Config : []) {
      const cidr = parseCidr(cfg?.Subnet ?? '')
      if (cidr !== null) (mine ? own : others).push(cidr)
    }
  }
  return { kind: 'read', others, own }
}

/**
 * `/proc/net/route` of the engine's host, from a container on its network. `docker run` never downloads the image itself: only when
 * that is what is missing does Kovo get it, and ask again.
 * @param {LabEngine} engine @param {import('./lab-own-images.mjs').OnDownload} onDownload
 * @returns {Promise<{ kind: 'read', text: string } | Extract<SubnetPlan, { kind: 'failed' }>>}
 */
async function engineRoutes(engine, onDownload) {
  const read = () => engine.docker([
    'run', '--rm', '--pull', 'never', '--network', 'host', '--entrypoint', 'cat', GATE_IMAGE, '/proc/net/route',
  ])
  let routes = await read()
  if (routes.code !== 0) {
    const image = await getGateImage(engine, onDownload)
    if (image.kind === 'failed') return image
    if (image.kind === 'downloaded') routes = await read()
  }
  if (routes.code === 0) return { kind: 'read', text: routes.stdout }
  return { kind: 'failed', fixBy: 'kovo', reason: `${dockerReason("Kovo could not read the engine host's routes", 'run', routes)} ${RETRY}` }
}

/**
 * Pick (or reuse) a fixed /24 for every lab network key and for the build network, none overlapping a Docker network
 * outside this lab, a route of the engine's host or this machine, or WSL's DNS-tunnel /24, and record the picks.
 * @param {LabEngine} engine
 * @param {{ home: string, project: string, networks: string[], hostRoutes: HostRoutes,
 *   onDownload: import('./lab-own-images.mjs').OnDownload }} where `networks`: the lab's compose network keys; `onDownload` hears of
 *   the download of Kovo's helper image, when the engine does not have it
 * @returns {Promise<SubnetPlan>}
 */
export async function planLabSubnets(engine, { home, project, networks, hostRoutes, onDownload }) {
  const docker = await dockerSubnets(engine, project)
  if (docker.kind === 'failed') return { kind: 'failed', fixBy: 'kovo', reason: `${docker.reason} ${RETRY}` }
  const routes = await engineRoutes(engine, onDownload)
  if (routes.kind === 'failed') return routes
  const host = hostRoutes()
  if (host.kind === 'failed') return { kind: 'failed', fixBy: 'kovo', reason: `${host.reason}. Then retry \`kovo lab boot --json\`.` }
  const isOwn = r => docker.own.some(o => o.base === r.base && o.bits === r.bits)
  const taken = [
    WSL_DNS_TUNNEL,
    ...docker.others,
    ...[...procRoutes(routes.text), ...host.routes].filter(r => !isOwn(r)),
  ]
  const recorded = readRecord(home, project)
  /** @param {string} name @param {unknown} previous @returns {LabNet | null} */
  const pick = (name, previous) => {
    const free = slot => {
      const cidr = { base: (POOL_BASE + slot * 256) >>> 0, bits: 24 }
      if (taken.some(t => overlaps(t, cidr))) return false
      taken.push(cidr)
      return true
    }
    const kept = slotOf(previous)
    if (kept !== null && free(kept)) return labNet(kept)
    const start = createHash('sha256').update(`${project}\0${name}`).digest().readUInt16BE(0)
    for (let i = 0; i < POOL_SLOTS; i++) if (free((start + i) % POOL_SLOTS)) return labNet((start + i) % POOL_SLOTS)
    return null
  }
  /** @type {Record<string, LabNet>} */
  const lab = {}
  for (const key of [...networks].sort()) {
    const net = pick(`lab:${key}`, recorded.lab[key])
    if (net === null) return { kind: 'failed', fixBy: 'kovo', reason: exhausted() }
    lab[key] = net
  }
  const build = pick('build', recorded.build)
  if (build === null) return { kind: 'failed', fixBy: 'kovo', reason: exhausted() }
  const record = { lab: Object.fromEntries(Object.entries(lab).map(([k, n]) => [k, n.subnet])), build: build.subnet }
  writeFileDurable(recordPath(home, project), `${JSON.stringify(record, null, 2)}\n`, 0o600)
  return { kind: 'planned', subnets: { lab, build } }
}

function exhausted() {
  return (
    'Every /24 in 10.0.0.0/8 overlaps a Docker network or a route on this machine, so Kovo has no free subnet for ' +
    'the lab. Remove unused Docker networks (`docker network prune`), then retry `kovo lab boot --json`.'
  )
}
