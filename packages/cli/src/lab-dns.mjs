// Fixed lab subnets, so the lab's name lookups can go through Kovo's egress gate. Compose `dns:` takes only an IP
// address, so the gate needs a fixed address on every lab network (and on the build network): each gets its own /24
// in 10.0.0.0/8, picked deterministically from the lab's compose project and network name. A pick that overlaps an
// existing Docker network (other than this lab's own) or a route of the engine's host or of this machine is skipped
// for the next /24. The picks are recorded in `<kovoHome>/labs/<project>.net.json`, so a reboot or restart reuses
// them while they stay free.
//
// Every /24 is laid out the same way: the network's gateway at .1, containers Docker places in .0/25, and the gate at
// .254, outside that range, so no container started first can take the gate's address.
import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { GATE_IMAGE } from './lab-egress.mjs'
import { lastLine, PROJECT_LABEL } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ subnet: string, ipRange: string, gateway: string, gate: string }} LabNet one fixed lab /24: CIDR, the
 *   range Docker places containers in, the gateway, and the gate's address
 * @typedef {{ lab: Record<string, LabNet>, build: LabNet }} LabSubnets `lab`: per compose network key
 * @typedef {{ kind: 'planned', subnets: LabSubnets } | { kind: 'failed', reason: string }} SubnetPlan
 * @typedef {{ base: number, bits: number }} Cidr an IPv4 prefix as an unsigned 32-bit base and prefix length
 * @typedef {() => string} HostRoutes this machine's `/proc/net/route` text ('' where there is none, e.g. macOS)
 */

/** Every /24 of 10.0.0.0/8: the pool lab subnets come from. */
const POOL_SLOTS = 1 << 16
const POOL_BASE = 10 << 24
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

/** Production {@link HostRoutes}: `/proc/net/route` on Linux (WSL included), nothing elsewhere. @type {HostRoutes} */
export function readHostRoutes() {
  return existsSync('/proc/net/route') ? readFileSync('/proc/net/route', 'utf8') : ''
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
 * Subnets taken on the engine: every other Docker network's IPv4 subnets, and the subnets of this lab's own networks
 * (whose routes the engine host carries and which must not count as taken).
 * @param {LabEngine} engine @param {string} project
 * @returns {Promise<{ kind: 'read', others: Cidr[], own: Cidr[] } | { kind: 'failed', reason: string }>}
 */
async function dockerSubnets(engine, project) {
  const ids = await engine.docker(['network', 'ls', '--quiet'])
  if (ids.code !== 0) return { kind: 'failed', reason: `Kovo could not list the engine's networks: ${lastLine(ids)}` }
  const list = ids.stdout.split(/\s+/).filter(Boolean)
  if (list.length === 0) return { kind: 'read', others: [], own: [] }
  const res = await engine.docker(['network', 'inspect', '--format', '{{json .}}', ...list])
  if (res.code !== 0) return { kind: 'failed', reason: `Kovo could not read the engine's networks: ${lastLine(res)}` }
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
 * Pick (or reuse) a fixed /24 for every lab network key and for the build network, none overlapping a Docker network
 * outside this lab or a route of the engine's host or this machine, and record the picks.
 * @param {LabEngine} engine
 * @param {{ home: string, project: string, networks: string[], hostRoutes: HostRoutes }} where `networks`: the
 *   lab's compose network keys
 * @returns {Promise<SubnetPlan>}
 */
export async function planLabSubnets(engine, { home, project, networks, hostRoutes }) {
  const docker = await dockerSubnets(engine, project)
  if (docker.kind === 'failed') return { kind: 'failed', reason: `${docker.reason}. ${RETRY}` }
  const routes = await engine.docker([
    'run', '--rm', '--network', 'host', '--entrypoint', 'cat', GATE_IMAGE, '/proc/net/route',
  ])
  if (routes.code !== 0)
    return { kind: 'failed', reason: `Kovo could not read the engine host's routes: ${lastLine(routes)}. ${RETRY}` }
  const isOwn = r => docker.own.some(o => o.base === r.base && o.bits === r.bits)
  const taken = [
    ...docker.others,
    ...[...procRoutes(routes.stdout), ...procRoutes(hostRoutes())].filter(r => !isOwn(r)),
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
    if (net === null) return { kind: 'failed', reason: exhausted() }
    lab[key] = net
  }
  const build = pick('build', recorded.build)
  if (build === null) return { kind: 'failed', reason: exhausted() }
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
