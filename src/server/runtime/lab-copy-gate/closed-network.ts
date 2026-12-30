/**
 * A network with no way out for one copy (`layer: runtime`), on a small block of the pool every lab bridge of Kovo's is
 * carved from. Left to itself the engine gives each network 4096 addresses or more, and after about 30 networks it has
 * none left: a computer with a few compose projects could start no copy.
 */
import { randomInt } from 'node:crypto'
import { LAB_BRIDGE_POOL_CIDR, parseDottedQuad } from '../lab/sandbox-rule-dns.ts'
import { EngineError } from './engine.ts'
import type { Engine } from './engine.ts'
import { Refused, asList, asRecord, asText } from './refusal.ts'

/** Sixteen addresses, as the smallest lab has: a copy uses three, and the engine keeps three. */
const BLOCK_PREFIX = 28

interface Range {
  readonly from: number
  readonly size: number
}

/** Null for what is no IPv4 range. */
function rangeOf(cidr: string): Range | null {
  const [address = '', prefix = ''] = cidr.split('/')
  const from = parseDottedQuad(address)
  const bits = Number(prefix)
  if (from === null || prefix === '' || !Number.isInteger(bits) || bits < 0 || bits > 32)
    return null
  const size = 2 ** (32 - bits)
  return { from: from - (from % size), size }
}

const cidrOf = (from: number): string =>
  `${[24, 16, 8, 0].map(shift => (from >>> shift) & 255).join('.')}/${BLOCK_PREFIX}`

/** The blocks of the pool that no network of the engine's list `networks` touches. */
export function freeBlocks(networks: readonly unknown[]): string[] {
  const taken = networks
    .flatMap(network => asList(asRecord(asRecord(network).IPAM).Config))
    .flatMap(config => rangeOf(asText(asRecord(config).Subnet)) ?? [])
  const pool = rangeOf(LAB_BRIDGE_POOL_CIDR)
  if (pool === null) throw new Error('the pool of the lab bridges is no range')
  const size = 2 ** (32 - BLOCK_PREFIX)
  const free: string[] = []
  for (let from = pool.from; from < pool.from + pool.size; from += size)
    if (!taken.some(other => from < other.from + other.size && other.from < from + size))
      free.push(cidrOf(from))
  return free
}

/** Keeps the machine the engine runs on without an address on the network. */
const NO_HOST_ADDRESS = 'com.docker.network.bridge.inhibit_ipv4'

/** The engine's words for a block it gave to another network, also to one it is still making and does not list yet. */
const BLOCK_TAKEN = 'Pool overlaps with other one'

/** No way out, not even to the machine the engine runs on (as `lab-host-wall.mjs` makes them). */
export async function makeClosedNetwork(
  engine: Engine,
  name: string,
  Labels: Readonly<Record<string, string>>,
): Promise<void> {
  const freeNow = async (): Promise<string[]> => freeBlocks(asList(await engine.get(['networks'])))
  // None of these is drawn again, so this ends.
  const taken = new Set<string>()
  for (let free = await freeNow(); ;) {
    if (free.length === 0) throw new Error('no block of the lab bridge pool is free')
    const Subnet = free[randomInt(free.length)] ?? ''
    try {
      await engine.post(['networks', 'create'], {
        ...{ Name: name, Driver: 'bridge', Internal: true, EnableIPv6: false },
        Labels,
        Options: { [NO_HOST_ADDRESS]: 'true' },
        IPAM: { Config: [{ Subnet }] },
      })
      return
    } catch (err) {
      const freeAgain = await freeNow()
      // Another network may have taken the block meanwhile; anything else would happen again.
      if (!(err instanceof EngineError)) throw err
      if (freeAgain.includes(Subnet) && !err.message.includes(BLOCK_TAKEN)) throw err
      taken.add(Subnet)
      free = freeAgain.filter(block => !taken.has(block))
    }
  }
}

/** Refuses a network that the engine did not make as {@link makeClosedNetwork} asked, before anything is on it. */
export async function proveClosed(engine: Engine, name: string): Promise<void> {
  const net = asRecord(await engine.get(['networks', name]))
  const closed =
    net.Driver === 'bridge' &&
    net.Internal === true &&
    net.EnableIPv6 === false &&
    asRecord(net.Options)[NO_HOST_ADDRESS] === 'true' &&
    Object.keys(asRecord(net.Containers)).length === 0
  if (!closed)
    throw new Refused(
      'network_not_closed',
      'The container engine did not close the network of the copy off, so no app was started on it.',
    )
}
