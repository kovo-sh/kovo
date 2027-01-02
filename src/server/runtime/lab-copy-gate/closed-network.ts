/**
 * A network with no way out for one copy (`layer: runtime`), on a small block of the pool every lab bridge of Kovo's is
 * carved from. Left to itself the engine gives each network 4096 addresses or more, and after about 30 networks it has
 * none left: a computer with a few compose projects could start no copy.
 */
import { randomInt } from 'node:crypto'
import { LAB_BRIDGE_POOL_CIDR, parseDottedQuad } from '../lab/sandbox-rule-dns.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, mapResult, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import type { Engine, EngineFault } from './engine.ts'
import { asList, asRecord, asText, refused } from './refusal.ts'
import type { Undone } from './refusal.ts'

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
): Promise<Result<void, EngineFault>> {
  const freeNow = async (): Promise<Result<string[], EngineFault>> =>
    mapResult(await engine.get(['networks']), all => freeBlocks(asList(all)))
  // None of these is drawn again, so this ends.
  const taken = new Set<string>()
  const first = await freeNow()
  if (isErr(first)) return first
  for (let free = first.value; ;) {
    if (free.length === 0) throw new Error('no block of the lab bridge pool is free')
    const Subnet = free[randomInt(free.length)] ?? ''
    const made = await engine.post(['networks', 'create'], {
      ...{ Name: name, Driver: 'bridge', Internal: true, EnableIPv6: false },
      Labels,
      Options: { [NO_HOST_ADDRESS]: 'true' },
      IPAM: { Config: [{ Subnet }] },
    })
    if (!isErr(made)) return ok(undefined)
    switch (made.error.kind) {
      case 'unanswered':
        return made
      case 'said_no':
      case 'missing':
        break
      default:
        return assertNever(made.error)
    }
    const freeAgain = await freeNow()
    if (isErr(freeAgain)) return freeAgain
    // Another network may have taken the block meanwhile; anything else would happen again.
    if (freeAgain.value.includes(Subnet) && !made.error.said.includes(BLOCK_TAKEN)) return made
    taken.add(Subnet)
    free = freeAgain.value.filter(block => !taken.has(block))
  }
}

/** Refuses a network that the engine did not make as {@link makeClosedNetwork} asked, before anything is on it. */
export async function proveClosed(engine: Engine, name: string): Promise<Result<void, Undone>> {
  const seen = await engine.get(['networks', name])
  if (isErr(seen)) return seen
  const net = asRecord(seen.value)
  const closed =
    net.Driver === 'bridge' &&
    net.Internal === true &&
    net.EnableIPv6 === false &&
    asRecord(net.Options)[NO_HOST_ADDRESS] === 'true' &&
    Object.keys(asRecord(net.Containers)).length === 0
  return closed
    ? ok(undefined)
    : refused(
        'network_not_closed',
        'The container engine did not close the network of the copy off, so no app was started on it.',
      )
}
