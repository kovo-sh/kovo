/**
 * A loopback TCP port a test must know before the program that opens it runs (a seed file, a child's argument), or one
 * that must stay closed. Prefer listening on port 0 wherever the listener can report its own port.
 *
 * Listening on 0, closing and handing the number on loses the port: it comes from the ephemeral range, so any outgoing
 * connection or any other test's listen(0) may get it first. A claimed port lies outside that range, and a UDP socket on
 * the same number holds the claim across processes: only one claim can bind it, it leaves the TCP port free, and the
 * system drops it when the test process dies in any way.
 */
import { createSocket, type Socket } from 'node:dgram'
import { randomInt } from 'node:crypto'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import type { TestContext } from 'node:test'
import { listenDisposableStream } from '../../src/server/runtime/disposable-handles.ts'
import { fromTest } from './disposable.ts'

/** Below this, well-known services and the internal ports of the Emulate layer (`layer.mjs`) listen. */
const LOWEST_PORT = 20_000
const PORT_END = 65_536
/** Where macOS and Windows start handing out ephemeral ports (IANA's range). */
const IANA_EPHEMERAL = { low: 49_152, high: 65_535 }

/** The ports the system hands to outgoing connections and to `listen(0)`. */
function ephemeralRange(): { low: number; high: number } {
  if (process.platform !== 'linux') return IANA_EPHEMERAL
  const [low, high] = readFileSync('/proc/sys/net/ipv4/ip_local_port_range', 'utf8')
    .trim()
    .split(/\s+/)
    .map(Number)
  if (low === undefined || high === undefined) throw new Error('cannot read the ephemeral range')
  return { low, high }
}

const inUse = (error: unknown): boolean =>
  ['EADDRINUSE', 'EACCES'].includes((error as NodeJS.ErrnoException).code ?? '')

/** The claim on `port`: a UDP socket, or null when another test holds it. */
async function holdClaim(port: number): Promise<Socket | null> {
  const claim = createSocket('udp4')
  try {
    claim.bind({ port, address: '127.0.0.1', exclusive: true })
    await once(claim, 'listening')
    claim.unref()
    return claim
  } catch (error) {
    claim.close()
    if (inUse(error)) return null
    throw error
  }
}

/** Whether no program outside the tests listens on `port`. */
async function nobodyListens(t: Pick<TestContext, 'after'>, port: number): Promise<boolean> {
  try {
    // Every address: a program that listens on them all, or on loopback alone, stands in the way.
    const at = { host: '0.0.0.0', port }
    const probe = await listenDisposableStream(fromTest(t), socket => socket.destroy(), at)
    await probe.close()
    return true
  } catch (error) {
    if (inUse(error)) return false
    throw error
  }
}

/** A TCP port nothing listens on and nothing but this test opens, until the test ends. */
export async function claimPort(t: Pick<TestContext, 'after'>): Promise<number> {
  const { low, high } = ephemeralRange()
  const below = Math.max(0, low - LOWEST_PORT)
  const above = PORT_END - 1 - high
  const count = below + above
  if (count === 0)
    throw new Error(`the ephemeral range ${low}-${high} leaves no port for a test to claim`)
  const start = randomInt(count)
  for (let i = 0; i < count; i += 1) {
    const slot = (start + i) % count
    const port = slot < below ? LOWEST_PORT + slot : high + 1 + slot - below
    const claim = await holdClaim(port)
    if (claim === null) continue
    if (await nobodyListens(t, port)) {
      t.after(() => void claim.close())
      return port
    }
    claim.close()
  }
  throw new Error(`every port outside the ephemeral range ${low}-${high} is taken`)
}
