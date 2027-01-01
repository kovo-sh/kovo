/**
 * The lanes a request of an agent takes in a real scan, over a real, watched run (`watched-run.ts`). What a lane allows is the
 * answer of the run's own grant:
 *   - `explore`: the shared exploring send. The grant refuses what it cannot tell to be harmless before it is sent;
 *   - `exploreFork`: exploring on a fork of the lab, where such a request is allowed;
 *   - `prove`: a proof round, stamped as the prove host stamps a hop of the script.
 * The container that holds a fork is outside: the test names a second copy of its app instead.
 */
import { once } from 'node:events'
import { createServer, type RequestListener, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { after, before, TestContext } from 'node:test'
import type {
  RuntimeForkDial,
  RuntimeHttpRequest,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamSend } from '../../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { getRunWireCatalog } from '../../src/server/engine/wire-template-catalog.ts'
import type { ProveForkUniversePort } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { realSeamRun } from './real-seam-run.ts'
import { rootCaller } from './route-hops.ts'
import { watchedRun } from './watched-run.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './fork-db-ports.ts'
import { forkableAtS0 } from './forkable-at-s0.ts'

/** What a test says of one request: its URL is the path on the run's target. */
export type LaneRequest = Partial<Omit<RuntimeHttpRequest, 'url' | 'round'>>
export type Lane = 'explore' | 'exploreFork' | 'prove'

export interface LaneApp {
  readonly origin: string
  /** The copy of the app a fork of the lab serves. */
  readonly forkOrigin?: string
}

/** Serves `handler` twice for the tests of a file: as the run's target, and as the copy a fork of the lab holds. */
export function appAndForkCopy(
  hooks: { readonly before: typeof before; readonly after: typeof after },
  handler: (at: 'target' | 'fork') => RequestListener,
): Required<LaneApp> {
  const servers = { target: createServer(handler('target')), fork: createServer(handler('fork')) }
  const all = Object.values(servers)
  hooks.before(async () => {
    for (const server of all) await once(server.listen(0, '127.0.0.1'), 'listening')
  })
  hooks.after(async () => {
    for (const server of all) {
      server.closeAllConnections()
      await once(server.close(), 'close')
    }
  })
  const originOf = (server: Server) => `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    get origin() {
      return originOf(servers.target)
    },
    get forkOrigin() {
      return originOf(servers.fork)
    },
  }
}

const FORK_ID = 'kovo_fork_0000000000000001'

/** What the run also reports: that the bytes of a file went out as they are, and that a script's round got its fork. */
const REPORTS = ['verify.transport.binary_multipart_sent', 'fork_checkout.settled']

export function seamLanes(
  t: Pick<TestContext, 'after'>,
  { origin, forkOrigin }: LaneApp,
  observe: Parameters<typeof createSeamSend>[2] = () => {},
) {
  const watched = watchedRun(t, { origins: [origin], maxRpsPerOrigin: 200 }, { reports: REPORTS })
  const { run } = watched
  // The run's own catalog of captured traffic: the composed run registered it.
  const wireCatalog = getRunWireCatalog(run.run.id)
  const egress = { ...watched.egress, ...(wireCatalog ? { wireCatalog } : {}) }
  const { st, counters, transport, factLog } = realSeamRun(
    { run, egress },
    forkOrigin === undefined ? {} : { v9ForkUniverse: forkUniverseOf(forkOrigin) },
  )
  const sends = createSeamSend(st, new Set(run.personas.keys()), observe, transport)
  const send = (lane: Lane, path: string, req: LaneRequest = {}) => {
    const url = `${origin}${path}`
    const round = { kind: 'no_round', reason: 'test' } as const
    const request = { method: 'POST', ...req, url, round }
    if (lane === 'explore') return sends.send('anonymous', request)
    const isProof = lane === 'prove'
    const stamped = {
      ...{ ...request, caller: rootCaller() },
      routeStamp: { round: isProof ? 1 : 0, wireRoute: new URL(url).pathname },
      ...(isProof
        ? ({ hopCustody: 'isolated_prove' } as const)
        : ({ hopCustody: 'isolated_fork_explore', forkDial: dialOf(origin, forkOrigin) } as const)),
    } as const
    return sends.proveSend('anonymous', stamped, AbortSignal.timeout(5_000))
  }
  return { run, send, st, counters, factLog, proveSend: sends.proveSend }
}

function dialOf(canonicalOrigin: string, loopbackOrigin: string | undefined): RuntimeForkDial {
  if (loopbackOrigin === undefined) throw new Error('the lab of this test has no fork')
  const unread = { s0Epoch: null, templateId: null }
  return { forkId: FORK_ID, loopbackOrigin, canonicalOrigin, ...unread }
}

const forkUniverseOf = (forkOrigin: string): ProveForkUniversePort => ({
  kind: 'bound',
  port: {
    forkability: forkableAtS0,
    fork: async () => ({
      kind: 'forked',
      fork: {
        ...{ forkId: FORK_ID, origin: forkOrigin, dbSnapshots: NO_FORK_DB },
        ...{ ...FRESH_FORK_POD, ...FORK_IDLE, fsSentinel: { kind: 'not_armed' } },
        dispose: async () => undefined,
      },
    }),
  },
})
