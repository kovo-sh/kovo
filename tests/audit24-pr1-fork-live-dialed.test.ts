/**
 * One round, one DB universe (real loopback HTTP targets, real prove host):
 *   (a) a plain hop commits the round to its fork the moment it captures the dial, not when its response is recorded:
 *       `kovo.fork` beside an in-flight hop joins that one fork, and so does a page, which never outlives the fork it opened in;
 *   (b) a probe hop's CSRF warm-up and pre-probe control arms dial the universe the hop itself captured, even when the
 *       round ledger moved to the next twin's fork while the warm-up was still in flight.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  scriptPageDialOf,
  pageHopDialOf,
  runInFork,
  runTwinForks,
} from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import {
  roundUniverseUseOf,
  type HopDial,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'

const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
])
const PAGE = '<html><head><meta name="csrf-token" content="tok-1"></head></html>'

/** A one-shot latch: `reached` resolves on the first `arrive()`, and `held` stays pending until `release()`. */
function latch() {
  const reached = Promise.withResolvers<void>()
  const held = Promise.withResolvers<void>()
  return {
    ...{ reached: reached.promise, held: held.promise },
    ...{ arrive: () => reached.resolve(), release: () => held.resolve() },
  }
}

type Gate = (req: IncomingMessage) => Promise<void>

/** One universe: a loopback server logging every request it serves once `gate` admits the answer. */
async function universe(t: TestContext, gate: Gate) {
  const log: string[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    log.push(`${req.method} ${req.url}`)
    void gate(req).then(() => {
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end(PAGE)
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.close()
    server.closeAllConnections()
  })
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, log }
}

async function harness(t: TestContext, gate: Gate) {
  const live = await universe(t, gate)
  const forks: Awaited<ReturnType<typeof universe>>[] = []
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const fork = await universe(t, gate)
        forks.push(fork)
        const forkId = `kovo_fork_${String(forks.length).padStart(16, '0')}`
        return {
          kind: 'forked',
          fork: {
            ...{ forkId, origin: fork.origin, dispose: async () => {} },
            fsSentinel: { kind: 'not_armed' },
            ...FRESH_FORK_POD,
            ...FORK_IDLE,
            dbSnapshots: NO_FORK_DB,
          },
        }
      },
    },
  }
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    forkUniverse,
    runId: 'fork-live-dialed',
    targetOrigin: live.origin,
    personas: PERSONAS,
    // The wire edge: a real socket to the live target, or to the fork the hop's own dial names.
    send: async (_persona, req) => {
      const url = new URL(req.url)
      const res = await fetch(
        new URL(`${url.pathname}${url.search}`, req.forkDial?.loopbackOrigin ?? url.origin),
        { method: req.method ?? 'GET' },
      )
      const headers = Object.fromEntries(res.headers.entries())
      return { status: res.status, headers, body: await res.text() }
    },
  })
  const io = { args: {} }
  const { state } = openRoundSandbox(core, 1, 1, io, new Set(), new Map(), [], PROOF_ROUND_IO, null)
  return { core, state, live, forks }
}

type Harness = Awaited<ReturnType<typeof harness>>

const enterFork = (h: Harness, body: () => Promise<unknown>) =>
  runInFork(h.core, h.state, body, fn => Promise.resolve(fn()))

const FORK_REFUSED = /fork_scope_unsupported/

describe('a dial commits the round to one universe before its response lands', () => {
  it('kovo.fork beside an in-flight hop joins the fork that hop checked out', async t => {
    const slow = latch()
    const h = await harness(t, () => (slow.arrive(), slow.held))
    const hop = dispatchExchange(h.core, h.state, 'alice', { url: '/slow' })
    await slow.reached
    assert.equal(h.state.exchanges.length, 0, 'the hop is still unanswered')
    assert.equal(await enterFork(h, async () => 'joined'), 'joined')
    assert.equal(h.forks.length, 1)
    assert.equal(roundUniverseUseOf(h.state.fork), 'fork')
    slow.release()
    assert.equal((await hop).status, 200)
    assert.deepEqual(h.forks[0]?.log, ['GET /slow'])
    assert.deepEqual(h.live.log, [])
  })

  it('a page opened first and a kovo.fork after it share one fork, and a twin page never outlives its own', async t => {
    const paged = await harness(t, async () => {})
    const page = await scriptPageDialOf(paged.core, paged.state)
    assert.equal(page.kind, 'fork')
    await enterFork(paged, () => dispatchExchange(paged.core, paged.state, 'alice', { url: '/x' }))
    assert.equal(paged.forks.length, 1)
    assert.equal(await pageHopDialOf(paged.core, paged.state, page, paged.live.origin), page)
    assert.deepEqual(paged.live.log, [])

    const twins = await harness(t, async () => {})
    const opened: HopDial[] = []
    await runTwinForks(
      twins.core,
      twins.state,
      'usage',
      i => (['race_parallel', 'race_serial'] as const)[i] ?? null,
      async () => {
        opened.push(await scriptPageDialOf(twins.core, twins.state))
        const [first, latest] = [opened[0]!, opened.at(-1)!]
        const hop = (dial: HopDial) =>
          pageHopDialOf(twins.core, twins.state, dial, twins.live.origin)
        assert.equal(await hop(latest), latest)
        if (first !== latest) await assert.rejects(hop(first), FORK_REFUSED)
      },
    )
    assert.equal(opened.length, 2)
  })

  it('clean twin: a round with no live hop enters its fork and never dials the live target', async t => {
    const h = await harness(t, async () => {})
    await enterFork(h, () => dispatchExchange(h.core, h.state, 'alice', { url: '/x' }))
    assert.equal(roundUniverseUseOf(h.state.fork), 'fork')
    assert.deepEqual(h.forks[0]?.log, ['GET /x'])
    assert.deepEqual(h.live.log, [])
  })
})

describe('host control sends inherit the universe of the hop they belong to', () => {
  it('a warm-up and pre-probe arm straddling two twins stay on the first twin fork', async t => {
    const warm = latch()
    const h = await harness(t, async req => {
      if (req.method !== 'GET') return
      warm.arrive()
      await warm.held
    })
    Object.assign(h.state as { settlementIntent: RoundState['settlementIntent'] }, {
      settlementIntent: { kind: 'intra_tenant_rbac' },
    })
    let probe: Promise<unknown> = Promise.resolve()
    const roleAt = (i: number) => (['race_parallel', 'race_serial'] as const)[i] ?? null
    await runTwinForks(h.core, h.state, 'usage', roleAt, async i => {
      if (i === 0) {
        const req = { url: '/items/1', method: 'DELETE', role: 'probe' }
        probe = dispatchExchange(h.core, h.state, 'alice', req)
        // The twin ends while the probe's CSRF warm-up is unanswered: the round ledger moves to the second fork.
        await warm.reached
        return
      }
      warm.release()
      await probe
    })
    const [first, second] = h.forks
    // The warm-up, then the anonymous control and the probe itself, all on the fork the probe captured.
    assert.deepEqual(first?.log, ['GET /', 'DELETE /items/1', 'DELETE /items/1'])
    assert.deepEqual(second?.log, [])
    assert.deepEqual(h.live.log, [])
    const actors = h.state.exchanges.map(e => e.actorPersona)
    assert.deepEqual(actors, ['anonymous', 'alice'])
    assert.equal(new Set(h.state.fork.scopes.map(s => s.forkId)).size, 1)
  })
})
