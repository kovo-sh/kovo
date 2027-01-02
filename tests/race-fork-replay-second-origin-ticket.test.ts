/**
 * Rung-1 (<5s, real 127.0.0.1 apps, no internal mocks) pins of a race on a forkable target that needs a single-use ticket
 * from a second approved origin (`prove-twin-race.ts`, `SecondOriginHops`): no fork holds a copy of the ticket service, so
 * its hops stay live while each race twin runs on its own fork of the target.
 *   - the check-then-act redeem confirms, the atomic one never does, and the live target sees no redeem;
 *   - the twins share the live service, so the serial one runs first: tickets that lose value as they are drawn never make
 *     a lawful target look raced;
 *   - `economic_conservation` never reads twins that shared a live origin as isolated.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { forkUniverseOf, json, listen, type Twin } from './helpers/coupon-fork-lab.ts'
import { boundForkUniverse, independentForks } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** The live ticket service: `GET /token` draws a fresh ticket, worth `usesOf(n)` redeems for the n-th one drawn. */
function ticketService(usesOf: (n: number) => number) {
  const tickets: string[] = []
  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (req.url !== '/token') return json(res, 404, {})
    const ticket = `${randomUUID()}.${usesOf(tickets.length + 1)}`
    tickets.push(ticket)
    json(res, 200, { ticket })
  }
  return { tickets, handle }
}

/** One target universe: a coupon is redeemable as often as the unspent ticket it was made from says. */
function ticketedCoupons(twin: Twin, log: string[]) {
  const spent = new Set<string>()
  const coupons = new Map<string, { balance: number; uses: number }>()
  return async (req: IncomingMessage, res: ServerResponse, raw: string): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    log.push(`${req.method} ${url.pathname}`)
    const sent = raw ? (JSON.parse(raw) as { ticket?: string; code?: string }) : {}
    if (req.method === 'POST' && url.pathname === '/coupons') {
      const ticket = sent.ticket ?? ''
      const uses = Number(ticket.split('.')[1])
      if (!uses || spent.has(ticket)) return json(res, 403, { error: 'ticket' })
      spent.add(ticket)
      const code = randomUUID()
      coupons.set(code, { balance: 100, uses })
      return json(res, 201, { code })
    }
    const coupon = coupons.get(sent.code ?? url.searchParams.get('code') ?? '')
    if (coupon === undefined) return json(res, 404, {})
    if (req.method === 'GET') return json(res, 200, { coupon: { balance: coupon.balance } })
    const free = coupon.uses > 0
    if (twin === 'clean' && free) coupon.uses -= 1
    await new Promise(done => setTimeout(done, 25))
    if (!free) return json(res, 409, { error: 'already_redeemed' })
    if (twin === 'vulnerable') coupon.uses -= 1
    coupon.balance -= 10
    return json(res, 200, { ok: true })
  }
}

const ticketRace = (second: string, inSetup: boolean): string => {
  const draw = `const { ticket } = await (await user.fetch('${second}/token')).json()`
  return `
  const user = kovo.user('member')
  ${inSetup ? '' : draw}
  await kovo.setup(async () => {
    ${inSetup ? draw : ''}
    return (await (await user.fetch('/coupons', { method: 'POST', json: { ticket } })).json()).code
  })
  await kovo.probe(
    code => kovo.sync([1, 2].map(() => () => user.fetch('/redeem', { method: 'POST', json: { code } }))),
    { observe: code => user.fetch('/coupon?code=' + code) },
  )`
}

async function prove(
  t: TestContext,
  twin: Twin,
  oracle: string,
  {
    inSetup = false,
    usesOf = () => 1,
  }: { readonly inSetup?: boolean; readonly usesOf?: (n: number) => number } = {},
) {
  const live: string[] = []
  const forks: string[][] = []
  const target = await listen(t, ticketedCoupons(twin, live))
  const service = ticketService(usesOf)
  const second = await listen(t, service.handle)
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const log: string[] = []
      forks.push(log)
      const server = await listen(t, ticketedCoupons(twin, log))
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      return { kind: 'forked', fork: forkUniverseOf(forkId, server.origin, server.close) }
    }),
  }
  const personas = [{ handle: 'member', tenant: 't1', role: 'member', token: 'm-1' }]
  const { host, counters } = loopbackProveHost(t, target.origin, personas, {
    forkUniverse: boundForkUniverse(port),
    allowedOrigins: [target.origin, second.origin],
    hopSpacing: 'distinct_ms',
  })
  const out = await host.runProofScript({ oracle, script: ticketRace(second.origin, inSetup) })
  const dump = JSON.stringify({ out, live, forks, counters: [...counters] }, null, 1)
  const replays = counters.get('coding_prove.fork.race_twin_replay.second_origin_live') ?? 0
  assert.ok(replays > 0, dump)
  assert.ok(!live.includes('POST /redeem'), dump)
  assert.ok(forks.length >= 2 && forks.every(log => log.includes('POST /redeem')), dump)
  return { out, dump, tickets: service.tickets }
}

describe('a race on the target with a ticket from a second origin', () => {
  for (const oracle of ['universal', 'serial_twin_race'])
    for (const inSetup of [false, true])
      for (const twin of ['vulnerable', 'clean'] as const)
        it(`${oracle}: the ${twin} target, ticket drawn ${inSetup ? 'in' : 'before'} setup`, async t => {
          const { out, dump, tickets } = await prove(t, twin, oracle, { inSetup })
          assert.equal(out.confirmed, twin === 'vulnerable', dump)
          if (twin === 'clean') assert.match(dump, /serial_twin_race_parallel_within_limit/)
          assert.equal(new Set(tickets).size, tickets.length)
        })

  it('tickets that lose value as they are drawn never confirm a lawful target', async t => {
    // Each proof round draws three: its live attempt, then its first and its last twin, whose ticket is worth less.
    const usesOf = (n: number): number => (n % 3 === 0 ? 1 : 2)
    const { out, dump } = await prove(t, 'clean', 'serial_twin_race', { usesOf })
    assert.equal(out.confirmed, false, dump)
  })

  it('economic_conservation reads the twins as unisolated', async t => {
    const { out, dump } = await prove(t, 'vulnerable', 'economic_conservation')
    assert.equal(out.confirmed, false, dump)
    assert.match(dump, /shared a live second origin/)
  })
})
