/**
 * Rung-1 (<5s, real 127.0.0.1 apps, no internal mocks) proof for a race on a forkable target whose single-use ticket comes
 * from a live second approved origin as plain text. Each forked twin draws its own ticket, so the bodies differ only by a
 * random UUID, and the twins must compare as served the same whatever character separates the UUID from its label.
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

/** The live ticket service: `GET /token` draws a ticket as text, worth `usesOf(n)` redeems for the n-th one drawn. */
function ticketService(separator: string, usesOf: (n: number) => number) {
  const issued = new Map<string, number>()
  const handle = async (_req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const ticket = randomUUID()
    const uses = usesOf(issued.size + 1)
    issued.set(ticket, uses)
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end(`uses=${uses}\nticket:${separator}${ticket}`)
  }
  return { issued, handle }
}

/** One target universe: a coupon made from an unspent issued ticket is redeemable as often as its issuer says. */
function ticketedCoupons(twin: Twin, issued: ReadonlyMap<string, number>) {
  const spent = new Set<string>()
  const coupons = new Map<string, { balance: number; uses: number }>()
  return async (req: IncomingMessage, res: ServerResponse, raw: string): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const sent = raw ? (JSON.parse(raw) as { ticket?: string; code?: string }) : {}
    if (req.method === 'POST' && url.pathname === '/coupons') {
      const ticket = sent.ticket ?? ''
      const uses = issued.get(ticket)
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

const ticketRace = (second: string): string => `
  const user = kovo.user('member')
  await kovo.setup(async () => {
    const ticket = (await (await user.fetch('${second}/token')).text()).slice(-36)
    return (await (await user.fetch('/coupons', { method: 'POST', json: { ticket } })).json()).code
  })
  await kovo.probe(
    code => kovo.sync([1, 2].map(() => () => user.fetch('/redeem', { method: 'POST', json: { code } }))),
    { observe: code => user.fetch('/coupon?code=' + code) },
  )`

async function prove(
  t: TestContext,
  twin: Twin,
  separator: string,
  usesOf: (n: number) => number = () => 1,
) {
  const service = ticketService(separator, usesOf)
  const second = await listen(t, service.handle)
  const target = await listen(t, ticketedCoupons(twin, service.issued))
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const server = await listen(t, ticketedCoupons(twin, service.issued))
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
  const out = await host.runProofScript({
    oracle: 'serial_twin_race',
    script: ticketRace(second.origin),
  })
  const dump = JSON.stringify({ out, counters: [...counters] }, null, 1)
  const replays = counters.get('coding_prove.fork.race_twin_replay.second_origin_live') ?? 0
  assert.ok(replays > 0, dump)
  return { out, dump }
}

describe('a race whose twins each draw a plain-text ticket from a live second origin', () => {
  for (const [name, separator] of [
    ['space', ' '],
    ['newline', '\n'],
    ['tab', '\t'],
  ] as const) {
    it(`confirms the check-then-act target, ${name} before the UUID`, async t => {
      const { out, dump } = await prove(t, 'vulnerable', separator)
      assert.equal(out.confirmed, true, dump)
    })
  }
  it('rejects the atomic target, newline before the UUID', async t => {
    const { out, dump } = await prove(t, 'clean', '\n')
    assert.equal(out.confirmed, false, dump)
  })
  it('rejects the atomic target when the burst twin draws a ticket worth more', async t => {
    // Two draws a proof round: the serial twin's, then the burst twin's.
    const { out, dump } = await prove(t, 'clean', '\n', n => (n % 2 === 0 ? 2 : 1))
    assert.equal(out.confirmed, false, dump)
    assert.match(dump, /served the twins different values/)
  })
})
