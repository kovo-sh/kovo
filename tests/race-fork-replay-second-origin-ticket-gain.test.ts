/**
 * Rung-1 (<5s, real 127.0.0.1 apps, no internal mocks) proof for a race on a forkable target whose ticket comes from a live
 * second approved origin that no fork copies. The serial twin draws first, so a ticket worth MORE to the later burst twin
 * lets an atomic target lawfully accept the whole burst: the twins differ by what the ticket service served, not by a race.
 * The burst whose arms each carry their own `mutationCanary` settles as `mixed_op_race`, and refuses the same way.
 * `race-fork-replay-second-origin-ticket.test.ts` pins the opposite direction (tickets that lose value as they are drawn).
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { forkUniverseOf, json, listen, type Twin } from './helpers/coupon-fork-lab.ts'
import { unequalSecondOriginOf } from '../src/server/verify/coding-prove/prove-race-second-origin-parity.ts'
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
  let held = ''
  const coupons = new Map<string, { balance: number; uses: number; notes: string[] }>()
  return async (req: IncomingMessage, res: ServerResponse, raw: string): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    log.push(`${req.method} ${url.pathname}`)
    const sent = raw ? (JSON.parse(raw) as { ticket?: string; code?: string; note?: string }) : {}
    if (req.method === 'POST' && url.pathname === '/tickets') {
      held = sent.ticket ?? ''
      return json(res, 201, { ok: true })
    }
    if (req.method === 'POST' && url.pathname === '/coupons') {
      const ticket = sent.ticket ?? held
      const uses = Number(ticket.split('.')[1])
      if (!uses || spent.has(ticket)) return json(res, 403, { error: 'ticket' })
      spent.add(ticket)
      const code = randomUUID()
      coupons.set(code, { balance: 100, uses, notes: [] })
      return json(res, 201, { code })
    }
    const newest = [...coupons.keys()].at(-1)
    const coupon = coupons.get(sent.code ?? url.searchParams.get('code') ?? newest ?? '')
    if (coupon === undefined) return json(res, 404, {})
    if (req.method === 'GET') {
      const { balance, notes } = coupon
      return json(res, 200, { coupon: { balance, ...(notes.length > 0 ? { notes } : {}) } })
    }
    const free = coupon.uses > 0
    if (twin === 'clean' && free) coupon.uses -= 1
    await new Promise(done => setTimeout(done, 25))
    if (!free) return json(res, 409, { error: 'already_redeemed' })
    if (twin === 'vulnerable') coupon.uses -= 1
    coupon.balance -= 10
    if (sent.note !== undefined) coupon.notes.push(sent.note)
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

/**
 * The same race with an own effect witness on each arm: it settles as `mixed_op_race`. The ticket is handed in before the
 * request that creates the coupon, so the two setups the kernel compares are alike whatever each ticket is worth.
 */
const witnessedRace = (second: string): string => `
  const user = kovo.user('member')
  await kovo.setup(async () => {
    const { ticket } = await (await user.fetch('${second}/token')).json()
    await user.fetch('/tickets', { method: 'POST', json: { ticket } })
    return (await (await user.fetch('/coupons', { method: 'POST', json: {} })).json()).code
  })
  await kovo.probe(
    code => kovo.sync([1, 2].map(() => () =>
      user.fetch('/redeem', { method: 'POST', json: { code, note: kovo.mint('mutationCanary') } }))),
    { observe: () => user.fetch('/coupon'), params: { allowedLimit: 1 } },
  )`

async function prove(
  t: TestContext,
  twin: Twin,
  oracle: string,
  {
    inSetup = false,
    usesOf = () => 1,
    scriptOf = second => ticketRace(second, inSetup),
  }: {
    readonly inSetup?: boolean
    readonly usesOf?: (n: number) => number
    readonly scriptOf?: (second: string) => string
  } = {},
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
  const out = await host.runProofScript({ oracle, script: scriptOf(second.origin) })
  const dump = JSON.stringify({ out, live, forks, counters: [...counters] }, null, 1)
  const replays = counters.get('coding_prove.fork.race_twin_replay.second_origin_live') ?? 0
  assert.ok(replays > 0, dump)
  assert.ok(!live.includes('POST /redeem'), dump)
  assert.ok(forks.length >= 2 && forks.every(log => log.includes('POST /redeem')), dump)
  return { out, dump, tickets: service.tickets }
}

/**
 * The burst twin draws last in every proof round and its ticket is worth two redeems. A ticket drawn before setup is also
 * drawn by the round's live attempt (three draws a round); one drawn in setup only by the two twins (two draws a round).
 */
const burstTicketWorthMore =
  (drawsPerRound: number) =>
  (n: number): number =>
    n % drawsPerRound === 0 ? 2 : 1

describe('a race on the target with second-origin tickets that gain value as they are drawn', () => {
  for (const oracle of ['universal', 'serial_twin_race'])
    for (const inSetup of [false, true]) {
      const drawn = `ticket drawn ${inSetup ? 'in' : 'before'} setup`
      it(`${oracle}: never confirms the lawful atomic target, ${drawn}`, async t => {
        const drawsPerRound = inSetup ? 2 : 3
        const usesOf = burstTicketWorthMore(drawsPerRound)
        const { out, dump, tickets } = await prove(t, 'clean', oracle, { inSetup, usesOf })
        assert.equal(tickets.length % drawsPerRound, 0, dump)
        assert.equal(out.confirmed, false, dump)
      })
      it(`${oracle}: equal tickets keep the atomic target rejected, ${drawn}`, async t => {
        const { out, dump } = await prove(t, 'clean', oracle, { inSetup })
        assert.equal(out.confirmed, false, dump)
      })
      it(`${oracle}: equal tickets keep the check-then-act target confirmed, ${drawn}`, async t => {
        const { out, dump } = await prove(t, 'vulnerable', oracle, { inSetup })
        assert.equal(out.confirmed, true, dump)
      })
    }

  it('witnessed arms: never confirm the lawful atomic target', async t => {
    const usesOf = burstTicketWorthMore(2)
    const opts = { scriptOf: witnessedRace, usesOf }
    const { out, dump } = await prove(t, 'clean', 'mixed_op_race', opts)
    assert.equal(out.confirmed, false, dump)
    assert.match(dump, /served the twins different values/)
  })
  it('witnessed arms: equal tickets keep the check-then-act target confirmed', async t => {
    const { out, dump } = await prove(t, 'vulnerable', 'mixed_op_race', {
      scriptOf: witnessedRace,
    })
    assert.equal(out.confirmed, true, dump)
  })
})

describe('what a second origin served two forked twins', () => {
  type Args = Parameters<typeof unequalSecondOriginOf>
  /** When the host saw every exchange here sent and answered. */
  const WINDOW = { startedAt: 1_790_000_000_000, endedAt: 1_790_000_000_050 }
  const hop = (
    exchangeId: string,
    seq: number,
    origin: string,
    responseBody: string,
    responseHeaders: Record<string, string>,
  ) => ({
    ...{ exchangeId, seq, origin, responseBody, rawResponseBody: responseBody, ...WINDOW },
    ...{ method: 'GET', status: 200, requestHeaders: {}, responseHeaders },
  })
  /** Whether twins whose last exchanges are `end-1` and `end-2` compare. */
  const twinsCompare = (exchanges: readonly ReturnType<typeof hop>[], hostOrder: Args[4]) => {
    const runs = ['end-1', 'end-2'].map(id => ({
      ...{ universe: { kind: 'fork', forkId: id }, after: id, afterConfirm: id },
    }))
    const twins = { kind: 'twins', of: 'race', runs } as unknown as Args[0]
    const factLog = { getExchange: (id: string) => exchanges.find(e => e.exchangeId === id) }
    const recorded = exchanges as unknown as Args[1]
    const log = factLog as unknown as Args[3]
    return unequalSecondOriginOf(twins, recorded, 'http://target.test', log, hostOrder) === null
  }
  /** Whether twins served `serial` then `burst` compare. */
  const comparable = (serial: string, burst: string, headers: Record<string, string> = {}) =>
    twinsCompare(
      [
        hop('draw-1', 1, 'http://second.test', serial, headers),
        hop('end-1', 2, 'http://target.test', '', headers),
        hop('draw-2', 3, 'http://second.test', burst, headers),
        hop('end-2', 4, 'http://target.test', '', headers),
      ],
      new Map(),
    )
  /** Whether twins that sent the same two draws compare when the burst twin's were answered in the other order. */
  const reorderedCompare = (headers: Record<string, string>) => {
    const sent = ['a-1', 'b-1', 'end-1', 'a-2', 'b-2', 'end-2']
    return twinsCompare(
      [
        hop('a-1', 1, 'http://second.test', 'a', headers),
        hop('b-1', 2, 'http://second.test', 'b', headers),
        hop('end-1', 3, 'http://target.test', '', {}),
        hop('b-2', 4, 'http://second.test', 'b', headers),
        hop('a-2', 5, 'http://second.test', 'a', headers),
        hop('end-2', 6, 'http://target.test', '', {}),
      ],
      new Map(sent.map((id, sentOrder) => [id, { sentOrder, doneOrder: null }])),
    )
  }

  it('compares them when only random UUIDs differ', () => {
    assert.ok(comparable('same', 'same'))
    assert.ok(comparable(`${randomUUID()}.1`, `${randomUUID()}.1`))
  })
  it('refuses any other difference, and a body the broker cut', () => {
    const encoded = (uses: number) => Buffer.from(JSON.stringify({ uses })).toString('base64url')
    assert.ok(!comparable(`${randomUUID()}.1`, `${randomUUID()}.2`))
    assert.ok(!comparable(encoded(1), encoded(2)))
    // A version 7 UUID holds a time, so it is not random.
    const v7 = '01890a5d-ac96-774b-bcce-b302099a805'
    assert.ok(!comparable(`${v7}7`, `${v7}8`))
    assert.ok(!comparable('same', 'same', { 'x-kovo-truncated': '1' }))
  })

  const { startedAt, endedAt } = WINDOW
  it('folds a clock reading of the exchange itself, and no 13-digit number outside its window', () => {
    assert.ok(comparable(`${startedAt}`, `${endedAt}`))
    assert.ok(!comparable(`${startedAt - 2}`, `${startedAt - 1}`))
    assert.ok(!comparable(`${endedAt + 1}`, `${endedAt + 2}`))
  })
  it('refuses clock digits that are part of a longer number or token', () => {
    const around = [
      ...[
        ['7', ''],
        ['', '7'],
        ['v', ''],
        ['', 'v'],
        ['1.', ''],
        ['', '.5'],
      ],
      ...[
        ['-', ''],
        ['', '-1'],
        ['+', ''],
        ['', '_1'],
      ],
    ] as const
    for (const [before, behind] of around) {
      const spelled = (ms: number) => `${before}${ms}${behind}`
      assert.ok(!comparable(spelled(startedAt), spelled(endedAt)), spelled(startedAt))
    }
  })
  it('compares the same answers in another order, unless they set a cookie', () => {
    assert.ok(reorderedCompare({}))
    // The jar keeps whichever cookie came last, so the twins may go on with different ones.
    assert.ok(!reorderedCompare({ 'set-cookie': 'seat=1; Path=/' }))
  })
})
