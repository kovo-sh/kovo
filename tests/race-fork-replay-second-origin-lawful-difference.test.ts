/**
 * Real 127.0.0.1 apps, no internal mocks: a forkable coupon app whose ticket comes from a live second approved origin that
 * issues every ticket with the SAME worth, yet never answers twice with the same bytes (an issue time, a signed token) or
 * in the same order (two parallel draws). The check-then-act target accepts a burst its serial twin was refused, so it is a
 * real race and confirms; the atomic target must stay rejected, also when the burst twin's ticket is worth two uses.
 * A signed token is the exception: its worth is opaque to the host, so it refuses even the real race (fail closed).
 * A script that keeps whichever parallel ticket came first must not turn a lawful atomic target into a finding either.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes, randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { forkUniverseOf, json, listen, type Twin } from './helpers/coupon-fork-lab.ts'
import { boundForkUniverse, independentForks } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** `bare` is the control: only a random UUID differs between draws. */
type Issue = 'bare' | 'issue time' | 'signed token' | 'parallel draws' | 'first of two'

const KEY = randomBytes(32)
const part = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
const signatureOf = (signed: string): string =>
  createHmac('sha256', KEY).update(signed).digest('base64url')

function signedTicket(uses: number): string {
  const iat = Math.floor(Date.now() / 1000)
  const claims = { jti: randomUUID(), uses, iat, exp: iat + 600 }
  const signed = `${part({ alg: 'HS256', typ: 'JWT' })}.${part(claims)}`
  return `${signed}.${signatureOf(signed)}`
}

/** The ticket's identity and worth as the target reads them, or `null` when a signed one does not verify. */
function readTicket(ticket: string): { id: string; uses: number } | null {
  const [head = '', body = '', signature] = ticket.split('.')
  if (signature === undefined) return { id: head, uses: Number(body) }
  if (signature !== signatureOf(`${head}.${body}`)) return null
  const claims = JSON.parse(Buffer.from(body, 'base64url').toString()) as Record<string, unknown>
  return { id: String(claims.jti), uses: Number(claims.uses) }
}

/**
 * The live ticket service. With `parallel draws`, which of the two resources answers first alternates per draw. With
 * `first of two`, `/token?uses=1` answers first for the serial twin and `/token?uses=2` for the burst twin.
 */
function ticketService(issue: Issue, usesOf: (n: number) => number) {
  const drawn = { token: 0, campaign: 0 }
  const served: string[] = []
  const slow = async (yes: boolean): Promise<void> => {
    if (issue === 'parallel draws' && yes) await new Promise(done => setTimeout(done, 40))
  }
  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (req.url === '/campaign') {
      await slow((drawn.campaign += 1) % 2 === 1)
      served.push('campaign')
      return json(res, 200, { campaign: 'spring' })
    }
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (issue === 'first of two') {
      const uses = Number(url.searchParams.get('uses'))
      // Two draws a twin: the first pair is the serial twin's, the second the burst twin's.
      const burst = Math.floor(drawn.token++ / 2) % 2 === 1
      if (burst === (uses === 1)) await new Promise(done => setTimeout(done, 40))
      served.push(`uses=${uses}`)
      return json(res, 200, { ticket: `${randomUUID()}.${uses}` })
    }
    if (url.pathname !== '/token') return json(res, 404, {})
    const uses = usesOf((drawn.token += 1))
    await slow(drawn.token % 2 === 0)
    const ticket = issue === 'signed token' ? signedTicket(uses) : `${randomUUID()}.${uses}`
    const body = { ticket, ...(issue === 'issue time' ? { issuedAt: Date.now() } : {}) }
    served.push(JSON.stringify(body))
    json(res, 200, body)
  }
  return { served, handle }
}

/** One target universe: a coupon is redeemable as often as its unspent ticket says; `vulnerable` checks, then acts. */
function couponApp(twin: Twin, log: string[]) {
  const spent = new Set<string>()
  const coupons = new Map<string, { balance: number; uses: number }>()
  return async (req: IncomingMessage, res: ServerResponse, raw: string): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    log.push(`${req.method} ${url.pathname}`)
    const sent = raw ? (JSON.parse(raw) as { ticket?: string; code?: string }) : {}
    if (req.method === 'POST' && url.pathname === '/coupons') {
      const ticket = readTicket(sent.ticket ?? '')
      if (!ticket?.uses || spent.has(ticket.id)) return json(res, 403, { error: 'ticket' })
      spent.add(ticket.id)
      const code = randomUUID()
      coupons.set(code, { balance: 100, uses: ticket.uses })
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

const drawOf = (issue: Issue, second: string): string => {
  const token = `user.fetch('${second}/token')`
  switch (issue) {
    case 'parallel draws':
      return `const [res] = await Promise.all([${token}, user.fetch('${second}/campaign')])`
    case 'first of two':
      return `const came = []
    await Promise.all([1, 2].map(async uses => came.push(await user.fetch('${second}/token?uses=' + uses))))
    const res = came[0]`
    default:
      return `const res = await ${token}`
  }
}

const scriptOf = (issue: Issue, second: string): string => {
  const draw = drawOf(issue, second)
  return `
  const user = kovo.user('member')
  await kovo.setup(async () => {
    ${draw}
    const { ticket } = await res.json()
    return (await (await user.fetch('/coupons', { method: 'POST', json: { ticket } })).json()).code
  })
  await kovo.probe(
    code => kovo.sync([1, 2].map(() => () => user.fetch('/redeem', { method: 'POST', json: { code } }))),
    { observe: code => user.fetch('/coupon?code=' + code) },
  )`
}

async function prove(t: TestContext, twin: Twin, issue: Issue, usesOf = (_n: number) => 1) {
  const live: string[] = []
  const forks: string[][] = []
  const target = await listen(t, couponApp(twin, live))
  const service = ticketService(issue, usesOf)
  const second = await listen(t, service.handle)
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const log: string[] = []
      forks.push(log)
      const server = await listen(t, couponApp(twin, log))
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
  const script = scriptOf(issue, second.origin)
  const out = await host.runProofScript({ oracle: 'serial_twin_race', script })
  const dump = JSON.stringify({ out, live, forks, served: service.served }, null, 1)
  assert.ok((counters.get('coding_prove.fork.race_twin_replay.second_origin_live') ?? 0) > 0, dump)
  assert.ok(forks.length >= 2 && forks.every(log => log.includes('POST /redeem')), dump)
  return { out, dump }
}

describe(
  'a race whose second-origin tickets are worth equal but not byte-equal',
  { concurrency: true },
  () => {
    for (const issue of ['bare', 'issue time', 'signed token', 'parallel draws'] as const) {
      const opaque = issue === 'signed token'
      it(`${issue}: ${opaque ? 'refuses' : 'confirms'} the check-then-act target`, async t => {
        const { out, dump } = await prove(t, 'vulnerable', issue)
        assert.equal(out.confirmed, !opaque, dump)
        if (opaque) assert.match(dump, /served the twins different values/)
      })
      it(`${issue}: rejects the atomic target`, async t => {
        const { out, dump } = await prove(t, 'clean', issue)
        assert.equal(out.confirmed, false, dump)
      })
      it(`${issue}: rejects the atomic target whose burst twin drew a two-use ticket`, async t => {
        const { out, dump } = await prove(t, 'clean', issue, n => (n % 2 === 0 ? 2 : 1))
        assert.equal(out.confirmed, false, dump)
      })
    }
    it('first of two: rejects the atomic target whose burst twin kept the two-use ticket', async t => {
      const { out, dump } = await prove(t, 'clean', 'first of two')
      assert.equal(out.confirmed, false, dump)
      assert.match(dump, /served the twins different values/)
    })
  },
)
