/**
 * An order app with a check-then-act payment, for race-fork replay proofs: every order id and session is a fresh UUID, so
 * no value one universe served exists in another (`coupon-fork-lab.ts` serves the same `S_0`-seeded code on every fork).
 * The clean twin claims the order before its first await.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { TestContext } from 'node:test'
import type { LabForkPort } from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import { forkUniverseOf, json, listen, MEMBER, type Twin } from './coupon-fork-lab.ts'
import { boundForkUniverse, independentForks } from './fork-db-ports.ts'
import { forkableAtS0 } from './forkable-at-s0.ts'
import { createSeamScanRuntime } from './seam-scan-runtime.ts'

const HANDLER_MS = 25
const BEARER = MEMBER.member.headers.authorization

/** One order universe. A session (`sid` cookie or `x-session` header) counts only where it was issued. */
export function voucherApp(twin: Twin, log: string[] = [], bearer: string = BEARER) {
  const sessions = new Set<string>()
  const orders = new Map<string, { balance: number; paid: boolean }>()
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const { pathname } = new URL(req.url ?? '/', 'http://loopback')
    const reply = (status: number, value: unknown): void => {
      log.push(`${req.method} ${pathname} ${status}`)
      json(res, status, value)
    }
    if (pathname === '/api/login') {
      const sid = randomUUID()
      sessions.add(sid)
      res.setHeader('set-cookie', `sid=${sid}; Path=/; HttpOnly`)
      return reply(200, { ticket: sid })
    }
    const sent = [
      ...(req.headers.cookie ?? '').split('; ').map(c => c.replace('sid=', '')),
      String(req.headers['x-session'] ?? ''),
    ]
    const known = [req.headers.authorization, `Bearer ${req.headers['x-fixture-session']}`]
    if (!known.includes(bearer) && !sent.some(s => sessions.has(s)))
      return reply(401, { error: 'session' })
    if (req.method === 'POST' && pathname === '/orders') {
      const id = randomUUID()
      orders.set(id, { balance: 100, paid: false })
      return reply(201, { id })
    }
    const [, , id = '', op] = pathname.split('/')
    const order = orders.get(id)
    if (order === undefined) return reply(404, { error: 'not_found' })
    if (req.method === 'GET') return reply(200, { order: { balance: order.balance } })
    if (op !== 'pay') return reply(404, { error: 'not_found' })
    const seen = order.paid
    if (twin === 'clean') order.paid = true
    await new Promise(done => setTimeout(done, HANDLER_MS))
    if (seen) return reply(409, { error: 'already_paid' })
    order.paid = true
    order.balance -= 10
    return reply(200, { ok: true })
  }
}

/** The order app live, and as a lab fork universe whose every fork boots its own (`logs`: one per fork, in order). */
export async function voucherLab(t: Pick<TestContext, 'after'>, twin: Twin) {
  const live: string[] = []
  const logs: string[][] = []
  const { origin } = await listen(t, voucherApp(twin, live))
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const log: string[] = []
      logs.push(log)
      const server = await listen(t, voucherApp(twin, log))
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      return { kind: 'forked', fork: forkUniverseOf(forkId, server.origin, server.close) }
    }),
  }
  return { origin, live, logs, forkUniverse: boundForkUniverse(port) }
}

/** Prove `script` as `serial_twin_race` on a fresh lab of `twin` through the real seam, broker and kernel. */
export async function proveVoucherRace(t: TestContext, twin: Twin, script: string) {
  const { origin, live, logs, forkUniverse } = await voucherLab(t, twin)
  const rt = await createSeamScanRuntime({ target: origin, personas: MEMBER, forkUniverse })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'serial_twin_race', script })
  return { out, live, logs, counters: rt.counters(), dump: JSON.stringify([out, logs], null, 1) }
}

/** The raced payment of the order `s.id` as the script variable `who`; `params`: the probe's settlement params. */
export const racePayment = (who: string, params = '{}'): string => `
  await kovo.probe(
    s => kovo.sync([1, 2].map(() => () => ${who}.fetch('/orders/' + s.id + '/pay', { method: 'POST', json: {} }))),
    { observe: s => ${who}.fetch('/orders/' + s.id), params: ${params} },
  )`
