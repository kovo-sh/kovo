/** A coupon app with a check-then-act race, live and as an in-process lab fork universe (`LabForkPort`), for fork proofs. */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { createServer as createTlsServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import type { TestContext } from 'node:test'
import { labForkIds } from '../../src/server/core/ids/lab-ids.ts'
import type {
  LabForkPort,
  LabForkUniverse,
} from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import {
  forkOriginAt,
  type ForkOriginBase,
  forkOriginBase,
} from '../../src/server/runtime/lab/lab-fork-origin.ts'
import { pooledFork, independentForks, testForkSql } from './fork-db-ports.ts'
import { forkableAtS0 } from './forkable-at-s0.ts'

export type Twin = 'vulnerable' | 'clean'

/** One fake fork checkout: a host-minted id, a loopback origin and its teardown (the `LabForkUniverse` shape). */
export function forkUniverseOf(
  forkId: string,
  origin: string,
  dispose: () => Promise<void>,
): LabForkUniverse {
  const connection = {
    engine: 'sqlite',
    container: `kovo-lab-fork-${forkId}`,
    file: `/data/${forkId}.db`,
  } as const
  return pooledFork(
    {
      forkId: labForkIds.of(forkId),
      backend: 'sqlite_s0',
      origin,
      containerName: connection.container,
      fsSentinel: { kind: 'not_armed' },
      sql: testForkSql(connection),
    },
    dispose,
  )
}

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

export function json(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** One coupon universe: `vulnerable` checks-then-sets the redeemed flag across an await. Codes are `S_0`-seeded. */
export function couponApp(twin: Twin, canonicalHost: () => string, log: string[]) {
  const coupons = new Map<string, { balance: number; redeemed: boolean }>()
  let minted = 0
  return async (req: IncomingMessage, res: ServerResponse, raw: string): Promise<void> => {
    // The fork serves the canonical virtual host only: a dial that leaked the forwarder authority is misrouted.
    if (req.headers.host !== canonicalHost()) return json(res, 421, { error: 'misdirected' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    log.push(`${req.method} ${url.pathname}`)
    if (req.method === 'POST' && url.pathname === '/coupons') {
      // Deterministic per universe: every fresh fork of S_0 serves the SAME first code (only the fork tells twins apart).
      const code = `cpn-s0-seeded-${String(++minted).padStart(6, '0')}`
      coupons.set(code, { balance: 100, redeemed: false })
      return json(res, 201, { code })
    }
    if (url.pathname === '/coupon') {
      const c = coupons.get(url.searchParams.get('code') ?? '')
      return c ? json(res, 200, { coupon: { balance: c.balance } }) : json(res, 404, {})
    }
    if (req.method === 'POST' && url.pathname === '/redeem') {
      const c = coupons.get(String((JSON.parse(raw) as { code: unknown }).code))
      if (!c) return json(res, 404, {})
      const seen = c.redeemed
      if (twin === 'clean') c.redeemed = true
      await sleep(25)
      if (seen) return json(res, 409, { error: 'already_redeemed' })
      c.redeemed = true
      c.balance -= 10
      return json(res, 200, { ok: true })
    }
    return json(res, 404, {})
  }
}

type Handler = ReturnType<typeof couponApp>

/** Where one coupon server listens: the origin base a lab fork router derives, and its TLS material under `https:`. */
export interface CouponBind {
  readonly base: ForkOriginBase
  readonly tls: { readonly key: string; readonly cert: string } | null
}

const IPV4_HTTP: CouponBind = { base: forkOriginBase('http://127.0.0.1:1'), tls: null }

export async function listen(
  t: Pick<TestContext, 'after'>,
  handle: Handler,
  { base, tls }: CouponBind = IPV4_HTTP,
) {
  const onRequest = (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => void handle(req, res, raw).catch(() => json(res, 500, {})))
  }
  const server = tls ? createTlsServer(tls, onRequest) : createServer(onRequest)
  await new Promise<void>(r => server.listen(0, base.bind, r))
  let closing: Promise<void> | null = null
  const close = () =>
    (closing ??= new Promise<void>(r => {
      server.close(() => r())
      server.closeAllConnections()
    }))
  t.after(close)
  return { origin: forkOriginAt(base, (server.address() as AddressInfo).port), close }
}

/** A loopback fork universe port: every `fork()` boots a fresh coupon universe (`S_0`) on its own forwarder origin. */
export function couponForkPort(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  canonicalHost: () => string,
  bind: CouponBind = IPV4_HTTP,
) {
  const ledger = {
    checkouts: [] as string[],
    disposed: [] as string[],
    logs: new Map<string, string[]>(),
  }
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      const log: string[] = []
      ledger.logs.set(forkId, log)
      const server = await listen(t, couponApp(twin, canonicalHost, log), bind)
      ledger.checkouts.push(forkId)
      const dispose = async () => {
        ledger.disposed.push(forkId)
        await server.close()
      }
      return { kind: 'forked', fork: forkUniverseOf(forkId, server.origin, dispose) }
    }),
  }
  return { port, ledger }
}

/**
 * The forks of a {@link RACE_TWINS} proof, three per settled round in checkout order: the one its script met the
 * `kovo.sync` race on (nothing redeemed there), then one fresh fork per twin, each of which redeemed.
 */
export function assertRacedForks({
  checkouts,
  logs,
}: {
  readonly checkouts: readonly string[]
  readonly logs: ReadonlyMap<string, readonly string[]>
}): void {
  assert.ok(checkouts.length >= 3 && checkouts.length % 3 === 0, checkouts.join(','))
  assert.deepEqual(
    checkouts.map(id => logs.get(id)!.includes('POST /redeem')),
    checkouts.map((_, i) => i % 3 !== 0),
  )
}

export const RACE_TWINS = `
  const principal = kovo.personas.find(p => p.authenticated)
  const read = c => principal.fetch('/coupon?code=' + c.code)
  const redeem = c => () => principal.fetch('/redeem', { method: 'POST', json: { code: c.code } })
  await kovo.setup(() => principal.fetch('/coupons', { method: 'POST', json: {} }).then(r => r.json()))
  await kovo.probe(c => kovo.sync([redeem(c), redeem(c), redeem(c)]), { observe: read, params: { statePath: '/coupon/balance' } })
`
export const MEMBER = {
  member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer m-1' } },
}
