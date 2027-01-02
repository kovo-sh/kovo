// @kernel
/**
 * Economic conservation: every balance read of both twins must read the SAME object, including when a request header
 * (`X-Ledger-Slot`, an org selector) picks the wallet behind one path. A burst twin whose reads select another wallet
 * than its debits move shows a zero delta on a correct ledger, which is never a lost update. Two layers:
 *   - the pure kernel over sealed exchanges (all burst reads, or one tail read, on another slot);
 *   - a `kovo.sync` probe end to end over loopback forks of an ATOMIC wallet app whose slot listing has no
 *     stable order, so `slots[0]` names another wallet in the burst fork than in the serial fork.
 * Each has its positive twin: the same slot on every read still confirms a real lost update.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import {
  boundForkUniverse,
  independentForks,
  pooledFork,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const JSON_H = { 'content-type': 'application/json' }
type Headers = Readonly<Record<string, string>>
const ex = (id: string, seq: number, o: Partial<WitnessedWireExchange>): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: 'https://app.target.test',
    method: 'GET',
    path: '/api/v1/balance',
    status: 200,
    principal: 'member',
    credentialFingerprint: 'fp-member',
    responseHeaders: JSON_H,
    ...o,
  })
const slot = (id: string): Headers => ({ 'X-Ledger-Slot': id })
const read = (id: string, seq: number, requestHeaders: Headers, balance: number) =>
  ex(id, seq, { requestHeaders, responseBody: JSON.stringify({ balance }) })
const debit = (id: string, seq: number) =>
  ex(id, seq, {
    method: 'POST',
    path: '/api/v1/debit',
    requestHeaders: { ...JSON_H, ...slot('w_1') },
    requestBody: '{"amount":10}',
    responseBody: '{"ok":true}',
  })

/** Serial twin: slot w_1 goes 100 -> 80 over two debits. The burst's reads carry `burst` / `tail` headers. */
const twins = (burst: Headers, burstEnd: number, tail = burst): EconomicConservationInput => ({
  leafPath: 'json:$.balance',
  zeroInterveningMutations: true,
  serialTwin: {
    before: read('s-before', 1, slot('w_1'), 100),
    mutations: [debit('s-m0', 2), debit('s-m1', 3)],
    after: read('s-after', 4, slot('w_1'), 80),
    afterConfirm: read('s-tail', 5, slot('w_1'), 80),
  },
  concurrentBurst: {
    concurrency: 2,
    before: read('b-before', 20, burst, 100),
    mutations: [debit('b-m0', 21), debit('b-m1', 22)],
    after: read('b-after', 23, burst, burstEnd),
    afterConfirm: read('b-tail', 24, tail, burstEnd),
  },
})

describe('economic conservation kernel: reads bind the header-selected object', () => {
  it('burst reads of another header-selected wallet never confirm a lost update', () => {
    const v = evaluateEconomicConservation(twins(slot('w_2'), 100))
    assert.equal(v.confirmed, false, JSON.stringify(v))
  })

  it('a tail read of another header-selected wallet never settles the after read', () => {
    const v = evaluateEconomicConservation(twins(slot('w_1'), 90, slot('w_2')))
    assert.equal(v.confirmed, false, JSON.stringify(v))
  })

  it('positive twin: a lost update read on one wallet still confirms', () => {
    const v = evaluateEconomicConservation(twins(slot('w_1'), 90))
    assert.deepEqual([v.confirmed, v.subRule], [true, 'lost_update'], JSON.stringify(v))
  })

  it('positive twin: per-request trace ids on the reads never veto a lost update', () => {
    const traced = (id: string) => ({ ...slot('w_1'), 'x-request-id': id })
    const v = evaluateEconomicConservation(twins(traced('r-1'), 90, traced('r-2')))
    assert.deepEqual([v.confirmed, v.subRule], [true, 'lost_update'], JSON.stringify(v))
  })
})

/** A confirming round whose twins each made their own card; every read also names a card in `X-Card`. */
function ownCardRound(burstCard: (own: string) => string): EconomicConservationInput {
  interface Twin {
    readonly binding: { readonly token: string }
    readonly before: { requestHeaders?: Headers }
    readonly after: { requestHeaders?: Headers }
    readonly afterConfirm?: { requestHeaders?: Headers }
  }
  interface Round {
    readonly serialTwin: Twin
    readonly concurrentBurst: Twin
  }
  const url = new URL('./parity/corpus/conservation-own-object-path-id-tp.json', import.meta.url)
  const { c23Pins } = JSON.parse(readFileSync(url, 'utf8')) as {
    readonly c23Pins: readonly { readonly side: string; readonly request: { input: Round } }[]
  }
  const { input } = c23Pins.find(p => p.side === 'tp')!.request
  const { serialTwin: s, concurrentBurst: b } = input
  for (const [t, card] of [
    [s, s.binding.token],
    [b, burstCard(b.binding.token)],
  ] as const)
    for (const r of [t.before, t.after, t.afterConfirm])
      if (r !== undefined) r.requestHeaders = { ...r.requestHeaders, 'X-Card': card }
  return brandWitnessed(input) as unknown as EconomicConservationInput
}

describe('economic conservation kernel: own-object twins that name their card in a read header', () => {
  it("positive twin: each twin's own server-minted id is one selector, so a real race still confirms", () => {
    const v = evaluateEconomicConservation(ownCardRound(own => own))
    assert.equal(v.confirmed, true, JSON.stringify(v))
  })

  it('burst reads that name any other card never confirm', () => {
    const v = evaluateEconomicConservation(ownCardRound(() => 'card_of_someone_else'))
    assert.deepEqual([v.confirmed, v.rejectedBy], [false, 'read_binding_mismatch'])
  })
})

async function listen(t: TestContext, handler: RequestListener) {
  const server = createServer(handler)
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  let closing: Promise<void> | null = null
  const close = () =>
    (closing ??= new Promise<void>(r => {
      server.close(() => r())
      server.closeAllConnections()
    }))
  t.after(close)
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

type Ledger = 'atomic' | 'lost_update'

/** Two wallets behind one path, picked by `X-Ledger-Slot`; `slots` is the order this instance lists them in. */
function ledgerApp(kind: Ledger, slots: readonly string[], seen: string[]): RequestListener {
  const balances = new Map(slots.map(s => [s, 100]))
  return (req, res) => {
    req.resume()
    req.on('end', async () => {
      const reply = (status: number, body: unknown) => {
        res.writeHead(status, JSON_H)
        res.end(JSON.stringify(body))
      }
      const id = String(req.headers['x-ledger-slot'])
      const balance = balances.get(id)
      seen.push(`${req.method} ${req.url} ${id}`)
      if (req.method === 'POST' && req.url === '/sessions') return reply(201, { slots })
      if (balance === undefined) return reply(404, { error: 'none' })
      if (req.method === 'GET' && req.url === '/balance') return reply(200, { balance })
      if (req.method !== 'POST' || req.url !== '/debit') return reply(404, { error: 'none' })
      if (kind === 'atomic') balances.set(id, balance - 10)
      await new Promise<void>(r => setTimeout(r, 25))
      if (kind === 'lost_update') balances.set(id, balance - 10)
      return reply(200, { ok: true })
    })
  }
}

/** Proves a race whose reads select `readSlot`; each fork is one fresh app, the slot order alternating per fork. */
async function proveRace(t: TestContext, kind: Ledger, readSlot: string) {
  const live = await listen(t, (_req, res) => res.writeHead(200, JSON_H).end('{}'))
  const seen: string[] = []
  let checkouts = 0
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      // A round meets its race on fork 0, then runs the burst twin on fork 1 and the serial twin on fork 2.
      const slots = checkouts++ % 2 === 1 ? ['w_2', 'w_1'] : ['w_1', 'w_2']
      const server = await listen(t, ledgerApp(kind, slots, seen))
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      const container = `kovo-lab-fork-${forkId}`
      const fork = pooledFork(
        {
          forkId: labForkIds.of(forkId),
          backend: 'sqlite_s0',
          origin: server.origin,
          containerName: container,
          fsSentinel: { kind: 'not_armed' },
          sql: testForkSql({ engine: 'sqlite', container, file: `/data/${forkId}.db` }),
        },
        server.close,
      )
      return { kind: 'forked', fork }
    }),
  }
  const rt = await createSeamScanRuntime({
    target: live.origin,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
    forkUniverse: boundForkUniverse(port),
  })
  t.after(() => rt.dispose())
  const script = `
    const member = kovo.user('member')
    const read = s => member.fetch('/balance', { headers: { 'X-Ledger-Slot': ${readSlot} } })
    const debit = () =>
      member.fetch('/debit', { method: 'POST', headers: { 'X-Ledger-Slot': 'w_1' }, json: { amount: 10 } })
    await kovo.setup(() => member.fetch('/sessions', { method: 'POST', json: {} }).then(r => r.json()))
    await kovo.probe(() => kovo.sync([debit, debit]), { observe: read })`
  const out = await rt.kernel.runProofScript({ oracle: 'universal', script })
  return { out, seen, dump: JSON.stringify([out, seen], null, 1) }
}

describe('a kovo.sync probe over loopback forks: reads bind the header-selected object', () => {
  it('an atomic ledger whose twins read two header-selected wallets never confirms', async t => {
    const r = await proveRace(t, 'atomic', 's.slots[0]')
    // The scenario really ran: both wallets were read, and only w_1 was ever debited.
    for (const hop of ['GET /balance w_1', 'GET /balance w_2', 'POST /debit w_1'])
      assert.ok(r.seen.includes(hop), r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'read_binding_mismatch', r.dump)
  })

  it('the same atomic ledger read on one wallet is conserved', async t => {
    const r = await proveRace(t, 'atomic', "'w_1'")
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'burst_conserved', r.dump)
  })

  it('positive twin: a check-then-act ledger read on one wallet still confirms', async t => {
    const r = await proveRace(t, 'lost_update', "'w_1'")
    assert.equal(r.out.confirmed, true, r.dump)
  })
})
