/**
 * PPIR-W0 (Track A2): the recall-safe `mixed_op_race` causal veto guard, live and with zero internal mocks (real
 * `createSeamScanRuntime` -> `CodingProveHost` -> 127.0.0.1 loopback -> sealed host facts -> kernel).
 *
 *   - The causal request states a `single_winner` invariant, so the veto judges only single-winner rounds: a two-seat
 *     quota overrun (`allowedLimit: 2`) lawfully has two sequential winners and keeps its legacy confirmation.
 *   - A script that marks no readback keeps its confirmation: the host reads the raced target around each run itself.
 *   - The atomic clean twin of either limit, and a served write inside the burst window (refused before any kernel), never confirm (0 FP).
 * The producer's `ledgerWriteFloor` alignment is pinned in `prove-causal-race-producer.test.ts`.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

interface AppOptions {
  readonly seats: number
  readonly atomic?: boolean
}

/** A `seats`-seat signup: the seat count is checked, then (after an await) taken; `atomic` takes it before awaiting. */
async function signupApp(t: TestContext, opts: AppOptions): Promise<string> {
  let members: string[] = []
  let taken = 0
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, value: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const json = (raw ? JSON.parse(raw) : {}) as Record<string, unknown>
      if (req.method === 'POST' && path === '/reset') {
        members = []
        taken = 0
        return send(201, { ok: true })
      }
      if (req.method === 'GET' && (path === '/members' || path === '/register'))
        return send(200, { members })
      if (req.method === 'POST' && path === '/note') return send(201, { ok: true })
      if (req.method === 'POST' && path === '/register')
        return void (async () => {
          const full = taken >= opts.seats
          if (opts.atomic && !full) taken += 1
          await sleep(25)
          if (full) return send(409, { error: 'no_seat' })
          if (!opts.atomic) taken += 1
          members.push(String(json['name']))
          return send(200, { ok: true })
        })()
      return send(404, { error: 'nf' })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(
    () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

const REGISTER = `() => kovo.user(a.id).fetch('/register',
  { method: 'POST', json: { event, name: kovo.mint('mutationCanary', { format: 'slug' }) } })`

interface ScriptOptions {
  readonly limit: number
  /** Whether the script marks its own `/members` readback (else the host reads the raced target itself). */
  readonly observed?: boolean
  /** Extra hops inside the burst's window. */
  readonly inWindow?: string
}

/** `limit + 1` identical signups on a fresh state per twin: the host runs the sequential twin, then the burst. */
function raceScript({ limit, observed = true, inWindow = '' }: ScriptOptions): string {
  const arms = Array.from({ length: limit + 1 }, () => REGISTER)
  return `
    const [a] = kovo.personas
    await kovo.setup(async () => {
      const event = kovo.mint('mutationCanary')
      await kovo.user(a.id).fetch('/reset', { method: 'POST', json: { event } })
      return event
    })
    await kovo.probe(async event => { await kovo.sync([${arms.join(', ')}]); ${inWindow} }, {
      ${observed ? "observe: () => kovo.user(a.id).fetch('/members')," : ''}
      params: { invariant: 'count_exceeds_serial', allowedLimit: ${limit} },
    })`
}

async function proveRace(t: TestContext, app: AppOptions, script: ScriptOptions) {
  const rt = await createSeamScanRuntime({
    target: await signupApp(t, app),
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'protocol_state',
    mode: 'mixed_op_race',
    script: raceScript(script),
  })
  const marker = 'coding_prove.causal_race.'
  const causal = Object.entries(rt.counters()).flatMap(([k, n]) =>
    n > 0 && k.includes(marker) ? [k.slice(k.indexOf(marker) + marker.length)] : [],
  )
  return { out, causal, why: JSON.stringify({ out, causal }) }
}

describe('PPIR-W0 A2: the causal veto judges single-winner rounds only', () => {
  it('single winner: a one-seat overrun confirms through the armed causal race', async t => {
    const { out, causal, why } = await proveRace(t, { seats: 1 }, { limit: 1 })
    assert.equal(out.confirmed, true, why)
    assert.deepEqual(causal, ['confirmed'], why)
  })

  it('recall: a two-seat overrun (allowedLimit 2) keeps its confirmation, never judged single-winner', async t => {
    const { out, causal, why } = await proveRace(t, { seats: 2 }, { limit: 2 })
    assert.equal(out.confirmed, true, why)
    assert.deepEqual(causal, [], why)
  })

  for (const seats of [1, 2])
    it(`clean twin: an atomic ${seats}-seat signup never confirms (0 FP)`, async t => {
      const { out, why } = await proveRace(t, { seats, atomic: true }, { limit: seats })
      assert.equal(out.confirmed, false, why)
      assert.equal(out.reasonCode, 'mixed_op_race_parallel_within_limit', why)
    })
})

describe('PPIR-W0 A2: a round whose script marks no readback keeps its confirmation', () => {
  it('recall: the host brackets the raced target itself, and the causal race arms on that', async t => {
    const { out, causal, why } = await proveRace(t, { seats: 1 }, { limit: 1, observed: false })
    assert.equal(out.confirmed, true, why)
    assert.deepEqual(causal, ['confirmed'], why)
  })
})

describe('PPIR-W0 A2: a served write inside the burst window', () => {
  it('FP: the host refuses the round before any kernel leaf judges it', async t => {
    const inWindow = `await kovo.user(a.id).fetch('/note', { method: 'POST', json: { n: 1 } })`
    const { out, causal, why } = await proveRace(t, { seats: 1 }, { limit: 1, inWindow })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'sandbox_api_misuse', why)
    assert.match(out.hint ?? '', /ONE kovo\.sync\(\[\.\.\.\]\) barrier and send nothing else/, why)
    assert.deepEqual(causal, [], why)
  })
})
