/**
 * PPIR-W0 (Track A1): the `mixed_op_race` quiet-window ledger floor, end to end and at the corpus pin.
 *
 * The race producer declares only non-read writes as the leaf's `otherWrites`, so an undeclared poisoning exchange
 * inside a run window (a GET rotating a `Set-Cookie` session, a `302` GET, an aborted status-0 write) used to leave the
 * window open. The sealer now floors every unnamed poisoning ledger exchange (`ledgerPoisonArms`) and the adapter
 * fails closed (`causal_effect_unwitnessed` / `intervening_mutations_not_excluded`) unless each one's sealed host span
 * lies outside every run's outer span.
 *
 *   - Live slice (<5s, $0, zero internal mocks): real `createSeamScanRuntime` -> `CodingProveHost` -> live 127.0.0.1
 *     loopback -> sealed host facts -> `kernel.evaluateCausalProof`, on a role-tagged `protocol_state` /
 *     `mixed_op_race` script. TP: a check-then-act invite redeemed twice by the burst confirms through the armed causal
 *     race. FP: the same burst followed, inside its window, by a session-rotating GET never confirms (the kernel's own
 *     typed reason, relayed); before PPIR-W0 the causal race confirmed it.
 *   - Corpus pin `r305-ppir-w0-race-quiet-poisoning-write-fp`: every pin settles to its pinned verdict and reason.
 *   - Corpus pin `r305-ppir-w0-race-quiet-kernel-b5eba5bc1c38-fp` (the sequential twin's interior): each FP twin is
 *     rejected by the quiet-window guard itself, not by an unrelated earlier veto; its after-runs TP twin confirms.
 *   - A null-status exchange never projects, so its ledger is `ledger_unsealed` (fail closed before any adapter).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

/**
 * A single-use invite checked, then (after an await) spent: two parallel registrations both commit. `/session` is a
 * session touch that rotates the session cookie, a poisoning read the race producer never declares as a write. The
 * cookie is scoped to `cookiePath`: `/session` keeps it off the `/members` readbacks (so the quiet-window guard itself
 * must veto), `/` lets the jar attach it to the burst's settled read (c60-96d53360f6 G1 jar-cookie plane).
 */
async function inviteApp(t: TestContext, cookiePath: string): Promise<string> {
  let members: string[] = []
  let used = false
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, value: unknown, headers: Record<string, string> = {}) => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(value))
      }
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const json = (raw ? JSON.parse(raw) : {}) as Record<string, unknown>
      if (req.method === 'POST' && path === '/reset') {
        members = []
        used = false
        return send(201, { ok: true })
      }
      if (req.method === 'GET' && path === '/members') return send(200, { members })
      if (req.method === 'GET' && path === '/session')
        return send(
          200,
          {},
          { 'set-cookie': `sid=${randomBytes(6).toString('hex')}; Path=${cookiePath}` },
        )
      if (req.method === 'POST' && path === '/register')
        return void (async () => {
          const seen = used
          await sleep(25)
          if (seen) return send(409, { error: 'invite_used' })
          used = true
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
  { method: 'POST', json: { name: kovo.mint('mutationCanary', { format: 'slug' }) } })`
/** One role-tagged run on a fresh state: baseline read, the writes, optional extra hops, settled read. */
const run = (writes: string, extra = '') =>
  [
    `kovo.bind({ freshState: await kovo.user(a.id).fetch('/reset', { method: 'POST', json: { nonce: kovo.mint('mutationCanary') } }) })`,
    `kovo.bind({ beforeRead: await kovo.user(a.id).fetch('/members') })`,
    writes,
    extra,
    `kovo.bind({ afterRead: await kovo.user(a.id).fetch('/members') })`,
  ].join('\n')
/** A sequential single-winner twin, then the barrier-released burst (with `extra` inside the burst's window). */
const raceScript = (extra: string) =>
  [
    'const [a] = kovo.personas',
    `kovo.bind({ params: { invariant: 'count_exceeds_serial', allowedLimit: 1 } })`,
    run(
      `kovo.bind({ serial: [await (${REGISTER})()] })\nkovo.bind({ serial: [await (${REGISTER})()] })`,
    ),
    run(`kovo.bind({ parallel: await kovo.sync([${REGISTER}, ${REGISTER}]) })`, extra),
  ].join('\n')

async function proveRace(t: TestContext, extra: string, cookiePath = '/session') {
  const rt = await createSeamScanRuntime({
    target: await inviteApp(t, cookiePath),
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'protocol_state',
    mode: 'mixed_op_race',
    script: raceScript(extra),
  })
  const counters = Object.entries(rt.counters()).filter(
    ([k, n]) => k.includes('causal_race') && n > 0,
  )
  return { out, counters: counters.map(([k]) => k) }
}

describe('PPIR-W0 live: CodingProveHost -> loopback -> seal -> evaluateCausalProof', () => {
  it('TP: a quiet-window double redemption confirms through the armed causal race', async t => {
    const { out, counters } = await proveRace(t, '')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(
      counters.some(k => k.endsWith('coding_prove.causal_race.confirmed')),
      JSON.stringify(counters),
    )
  })

  it('FP: a session-rotating GET inside the burst window fails closed (0 FP)', async t => {
    const { out, counters } = await proveRace(t, `await kovo.user(a.id).fetch('/session')`)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(
      counters.some(k => k.endsWith('coding_prove.causal_race.vetoed.causal_effect_unwitnessed')),
      JSON.stringify(counters),
    )
    assert.match(out.hint ?? '', /adapter:intervening_mutations_not_excluded/, JSON.stringify(out))
  })

  it('FP: a root-path session rotation re-cookies the burst readback and fails closed earlier (0 FP)', async t => {
    // c60-96d53360f6 G1: the broker attaches the rotated jar cookie to the burst's settled read, so it is no longer the
    // first run's same-request readback twin and the oracle refuses before any causal race arms.
    const { out, counters } = await proveRace(t, `await kovo.user(a.id).fetch('/session')`, '/')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'mixed_op_race_readback_mismatch', JSON.stringify(out))
    assert.deepEqual(counters, [], JSON.stringify(counters))
  })
})

interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly rejectCode?: string
    readonly reason?: string
  }
}
const CASE = 'r305-ppir-w0-race-quiet-poisoning-write-fp'
const loadCorpus = (id: string) =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
    readonly id: string
    readonly side: string
    readonly causalSealerPins: readonly SealerPin[]
  }
const corpus = loadCorpus(CASE)

describe(`PPIR-W0 corpus pin ${CASE}`, () => {
  const kernel = createKernel()
  it('is a rejecting FP case with paired TP and FP sealer pins', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.deepEqual([...new Set(corpus.causalSealerPins.map(p => p.side))].sort(), ['fp', 'tp'])
  })
  for (const pin of corpus.causalSealerPins)
    it(`${pin.side} ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
      if (r.ok) return
      assert.equal(r.rejectCode, pin.expected.rejectCode)
      assert.ok('reason' in r.unsat, JSON.stringify(r.unsat))
      assert.equal(r.unsat.reason, pin.expected.reason)
    })

  it('a null-status (statusless) exchange never projects: the whole ledger is unsealed', () => {
    const tp = corpus.causalSealerPins.find(p => p.side === 'tp')!.request
    assert.ok(tp.family === 'mixed_op_race')
    const write = {
      ...tp.ledger[1]!,
      status: null,
      responseBody: null,
      exchangeId: 'ex-x',
      seq: 99,
    }
    const r = kernel.evaluateCausalProof({ ...tp, ledger: [...tp.ledger, write] })
    assert.equal(r.ok, false)
    assert.ok(!r.ok && 'reason' in r.unsat, JSON.stringify(r))
    assert.equal(r.unsat.reason, 'ledger_unsealed')
  })
})

const TWIN_CASE = 'r305-ppir-w0-race-quiet-kernel-b5eba5bc1c38-fp'

describe(`PPIR-W0 corpus pin ${TWIN_CASE}`, () => {
  const kernel = createKernel()
  const twin = loadCorpus(TWIN_CASE)
  it('holds the after-runs TP twin and both twin-interior FP pins', () => {
    assert.equal(twin.id, TWIN_CASE)
    assert.equal(twin.side, 'fp')
    const ids = twin.causalSealerPins.map(p => `${p.side} ${p.id}`)
    for (const id of [
      'tp r305-ppir-w0-twin-quiet-poisoning-after-runs-tp',
      'fp r305-ppir-w0-twin-interior-set-cookie-get',
      'fp r305-ppir-w0-twin-interior-redirect-get',
    ])
      assert.ok(ids.includes(id), `${id} missing from ${JSON.stringify(ids)}`)
  })
  // The guard is asserted as literals, not read back from the pin's own `expected`.
  for (const pin of twin.causalSealerPins)
    it(`${pin.side} ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.side === 'tp', JSON.stringify(r))
      if (r.ok) return
      assert.equal(r.rejectCode, 'causal_effect_unwitnessed')
      assert.ok('reason' in r.unsat, JSON.stringify(r.unsat))
      assert.equal(r.unsat.reason, 'intervening_mutations_not_excluded')
    })
})
