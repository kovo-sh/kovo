/**
 * PGT-E4: the causal `mixed_op_race` host producer assembles a `MixedOpRaceCausalRequest` (single-winner invariant)
 * from a round's recorded race choreography (fresh-state runs, a host-released `kovo.sync`, a sequential twin, whole
 * baseline / settled readbacks, 128-bit host canary mints) that the untouched `createKernel().evaluateCausalProof`
 * confirms; the clean twin (the burst also had a single winner) is refused by the kernel, and a burst with no host
 * release attestation is never armed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { BurstRelease } from '../src/server/verify/coding-prove/prove-burst.ts'
import {
  buildMixedOpRaceCausalRequest,
  type RaceCausalRound,
} from '../src/server/verify/coding-prove/prove-causal-race-producer.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const COUPON = '/api/coupons/c-1'
const HEX = '0123456789abcdef'
/** A 32-hex-digit (128-bit) host canary, distinct per seed. */
const canary = (seed: number): string => {
  let v = ''
  for (let i = 0; i < 32; i++) v += HEX[(seed * 7 + i * 13 + ((i * i) % 5)) % 16]
  return v
}
const mintOf = (seed: number): HostDeltaMint => ({
  kind: 'string',
  mintId: `h-${seed}`,
  alphabet: HEX,
  length: 32,
  value: canary(seed),
})

interface Spec {
  readonly method: string
  readonly path: string
  readonly status: number
  readonly role: string
  readonly body?: unknown
  readonly res: unknown
  readonly handles?: readonly string[]
}
const fresh = (n: number): Spec => ({
  method: 'POST',
  path: '/api/coupons',
  status: 201,
  role: 'freshState',
  body: { slot: n },
  res: { id: 'c-1' },
})
const state = (seeds: readonly number[]): Spec => ({
  method: 'GET',
  path: COUPON,
  status: 200,
  role: 'readback',
  res: { redemptions: seeds.map(n => ({ note: canary(n) })) },
})
const redeem = (seed: number, status: number, role: 'parallel' | 'serial'): Spec => ({
  method: 'POST',
  path: `${COUPON}/redeem`,
  status,
  role,
  body: { note: canary(seed) },
  res: status === 200 ? { ok: true } : { error: 'already_redeemed' },
  handles: [`h-${seed}`],
})

function recorded(specs: readonly Spec[]): RecordedProveExchange[] {
  return specs.map((s, i) => {
    const requestBody = s.body === undefined ? undefined : JSON.stringify(s.body)
    return {
      exchangeId: `ex-${i + 1}`,
      seq: i + 1,
      origin: ORIGIN,
      method: s.method,
      path: s.path,
      pathAndQuery: s.path,
      query: {},
      rawRequestUrl: `${ORIGIN}${s.path}`,
      rawRequestHeaders: {},
      rawRequestBody: requestBody,
      requestHeaders: {
        accept: 'application/json',
        origin: ORIGIN,
        cookie: 'sid=attacker',
        ...(requestBody === undefined ? {} : { 'content-type': 'application/json' }),
      },
      requestBody,
      requestJson: s.body ?? null,
      status: s.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(s.res),
      responseJson: s.res,
      actorPersona: 'attacker',
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      roleTag: s.role,
      usedHandles: s.handles ?? [],
    }
  })
}

/**
 * Burst run: ex-1 setup, ex-2 baseline, ex-3 / ex-4 released together, ex-5 settled; sequential twin: ex-6 setup,
 * ex-7 baseline, ex-8 then ex-9 one by one, ex-10 settled. Host ticks: serial (sent, done) pairs, the burst release
 * tick strictly before both burst sends, both burst sends before either completes.
 */
function round(burstWinners: readonly number[] = [11, 12]): RaceCausalRound {
  const specs: Spec[] = [
    fresh(1),
    { ...state([]), role: 'beforeRead' },
    redeem(11, 200, 'parallel'),
    redeem(12, burstWinners.includes(12) ? 200 : 409, 'parallel'),
    { ...state(burstWinners), role: 'afterRead' },
    fresh(2),
    { ...state([]), role: 'beforeRead' },
    redeem(13, 200, 'serial'),
    redeem(14, 409, 'serial'),
    { ...state([13]), role: 'afterRead' },
  ]
  const ticks: readonly (readonly [number, number])[] = [
    [1, 2],
    [3, 4],
    [6, 8],
    [7, 9],
    [10, 11],
    [12, 13],
    [14, 15],
    [16, 17],
    [18, 19],
    [20, 21],
  ]
  const xs = recorded(specs)
  const ledger: RawFactExchangeInput[] = xs.map((ex, i) => ({
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    actorPersona: ex.actorPersona,
    status: ex.status,
    requestHeaders: ex.requestHeaders,
    requestBody: ex.requestBody ?? null,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.responseBody,
    sentOrder: ticks[i]![0],
    doneOrder: ticks[i]![1],
  }))
  const releases: BurstRelease[] = [{ releaseTick: 5, exchangeIds: ['ex-3', 'ex-4'] }]
  return {
    exchanges: xs,
    ledger,
    canaryMints: new Map([11, 12, 13, 14].map(n => [`h-${n}`, mintOf(n)] as const)),
    releases,
    freshStateOf: setup => `fresh:${setup.exchangeId}`,
    batchId: 'run-1:r1:causal-race',
  }
}

const AUDIT: Spec = {
  method: 'POST',
  path: '/api/audit',
  status: 201,
  role: 'setup',
  body: { kind: 'note' },
  res: {},
}

/** Appends one un-run exchange (`ex-11`) with the given host (sent, done) stamps to both the round and its ledger. */
function withOtherWrite(
  r: RaceCausalRound,
  [sent, done]: readonly [number, number],
  spec: Spec = AUDIT,
  responseHeaders: Readonly<Record<string, string>> = {},
): RaceCausalRound {
  const [recordedEx] = recorded([spec])
  assert.ok(recordedEx)
  const ex = {
    ...recordedEx,
    responseHeaders: { ...recordedEx.responseHeaders, ...responseHeaders },
  }
  const other = { ...ex, exchangeId: 'ex-11', seq: 11 }
  const fact: RawFactExchangeInput = {
    exchangeId: other.exchangeId,
    seq: other.seq,
    origin: other.origin,
    method: other.method,
    pathAndQuery: other.pathAndQuery,
    actorPersona: other.actorPersona,
    status: other.status,
    requestHeaders: other.requestHeaders,
    requestBody: other.requestBody ?? null,
    responseHeaders: other.responseHeaders,
    responseBody: other.responseBody,
    sentOrder: sent,
    doneOrder: done,
  }
  return { ...r, exchanges: [...r.exchanges, other], ledger: [...r.ledger, fact] }
}

function armed(r: RaceCausalRound) {
  const arming = buildMixedOpRaceCausalRequest(r)
  assert.equal(arming.kind, 'armed', JSON.stringify(arming))
  assert.ok(arming.kind === 'armed')
  return arming.request
}

describe('prove-causal-race-producer', () => {
  test('two burst winners against a single-winner sequential twin confirm through evaluateCausalProof', () => {
    const request = armed(round())
    assert.deepEqual(request.racers, ['ex-3', 'ex-4'])
    assert.deepEqual(request.twins, [['ex-8', 'ex-9']])
    assert.deepEqual(request.race.barrierOverlap, { kind: 'host_barrier', releaseTick: 5 })
    assert.deepEqual(request.race.otherWrites, [])
    const inv = request.race.invariant
    assert.equal(inv.kind, 'single_winner')
    assert.equal(inv.burst.baseline.kind, 'whole')
    assert.equal(inv.burst.settled.kind, 'whole')
    const r = kernel.evaluateCausalProof(request)
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.family, 'mixed_op_race')
    assert.equal(r.verdict.reason, 'causal_proof_confirmed')
  })

  test('clean twin: the sealed ledger shows one winner even when the round summary shows two', () => {
    const clean = round([11])
    const exchanges = round().exchanges.map(ex =>
      ex.exchangeId === 'ex-4' ? { ...ex, method: 'PUT', requestBody: '' } : ex,
    )
    const request = armed({ ...clean, exchanges })
    const [first, second] = request.race.invariant.burst.slots
    const ledgerSlot = clean.ledger.find(fact => fact.exchangeId === 'ex-4')
    assert.ok(first && second && ledgerSlot)
    assert.equal(second.id, ledgerSlot.exchangeId)
    assert.equal(second.operationKey, first.operationKey)
    assert.equal(second.requestText, ledgerSlot.requestBody)
    assert.equal(second.outcome.status, ledgerSlot.status)
    const settled = request.race.invariant.burst.settled
    assert.ok(settled.kind === 'whole' && settled.document.kind === 'json')
    assert.deepEqual(settled.document.root, state([11]).res)
    const r = kernel.evaluateCausalProof(request)
    assert.equal(r.ok, false, JSON.stringify(r))
    assert.ok(!r.ok)
    assert.equal(r.rejectCode, 'causal_effect_unwitnessed', JSON.stringify(r.unsat))
  })

  test('a slot missing from the ledger is never cited', () => {
    const r = round()
    const ledger = r.ledger.filter(fact => fact.exchangeId !== 'ex-4')
    assert.deepEqual(buildMixedOpRaceCausalRequest({ ...r, ledger }), {
      kind: 'unarmed',
      reason: 'race_arm_unsealed',
    })
  })

  test('a burst with no host release attestation is never armed', () => {
    assert.deepEqual(buildMixedOpRaceCausalRequest({ ...round(), releases: [] }), {
      kind: 'unarmed',
      reason: 'burst_release_unattested',
    })
  })

  test('a slot without its own host canary mint is never armed', () => {
    const r = round()
    const mints = new Map(r.canaryMints)
    mints.delete('h-12')
    assert.deepEqual(buildMixedOpRaceCausalRequest({ ...r, canaryMints: mints }), {
      kind: 'unarmed',
      reason: 'slot_canary_unbound',
    })
  })

  test('an other write is cited once at its sealed send stamp and request line, and still confirms', () => {
    const r = withOtherWrite(round(), [22, 23])
    const request = armed(r)
    assert.deepEqual(request.race.otherWrites, [
      { id: 'ex-11', tick: 22, requestText: 'POST /api/audit\n{"kind":"note"}' },
    ])
    const v = kernel.evaluateCausalProof(request)
    assert.ok(v.ok, JSON.stringify(v))
  })

  test('an other write overlapping a run span is left to the kernel floor, which refuses the window', () => {
    const request = armed(withOtherWrite(round(), [9, 22]))
    assert.deepEqual(request.race.otherWrites, [])
    const v = kernel.evaluateCausalProof(request)
    assert.ok(!v.ok, JSON.stringify(v))
    assert.equal(v.rejectCode, 'causal_effect_unwitnessed')
    assert.ok('reason' in v.unsat)
    assert.equal(v.unsat.reason, 'intervening_mutations_not_excluded')
  })

  test('a clean client rejection inside a run mutated nothing: never cited, still confirms', () => {
    const refused: Spec = { ...AUDIT, status: 404, res: { error: 'not_found' } }
    const request = armed(withOtherWrite(round(), [9, 22], refused))
    assert.deepEqual(request.race.otherWrites, [])
    const v = kernel.evaluateCausalProof(request)
    assert.ok(v.ok, JSON.stringify(v))
  })

  test('a cookie-setting GET is a floor write: cited outside every run, refused by the kernel inside one', () => {
    const session: Spec = {
      method: 'GET',
      path: '/api/session',
      status: 200,
      role: 'setup',
      res: {},
    }
    const cookie = { 'set-cookie': 'sid=rotated; Path=/' }
    const outside = armed(withOtherWrite(round(), [22, 23], session, cookie))
    assert.deepEqual(outside.race.otherWrites, [
      { id: 'ex-11', tick: 22, requestText: 'GET /api/session' },
    ])
    const quiet = kernel.evaluateCausalProof(outside)
    assert.ok(quiet.ok, JSON.stringify(quiet))
    const inside = armed(withOtherWrite(round(), [9, 22], session, cookie))
    assert.deepEqual(inside.race.otherWrites, [])
    assert.equal(kernel.evaluateCausalProof(inside).ok, false)
  })

  test('a round with no race runs is not applicable', () => {
    assert.deepEqual(buildMixedOpRaceCausalRequest({ ...round(), exchanges: [] }), {
      kind: 'not_applicable',
    })
  })
})
