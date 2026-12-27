/**
 * C56 M8 — `mixed_op_race` (@kernel): concurrent use-limit / set-once overshoot (`count_exceeds_serial`) and 2-op
 * mutual exclusion (`mutually_exclusive_ops`), counted ONLY through host-minted effect witnesses (canary persisted
 * in a GET readback, or a minted artifact the host redeemed while a forged never-issued twin was refused).
 * Clean twins: volatile request id, CDN-cached GET, 429 serial refusal, last-writer-wins 200, open redeemer.
 * Pins: `tests/parity/corpus/r305-c56-mixed-race-last-writer-wins-and-unredeemed-id-fp.json` `c13Pins`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import {
  evaluateMixedOpRace,
  evaluateProtocolStateOracle,
  type MixedOpRaceInput,
  type ProtocolExchange,
  type ProtocolStateVerdict,
} from '../src/server/kernel/oracles/protocol-state.ts'
import {
  type MixedRaceArm,
  type MixedRaceRun,
} from '../src/server/kernel/oracles/protocol-state-mixed-race.ts'

const ORIGIN = 'https://app.example.test'
type Ex = { -readonly [K in keyof ProtocolExchange]: ProtocolExchange[K] }

function ex(
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  requestJson: unknown,
  responseJson: unknown,
  [startedAtMs, endedAtMs]: [number, number],
): Ex {
  const base = {
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery,
    status,
    principalId: 'alice',
  }
  return {
    ...base,
    credentialFingerprint: 'fp-alice',
    requestJson,
    responseJson,
    startedAtMs,
    endedAtMs,
  }
}
const arm = (exchange: Ex, witnessValue: string | null, redemption: Ex | null = null) => ({
  exchange,
  witnessValue,
  redemption,
})
/** RACE-FRESH-STATE-FP: a run's own accepted setup minting a high-entropy state token, completed before its arms. */
export const freshSetupOf = (batchId: string, seq: number, t: [number, number]) => {
  const token = `fresh-${batchId}-state-token`
  const exchange = ex(`${batchId}-fresh`, seq, 'POST', '/api/v1/fresh-state', 201, {}, { token }, t)
  return { exchange, token }
}
const transcriptOf = (runs: MixedRaceRun[], extra: Ex[] = []): Ex[] =>
  [
    ...runs.flatMap(r => [
      ...r.arms.flatMap(a => [a.exchange, ...(a.redemption ? [a.redemption] : [])]),
      ...(r.afterReadback ? [r.afterReadback] : []),
    ]),
    ...extra,
  ].sort((a, b) => a.seq - b.seq) as Ex[]

// ---- count_exceeds_serial + persisted_canary (set-once: both host-minted canaries must persist) ----
const CLAIM = '/api/v1/profile/claims'
const CP = ['kc-m8-par-canary-01', 'kc-m8-par-canary-02']
const CS = ['kc-m8-ser-canary-01', 'kc-m8-ser-canary-02']
const claim = (id: string, seq: number, c: string, status: number, t: [number, number]) =>
  ex(
    id,
    seq,
    'POST',
    CLAIM,
    status,
    { value: c },
    status < 300 ? { ok: true } : { error: 'set' },
    t,
  )
const claimsRead = (id: string, seq: number, values: string[], t: [number, number]) =>
  ex(id, seq, 'GET', '/api/v1/profile', 200, undefined, { claims: values }, t)

export function setOnceCanaryInput(
  persistedParallel = CP,
): MixedOpRaceInput & { invariant: 'count_exceeds_serial' } {
  const parallel: MixedRaceRun = {
    batchId: 'par',
    freshStateId: 'fresh-par',
    freshSetup: freshSetupOf('par', 0, [900, 950]),
    arms: [
      arm(claim('p1', 1, CP[0]!, 200, [1000, 1100]), CP[0]!),
      arm(claim('p2', 2, CP[1]!, 200, [1001, 1101]), CP[1]!),
    ],
    afterReadback: claimsRead('p-rb', 3, persistedParallel, [1200, 1210]),
  }
  const serial: MixedRaceRun = {
    batchId: 'ser',
    freshStateId: 'fresh-ser',
    freshSetup: freshSetupOf('ser', 3, [1900, 1950]),
    arms: [
      arm(claim('s1', 4, CS[0]!, 200, [2000, 2050]), CS[0]!),
      arm(claim('s2', 5, CS[1]!, 409, [2100, 2150]), CS[1]!),
    ],
    afterReadback: claimsRead('s-rb', 6, [CS[0]!], [2200, 2210]),
  }
  const runs = [parallel, serial]
  return {
    invariant: 'count_exceeds_serial',
    allowedLimit: 1,
    witness: { kind: 'persisted_canary' },
    parallel,
    serial,
    transcript: transcriptOf(runs),
  }
}

// ---- count_exceeds_serial + redeemed_artifact (use-limit: minted vouchers redeemed by the host) ----
const REDEEM = '/api/v1/coupons/redeem'
const VALIDATE = '/api/v1/vouchers/validate'
const TP = ['vt-par-7f3a9c11d2', 'vt-par-8e4b0d22e3']
const TS = 'vt-ser-9d5c1e33f4'
const FORGED = 'vt-forged-0a1b2c3d4e'
const mint = (id: string, seq: number, status: number, res: object, t: [number, number]) =>
  ex(id, seq, 'POST', REDEEM, status, { code: 'WELCOME10' }, res, t)
const validate = (id: string, seq: number, token: string, status: number, t: [number, number]) =>
  ex(
    id,
    seq,
    'POST',
    VALIDATE,
    status,
    { token },
    status < 300 ? { valid: true } : { error: 'x' },
    t,
  )

export function useLimitArtifactInput(
  opts: { parallelCites?: 'token' | 'requestId'; forgedStatus?: number } = {},
): MixedOpRaceInput & { invariant: 'count_exceeds_serial' } {
  const cites = opts.parallelCites ?? 'token'
  // Volatile request-id twin: the server returns 200 + the SAME voucher twice, with a fresh request id each time.
  const reqIds = ['req-par-11111111aa', 'req-par-22222222bb']
  const tokens = cites === 'token' ? TP : [TP[0]!, TP[0]!]
  const p = [0, 1].map(i =>
    mint(`p${i + 1}`, i + 1, 200, { ok: true, voucher: tokens[i], requestId: reqIds[i] }, [
      1000 + i,
      1100 + i,
    ]),
  )
  const cited = cites === 'token' ? TP : reqIds
  const parallel: MixedRaceRun = {
    batchId: 'par',
    freshStateId: 'fresh-par',
    freshSetup: freshSetupOf('par', 0, [900, 950]),
    arms: [0, 1].map(i =>
      arm(
        p[i]!,
        cited[i]!,
        validate(`rp${i + 1}`, 3 + i, cited[i]!, cites === 'token' ? 200 : 404, [
          1200 + 20 * i,
          1210 + 20 * i,
        ]),
      ),
    ),
    afterReadback: null,
  }
  const serial: MixedRaceRun = {
    batchId: 'ser',
    freshStateId: 'fresh-ser',
    freshSetup: freshSetupOf('ser', 4, [1900, 1950]),
    arms: [
      arm(
        mint(
          's1',
          5,
          200,
          { ok: true, voucher: TS, requestId: 'req-ser-33333333cc' },
          [2000, 2050],
        ),
        TS,
        validate('rs1', 8, TS, 200, [2200, 2210]),
      ),
      arm(mint('s2', 6, 409, { error: 'used' }, [2100, 2150]), null),
    ],
    afterReadback: null,
  }
  const fc = validate('fc', 7, FORGED, opts.forgedStatus ?? 404, [2160, 2170])
  return {
    invariant: 'count_exceeds_serial',
    allowedLimit: 1,
    witness: {
      kind: 'redeemed_artifact',
      forgedControls: [{ forgedArtifact: FORGED, exchange: fc }],
    },
    parallel,
    serial,
    transcript: transcriptOf([parallel, serial], [fc]),
  }
}

// ---- mutually_exclusive_ops + persisted_canary (renew || consume) ----
const OPS = { A: '/api/v1/passes/p-1/renew', B: '/api/v1/passes/p-1/consume' } as const
const op = (
  k: 'A' | 'B',
  id: string,
  seq: number,
  c: string,
  status: number,
  t: [number, number],
) =>
  ex(
    id,
    seq,
    'POST',
    OPS[k],
    status,
    { memo: c },
    status < 300 ? { ok: true } : { error: 'state' },
    t,
  )
const events = (id: string, seq: number, memos: string[], t: [number, number]) =>
  ex(
    id,
    seq,
    'GET',
    '/api/v1/passes/p-1/events',
    200,
    undefined,
    { events: memos.map(memo => ({ memo })) },
    t,
  )

export function mutexCanaryInput(
  opts: { loserStatus?: number; loserPersists?: boolean; secondOrderFirst?: 'A' | 'B' } = {},
): MixedOpRaceInput & {
  invariant: 'mutually_exclusive_ops'
} {
  const c = (n: string) => `kc-m8-mutex-${n}-canary`
  const loser = opts.loserStatus ?? 409
  const run = (name: string, first: 'A' | 'B', s0: number, t0: number): MixedRaceRun => {
    const second = first === 'A' ? 'B' : 'A'
    const [cw, cl] = [c(`${name}-${first}`), c(`${name}-${second}`)]
    return {
      batchId: name,
      freshStateId: `fresh-${name}`,
      freshSetup: freshSetupOf(name, s0 - 1, [t0 - 100, t0 - 50]),
      arms: [
        arm(op(first, `${name}-${first}`, s0, cw, 200, [t0, t0 + 50]), cw),
        arm(op(second, `${name}-${second}`, s0 + 1, cl, loser, [t0 + 100, t0 + 150]), cl),
      ],
      afterReadback: events(`${name}-rb`, s0 + 2, opts.loserPersists ? [cw, cl] : [cw], [
        t0 + 200,
        t0 + 210,
      ]),
    }
  }
  const [ca, cb] = [c('par-A'), c('par-B')]
  const parallel: MixedRaceRun = {
    batchId: 'par',
    freshStateId: 'fresh-par',
    freshSetup: freshSetupOf('par', 0, [900, 950]),
    arms: [
      arm(op('A', 'par-A', 1, ca, 200, [1000, 1100]), ca),
      arm(op('B', 'par-B', 2, cb, 200, [1001, 1101]), cb),
    ],
    afterReadback: events('par-rb', 3, [ca, cb], [1200, 1210]),
  }
  const orderAB = run('s1', 'A', 4, 2000)
  const orderBA = run('s2', opts.secondOrderFirst ?? 'B', 7, 3000)
  return {
    invariant: 'mutually_exclusive_ops',
    witness: { kind: 'persisted_canary' },
    parallel,
    orderAB,
    orderBA,
    transcript: transcriptOf([parallel, orderAB, orderBA]),
  }
}

function confirms(v: ProtocolStateVerdict): void {
  assert.equal(v.confirmed, true, `${String(v.rejectedBy)}: ${v.reason}`)
  assert.equal(v.oracleId, 'mixed_op_race')
}
function rejects(v: ProtocolStateVerdict, code: string): void {
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, `mixed_op_race_${code}`, v.reason)
}
const mutArm = (run: MixedRaceRun, i: number, patch: Partial<Ex>): MixedRaceArm => {
  const a = run.arms[i]!
  ;(run.arms as MixedRaceArm[])[i] = { ...a, exchange: { ...a.exchange, ...patch } }
  return run.arms[i]!
}

describe('mixed_op_race count_exceeds_serial (@kernel)', () => {
  it('set-once TP: both parallel canaries persisted while the identical serial twin held one (409)', () => {
    const v = evaluateMixedOpRace(setOnceCanaryInput())
    confirms(v)
    assert.equal(v.evidence.parallelEffects, 2)
    assert.equal(v.evidence.serialEffects, 1)
  })
  it('dispatches through evaluateProtocolStateOracle', () => {
    confirms(evaluateProtocolStateOracle({ oracle: 'mixed_op_race', input: setOnceCanaryInput() }))
  })
  it('clean twin: last-writer-wins 200s (only the later canary persisted) reject', () => {
    rejects(evaluateMixedOpRace(setOnceCanaryInput([CP[1]!])), 'parallel_effect_unattested')
  })
  it('clean twin: 429-throttled serial refusal is not a semantic refusal', () => {
    const i = setOnceCanaryInput()
    mutArm(i.serial, 1, { status: 429 })
    rejects(evaluateMixedOpRace(i), 'serial_refusal_not_semantic')
  })
  it('clean twin: refused serial arm whose canary still persisted means the serial twin also exceeds', () => {
    const i = setOnceCanaryInput()
    ;(i.serial as { afterReadback: Ex }).afterReadback = claimsRead('s-rb', 6, CS, [2200, 2210])
    rejects(evaluateMixedOpRace(i), 'serial_also_exceeds_limit')
  })
  it('clean twin: a cut serial readback is unobserved, never a serial twin that held the limit', () => {
    // The serial readback really persisted both canaries (serial also exceeds); the broker cut the capture after the
    // first one and the folded record lists only it. A cut body is missing evidence, never "the loser had no effect".
    const cutCapture = (complete: boolean) => {
      const i = setOnceCanaryInput()
      const rb = (i.serial as { afterReadback: Ex }).afterReadback
      const full = JSON.stringify({ claims: CS })
      Object.assign(rb, {
        responseJson: { claims: [CS[0]!] },
        responseBody: complete
          ? JSON.stringify({ claims: [CS[0]!] })
          : full.slice(0, full.indexOf(CS[1]!)),
        responseHeaders: complete ? {} : { 'x-kovo-truncated': '1' },
      })
      return i
    }
    rejects(evaluateMixedOpRace(cutCapture(false)), 'readback_failed')
    confirms(evaluateMixedOpRace(cutCapture(true)))
  })
  it('clean twin: CDN-cached GET race arms are never admitted (mutating targets only)', () => {
    const i = setOnceCanaryInput()
    for (const r of [i.parallel, i.serial]) for (const k of [0, 1]) mutArm(r, k, { method: 'GET' })
    rejects(evaluateMixedOpRace(i), 'target_mismatch')
  })
  it('custody: reflecting readback, missing canary carrier, non-overlap, interleave, uncited writer', () => {
    const echo = setOnceCanaryInput()
    ;(echo.parallel.afterReadback as Ex).pathAndQuery = `/api/v1/profile?v=${CP[0]}`
    ;(echo.serial.afterReadback as Ex).pathAndQuery = `/api/v1/profile?v=${CP[0]}`
    rejects(evaluateMixedOpRace(echo), 'after_readback_echo')
    const carrier = setOnceCanaryInput()
    mutArm(carrier.parallel, 0, { requestJson: { value: 'other' } })
    rejects(evaluateMixedOpRace(carrier), 'probe_missing_canary')
    const serialized = setOnceCanaryInput()
    mutArm(serialized.parallel, 1, { startedAtMs: 1150, endedAtMs: 1160 })
    rejects(evaluateMixedOpRace(serialized), 'parallel_not_overlapping')
    const inter = setOnceCanaryInput()
    mutArm(inter.serial, 0, { startedAtMs: 1050, endedAtMs: 1060 })
    rejects(evaluateMixedOpRace(inter), 'twins_interleaved')
    const writer = setOnceCanaryInput()
    const retry = claim('retry', 9, CP[0]!, 200, [5000, 5010])
    rejects(
      evaluateMixedOpRace({ ...writer, transcript: [...writer.transcript, retry] }),
      'uncited_witness_writer',
    )
    const mid = setOnceCanaryInput()
    const hidden = ex('hidden', 9, 'POST', CLAIM, 200, { value: 'x' }, {}, [2060, 2090])
    const midInput = { ...mid, transcript: [...mid.transcript, hidden] }
    rejects(evaluateMixedOpRace(midInput), 'intervening_mutation')
  })
})

describe('mixed_op_race redeemed_artifact (@kernel)', () => {
  it('use-limit TP: two distinct minted vouchers redeemed; forged twin refused; serial minted one', () => {
    const v = evaluateMixedOpRace(useLimitArtifactInput())
    confirms(v)
    assert.equal(v.evidence.parallelEffects, 2)
  })
  it('clean twin: volatile request ids (redemption refused) never count as minted artifacts', () => {
    rejects(
      evaluateMixedOpRace(useLimitArtifactInput({ parallelCites: 'requestId' })),
      'parallel_effect_unattested',
    )
  })
  it('clean twin: open / cached redeemer that accepts a never-issued artifact rejects', () => {
    rejects(
      evaluateMixedOpRace(useLimitArtifactInput({ forgedStatus: 200 })),
      'forged_redemption_accepted',
    )
    rejects(
      evaluateMixedOpRace(useLimitArtifactInput({ forgedStatus: 503 })),
      'forged_redemption_accepted',
    )
  })
  it('custody: echoed artifact, unbound redemption, redemption before arms', () => {
    const echoed = useLimitArtifactInput()
    mutArm(echoed.parallel, 0, { requestJson: { code: 'WELCOME10', hint: TP[0] } })
    mutArm(echoed.serial, 0, { requestJson: { code: 'WELCOME10', hint: TP[0] } })
    rejects(evaluateMixedOpRace(echoed), 'artifact_echoed')
    const seeded = useLimitArtifactInput()
    mutArm(seeded.serial, 1, { responseJson: { error: 'used', vouchers: [TP[0]] } })
    rejects(evaluateMixedOpRace(seeded), 'artifact_not_minted')
    const unbound = useLimitArtifactInput()
    const r = unbound.parallel.arms[0]!
    ;(unbound.parallel.arms as MixedRaceArm[])[0] = {
      ...r,
      redemption: { ...r.redemption!, pathAndQuery: '/api/v1/vouchers/check' },
    }
    rejects(evaluateMixedOpRace(unbound), 'redemption_unbound')
    const early = useLimitArtifactInput()
    const e0 = early.parallel.arms[0]!
    ;(early.parallel.arms as MixedRaceArm[])[0] = {
      ...e0,
      redemption: { ...e0.redemption!, startedAtMs: 1050 },
    }
    rejects(evaluateMixedOpRace(early), 'witness_not_after_arms')
  })
})

describe('mixed_op_race mutually_exclusive_ops (@kernel)', () => {
  it('TP: renew || consume both took witnessed effect; A->B and B->A each let only the first act', () => {
    confirms(evaluateMixedOpRace(mutexCanaryInput()))
  })
  it('clean twins: serially non-exclusive ops, throttled loser, unswapped order, 3 ops, identical ops', () => {
    rejects(
      evaluateMixedOpRace(mutexCanaryInput({ loserPersists: true })),
      'serial_loser_effective',
    )
    rejects(
      evaluateMixedOpRace(mutexCanaryInput({ loserStatus: 429 })),
      'serial_refusal_not_semantic',
    )
    rejects(
      evaluateMixedOpRace(mutexCanaryInput({ secondOrderFirst: 'A' })),
      'ordering_not_swapped',
    )
    const three = mutexCanaryInput()
    const c3 = 'kc-m8-mutex-par-A2-canary'
    ;(three.parallel.arms as MixedRaceArm[]).push(
      arm(op('A', 'par-A2', 0, c3, 200, [1002, 1102]), c3),
    )
    rejects(evaluateMixedOpRace(three), 'not_two_ops')
    const same = mutexCanaryInput()
    mutArm(same.parallel, 1, { pathAndQuery: OPS.A })
    rejects(evaluateMixedOpRace(same), 'ops_not_distinct')
    const lww = mutexCanaryInput()
    ;(lww.parallel as { afterReadback: Ex }).afterReadback = events(
      'par-rb',
      3,
      ['kc-m8-mutex-par-B-canary'],
      [1200, 1210],
    )
    rejects(evaluateMixedOpRace(lww), 'parallel_effect_unattested')
  })
})

// Author pins + independent R3-05 review pins (out-of-state forged redemption controls).
const CORPORA = [
  'r305-c56-mixed-race-last-writer-wins-and-unredeemed-id-fp.json',
  'r305-c56-mixed-race-out-of-state-forged-control-fp.json',
  'r305-qa-00a3229a9-mixed-race-cut-readback-fp.json',
  'r305-c60-f7ec2c3c26-mixed-race-shadowed-key-readback-fp.json',
  'r305-dj-cw-s1a-mixed-race-serial-control-credit-fp.json',
].map(f => join(import.meta.dirname, 'parity', 'corpus', f))
describe('mixed_op_race R3-05 corpus pins (@kernel)', () => {
  it('every FP pin rejects with its pinned rejectedBy and every clean twin confirms', () => {
    for (const corpus of CORPORA) assertCorpusPins(corpus)
  })
})

function assertCorpusPins(corpus: string): void {
  const c = JSON.parse(readFileSync(corpus, 'utf8')) as {
    side: string
    expected: { confirmed: boolean }
    c13Pins: {
      id: string
      side: 'tp' | 'fp'
      oracle: string
      expectedRejectedBy?: string
      input: unknown
    }[]
  }
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.ok(
    c.c13Pins.some(p => p.side === 'tp') && c.c13Pins.filter(p => p.side === 'fp').length >= 2,
  )
  for (const p of c.c13Pins) {
    assert.equal(p.oracle, 'mixed_op_race', p.id)
    const v = evaluateProtocolStateOracle(p as never)
    if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
    else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
  }
}
