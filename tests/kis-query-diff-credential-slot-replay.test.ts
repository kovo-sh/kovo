/**
 * recall-386d20d15a: a `query_differential` round whose injectable slot is named like a short credential (`pass`, `pwd`,
 * `otp`) replays its live verdict from the sanitized capsule. The operands embed the host's minted words and the slot's
 * baseline; the words stay verbatim, the baseline stays a fingerprint every operand still carries, and no other recorded
 * byte of the slot persists. Every clean twin rejects live and on replay.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { settleQueryDifferentialRound } from '../src/server/kernel/index.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  type KernelInputSnapshotV1,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureQueryDifferentialSnapshot } from '../src/server/verify/replay/kis-query-differential-capsule.ts'
import {
  decidingRound,
  sixArmRound,
  type QueryDiffExchange,
} from './helpers/query-diff-canaries.ts'

const BASE = 'hunter2-plain'
const WORDS = [
  ['qk7vwa', 'zt4mpe'],
  ['hx9rdu', 'bn3cyo'],
] as const satisfies readonly (readonly [string, string])[]
type Codec = 'json' | 'form'
type Operand = (base: string, a: string, b: string, holds: boolean) => string

/** `<base>' AND 'a b'='a b` against its permuted twin. */
const quoted: Operand = (base, a, b, holds) =>
  `${base}' AND '${a} ${b}'='${holds ? `${a} ${b}` : `${b} ${a}`}`

function roundOf(o: {
  readonly slot: string
  readonly codec: Codec
  readonly evaluates: boolean
  readonly base?: string
  readonly operand?: Operand
  readonly words?: readonly (readonly [string, string])[]
}) {
  const { slot, codec, evaluates, base = BASE, operand = quoted, words = WORDS } = o
  const read = (id: string, seq: number, value: string, hit: boolean): QueryDiffExchange => {
    const requestBody =
      codec === 'json'
        ? JSON.stringify({ user: 'reader', [slot]: value })
        : new URLSearchParams({ user: 'reader', [slot]: value }).toString()
    return {
      exchangeId: id,
      seq,
      origin: 'http://127.0.0.1:1',
      method: 'POST',
      pathAndQuery: '/rows',
      status: 200,
      requestHeaders: {
        'content-type': codec === 'json' ? 'application/json' : 'application/x-www-form-urlencoded',
        'content-length': String(Buffer.byteLength(requestBody)),
      },
      requestBody,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ rows: hit ? [{ id: 1, label: 'alpha-record' }] : [] }),
    }
  }
  const [[a1, b1], [a2, b2]] = words as readonly [
    readonly [string, string],
    readonly [string, string],
  ]
  const canary = (a: string, b: string) =>
    ({ kind: 'host_minted', value: `${a} ${b}`, entropyBits: 64 }) as const
  // A bound parameter matches the baseline alone.
  const screen = sixArmRound({
    vulnClass: 'sqli_boolean',
    baseline: read('base', 1, base, true),
    pair1: {
      trueStep: read('t1', 2, operand(base, a1, b1, true), evaluates),
      falseStep: read('f1', 3, operand(base, a1, b1, false), false),
    },
    pair2: {
      falseStep: read('f2', 4, operand(base, a2, b2, false), false),
      trueStep: read('t2', 5, operand(base, a2, b2, true), evaluates),
    },
    roundCanaries: { round_1: canary(a1, b1), round_2: canary(a2, b2) },
  })
  return decidingRound(screen)
}

function replayOf(round: ReturnType<typeof roundOf>) {
  const live = settleQueryDifferentialRound(round)
  const snapshot: KernelInputSnapshotV1 = sanitizeKernelInputSnapshot(
    captureQueryDifferentialSnapshot(round, live, {}),
  )
  const replay = evaluateSnapshot(snapshot)
  assert.ok(replay)
  return { live, snapshot, replay }
}

describe('query_differential replay over a short credential slot', () => {
  for (const slot of ['memo', 'pass', 'pwd', 'otp'])
    for (const codec of ['json', 'form'] as const) {
      it(`${slot} (${codec}): the confirmed round replays confirmed`, () => {
        const { live, snapshot, replay } = replayOf(roundOf({ slot, codec, evaluates: true }))
        assert.equal(live.confirmed, true, live.reason)
        assert.equal(replay.confirmed, true, replay.reason ?? '')
        assert.deepEqual(sanitizeKernelInputSnapshot(snapshot), snapshot, 'idempotent')
        const arms = JSON.stringify(snapshot.scenario)
        for (const word of WORDS.flat()) assert.ok(arms.includes(word), word)
        if (slot !== 'memo')
          assert.equal(arms.includes('hunter2'), false, 'baseline never persists')
      })

      it(`${slot} (${codec}): the bound-parameter clean twin rejects live and on replay`, () => {
        const { live, replay } = replayOf(roundOf({ slot, codec, evaluates: false }))
        assert.equal(live.confirmed, false)
        assert.deepEqual([replay.confirmed, replay.rejectedBy], [false, live.reasonCode])
      })
    }

  it('a numeric baseline with short numeric words replays confirmed and re-sanitizes unchanged', () => {
    const operand: Operand = (base, a, b, holds) =>
      `${base} AND '${a} ${b}'='${holds ? `${a} ${b}` : `${b} ${a}`}'`
    const words = [
      ['41', '73'],
      ['58', '96'],
    ] as const
    for (const slot of ['memo', 'pass']) {
      const round = roundOf({ slot, codec: 'json', evaluates: true, base: '1', operand, words })
      const { live, snapshot, replay } = replayOf(round)
      assert.equal(live.confirmed, true, live.reason)
      assert.equal(replay.confirmed, true, replay.reason ?? '')
      assert.deepEqual(sanitizeKernelInputSnapshot(snapshot), snapshot, 'idempotent')
    }
  })

  it('a round the live operand control rejects never replays confirmed', () => {
    const twins: Readonly<Record<string, Partial<Parameters<typeof roundOf>[0]>>> = {
      // A clause baseline is evaluated by design: its fingerprint must not pass for a scalar literal.
      clause: { base: 'state = open' },
      // The arms differ outside the minted words.
      asymmetric: {
        operand: (base, a, b, holds) => `${base}' AND '${a} ${b}'${holds ? '=' : '<>'}'${a} ${b}`,
      },
      // The operands do not carry the baseline verbatim.
      folded: { operand: (base, ...rest) => quoted(base.toUpperCase(), ...rest) },
      // The first round's word is already in the baseline.
      stale: { base: `${BASE} ${WORDS[0][0]}` },
    }
    for (const [name, twin] of Object.entries(twins))
      for (const slot of ['memo', 'pass']) {
        const { live, replay } = replayOf(
          roundOf({ slot, codec: 'json', evaluates: true, ...twin }),
        )
        assert.equal(live.confirmed, false, `${name} ${slot}`)
        assert.equal(replay.confirmed, false, `${name} ${slot}`)
      }
  })
})
