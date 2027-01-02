/**
 * @kernel `mixed_op_race` with a fresh object per run whose create answers with a numeric time. Each run creates its own
 * one-seat shift, so `created_at: 1767607201120` differs per run just as an ISO string does. It is no state of the shift
 * when the same response's `Date` line names that time; any other number that differs (a capacity, a counter, a
 * deadline) still is. The unmodified host producer arms each round and `kernel.evaluateCausalProof` settles it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  buildMixedOpRaceCausalRequest,
  type RaceCausalRound,
} from '../src/server/verify/coding-prove/prove-causal-race-producer.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const kernel = createKernel()
const ORIGIN = 'https://app-a.example.test'
const HEX = '0123456789abcdef'
const SHIFTS = ['a1b2c3d1', 'a1b2c3d2', 'a1b2c3d3'] as const
/** A 32-hex-digit (128-bit) host canary, distinct per seed. */
const canary = (seed: number): string =>
  Array.from({ length: 32 }, (_, i) => HEX[(seed * 7 + i * 13 + ((i * i) % 5)) % 16]).join('')

interface Setup {
  readonly path: string
  readonly method?: string
  readonly body: unknown
  readonly status?: number
  readonly res: unknown
  /** The response's `Date` line. */
  readonly date?: string
}
interface Slot {
  readonly shift: string
  readonly body: Readonly<Record<string, unknown>>
  readonly served: boolean
}
interface Run {
  readonly role: 'parallel' | 'serial'
  readonly setups: readonly Setup[]
  readonly slots: readonly Slot[]
}

const seat = (shift: string, member: string, served = true): Slot => ({
  shift,
  body: { member },
  served,
})

/** The recorded round: each run is its setup writes, a baseline, its assignments and a settled readback. */
function roundOf(runs: readonly Run[]): RaceCausalRound {
  const exchanges: RecordedProveExchange[] = []
  const ledger: RawFactExchangeInput[] = []
  const canaryMints = new Map<string, HostDeltaMint>()
  const releases: { releaseTick: number; exchangeIds: string[] }[] = []
  let tick = 0
  const add = (
    x: Setup & { readonly role: string },
    [sentOrder, doneOrder]: readonly [number, number],
    usedHandles: readonly string[] = [],
  ): string => {
    const seq = exchanges.length + 1
    const exchangeId = `ex-${seq}`
    const actor = 'manager'
    const requestBody = x.body === undefined ? undefined : JSON.stringify(x.body)
    const shared = {
      exchangeId,
      seq,
      origin: ORIGIN,
      method: x.method ?? 'POST',
      pathAndQuery: x.path,
      actorPersona: actor,
      status: x.status ?? 200,
      requestHeaders: {
        accept: 'application/json',
        origin: ORIGIN,
        cookie: `sid=${actor}`,
        ...(requestBody === undefined ? {} : { 'content-type': 'application/json' }),
      },
      responseHeaders: {
        'content-type': 'application/json',
        ...(x.date === undefined ? {} : { date: x.date }),
      },
      responseBody: JSON.stringify(x.res),
    }
    ledger.push({ ...shared, requestBody: requestBody ?? null, sentOrder, doneOrder })
    exchanges.push({
      ...shared,
      path: x.path,
      query: {},
      rawRequestUrl: `${ORIGIN}${x.path}`,
      rawRequestHeaders: {},
      rawRequestBody: requestBody,
      requestBody,
      requestJson: x.body ?? null,
      responseJson: x.res,
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      roleTag: x.role,
      usedHandles: [...usedHandles],
    })
    return exchangeId
  }
  const next = (): readonly [number, number] => [++tick, ++tick]
  const read = (role: string, notes: readonly string[]) => {
    const res = { assignments: notes.map(note => ({ note })) }
    add({ method: 'GET', path: '/assignments', role, body: undefined, res }, next())
  }
  for (const [r, { role, setups, slots }] of runs.entries()) {
    // The last setup write is the run's tagged fresh state; the earlier ones are plain ledger writes.
    for (const [i, s] of setups.entries())
      add({ status: 201, ...s, role: i === setups.length - 1 ? 'freshState' : 'setup' }, next())
    read('beforeRead', [])
    const release = ++tick
    const n = slots.length
    const spans = slots.map((_, i): readonly [number, number] =>
      role === 'parallel'
        ? [release + 1 + i, release + 1 + n + i]
        : [release + 1 + 2 * i, release + 2 + 2 * i],
    )
    tick += 2 * n
    const noteOf = (i: number) => canary(r * 4 + i + 1)
    const ids = slots.map(({ shift, body, served }, i) => {
      const mintId = `h-${r}-${i}`
      const value = noteOf(i)
      canaryMints.set(mintId, { kind: 'string', mintId, alphabet: HEX, length: 32, value })
      const arm = {
        path: `/shifts/${shift}/assign`,
        role,
        body: { ...body, note: value },
        status: served ? 200 : 409,
        res: served ? { ok: true } : { error: 'shift_full' },
      }
      return add(arm, spans[i]!, [mintId])
    })
    if (role === 'parallel') releases.push({ releaseTick: release, exchangeIds: ids })
    read(
      'afterRead',
      slots.flatMap(({ served }, i) => (served ? [noteOf(i)] : [])),
    )
  }
  return {
    exchanges,
    ledger,
    canaryMints,
    releases,
    freshStateOf: setup => `fresh:${setup.exchangeId}`,
    batchId: 'run-1:r1:causal-race',
  }
}

/** The three creates were answered 7 s apart, each 120 ms into its second. */
const AT = [0, 7_000, 14_000].map(d => Date.UTC(2026, 0, 5, 10, 0, 1, 120) + d)
const dateOf = (ms: number): string => new Date(ms).toUTCString()

type Answer = (at: number, run: number) => object
/** Al first, Bo first, then the burst: each run creates its own shift, answered with `answer` at its own time. */
function settle(
  answer: Answer,
  { at = AT, date = dateOf as (ms: number) => string | undefined } = {},
) {
  const created = (run: number): Setup[] => {
    const res = { id: SHIFTS[run], capacity: 1, ...answer(at[run]!, run) }
    const line = date(at[run]!)
    return [{ path: '/shifts', body: { capacity: 1 }, res, ...(line && { date: line }) }]
  }
  const [a, b, c] = SHIFTS
  const arming = buildMixedOpRaceCausalRequest(
    roundOf([
      { role: 'serial', setups: created(0), slots: [seat(a, 'al'), seat(a, 'bo', false)] },
      { role: 'serial', setups: created(1), slots: [seat(b, 'bo'), seat(b, 'al', false)] },
      { role: 'parallel', setups: created(2), slots: [seat(c, 'al'), seat(c, 'bo')] },
    ]),
  )
  assert.ok(arming.kind === 'armed', JSON.stringify(arming))
  return kernel.evaluateCausalProof(arming.request)
}
function assertConfirmed(...args: Parameters<typeof settle>): void {
  const v = settle(...args)
  assert.ok(v.ok, JSON.stringify(v))
}
function assertUncovered(...args: Parameters<typeof settle>): void {
  const v = settle(...args)
  assert.ok(!v.ok, 'confirmed')
  assert.equal(v.rejectCode, 'causal_boundary_uncontrolled')
  assert.ok('reason' in v.unsat)
  assert.equal(v.unsat.reason, 'sequential_order_uncovered')
}
const seconds = (ms: number): number => Math.floor(ms / 1000)

describe('mixed_op_race: a numeric time in the create answer of each fresh object', () => {
  test('TP: epoch milliseconds or seconds, as a number or as text, confirm like an ISO string', () => {
    assertConfirmed(at => ({ created_at: new Date(at).toISOString() }))
    assertConfirmed(at => ({ created_at: at }))
    assertConfirmed(at => ({ created_at: String(at) }))
    assertConfirmed(at => ({ created_at: seconds(at) }))
    assertConfirmed(at => ({ created_at: at / 1000 }))
  })

  test('TP: one time stated twice, a create just before its Date, and two runs in one second', () => {
    assertConfirmed(at => ({ created_at: at, updated_at: at }))
    assertConfirmed(at => ({ created_at: at - 900 }))
    const [first, , last] = AT
    assertConfirmed(at => ({ created_at: seconds(at) }), { at: [first!, first! + 300, last!] })
  })

  test('FP: a capacity beside the time differs', () => {
    assertUncovered((at, run) => ({ created_at: at, capacity: run === 2 ? 2 : 1 }))
    assertUncovered((at, run) => ({ created_at: at, capacity: [100, 150, 200][run] }))
  })

  test('FP: a counter, or a number as large as a time that is not the time of its response', () => {
    assertUncovered((_, run) => ({ seq: 41 + run }))
    assertUncovered((_, run) => ({ budget: AT[0]! + run }))
    assertUncovered((at, run) => ({ budget: run === 2 ? at * 2 : at }))
  })

  test('FP: a deadline is state: the burst shift stays open longer', () => {
    assertUncovered((at, run) => ({ closes_at: at + (run === 2 ? 7_200_000 : 3_600_000) }))
    assertUncovered((at, run) => ({ closes_at: run === 2 ? at + 3_600_000 : at }))
  })

  test('FP: without one exact Date line no number is known to be a time', () => {
    assertUncovered(at => ({ created_at: at }), { date: () => undefined })
    assertUncovered(at => ({ created_at: at }), { date: ms => new Date(ms).toISOString() })
    assertUncovered(at => ({ created_at: at }), { date: ms => dateOf(ms + 60_000) })
  })

  test('FP: near-epoch Date does not read small state counts as clocks', () => {
    assertUncovered((_at, run) => ({ capacity: run === 2 ? 2 : 1 }), {
      at: [1_000, 1_000, 2_000],
    })
  })

  test('FP: seconds and milliseconds at the same field do not match', () => {
    assertUncovered((at, run) => ({ expires_at: run === 2 ? at : seconds(at) }))
  })

  test('FP: non-decimal string encodings do not read as clocks', () => {
    assertUncovered((at, run) => ({
      tag: run === 2 ? String(seconds(at)) : `0x${seconds(at).toString(16)}`,
    }))
  })

  test('FP: a clock value naming a renamed timestamp id must still obey the object renaming', () => {
    const ids = AT.map(seconds)
    const runWith = (parentOf: (id: number, run: number) => number) => {
      const created = (run: number): Setup[] => [
        {
          path: '/shifts',
          body: { capacity: 1 },
          res: { id: ids[run], parent_id: parentOf(ids[run]!, run), capacity: 1 },
          date: dateOf(AT[run]!),
        },
      ]
      const [a, b, c] = ids.map(String)
      const arming = buildMixedOpRaceCausalRequest(
        roundOf([
          { role: 'serial', setups: created(0), slots: [seat(a!, 'al'), seat(a!, 'bo', false)] },
          { role: 'serial', setups: created(1), slots: [seat(b!, 'bo'), seat(b!, 'al', false)] },
          { role: 'parallel', setups: created(2), slots: [seat(c!, 'al'), seat(c!, 'bo')] },
        ]),
      )
      assert.ok(arming.kind === 'armed', JSON.stringify(arming))
      return kernel.evaluateCausalProof(arming.request)
    }
    for (const v of [
      runWith((id, run) => (run === 2 ? id : id - 1)),
      runWith((id, run) => (run === 2 ? id - 1 : id)),
    ]) {
      assert.ok(!v.ok, 'confirmed')
      assert.equal(v.rejectCode, 'causal_boundary_uncontrolled')
      assert.ok('reason' in v.unsat)
      assert.equal(v.unsat.reason, 'sequential_order_uncovered')
    }
  })

  test('TP: a constant epoch timestamp matching one run Date does not shift later quantity positions', () => {
    assertConfirmed(at => ({
      starts_at: seconds(AT[0]!),
      min_seats: 1,
      assigned: 0,
      capacity: 1,
      created_at: at,
    }))
  })
})
