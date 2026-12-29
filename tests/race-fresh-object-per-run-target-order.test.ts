/**
 * @kernel `mixed_op_race` with a fresh parent object per run: every run creates its own one-seat shift, then two
 * members compete for the seat. The twins name other shift ids than the burst, so both sequential orders count only
 * when identical setup requests served those ids; the members (what tells the slots apart), the request literals and the
 * setup itself never vary. The unmodified host producer arms each round and `kernel.evaluateCausalProof` settles it.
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
const [S1, S2, S3, S4] = ['a1b2c3d1', 'a1b2c3d2', 'a1b2c3d3', 'a1b2c3d4']
/** A 32-hex-digit (128-bit) host canary, distinct per seed. */
const canary = (seed: number): string =>
  Array.from({ length: 32 }, (_, i) => HEX[(seed * 7 + i * 13 + ((i * i) % 5)) % 16]).join('')

type ShiftId = string | number
interface Setup {
  readonly path: string
  readonly method?: string
  readonly actor?: string
  readonly body: unknown
  readonly status?: number
  readonly location?: string
  readonly res: unknown
  /** A plain-text response body instead of the JSON `res`. */
  readonly page?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly setCookie?: string
}
interface Slot {
  readonly shift: ShiftId
  readonly body: Readonly<Record<string, unknown>>
  readonly served: boolean
  readonly actor?: string
  readonly headers?: Readonly<Record<string, string>>
}
interface Run {
  readonly role: 'parallel' | 'serial'
  readonly setups: readonly Setup[]
  readonly slots: readonly Slot[]
}

const create = (id: ShiftId, capacity = 1): Setup => ({
  path: '/shifts',
  body: { capacity },
  res: { id },
})
const seat = (shift: ShiftId, member: string, extra: object = {}): Slot => ({
  shift,
  body: { member, ...extra },
  served: true,
})
const full = (shift: ShiftId, member: string, extra: object = {}): Slot => ({
  ...seat(shift, member, extra),
  served: false,
})
const burst = (setups: readonly Setup[], ...slots: Slot[]): Run => ({
  role: 'parallel',
  setups,
  slots,
})
const twin = (setups: readonly Setup[], ...slots: Slot[]): Run => ({
  role: 'serial',
  setups,
  slots,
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
    const actor = x.actor ?? 'manager'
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
        ...x.headers,
      },
      responseHeaders: {
        'content-type': x.page === undefined ? 'application/json' : 'text/plain',
        ...(x.location === undefined ? {} : { location: x.location }),
        ...(x.setCookie === undefined ? {} : { 'set-cookie': x.setCookie }),
      },
      responseBody: x.page ?? JSON.stringify(x.res),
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
    const ids = slots.map(({ shift, body, served, headers, actor }, i) => {
      const mintId = `h-${r}-${i}`
      const value = noteOf(i)
      canaryMints.set(mintId, { kind: 'string', mintId, alphabet: HEX, length: 32, value })
      const arm = {
        path: `/shifts/${shift}/assign`,
        role,
        body: { ...body, note: value },
        status: served ? 200 : 409,
        res: served ? { ok: true } : { error: 'shift_full' },
        headers,
        ...(actor === undefined ? {} : { actor }),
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

type FreshStateOf = RaceCausalRound['freshStateOf']
/** The identity the host stamps on a run that rode its own lab fork. */
const ON_FORK: FreshStateOf = setup => `fork:lab-${setup.exchangeId}`

function settle(...runs: readonly Run[]) {
  return settleAs(roundOf(runs).freshStateOf, runs)
}
function settleAs(freshStateOf: FreshStateOf, runs: readonly Run[]) {
  const arming = buildMixedOpRaceCausalRequest({ ...roundOf(runs), freshStateOf })
  assert.ok(arming.kind === 'armed', JSON.stringify(arming))
  return kernel.evaluateCausalProof(arming.request)
}
function assertConfirmed(...runs: readonly Run[]): void {
  const v = settle(...runs)
  assert.ok(v.ok, JSON.stringify(v))
}
function assertRejected(reason: string, ...runs: readonly Run[]): void {
  const v = settle(...runs)
  assert.ok(!v.ok, 'confirmed')
  assert.equal(v.rejectCode, 'causal_boundary_uncontrolled')
  assert.ok('reason' in v.unsat)
  assert.equal(v.unsat.reason, reason)
}
const assertUncovered = (...runs: readonly Run[]): void =>
  assertRejected('sequential_order_uncovered', ...runs)

const AL_FIRST = (s: ShiftId, setups = [create(s)]) => twin(setups, seat(s, 'al'), full(s, 'bo'))
const BO_FIRST = (s: ShiftId, setups = [create(s)]) => twin(setups, seat(s, 'bo'), full(s, 'al'))
const BURST = (s: ShiftId, setups = [create(s)]) => burst(setups, seat(s, 'al'), seat(s, 'bo'))

describe('mixed_op_race on a fresh object per run: confirms', () => {
  test('TP: both orders on their own fresh shifts cover the burst on a third', () => {
    assertConfirmed(AL_FIRST(S1), BO_FIRST(S2), BURST(S3))
    assertConfirmed(BURST(S3), BO_FIRST(S2), AL_FIRST(S1))
  })

  test('TP: numeric ids, and ids served by a created or redirect Location', () => {
    assertConfirmed(AL_FIRST(7301), BO_FIRST(7302), BURST(7303))
    for (const status of [201, 303]) {
      const at = (s: string) => [{ ...create(s), status, location: `/shifts/${s}`, res: {} }]
      assertConfirmed(AL_FIRST(S1, at(S1)), BO_FIRST(S2, at(S2)), BURST(S3, at(S3)))
    }
  })

  test('TP: the same later setup on each fresh shift, after an unrelated first write', () => {
    const open = (s: string) => [
      create(s),
      { method: 'PATCH', path: `/shifts/${s}`, body: { open: true }, res: { ok: true } },
    ]
    const warmUp = { path: '/teams', body: { name: 'crew' }, res: { id: 'c0ffee01' } }
    assertConfirmed(
      AL_FIRST(S1, [warmUp, ...open(S1)]),
      BO_FIRST(S2, open(S2)),
      BURST(S3, open(S3)),
    )
  })

  test('TP: one shift kept across every run still confirms', () => {
    assertConfirmed(AL_FIRST(S1), BO_FIRST(S1), BURST(S1))
  })
})

describe('mixed_op_race on a fresh object per run: clean twins reject', () => {
  test('FP 1: a one-way exclusion shown in one order, alone or repeated', () => {
    assertUncovered(AL_FIRST(S1), BURST(S3))
    assertUncovered(AL_FIRST(S1), AL_FIRST(S2), BURST(S3))
  })

  test('FP 2: the other order legally seats both', () => {
    const both = twin([create(S2)], seat(S2, 'bo'), seat(S2, 'al'))
    assertRejected('sequential_also_violates', AL_FIRST(S1), both, BURST(S3))
  })

  test('FP 3: the burst sends another mode than the twins', () => {
    for (const [multi, single] of [
      ['multi', 'single'],
      [true, false],
      [2, 1],
    ] as const) {
      const [m, s] = [{ mode: multi }, { mode: single }]
      assertUncovered(
        twin([create(S1)], seat(S1, 'al', s), full(S1, 'bo', s)),
        twin([create(S2)], seat(S2, 'bo', s), full(S2, 'al', s)),
        burst([create(S3)], seat(S3, 'al', m), seat(S3, 'bo', m)),
      )
    }
  })

  test('FP 4: the burst shift was created with another capacity', () => {
    assertUncovered(AL_FIRST(S1), BO_FIRST(S2), BURST(S3, [create(S3, 2)]))
  })

  test('FP 4b: the burst shift had its capacity raised after an identical create', () => {
    const raise = { method: 'PATCH', path: `/shifts/${S3}`, body: { capacity: 2 }, res: {} }
    assertUncovered(AL_FIRST(S1), BO_FIRST(S2), BURST(S3, [create(S3), raise]))
  })

  // pmr-a7d6293f7688: a write that only a later run sends BEFORE its create changes the state that run starts from.
  const limit = (max: number): Setup => ({
    method: 'PUT',
    path: '/settings/shift-defaults',
    actor: 'owner',
    body: { max },
    res: { ok: true },
  })

  test('FP 4d: a global limit raised before the identical create of the burst shift', () => {
    assertUncovered(AL_FIRST(S1), BO_FIRST(S2), BURST(S3, [limit(2), create(S3)]))
    const warmUp = { path: '/teams', body: { name: 'crew' }, res: { id: 'c0ffee01' } }
    assertUncovered(
      AL_FIRST(S1, [warmUp, create(S1)]),
      BO_FIRST(S2),
      BURST(S3, [limit(2), create(S3)]),
    )
  })

  test('FP 4e: the limit was lowered after the burst, before a twin, or set to another value', () => {
    assertUncovered(BURST(S3), BO_FIRST(S2, [limit(1), create(S2)]), AL_FIRST(S1))
    assertUncovered(BURST(S3), BO_FIRST(S2), AL_FIRST(S1, [limit(1), create(S1)]))
    assertUncovered(
      AL_FIRST(S1, [limit(1), create(S1)]),
      BO_FIRST(S2, [limit(1), create(S2)]),
      BURST(S3, [limit(2), create(S3)]),
    )
  })

  test('TP: beside FP 4d, the limit is set once before every run, or the same way before each create', () => {
    assertConfirmed(AL_FIRST(S1, [limit(1), create(S1)]), BO_FIRST(S2), BURST(S3))
    assertConfirmed(BURST(S3, [limit(1), create(S3)]), BO_FIRST(S2), AL_FIRST(S1))
    const same = (s: string) => [limit(1), create(s)]
    assertConfirmed(AL_FIRST(S1, same(S1)), BO_FIRST(S2, same(S2)), BURST(S3, same(S3)))
  })

  // kernel-r305-qa-lane-c-race-f-cdeb9d405f49-p0-a79c1f01a3: the same create, answered with another object state.
  const answered = (id: ShiftId, res: object, x: Partial<Setup> = {}): Setup[] => [
    { ...create(id), res: { id, ...res }, ...x },
  ]
  const rounds = (
    a: Setup[],
    b: Setup[],
    c: Setup[],
    [x, y, z]: readonly ShiftId[] = [S1, S2, S3],
  ) =>
    [
      twin(a, seat(x!, 'al'), full(x!, 'bo')),
      twin(b, seat(y!, 'bo'), full(y!, 'al')),
      burst(c, seat(z!, 'al'), seat(z!, 'bo')),
    ] as const

  test('FP 4f: the identical create served the burst shift with a larger capacity', () => {
    const states: readonly (readonly [object, object])[] = [
      [{ capacity: 1 }, { capacity: 2 }],
      [{ capacity: '1' }, { capacity: '2' }],
      [{ limits: { seats: 1 } }, { limits: { seats: 2 } }],
      [{ exclusive: true }, { exclusive: false }],
      [{ plan: 'single' }, { plan: 'shared' }],
      [{ capacity: 1 }, { capacity: null }],
      [{}, { overflow: true }],
    ]
    for (const [one, two] of states)
      assertUncovered(...rounds(answered(S1, one), answered(S2, one), answered(S3, two)))
    // Quantities stay state even when every run differs, and when small ids read like the capacity.
    const seats = (id: ShiftId, capacity: number) => answered(id, { capacity })
    assertUncovered(...rounds(seats(S1, 100), seats(S2, 150), seats(S3, 200)))
    assertUncovered(...rounds(seats(1, 1), seats(3, 1), seats(2, 2), [1, 3, 2]))
  })

  test('FP 4g: another status, or a page that states another capacity', () => {
    assertUncovered(AL_FIRST(S1), BO_FIRST(S2), BURST(S3, answered(S3, {}, { status: 200 })))
    const page = (s: string, seats: number) =>
      answered(
        s,
        {},
        { status: 303, location: `/shifts/${s}`, page: `/shifts/${s}: ${seats} seat` },
      )
    assertUncovered(...rounds(page(S1, 1), page(S2, 1), page(S3, 2)))
    assertConfirmed(...rounds(page(S1, 1), page(S2, 1), page(S3, 1)))
  })

  test('TP: beside FP 4f, equal state, with a timestamp and a join code that names the shift', () => {
    const state = (id: ShiftId, n: number) =>
      answered(id, {
        capacity: 1,
        exclusive: true,
        closed_at: null,
        created_at: `2026-01-05T10:00:0${n}.120Z`,
        ...(typeof id === 'string' ? { join: { code: `K-${id}`, url: `/join/K-${id}` } } : {}),
      })
    assertConfirmed(...rounds(state(S1, 1), state(S2, 2), state(S3, 3)))
    assertConfirmed(...rounds(state(1, 1), state(2, 2), state(3, 3), [1, 2, 3]))
  })

  // R3-05 review of pmr-a7d6293f7688: the answered state sits beside an identity, or in a value the leaf walk skips.
  test('FP 4h: a text that names the shift also states another capacity', () => {
    const located = (s: string, seats: number) =>
      answered(s, {}, { status: 303, location: `/shifts/${s}?seats=${seats}` })
    const summed = (s: string, seats: number) => answered(s, { summary: `${s}: ${seats} seats` })
    for (const f of [located, summed]) {
      assertUncovered(...rounds(f(S1, 1), f(S2, 1), f(S3, 2)))
      assertConfirmed(...rounds(f(S1, 1), f(S2, 1), f(S3, 1)))
    }
    const more = (s: string, q: string) => answered(s, { url: `/shifts/${s}?${q}` })
    assertUncovered(...rounds(more(S1, 'seats=1'), more(S2, 'seats=1'), more(S3, 'seats=1&open=1')))
  })

  test('FP 4i: a null or an empty container states another limit', () => {
    const states: readonly (readonly [object, object])[] = [
      [{}, { limit: null }],
      [{ limits: {} }, { limits: null }],
      [{ only: [] }, { only: {} }],
    ]
    for (const [one, two] of states) {
      assertUncovered(...rounds(answered(S1, one), answered(S2, one), answered(S3, two)))
      assertConfirmed(...rounds(answered(S1, one), answered(S2, one), answered(S3, one)))
    }
  })

  test('FP 4j: the opening run provisioned every shift, the burst shift with a larger capacity', () => {
    const claim = (id: string): Setup => ({ path: '/shifts/claim-next', body: {}, res: { id } })
    const pool = (seats: number): Setup => ({
      path: '/shifts/bulk',
      body: { shifts: [S1, S2, S3].map(ref => ({ ref, seats: ref === S3 ? seats : 1 })) },
      res: { ok: true },
    })
    assertUncovered(
      AL_FIRST(S1, [pool(2), claim(S1)]),
      BO_FIRST(S2, [claim(S2)]),
      BURST(S3, [claim(S3)]),
    )
  })

  test('FP 4k: two served plans are no per-run codes when the other twin reuses the burst shift', () => {
    const reset = { path: `/shifts/${S3}/reset`, body: {}, res: { ok: true } }
    const run = (plan: string) =>
      [
        AL_FIRST(S1, answered(S1, { plan: 'single' })),
        BURST(S3, answered(S3, { plan })),
        BO_FIRST(S3, [reset]),
      ] as const
    assertUncovered(...run('shared'))
    assertConfirmed(...run('single'))
  })

  // kernel-r305-qa-lane-c-race-f-cdeb9d405f49 (p0-738738998e, c38ed46522, bcc2a58475, a384805e4a): a twin may name its
  // own object only when the wire proves that the run CREATED it, by the same request on every plane.
  const claimed = (id: ShiftId, x: Partial<Setup> = {}): Setup[] => [
    { path: '/shifts/claim-next', body: {}, res: { id }, ...x },
  ]

  test('FP 6: every run claims a shift that already existed, whatever its capacity', () => {
    assertUncovered(...rounds(claimed(S1), claimed(S2), claimed(S3)))
    assertUncovered(...rounds(claimed(1), claimed(2), claimed(3), [1, 2, 3]))
    const redirected = (s: string) => claimed(s, { status: 303, location: `/shifts/${s}` })
    assertUncovered(...rounds(redirected(S1), redirected(S2), redirected(S3)))
    const ok200 = (s: string) => answered(s, {}, { status: 200 })
    assertUncovered(...rounds(ok200(S1), ok200(S2), ok200(S3)))
  })

  test('FP 6b: the opening run provisioned the shifts by position, naming none of them', () => {
    const items = [{ seats: 1 }, { seats: 1 }, { seats: 2 }]
    const pool = (path: string, body: object): Setup => ({ path, body, res: { ok: true } })
    const bulk = pool('/shifts/bulk', { items })
    assertUncovered(...rounds([bulk, ...claimed(S1)], claimed(S2), claimed(S3)))
    for (const lead of [bulk, pool('/import', { items }), pool('/shifts/pool', { last: 2 })])
      assertUncovered(...rounds([lead, create(S1)], [create(S2)], [create(S3)]))
  })

  test('FP 6c: three different served plans are no per-run codes', () => {
    const plan = (s: string, name: string) => answered(s, { plan: name })
    assertUncovered(...rounds(plan(S1, 'solo'), plan(S2, 'duo'), plan(S3, 'crew')))
    assertUncovered(...rounds(plan(S1, 'K1XQ'), plan(S2, 'K2XQ'), plan(S3, 'K3XQ')))
    assertConfirmed(...rounds(plan(S1, 'solo'), plan(S2, 'solo'), plan(S3, 'solo')))
  })

  test('FP 6d: a setup header or cookie gives the burst shift another capacity', () => {
    const sent = (s: string, headers: Record<string, string>) => [{ ...create(s), headers }]
    const one = { 'x-capacity': '1' }
    const two = { 'x-capacity': '2' }
    assertUncovered(...rounds(sent(S1, one), sent(S2, one), sent(S3, two)))
    assertUncovered(...rounds([create(S1)], [create(S2)], sent(S3, two)))
    const more = { cookie: 'sid=manager; capacity=2' }
    assertUncovered(...rounds([create(S1)], [create(S2)], sent(S3, more)))
    assertConfirmed(...rounds(sent(S1, one), sent(S2, one), sent(S3, one)))
  })

  test('FP 6e: a header on the race requests themselves differs from the twins', () => {
    const mode = (run: Run, value: string): Run => ({
      ...run,
      slots: run.slots.map(slot => ({ ...slot, headers: { 'x-mode': value } })),
    })
    const round = (value: string) =>
      [mode(AL_FIRST(S1), 'one'), mode(BO_FIRST(S2), 'one'), mode(BURST(S3), value)] as const
    assertUncovered(...round('many'))
    assertConfirmed(...round('one'))
  })

  // R3-05 review of the fix above: the race requests' own senders, and a state the app keeps in a cookie.
  const sentBy = (run: Run, x: Partial<Slot>): Run => ({
    ...run,
    slots: run.slots.map(slot => ({ ...slot, ...x })),
  })

  test('FP 6f: the burst is sent by another actor, or with another cookie, than both twins', () => {
    assertUncovered(AL_FIRST(S1), BO_FIRST(S2), sentBy(BURST(S3), { actor: 'owner' }))
    const cookie = (mode: string) => ({ headers: { cookie: `sid=manager; mode=${mode}` } })
    const [al, bo] = [sentBy(AL_FIRST(S1), cookie('one')), sentBy(BO_FIRST(S2), cookie('one'))]
    assertUncovered(al, bo, sentBy(BURST(S3), cookie('many')))
    assertConfirmed(al, bo, sentBy(BURST(S3), cookie('one')))
  })

  test('FP 6g: a readable cookie the app set is state, not a rolling session', () => {
    const run = (s: string, seats: number, next: number): Setup[] => [
      {
        ...create(s),
        headers: { cookie: `sid=manager; seats=${seats}` },
        setCookie: `seats=${next}`,
      },
    ]
    assertUncovered(...rounds(run(S1, 1, 1), run(S2, 1, 2), run(S3, 2, 2)))
    assertConfirmed(...rounds(run(S1, 1, 1), run(S2, 1, 1), run(S3, 1, 1)))
  })

  test('FP 6h: the opening run sets seats by position in an indexed query list', () => {
    const lead = { path: '/import?items[0]=1&items[1]=1&items[2]=2', body: {}, res: { ok: true } }
    assertUncovered(...rounds([lead, create(S1)], [create(S2)], [create(S3)]))
  })

  test('TP: beside FP 6f, each member sends their own request in every run', () => {
    const own = (run: Run): Run => ({
      ...run,
      slots: run.slots.map(slot => ({ ...slot, actor: String(slot.body.member) })),
    })
    assertConfirmed(own(AL_FIRST(S1)), own(BO_FIRST(S2)), own(BURST(S3)))
  })

  test('TP: beside FP 6d, idempotency keys, trace ids, a Referer to the shift and a rolling session', () => {
    const run = (s: string, n: number): Setup[] => [
      {
        ...create(s),
        headers: {
          cookie: `sid=${canary(40 + n)}`,
          'idempotency-key': `key-${n}`,
          'x-request-id': `req-${n}`,
        },
        setCookie: `sid=${canary(41 + n)}; Path=/; HttpOnly`,
      },
      {
        method: 'PATCH',
        path: `/shifts/${s}`,
        body: { open: true },
        res: { ok: true },
        headers: { referer: `${ORIGIN}/shifts/${s}` },
      },
    ]
    assertConfirmed(...rounds(run(S1, 1), run(S2, 2), run(S3, 3)))
  })

  test('TP: beside FP 6, a shift created below its team, raced at its canonical route', () => {
    const nested = (s: string, path: string): Setup[] => [{ ...create(s), path }]
    const under = (path: string) => rounds(nested(S1, path), nested(S2, path), nested(S3, path))
    assertConfirmed(...under('/teams/7/shifts'))
    assertUncovered(...under('/teams/7/crews'))
  })

  // R3-05 rejection of the fix above: a one-use code is sent in the body of a route its create does not address.
  const [V1, V2, V3] = ['inv-q7m2xk9tz4wb', 'inv-h3v8np5rj6yd', 'inv-c9f4sg2lu8ea'] as const
  const invite = (token: string, x: Partial<Setup> = {}): Setup[] => [
    { path: '/invites', body: {}, res: { token }, ...x },
  ]
  const redeemed = (
    setups: readonly [Setup[], Setup[], Setup[]],
    [a, b, c]: readonly [string, string, string] = [V1, V2, V3],
  ) => {
    const by = (run: Run, code: string): Run => ({
      ...run,
      slots: run.slots.map(slot => ({ ...slot, body: { ...slot.body, invite: code } })),
    })
    return [
      by(BURST('desk', setups[2]), c),
      by(AL_FIRST('desk', setups[0]), a),
      by(BO_FIRST('desk', setups[1]), b),
    ] as const
  }
  const assertOnForks = (confirmed: boolean, runs: readonly Run[]): void => {
    const v = settleAs(ON_FORK, runs)
    assert.equal(v.ok, confirmed, JSON.stringify(v))
    if (!v.ok) assert.ok('reason' in v.unsat && v.unsat.reason === 'sequential_order_uncovered')
  }

  test('TP: a code minted on each equal fork and redeemed in a body', () => {
    assertOnForks(true, redeemed([invite(V1), invite(V2), invite(V3)]))
  })

  test('FP 7: the same codes without a host fork for every run may be claimed from a pool', () => {
    const runs = redeemed([invite(V1), invite(V2), invite(V3)])
    assertUncovered(...runs)
    // A served value never reads as a fork, and one run off a fork is enough to refuse.
    const served = settleAs(setup => `served:fork:${setup.exchangeId}`, runs)
    const mixed = settleAs(
      (setup, arms) => (setup.seq === 1 ? 'served:x' : ON_FORK(setup, arms)),
      runs,
    )
    for (const v of [served, mixed]) assert.ok(!v.ok)
  })

  test('FP 7b: on forks, an answer that claims no creation, or a short code', () => {
    const ok = { status: 200 }
    assertOnForks(false, redeemed([invite(V1, ok), invite(V2, ok), invite(V3, ok)]))
    const short = ['K1XQ', 'K2XQ', 'K3XQ'] as const
    assertOnForks(false, redeemed([invite(short[0]), invite(short[1]), invite(short[2])], short))
  })

  test('FP 7c: on forks, the burst code was minted with another limit', () => {
    const two = (x: Partial<Setup>) => redeemed([invite(V1), invite(V2), invite(V3, x)])
    assertOnForks(false, two({ body: { uses: 2 } }))
    assertOnForks(false, two({ res: { token: V3, uses: 2 } }))
    assertOnForks(false, two({ headers: { 'x-uses': '2' } }))
    assertOnForks(false, two({ actor: 'owner' }))
  })

  test('FP 7d: a limit raised on the fork of the opening run alone reaches no twin', () => {
    const lead = limit(2)
    assertOnForks(false, redeemed([invite(V1), invite(V2), [lead, ...invite(V3)]]))
    assertOnForks(false, [BURST(S3, [lead, create(S3)]), AL_FIRST(S1), BO_FIRST(S2)])
    const every = (token: string) => [lead, ...invite(token)]
    assertOnForks(true, redeemed([every(V1), every(V2), every(V3)]))
  })

  // Independent review: equal forks usually serve one id on every copy, so the runs rename nothing.
  test('FP 7e: on forks that all name one shift, only the burst fork had its limit or capacity raised', () => {
    const raise = { method: 'PATCH', path: `/shifts/${S1}`, body: { capacity: 2 }, res: {} }
    const [al, bo] = [AL_FIRST(S1), BO_FIRST(S1)]
    for (const setups of [[create(S1), raise], [create(S1, 2)], [limit(2), create(S1)]])
      assertOnForks(false, [al, bo, BURST(S1, setups)])
    const sent = [{ ...create(S1), headers: { 'x-capacity': '2' } }]
    assertOnForks(false, [al, bo, BURST(S1, sent)])
    assertOnForks(true, [al, bo, BURST(S1)])
    const every = [create(S1), raise]
    assertOnForks(true, [AL_FIRST(S1, every), BO_FIRST(S1, every), BURST(S1, every)])
  })

  test('TP: beside FP 7e, the same warm-up on every fork, and a token answered per fork', () => {
    const warmUp = { path: '/teams', body: { name: 'crew' }, res: { id: 'c0ffee01' } }
    const made = (token: string) => [warmUp, ...answered(S1, { token })]
    assertOnForks(true, [AL_FIRST(S1, made(V1)), BO_FIRST(S1, made(V2)), BURST(S1, made(V3))])
  })

  // Second independent review: the opening run's extra write may sit on its own fork alone.
  test('FP 7f: on forks that all name one shift, the opening burst raised a limit its twins never had', () => {
    const [al, bo] = [AL_FIRST(S1), BO_FIRST(S1)]
    assertOnForks(false, [BURST(S1, [limit(2), create(S1)]), al, bo])
    assertOnForks(false, [AL_FIRST(S1, [limit(1), create(S1)]), bo, BURST(S1)])
    assertOnForks(true, [BURST(S1), al, bo])
  })

  const keyed = (run: Run, ...keys: readonly string[]): Run => ({
    ...run,
    slots: run.slots.map((x, i) => ({ ...x, headers: { 'idempotency-key': keys[i]! } })),
  })

  test('FP 8: a twin refusal under a reused idempotency key shows no single winner', () => {
    const burstRun = keyed(BURST(S3), 'k5', 'k6')
    assertUncovered(keyed(AL_FIRST(S1), 'k1', 'k1'), keyed(BO_FIRST(S2), 'k2', 'k2'), burstRun)
    assertUncovered(keyed(AL_FIRST(S1), 'k1', 'k2'), keyed(BO_FIRST(S2), 'k3', 'k1'), burstRun)
    assertConfirmed(keyed(AL_FIRST(S1), 'k1', 'k2'), keyed(BO_FIRST(S2), 'k3', 'k4'), burstRun)
    // Each fork has its own key store, so one key per member may repeat in every run.
    const forks = [
      keyed(AL_FIRST(S1), 'al', 'bo'),
      keyed(BO_FIRST(S1), 'bo', 'al'),
      keyed(BURST(S1), 'al', 'bo'),
    ]
    assertOnForks(true, forks)
  })

  test('FP 9: a header or cookie sent unchanged in every run names the burst shift alone', () => {
    const waived: readonly Readonly<Record<string, string>>[] = [
      { 'x-overbook-shift': S3 },
      { 'x-overbook': `shift:${S3}` },
      { cookie: `sid=manager; overbook=${S3}` },
    ]
    for (const headers of waived) {
      const all = (run: Run) => sentBy(run, { headers })
      assertUncovered(all(AL_FIRST(S1)), all(BO_FIRST(S2)), all(BURST(S3)))
      const opened = (s: string): Setup[] => [
        create(s),
        { method: 'PATCH', path: `/shifts/${s}`, body: { open: true }, res: { ok: true }, headers },
      ]
      assertUncovered(AL_FIRST(S1, opened(S1)), BO_FIRST(S2, opened(S2)), BURST(S3, opened(S3)))
    }
  })

  test('TP: beside FP 9, small ids that also occur inside ordinary header and cookie values', () => {
    const plain = (run: Run, id: number) =>
      sentBy(run, {
        headers: {
          'accept-language': 'en;q=0.9',
          referer: `http://127.0.0.1:3000/shifts/${id}`,
          cookie: 'sid=manager; visit=v1.1.2.3',
        },
      })
    assertConfirmed(plain(AL_FIRST(1), 1), plain(BO_FIRST(2), 2), plain(BURST(3), 3))
    assertConfirmed(plain(AL_FIRST(3), 3), plain(BO_FIRST(2), 2), plain(BURST(1), 1))
  })

  test('FP 6j: a long mode cookie that only the creates send is state too', () => {
    const run = (s: string, mode: string): Setup[] => [
      {
        ...create(s),
        headers: { cookie: `sid=manager; mode=${mode}` },
        setCookie: `mode=${mode}`,
      },
    ]
    const strict = 'single-seat-strict'
    const round = (mode: string) =>
      [
        AL_FIRST(S1, run(S1, strict)),
        BO_FIRST(S2, run(S2, strict)),
        BURST(S3, run(S3, mode)),
      ] as const
    assertUncovered(...round('overbooking-allowed'))
    assertConfirmed(...round(strict))
  })

  test('FP 6i: a long mode cookie both twins kept and the burst did not is state', () => {
    const run = (r: (s: string, x: Setup[]) => Run, s: string, mode: string) =>
      sentBy(r(s, [{ ...create(s), setCookie: `mode=${mode}` }]), {
        headers: { cookie: `sid=manager; mode=${mode}` },
      })
    const round = (mode: string) =>
      [
        run(AL_FIRST, S1, 'single-seat-strict'),
        run(BO_FIRST, S2, 'single-seat-strict'),
        run(BURST, S3, mode),
      ] as const
    assertUncovered(...round('overbooking-allowed'))
    assertConfirmed(...round('single-seat-strict'))
    // A session the app opened anew for each run still differs freely.
    assertConfirmed(
      run(AL_FIRST, S1, canary(51)),
      run(BO_FIRST, S2, canary(52)),
      run(BURST, S3, canary(53)),
    )
  })

  test('FP 4c: another actor created the burst shift', () => {
    assertUncovered(AL_FIRST(S1), BO_FIRST(S2), BURST(S3, [{ ...create(S3), actor: 'owner' }]))
  })

  test('FP 5: the burst seats two shifts, each twin competes for one', () => {
    const cross = burst([create(S4), create(S3)], seat(S3, 'al'), seat(S4, 'bo'))
    assertUncovered(AL_FIRST(S1), BO_FIRST(S1), cross)
    assertUncovered(AL_FIRST(S1), BO_FIRST(S2), cross)
  })

  test('FP: a shift id no setup of its own run served is never renamed', () => {
    const unserved = [{ ...create(S3), res: { ok: true } }]
    assertUncovered(AL_FIRST(S1), BO_FIRST(S2), BURST(S3, unserved))
  })

  test('FP: the members never swap, even when identical setups served them', () => {
    const invite = (id: string) => ({ path: '/members', body: {}, res: { id } })
    const run = (s: string, member: string) => [invite(member), create(s)]
    assertUncovered(
      AL_FIRST(S1, run(S1, 'al')),
      AL_FIRST(S2, run(S2, 'al')),
      BURST(S3, run(S3, 'bo')),
    )
  })

  test('FP: one request per run still sends the burst literals in its twin', () => {
    const run = (role: Run['role'], s: string, multi: boolean): Run => ({
      role,
      setups: [create(s)],
      slots: [
        seat(s, 'al', { multi }),
        { ...seat(s, 'al', { multi }), served: role === 'parallel' },
      ],
    })
    assertUncovered(run('serial', S1, false), run('parallel', S3, true))
    assertConfirmed(run('serial', S1, true), run('parallel', S3, true))
  })
})
