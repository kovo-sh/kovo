/**
 * @kernel `mixed_op_race` when a fresh object's small id equals a request constant (recall-dd8a510d4f): order 2 raced
 * with `quantity: 1`, its serial twin on order 1. The id is renamed between the runs and the constant is not, so the two
 * must not share one value map; a value sent unchanged by a request on ANOTHER object, a mode, and a setup parameter
 * must still tell the runs apart. The unmodified host producer arms each round and `kernel.evaluateCausalProof` settles it.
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
/** A 32-hex-digit (128-bit) host canary, distinct per seed. */
const canary = (seed: number): string =>
  Array.from({ length: 32 }, (_, i) => HEX[(seed * 7 + i * 13 + ((i * i) % 5)) % 16]).join('')

interface Setup {
  readonly path: string
  readonly method?: string
  readonly actor?: string
  readonly body: unknown
  readonly status?: number
  readonly res: unknown
}
interface Slot {
  readonly path: string
  readonly body: Readonly<Record<string, unknown>>
  readonly served: boolean
}
interface Run {
  readonly role: 'parallel' | 'serial'
  readonly setups: readonly Setup[]
  readonly slots: readonly Slot[]
}

const ok = (path: string, body: Slot['body'] = {}): Slot => ({ path, body, served: true })
const no = (path: string, body: Slot['body'] = {}): Slot => ({ path, body, served: false })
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
      },
      responseHeaders: {
        'content-type': 'application/json',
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
    const res = { entries: notes.map(note => ({ note })) }
    add({ method: 'GET', path: '/ledger', role, body: undefined, res }, next())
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
    const ids = slots.map(({ path, body, served }, i) => {
      const mintId = `h-${r}-${i}`
      const value = noteOf(i)
      canaryMints.set(mintId, { kind: 'string', mintId, alphabet: HEX, length: 32, value })
      const arm = {
        path,
        role,
        body: { ...body, note: value },
        status: served ? 200 : 409,
        res: served ? { ok: true } : { error: 'taken' },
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

function settle(...runs: readonly Run[]) {
  const arming = buildMixedOpRaceCausalRequest(roundOf(runs))
  assert.ok(arming.kind === 'armed', JSON.stringify(arming))
  return kernel.evaluateCausalProof(arming.request)
}
function assertConfirmed(...runs: readonly Run[]): void {
  const v = settle(...runs)
  assert.ok(v.ok, JSON.stringify(v))
}
function assertUncovered(...runs: readonly Run[]): void {
  const v = settle(...runs)
  assert.ok(!v.ok, 'confirmed')
  assert.equal(v.rejectCode, 'causal_boundary_uncontrolled')
  assert.ok('reason' in v.unsat)
  assert.equal(v.unsat.reason, 'sequential_order_uncovered')
}

type Body = Slot['body']
const order = (id: number, uses = 1, res: object = {}): Setup => ({
  path: '/orders',
  body: { uses },
  res: { id, ...res },
})
const claim = (id: number) => `/orders/${id}/claim`
const ONE = { quantity: 1 }
/** The same claim twice at once on order `b`, and one after the other on order `t`. */
const claims = (
  [b, bBody = ONE, bSetups = [order(b)]]: readonly [number, Body?, Setup[]?],
  [t, tBody = ONE, tSetups = [order(t)]]: readonly [number, Body?, Setup[]?],
) =>
  [
    twin(tSetups, ok(claim(t), tBody), no(claim(t), tBody)),
    burst(bSetups, ok(claim(b), bBody), ok(claim(b), bBody)),
  ] as const

const shift = (id: number, capacity = 1): Setup => ({
  path: '/shifts',
  body: { capacity },
  res: { id },
})
type Seats = readonly [id: number, extra?: Body, setups?: Setup[]]
const pair = ([id, extra = { seats: 1 }, setups = [shift(id)]]: Seats) => {
  const at = `/shifts/${id}/assign`
  return {
    setups,
    al: [at, { member: 'al', ...extra }],
    bo: [at, { member: 'bo', ...extra }],
  } as const
}
const alFirst = (s: Seats) => {
  const { setups, al, bo } = pair(s)
  return twin(setups, ok(...al), no(...bo))
}
const boFirst = (s: Seats) => {
  const { setups, al, bo } = pair(s)
  return twin(setups, ok(...bo), no(...al))
}
const both = (s: Seats) => {
  const { setups, al, bo } = pair(s)
  return burst(setups, ok(...al), ok(...bo))
}

const patch = (path: string, body: object): Setup => ({
  method: 'PATCH',
  path,
  body,
  res: { ok: true },
})

describe('mixed_op_race with a small object id that equals a request constant: confirms', () => {
  test('TP: one claim per run, the constant equal to the id of the twin', () => {
    assertConfirmed(...claims([2], [1]))
    assertConfirmed(...claims([2, { quantity: 3 }], [3, { quantity: 3 }]))
  })

  test('TP: the same when no setup served the order ids', () => {
    const account = [{ path: '/accounts', body: {}, res: { id: 'acct-7' } }]
    assertConfirmed(...claims([2, ONE, account], [1, ONE, account]))
  })

  test('TP: two members compete for one seat of shift 2, the twins on shift 1 and 3', () => {
    assertConfirmed(alFirst([1]), boFirst([3]), both([2]))
    assertConfirmed(both([2]), boFirst([3]), alFirst([4]))
  })

  test('TP: two operations on one order, one of them with the constant', () => {
    const cancel = (id: number) => `/orders/${id}/cancel`
    assertConfirmed(
      twin([order(1)], ok(claim(1), ONE), no(cancel(1))),
      twin([order(3)], ok(cancel(3)), no(claim(3), ONE)),
      burst([order(2)], ok(claim(2), ONE), ok(cancel(2))),
    )
  })

  test('TP: each run opens its own object after the create, with the same constant', () => {
    const open = (id: number) => [order(id), patch(`/orders/${id}`, { uses: 1 })]
    assertConfirmed(...claims([2, ONE, open(2)], [1, ONE, open(1)]))
    const seats = (id: number) => [shift(id), patch(`/shifts/${id}`, { capacity: 1 })]
    const run = (id: number) => [id, { seats: 1 }, seats(id)] as const
    assertConfirmed(alFirst(run(1)), boFirst(run(3)), both(run(2)))
  })

  test('TP: an id sent twice in one claim, once a twin on a third order repeats it', () => {
    const named = (id: number) => [id, { order: id }] as const
    const [first, race] = claims(named(2), named(1))
    const [second] = claims(named(2), named(3))
    assertConfirmed(first, second, race)
  })
})

describe('mixed_op_race with a small object id that equals a request constant: clean twins reject', () => {
  test('FP 1: a one-way exclusion shown in one order', () => {
    assertUncovered(alFirst([1]), both([2]))
    assertUncovered(alFirst([1]), alFirst([3]), both([2]))
  })

  test('FP 2: the burst sends another mode or quantity than its twins', () => {
    const modes: readonly (readonly [Body, Body])[] = [
      [{ multi: true }, { multi: false }],
      [{ mode: 'multi' }, { mode: 'single' }],
      [{ quantity: 2 }, { quantity: 1 }],
    ]
    for (const [m, s] of modes) {
      assertUncovered(...claims([2, m], [1, s]))
      assertUncovered(...claims([5, m], [4, s]))
      assertUncovered(alFirst([1, s]), boFirst([1, s]), both([2, m]))
      assertUncovered(alFirst([1, s]), boFirst([3, s]), both([2, m]))
    }
  })

  test('FP 3: the burst object was created, patched or answered with another limit', () => {
    const states: readonly ((id: number, uses: number) => Setup[])[] = [
      (id, uses) => [order(id, uses)],
      (id, uses) => [order(id), patch(`/orders/${id}`, { uses })],
      (id, uses) => [patch('/settings', { max: uses }), order(id)],
      (id, uses) => [order(id, 1, { uses })],
    ]
    for (const state of states) {
      assertUncovered(...claims([2, ONE, state(2, 2)], [1, ONE, state(1, 1)]))
      assertUncovered(...claims([5, ONE, state(5, 2)], [4, ONE, state(4, 1)]))
      assertUncovered(
        alFirst([1, ONE, state(1, 1)]),
        boFirst([3, ONE, state(3, 1)]),
        both([2, ONE, state(2, 2)]),
      )
      assertConfirmed(...claims([5, ONE, state(5, 1)], [4, ONE, state(4, 1)]))
    }
  })

  test('FP 3b: only the burst raised its own limit, or the default, before the race', () => {
    for (const setups of [
      [order(2), patch('/orders/2', { uses: 2 })],
      [patch('/settings', { max: 2 }), order(2)],
    ])
      assertUncovered(...claims([2, ONE, setups], [1]))
  })

  test('FP 3c: both runs lower the limit of order 1, which only the twin claims', () => {
    const lower = (id: number) => [order(id), patch('/orders/1', { uses: 5 })]
    assertUncovered(...claims([2, ONE, lower(2)], [1, ONE, lower(1)]))
  })

  test('FP 4: approving order 2 and cancelling order 1 is no race on one order', () => {
    const approve = (id: number): Slot => ok(`/orders/${id}/approve`)
    const cancels: readonly ((id: number) => Slot)[] = [
      id => ok(`/orders/${id}/cancel`),
      id => ok('/cancel', { orderId: id }),
      id => ok(`/cancel?order=${id}`),
    ]
    const refused = (s: Slot): Slot => ({ ...s, served: false })
    for (const cancel of cancels)
      for (const setups of [(id: number) => [order(id)], () => [order(77)]]) {
        const twins = (a: number, b: number) =>
          [
            twin(setups(a), approve(a), refused(cancel(a))),
            twin(setups(b), cancel(b), refused(approve(b))),
          ] as const
        assertUncovered(...twins(1, 1), burst(setups(2), approve(2), cancel(1)))
        assertUncovered(...twins(1, 1), burst(setups(2), cancel(1), approve(2)))
        assertConfirmed(...twins(1, 3), burst(setups(2), approve(2), cancel(2)))
      }
  })

  // kernel-r305-qa-gap-c-race-sm-ec9f4a7db601-p0-2619ccd319: merging order 1 into itself is a no-op, accepted each time;
  // merging order 2 into order 1 consumes it, so the second one is refused. `quantity: 1` reads the same on the wire.
  const merge = (id: number, into: number | string, served = true): Slot => ({
    path: `/orders/${id}/merge`,
    body: { into },
    served,
  })
  const merges = (id: number, into: number | string) =>
    twin([order(id)], merge(id, into), merge(id, into, false))

  test('FP 5: the burst relates an object to itself, its twins another object to that one', () => {
    const self = burst([order(1)], merge(1, 1), merge(1, 1))
    assertUncovered(self, merges(2, 1))
    assertUncovered(self, merges(2, 1), merges(3, 1))
    assertUncovered(merges(2, 1), self)
    const account = [{ path: '/accounts', body: {}, res: { id: 'acct-7' } }]
    assertUncovered(...claims([1, ONE, account], [2, ONE, account]))
    assertUncovered(...claims([1], [2]))
    assertUncovered(...claims([2, { quantity: 2 }], [1, { quantity: 2 }]))
    assertUncovered(both([1]), boFirst([2]), alFirst([3]))
  })

  test('FP 5b: the same when only the setup of the burst relates its object to itself', () => {
    const linked = (id: number) => [order(id), patch(`/orders/${id}`, { parent: 1 })]
    assertUncovered(...claims([1, {}, linked(1)], [2, {}, linked(2)]))
  })

  test('FP 5c: the same when a longer text names the object of the burst', () => {
    for (const ref of ['/orders/1', 'order:1', '1,9']) {
      const self = burst([order(1)], merge(1, ref), merge(1, ref))
      assertUncovered(self, merges(2, ref))
      assertUncovered(self, merges(2, ref), merges(3, ref))
    }
    const linked = (id: number) => [order(id), patch(`/orders/${id}`, { parent: '/orders/1' })]
    assertUncovered(...claims([1, {}, linked(1)], [2, {}, linked(2)]))
    const account = [{ path: '/accounts', body: {}, res: { id: 'acct-7' } }]
    const [own, other] = [merge(1, '/orders/1'), merge(2, '/orders/3')]
    assertUncovered(burst(account, own, own), twin(account, other, { ...other, served: false }))
  })

  test('TP: beside FP 5c, the text names one third object or no object', () => {
    for (const ref of ['/orders/9', 'order:9', 'batch 10', 'v1'])
      assertConfirmed(burst([order(1)], merge(1, ref), merge(1, ref)), merges(2, ref))
  })

  test('TP: beside FP 5, every run relates its object to itself, or to one third object', () => {
    assertConfirmed(burst([order(1)], merge(1, 1), merge(1, 1)), merges(2, 2), merges(3, 3))
    assertConfirmed(burst([order(1)], merge(1, 9), merge(1, 9)), merges(2, 9))
  })
})
