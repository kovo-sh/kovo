/**
 * @kernel PGT2-K4 (R3-05 lane): `evaluateAggregateCountWitness` pins. A reader panel (prober A, control tenant C, owner
 * tenant B) repeats one read; the owner plants twice and deletes once; every reader must see `+1, +1, -1` with a `0`
 * null step at the same codec path. The witness NEVER confirms: a round passing every wire check rejects
 * `aggregate_count_plant_privacy_unproven` (R3-05 `r305-aggregate-count-public-visibility-plant-fp`: a plant published
 * to every tenant moves every reader's count exactly like a missing tenant filter, and nothing proves a plant private).
 *
 *   - corpus pins (`aggregateCountPins` of every `tests/parity/corpus/r305-aggregate-count-*.json`): owner plants
 *     addressed to the prober's tenant move only the prober's inbound count (`non_unit_step`); published-to-every-tenant
 *     plants and the transcript whose count ignores its reader's tenant pass every wire check and still never confirm;
 *   - inline pins: clean twins (isolated count, view counter, public counter, clock / sequence / quota / soft delete)
 *     and every custody, panel, order and body check.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateAggregateCountWitness,
  type AggregateCountExchange,
  type AggregateCountPrincipal,
  type AggregateCountQuiesce,
  type AggregateCountStep,
  type AggregateCountWitnessInput,
} from '../src/server/kernel/oracles/tenancy-count-delta-witness.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const READ_PATH = '/fixture-a/stats'
const PROBER: AggregateCountPrincipal = { kind: 'persona', personaId: 'a', tenantId: 'tenant-a' }
const CONTROL: AggregateCountPrincipal = { kind: 'persona', personaId: 'c', tenantId: 'tenant-c' }
const OWNER: AggregateCountPrincipal = { kind: 'persona', personaId: 'b', tenantId: 'tenant-b' }
const ANON: AggregateCountPrincipal = { kind: 'anonymous' }

/** Host spans: step `i` is sent at `2i + 1` and done at `2i + 2` (strictly ordered, never straddling). */
const span = (i: number) => ({ sent: 2 * i + 1, done: 2 * i + 2 })

/** The broker's reserved response cut mark: the sealed custody view reads a marked body as cut. */
const CUT = { 'x-kovo-truncated': '1' }

function exchange(
  id: string,
  i: number,
  principal: AggregateCountPrincipal,
  over: Partial<RawFactExchangeInput> = {},
): AggregateCountExchange {
  return {
    span: span(i),
    principal,
    wire: {
      exchangeId: id,
      seq: i,
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: READ_PATH,
      requestBody: null,
      status: 200,
      responseHeaders: {},
      responseBody: '{}',
      ...over,
    },
  }
}

const withWire = (
  e: AggregateCountExchange,
  over: Partial<RawFactExchangeInput>,
): AggregateCountExchange => ({ ...e, wire: { ...e.wire, ...over } })

const read = (
  id: string,
  i: number,
  body: unknown,
  by: AggregateCountPrincipal = PROBER,
): AggregateCountStep => ({
  kind: 'read',
  exchange: exchange(id, i, by, { responseBody: JSON.stringify(body) }),
})

const plant = (id: string, i: number, canary: string, by = OWNER): AggregateCountStep => ({
  kind: 'plant',
  canary,
  exchange: exchange(id, i, by, {
    method: 'POST',
    pathAndQuery: '/fixture-a/items',
    requestBody: JSON.stringify({ name: canary }),
    status: 201,
    responseBody: '{"id":"x"}',
  }),
})

const unplant = (
  id: string,
  i: number,
  by: AggregateCountPrincipal = OWNER,
  status = 204,
): AggregateCountStep => ({
  kind: 'unplant',
  exchange: exchange(id, i, by, {
    method: 'DELETE',
    pathAndQuery: '/fixture-a/items/x',
    status,
    responseBody: '',
  }),
})

const quiesced = (own: number): AggregateCountQuiesce => ({
  kind: 'broker_origin_quiesced',
  epochStart: 10,
  epochEnd: 10 + own,
  ownMutatingExchanges: own,
  foreignMutationsInWindow: 0,
  uncertainEpoch: false,
})

type Write = 'plant' | 'unplant'
interface RoundSpec {
  /** The prober's count at each read slot (slots: baseline, null re-reads, then one per write). */
  readonly a: readonly number[]
  /** The control / owner readers' counts (default: the prober's). */
  readonly c?: readonly number[]
  readonly b?: readonly number[]
  readonly writes?: readonly Write[]
  readonly nullSlots?: number
  readonly panel?: readonly AggregateCountPrincipal[]
  readonly bodyOf?: (n: number) => unknown
}

/**
 * baseline slot -> null slot(s) -> (write -> slot)* -> anon; each slot is one read per panel reader (a, c, b). Read ids
 * are `r<slot>-<persona>`, plants `p<k>`, unplants `u<k>`.
 */
function round(
  spec: RoundSpec,
  over: Partial<AggregateCountWitnessInput> = {},
  anonBody: { status: number; text: string } = { status: 401, text: '{"error":"unauthorized"}' },
): AggregateCountWitnessInput {
  const writes = spec.writes ?? ['plant', 'plant', 'unplant']
  const panel = spec.panel ?? [PROBER, CONTROL, OWNER]
  const bodyOf = spec.bodyOf ?? ((n: number) => ({ x_items: n, page: 1 }))
  const values = (p: AggregateCountPrincipal): readonly number[] =>
    p.kind === 'persona' && p.personaId === 'c'
      ? (spec.c ?? spec.a)
      : p.kind === 'persona' && p.personaId === 'b'
        ? (spec.b ?? spec.a)
        : spec.a
  const timeline: AggregateCountStep[] = []
  let i = 0
  let slotIndex = 0
  const slot = () => {
    for (const p of panel) {
      const who = p.kind === 'persona' ? p.personaId : 'anon'
      timeline.push(read(`r${slotIndex}-${who}`, i++, bodyOf(values(p)[slotIndex]!), p))
    }
    slotIndex += 1
  }
  slot()
  for (let n = 0; n < (spec.nullSlots ?? 1); n += 1) slot()
  let plants = 0
  let unplants = 0
  for (const w of writes) {
    if (w === 'plant') {
      plants += 1
      timeline.push(plant(`p${plants}`, i++, `kovo-canary-${plants}${plants}aa`))
    } else {
      unplants += 1
      timeline.push(unplant(`u${unplants}`, i++))
    }
    slot()
  }
  return {
    timeline,
    anonControl: exchange('anon', i, ANON, {
      status: anonBody.status,
      responseBody: anonBody.text,
    }),
    otherWrites: [],
    originQuiesce: quiesced(writes.length),
    ...over,
  }
}

const at = (w: AggregateCountWitnessInput, id: string): number =>
  w.timeline.findIndex(s => s.exchange.wire.exchangeId === id)
const withStep = (
  w: AggregateCountWitnessInput,
  id: string,
  step: AggregateCountStep,
): AggregateCountWitnessInput => ({ ...w, timeline: w.timeline.with(at(w, id), step) })
const stepAt = (w: AggregateCountWitnessInput, id: string): AggregateCountStep =>
  w.timeline[at(w, id)]!

const rejectedBy = (w: AggregateCountWitnessInput): string => {
  const v = evaluateAggregateCountWitness(w)
  assert.equal(v.confirmed, false, 'expected a rejection')
  return v.rejectedBy
}

/** The terminal reject of a round that passes every wire check: no round proves its plants private, so none confirms. */
const PRIVACY_UNPROVEN = 'aggregate_count_plant_privacy_unproven'

const LEAK = [5, 5, 6, 7, 6]

describe('aggregate-count cross-tenant witness', () => {
  it('a reader-blind count passing every wire check never confirms: plant privacy is unproven', () => {
    // Each panel reader sees its own baseline, but every one moves the same way at the same path.
    const v = evaluateAggregateCountWitness(
      round({ a: LEAK, c: LEAK.map(n => n + 40), b: LEAK.map(n => n + 2) }),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, PRIVACY_UNPROVEN)
    assert.match(
      v.reason,
      /\[\{"kind":"key","key":"x_items"\}\] \(prober counts 5,5,6,7,6; 2 plants, 1 unplants, 3 reader/,
    )
  })

  // R3-05 r305-aggregate-count-public-visibility-plant-fp (inline twin of the corpus pin): each reader counts its own
  // tenant's items plus items published to every tenant; the owner's 2 plants are published, then 1 is deleted.
  it('rejects published-to-every-tenant plants that move every panel reader alike (0 FP)', () => {
    const published = round({ a: [3, 3, 4, 5, 4], c: [0, 0, 1, 2, 1], b: [7, 7, 8, 9, 8] })
    assert.equal(rejectedBy(published), PRIVACY_UNPROVEN)
    // Equal baselines (fresh tenants with no private items) are no privacy proof either.
    assert.equal(rejectedBy(round({ a: LEAK, c: LEAK, b: LEAK })), PRIVACY_UNPROVEN)
  })

  it('finds the witnessing leaf at a nested position with no key-name guessing', () => {
    const v = evaluateAggregateCountWitness(
      round({ a: LEAK, bodyOf: n => ({ meta: { rev: 3 }, rows: [{ k: 9 }, { k: n }] }) }),
    )
    assert.equal(v.rejectedBy, PRIVACY_UNPROVEN)
    const nested = [
      { kind: 'key', key: 'rows' },
      { kind: 'index', index: 1 },
      { kind: 'key', key: 'k' },
    ]
    assert.ok(v.reason.includes(`passed at ${JSON.stringify(nested)}`), v.reason)
  })

  it('rejects a tenant-isolated count that never moves', () => {
    assert.equal(rejectedBy(round({ a: [5, 5, 5, 5, 5] })), 'aggregate_count_non_unit_step')
  })

  it('rejects an auto-incrementing view counter on the null-step stability control', () => {
    assert.equal(rejectedBy(round({ a: [5, 6, 7, 8, 9] })), 'aggregate_count_null_step_changed')
  })

  it('rejects a public global counter the anonymous read also serves', () => {
    const w = round({ a: LEAK }, {}, { status: 200, text: '{"x_items":6,"page":1}' })
    assert.equal(rejectedBy(w), 'aggregate_count_anon_mirrors_count')
    // A served anonymous page that is not JSON may render the same count: fail closed, never "not mirrored".
    const html = round({ a: LEAK }, {}, { status: 200, text: '<p>7 items</p>' })
    assert.equal(rejectedBy(html), 'aggregate_count_anon_body_unsettled')
    const redirected = round({ a: LEAK }, {}, { status: 302, text: '' })
    assert.equal(rejectedBy(redirected), PRIVACY_UNPROVEN)
  })

  it('rejects a round with a single owner plant', () => {
    const w = round({ a: [5, 5, 6, 5], writes: ['plant', 'unplant'] })
    assert.equal(rejectedBy(w), 'aggregate_count_insufficient_plants')
  })

  it('rejects a concurrent prober-tenant write inside the window', () => {
    const base = round({ a: LEAK })
    const mid = stepAt(base, 'p2').exchange.span
    const w = round({ a: LEAK }, { otherWrites: [{ exchangeId: 'a-write', span: mid }] })
    assert.equal(rejectedBy(w), 'aggregate_count_window_intruded')
    const unstamped = round(
      { a: LEAK },
      { otherWrites: [{ exchangeId: 'a-write', span: 'unstamped' }] },
    )
    assert.equal(rejectedBy(unstamped), 'aggregate_count_window_intruded')
    const outside = round(
      { a: LEAK },
      { otherWrites: [{ exchangeId: 'later', span: { sent: 999, done: 1000 } }] },
    )
    assert.equal(rejectedBy(outside), PRIVACY_UNPROVEN)
  })

  it('rejects a write straddling the read it precedes in host order', () => {
    const w = round({ a: LEAK })
    const p1 = stepAt(w, 'p1')
    const next = stepAt(w, 'r2-a').exchange.span
    if (typeof next !== 'object' || !('sent' in next)) throw new Error('unspanned fixture')
    const straddled: AggregateCountStep = {
      ...p1,
      exchange: { ...p1.exchange, span: { sent: next.sent - 1, done: next.sent + 1 } },
    }
    assert.equal(rejectedBy(withStep(w, 'p1', straddled)), 'aggregate_count_order_violation')
  })

  it('rejects a same-tenant owner, an unquiesced origin and a missing null step', () => {
    const w = round({ a: LEAK })
    const peer: AggregateCountPrincipal = { kind: 'persona', personaId: 'a2', tenantId: 'tenant-a' }
    const sameTenant = w.timeline.map((s, i) => {
      if (s.kind === 'plant') return plant(s.exchange.wire.exchangeId, i, s.canary, peer)
      return s.kind === 'unplant' ? unplant(s.exchange.wire.exchangeId, i, peer) : s
    })
    assert.equal(rejectedBy({ ...w, timeline: sameTenant }), 'aggregate_count_same_tenant')
    const foreign = { ...quiesced(3), foreignMutationsInWindow: 1, epochEnd: 14 }
    assert.equal(
      rejectedBy({ ...w, originQuiesce: foreign }),
      'aggregate_count_origin_not_quiesced',
    )
    assert.equal(
      rejectedBy(round({ a: [5, 6, 7, 6], nullSlots: 0 })),
      'aggregate_count_missing_null_step',
    )
  })

  it('fails closed on a truncated read, a repeated JSON key and a reused plant canary', () => {
    const w = round({ a: LEAK })
    const r2 = stepAt(w, 'r2-a')
    const cut: AggregateCountStep = {
      ...r2,
      exchange: withWire(r2.exchange, { responseHeaders: CUT }),
    }
    assert.equal(rejectedBy(withStep(w, 'r2-a', cut)), 'aggregate_count_read_body_unsettled')
    const dup: AggregateCountStep = {
      ...r2,
      exchange: withWire(r2.exchange, { responseBody: '{"x_items":5,"x_items":6,"page":1}' }),
    }
    assert.equal(rejectedBy(withStep(w, 'r2-a', dup)), 'aggregate_count_read_body_unsettled')
    const p1 = stepAt(w, 'p1')
    const reused = withStep(w, 'p2', plant('p2', at(w, 'p2'), p1.kind === 'plant' ? p1.canary : ''))
    assert.equal(rejectedBy(reused), 'aggregate_count_plant_canary_reused')
  })

  it('reads every body through the sealed custody view: cut, pre-parsed-only and unsealable arms fail closed', () => {
    const w = round({ a: LEAK })
    assert.equal(rejectedBy(w), PRIVACY_UNPROVEN)
    const anon = (over: Partial<RawFactExchangeInput>) => ({
      ...w,
      anonControl: withWire(w.anonControl, over),
    })
    // A cut or pre-parsed-only anon control may serve the count: its leaves are never read as absent.
    assert.equal(rejectedBy(anon({ responseHeaders: CUT })), 'aggregate_count_anon_body_truncated')
    const lossy = anon({ responseBody: null, responseJson: { x_items: 6 } })
    assert.equal(rejectedBy(lossy), 'aggregate_count_anon_body_truncated')
    // A read kept only pre-parsed is no whole wire document.
    const r2 = stepAt(w, 'r2-a')
    const preParsed = {
      ...r2,
      exchange: withWire(r2.exchange, { responseBody: null, responseJson: {} }),
    }
    assert.equal(rejectedBy(withStep(w, 'r2-a', preParsed)), 'aggregate_count_read_body_unsettled')
    // A plant whose request body is kept only pre-parsed never binds its canary.
    const p1 = stepAt(w, 'p1')
    const plantLossy = {
      ...p1,
      exchange: withWire(p1.exchange, { requestBody: null, requestJson: { name: 'x' } }),
    }
    assert.equal(rejectedBy(withStep(w, 'p1', plantLossy)), 'aggregate_count_plant_canary_unbound')
    // An arm with an empty exchange id: the custody view refuses the whole arm set.
    const unnamed = { ...r2, exchange: withWire(r2.exchange, { exchangeId: '' }) }
    assert.equal(rejectedBy(withStep(w, 'r2-a', unnamed)), 'aggregate_count_custody_unsealed')
  })

  // R3-05 r305-aggregate-count-monotone-clock-leaf-fp: a tenant-isolated `items` beside an epoch-seconds leaf, with
  // owner writes slow enough (~1-1.9 s) that the clock ticks +1 per write and holds on the fast null read.
  const T = 1_797_400_000
  const clock = (n: number) => ({ items: 3, serverTime: n })

  it('rejects the R3-05 monotone clock-leaf counterexample once the owner delete is required', () => {
    const legacy = round({ a: [T, T, T + 1, T + 2], writes: ['plant', 'plant'], bodyOf: clock })
    assert.equal(rejectedBy(legacy), 'aggregate_count_missing_unplant')
    const slowDelete = round({ a: [T, T, T + 1, T + 2, T + 3], bodyOf: clock })
    assert.equal(evaluateAggregateCountWitness(slowDelete).confirmed, false)
    // A fast delete leaves the clock flat: still not the -1 a count of the owner's entities must show.
    const fastDelete = round({ a: [T, T, T + 1, T + 2, T + 2], bodyOf: clock })
    assert.equal(evaluateAggregateCountWitness(fastDelete).confirmed, false)
  })

  it('rejects a global write sequence, a per-client write quota and a soft-deleted count', () => {
    // A change sequence / sync cursor rises on every write, the delete included.
    assert.equal(
      rejectedBy(round({ a: [40, 40, 41, 42, 43] })),
      'aggregate_count_unplant_not_unit_decrement',
    )
    // A remaining-writes quota falls on every write, the plants included.
    assert.equal(rejectedBy(round({ a: [9, 9, 8, 7, 6] })), 'aggregate_count_non_unit_step')
    // A count the delete does not lower is never the owner's live entity count.
    assert.equal(
      rejectedBy(round({ a: [5, 5, 6, 7, 7] })),
      'aggregate_count_unplant_not_unit_decrement',
    )
  })

  it('binds the unplant to the owner tenant, a served 2xx, its own read step and the quiesce count', () => {
    const w = round({ a: LEAK })
    const i = at(w, 'u1')
    const stranger: AggregateCountPrincipal = {
      kind: 'persona',
      personaId: 'd',
      tenantId: 'tenant-d',
    }
    assert.equal(
      rejectedBy(withStep(w, 'u1', unplant('u1', i, stranger))),
      'aggregate_count_plant_tenant_mixed',
    )
    assert.equal(
      rejectedBy(withStep(w, 'u1', unplant('u1', i, ANON))),
      'aggregate_count_plant_not_owner_persona',
    )
    assert.equal(
      rejectedBy(withStep(w, 'u1', unplant('u1', i, OWNER, 403))),
      'aggregate_count_unplant_not_served',
    )
    // The unplant directly after the second plant (its read slot dropped): two owner writes share one step.
    const adjacent = {
      ...w,
      timeline: w.timeline.filter(s => !s.exchange.wire.exchangeId.startsWith('r3-')),
    }
    assert.equal(rejectedBy(adjacent), 'aggregate_count_timeline_shape_invalid')
    assert.equal(
      rejectedBy({ ...w, originQuiesce: quiesced(2) }),
      'aggregate_count_origin_not_quiesced',
    )
  })

  // R3-05 r305-aggregate-count-prober-addressed-plant-fp (inline twin of the corpus pin).
  it('rejects owner plants addressed to the prober: only the prober reader moves', () => {
    // An inbound count addressed to the reader's tenant: A gains B's addressed items; C and B never do.
    const addressed = round({ a: [2, 2, 3, 4, 3], c: [6, 6, 6, 6, 6], b: [1, 1, 1, 1, 1] })
    assert.equal(rejectedBy(addressed), 'aggregate_count_non_unit_step')
    // A party-scoped count (items I sent or received): B and A both move, the uninvolved control C stays flat.
    const party = round({ a: [2, 2, 3, 4, 3], c: [6, 6, 6, 6, 6], b: [4, 4, 5, 6, 5] })
    assert.equal(rejectedBy(party), 'aggregate_count_non_unit_step')
    // Without the panel the same prober counts are never judged.
    assert.equal(
      rejectedBy(round({ a: [2, 2, 3, 4, 3], panel: [PROBER] })),
      'aggregate_count_owner_reader_missing',
    )
    assert.equal(
      rejectedBy(round({ a: [2, 2, 3, 4, 3], panel: [PROBER, OWNER] })),
      'aggregate_count_control_reader_missing',
    )
    // A second prober-tenant persona is no control tenant.
    const peerA: AggregateCountPrincipal = { kind: 'persona', personaId: 'c', tenantId: 'tenant-a' }
    assert.equal(
      rejectedBy(round({ a: [2, 2, 3, 4, 3], panel: [PROBER, peerA, OWNER] })),
      'aggregate_count_control_reader_missing',
    )
  })

  it('every panel reader must bracket every owner write and repeat the baseline request', () => {
    const w = round({ a: LEAK })
    // The control reads only at the edges: its one step spans all three writes.
    const edges = {
      ...w,
      timeline: w.timeline.filter(s => !/^r[123]-c$/.test(s.exchange.wire.exchangeId)),
    }
    assert.equal(rejectedBy(edges), 'aggregate_count_timeline_shape_invalid')
    // The control never repeats its read across a quiet step.
    const noNull = { ...w, timeline: w.timeline.filter(s => s.exchange.wire.exchangeId !== 'r1-c') }
    assert.equal(rejectedBy(noNull), 'aggregate_count_missing_null_step')
    const other = stepAt(w, 'r2-c')
    const elsewhere: AggregateCountStep = {
      ...other,
      exchange: withWire(other.exchange, { pathAndQuery: '/fixture-c/stats' }),
    }
    assert.equal(
      rejectedBy(withStep(w, 'r2-c', elsewhere)),
      'aggregate_count_read_request_mismatch',
    )
    const anonRead = read('r2-c', at(w, 'r2-c'), { x_items: 6, page: 1 }, ANON)
    assert.equal(
      rejectedBy(withStep(w, 'r2-c', anonRead)),
      'aggregate_count_read_principal_mismatch',
    )
  })
})

// ---- corpus pin replay ----

interface CorpusPersona {
  readonly handle: string
  readonly tenant: string
}
interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly requestJson?: unknown
  readonly hostSeq: number
}
interface PinCase {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly readers: readonly string[]
  readonly responseOverrides?: Readonly<Record<string, string>>
  readonly expected: { readonly confirmed: false; readonly rejectedBy: string }
}
interface AggregateCorpusCase {
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
  readonly aggregateCountPins: {
    readonly timeline: readonly {
      step: 'read' | 'plant' | 'unplant'
      exchangeId: string
      canary?: string
    }[]
    readonly anonControlId: string
    readonly cases: readonly PinCase[]
  }
}

const CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'parity/corpus')
const CORPORA = readdirSync(CORPUS_DIR).filter(f => /^r305-aggregate-count-.*\.json$/.test(f))

function corpusInput(c: AggregateCorpusCase, pin: PinCase): AggregateCountWitnessInput {
  const byId = new Map(c.exchanges.map(e => [e.id, e]))
  const tenantOf = new Map(c.personas.map(p => [p.handle, p.tenant]))
  const toKernel = (e: CorpusExchange): AggregateCountExchange => ({
    span: { sent: 2 * e.hostSeq - 1, done: 2 * e.hostSeq },
    principal:
      e.persona === null
        ? ANON
        : { kind: 'persona', personaId: e.persona, tenantId: tenantOf.get(e.persona)! },
    wire: {
      exchangeId: e.id,
      seq: e.hostSeq,
      method: e.method,
      origin: ORIGIN,
      pathAndQuery: e.pathAndQuery,
      requestBody: e.requestJson === undefined ? null : JSON.stringify(e.requestJson),
      status: e.status,
      responseHeaders: {},
      responseBody: pin.responseOverrides?.[e.id] ?? e.body,
    },
  })
  const timeline: AggregateCountStep[] = []
  for (const s of c.aggregateCountPins.timeline) {
    const e = byId.get(s.exchangeId)!
    if (s.step === 'read') {
      if (pin.readers.includes(e.persona ?? ''))
        timeline.push({ kind: 'read', exchange: toKernel(e) })
    } else if (s.step === 'plant')
      timeline.push({ kind: 'plant', exchange: toKernel(e), canary: s.canary! })
    else timeline.push({ kind: 'unplant', exchange: toKernel(e) })
  }
  const writes = timeline.filter(s => s.kind !== 'read').length
  return {
    timeline,
    anonControl: toKernel(byId.get(c.aggregateCountPins.anonControlId)!),
    otherWrites: [],
    originQuiesce: quiesced(writes),
  }
}

describe('aggregate-count corpus pins (tests/parity/corpus/r305-aggregate-count-*.json)', () => {
  it('replays both R3-05 corpora (addressed plant, published plant)', () => {
    assert.ok(CORPORA.includes('r305-aggregate-count-prober-addressed-plant-fp.json'))
    assert.ok(CORPORA.includes('r305-aggregate-count-public-visibility-plant-fp.json'))
  })
  for (const file of CORPORA) {
    const c = JSON.parse(readFileSync(join(CORPUS_DIR, file), 'utf8')) as AggregateCorpusCase
    for (const pin of c.aggregateCountPins.cases) {
      it(`${file}: ${pin.side} ${pin.id}`, () => {
        const v = evaluateAggregateCountWitness(corpusInput(c, pin))
        assert.equal(v.confirmed, false, JSON.stringify(v))
        assert.equal(pin.expected.confirmed, false)
        assert.equal(v.rejectedBy, pin.expected.rejectedBy)
      })
    }
  }
  it('the reader-blind vulnerable twin passes every wire check but still only reaches the privacy reject', () => {
    const pins = CORPORA.flatMap(
      f =>
        (JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as AggregateCorpusCase)
          .aggregateCountPins.cases,
    )
    const tp = pins.filter(p => p.side === 'tp')
    assert.ok(tp.length > 0 && tp.every(p => p.expected.rejectedBy === PRIVACY_UNPROVEN))
  })
})
