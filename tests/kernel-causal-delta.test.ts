// @kernel
/**
 * C95 K2-W0-C (M2) contract: `evaluateTypedStateDelta` confirms a non-string state transition only from host-minted,
 * host-randomized alternation rounds whose credited entropy reaches the registered 128-bit bar, read at an exact
 * codec path of documents positionally bound to the victim entity (`entity-binding.ts`). Rejecting pins: CT6
 * (sequential-id HTML / JSON integer collision) and CT3 (unobserved 1-bit admin toggle, also disguised as an integer).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  evaluateTypedStateDelta,
  type HostDeltaMint,
  type TypedStateDeltaInput,
  type TypedStateDeltaRound,
} from '../src/server/kernel/causal/delta-witness.ts'
import {
  bindCreatedEntity,
  entityBoundAt,
  readCodecPath,
  type CodecDocument,
  type CodecPath,
} from '../src/server/kernel/causal/entity-binding.ts'
import {
  KIS_SNAPSHOT_JSON_CEILING,
  TYPED_STATE_DELTA_ENTROPY_BAR_BITS,
} from '../src/server/run-safety-budgets.ts'

const key = (k: string) => ({ kind: 'key', key: k }) as const
const idx = (i: number) => ({ kind: 'index', index: i }) as const
const json = (root: unknown): CodecDocument => ({ kind: 'json', root })
const ID_PATH: CodecPath = [key('data'), key('id')]
const FIELD_PATH: CodecPath = [key('data'), key('amount')]
const entityDoc = (id: unknown, amount: unknown): CodecDocument =>
  json({ data: { id, amount }, meta: { total: 5 } })

/** Rounds chaining `values` (`states[0]` is the first baseline state; round i writes `states[i + 1]`). */
function chain(
  states: readonly unknown[],
  mintIds: readonly string[],
  id: unknown = 5,
): TypedStateDeltaRound[] {
  return mintIds.map((mintId, i) => ({
    mintId,
    baseline: entityDoc(id, states[i]),
    readback: entityDoc(id, states[i + 1]),
  }))
}

function input(
  hostMints: readonly HostDeltaMint[],
  rounds: readonly TypedStateDeltaRound[],
  over: Partial<TypedStateDeltaInput> = {},
): TypedStateDeltaInput {
  return {
    createResponse: entityDoc(5, 0),
    entityPath: ID_PATH,
    fieldPath: FIELD_PATH,
    hostMints,
    rounds,
    ...over,
  }
}

const MAX_SAFE = String(Number.MAX_SAFE_INTEGER)
const intMint = (mintId: string, value: string, min = '0', max = MAX_SAFE): HostDeltaMint => ({
  kind: 'integer',
  mintId,
  min,
  max,
  value,
})
const INT_VALUES = ['8164021377451299', '3301874412093317', '6712093318840277'] as const
const INT_MINTS = INT_VALUES.map((v, i) => intMint(`m${i}`, v))
const INT_IDS = INT_MINTS.map(m => m.mintId)
const intStates = (): unknown[] => [0, ...INT_VALUES.map(Number)]

describe('registered budgets', () => {
  it('registers the 4 MiB KIS snapshot ceiling and the 128-bit delta entropy bar', () => {
    assert.equal(KIS_SNAPSHOT_JSON_CEILING, 4 * 1024 * 1024)
    assert.equal(TYPED_STATE_DELTA_ENTROPY_BAR_BITS, 128)
  })

  it('pins the kernel mirror of the bar behaviourally (bar bits confirm, bar - 1 rejects)', () => {
    const bar = TYPED_STATE_DELTA_ENTROPY_BAR_BITS
    // A binary alphabet of length L credits floor(log2(2^L - 1)) = L - 1 bits.
    const bitString = (length: number) => '10'.repeat(length).slice(0, length)
    const run = (length: number) =>
      evaluateTypedStateDelta(
        input(
          [{ kind: 'string', mintId: 's', alphabet: '01', length, value: bitString(length) }],
          chain(['before', bitString(length)], ['s']),
        ),
      )
    assert.deepEqual(run(bar + 1), { ok: true, bits: bar, rounds: 1 })
    assert.deepEqual(run(bar), {
      ok: false,
      reject: 'entropy_below_bar',
      round: null,
      bits: bar - 1,
    })
  })
})

describe('entity-binding: positional codec paths only', () => {
  it('reads own keys and in-range indexes only', () => {
    const doc = json({ a: [{ b: 'x' }], n: Number.NaN })
    assert.deepEqual(readCodecPath(doc, [key('a'), idx(0), key('b')]), {
      ok: true,
      leaf: { kind: 'string', value: 'x' },
    })
    assert.deepEqual(readCodecPath(doc, [key('a'), idx(1)]), { ok: false, reason: 'path_missing' })
    assert.deepEqual(readCodecPath(doc, [key('a')]), { ok: false, reason: 'not_scalar' })
    assert.deepEqual(readCodecPath(doc, [key('n')]), { ok: false, reason: 'not_scalar' })
    assert.deepEqual(readCodecPath(doc, [key('a'), idx(-1)]), {
      ok: false,
      reason: 'invalid_path_segment',
    })
    assert.deepEqual(readCodecPath(doc, [key('constructor')]), {
      ok: false,
      reason: 'path_missing',
    })
    assert.deepEqual(readCodecPath(doc, [key('a'), key('length')]), {
      ok: false,
      reason: 'path_missing',
    })
  })

  it('binds only identifier-shaped scalars below the root', () => {
    assert.deepEqual(bindCreatedEntity(json(5), []), { ok: false, reason: 'root_scalar_handle' })
    assert.deepEqual(bindCreatedEntity(json({ id: true }), [key('id')]), {
      ok: false,
      reason: 'handle_not_identifier',
    })
    assert.deepEqual(bindCreatedEntity(json({ id: '' }), [key('id')]), {
      ok: false,
      reason: 'handle_not_identifier',
    })
    assert.deepEqual(bindCreatedEntity(json({ id: 2 ** 60 }), [key('id')]), {
      ok: false,
      reason: 'handle_not_identifier',
    })
    assert.deepEqual(bindCreatedEntity({ kind: 'html_document' }, [key('id')]), {
      ok: false,
      reason: 'non_positional_document',
    })
  })

  it('CT6: a victim id of 5 never binds through HTML text, a count, or another position', () => {
    const bound = bindCreatedEntity(json({ data: { id: 5 } }), ID_PATH)
    assert.ok(bound.ok)
    const b = bound.binding
    assert.deepEqual(entityBoundAt(b, json({ data: { id: 5, title: 't' } })), { ok: true })
    // The attacker's HTML page says "5 results": no codec path exists in an HTML projection.
    assert.deepEqual(entityBoundAt(b, { kind: 'html_document' }), {
      ok: false,
      reason: 'non_positional_document',
    })
    assert.deepEqual(entityBoundAt(b, { kind: 'redirect' }), {
      ok: false,
      reason: 'non_positional_document',
    })
    // `5` as a result count / page size / nested list id holds a different position.
    assert.deepEqual(entityBoundAt(b, json({ total: 5, results: [{ id: 5 }] })), {
      ok: false,
      reason: 'path_missing',
    })
    assert.deepEqual(entityBoundAt(b, json({ data: { id: 6, owner: { id: 5 } } })), {
      ok: false,
      reason: 'handle_mismatch',
    })
    // Typed equality: the string "5" is not the number 5.
    assert.deepEqual(entityBoundAt(b, json({ data: { id: '5' } })), {
      ok: false,
      reason: 'handle_mismatch',
    })
  })
})

describe('delta-witness: 128-bit host-randomized entropy ledger', () => {
  it('confirms three 52-bit integer rounds (156 bits), as JSON numbers or canonical strings', () => {
    assert.deepEqual(evaluateTypedStateDelta(input(INT_MINTS, chain(intStates(), INT_IDS))), {
      ok: true,
      bits: 156,
      rounds: 3,
    })
    const asStrings = ['0', ...INT_VALUES]
    assert.equal(evaluateTypedStateDelta(input(INT_MINTS, chain(asStrings, INT_IDS))).ok, true)
  })

  it('rejects two 52-bit rounds (104 bits) below the bar', () => {
    const r = evaluateTypedStateDelta(input(INT_MINTS, chain(intStates(), INT_IDS).slice(0, 2)))
    assert.deepEqual(r, { ok: false, reject: 'entropy_below_bar', round: null, bits: 104 })
  })

  it('confirms one integer round from a >128-bit domain read back as a decimal string', () => {
    const max = (2n ** 130n).toString()
    const value = (2n ** 129n + 987_654_321n).toString()
    const r = evaluateTypedStateDelta(
      input([intMint('big', value, '0', max)], chain(['0', value], ['big'])),
    )
    assert.deepEqual(r, { ok: true, bits: 130, rounds: 1 })
  })

  it('confirms seven 21-bit ISO date rounds and renders days with the civil calendar', () => {
    const days = [19_723, -719_162, 2_932_896, 0, 11_016, 59, 13_000]
    const render = (d: number) => new Date(d * 86_400_000).toISOString().slice(0, 10)
    assert.equal(render(-719_162), '0001-01-01')
    const mints: HostDeltaMint[] = days.map((value, i) => ({
      kind: 'date',
      mintId: `d${i}`,
      minDay: -719_162,
      maxDay: 2_932_896,
      value,
    }))
    const states = [
      '2000-02-29',
      ...days.map((d, i) => (i % 2 ? render(d) : `${render(d)}T00:00:00Z`)),
    ]
    assert.deepEqual(
      evaluateTypedStateDelta(
        input(
          mints,
          chain(
            states,
            mints.map(m => m.mintId),
          ),
        ),
      ),
      {
        ok: true,
        bits: 147,
        rounds: 7,
      },
    )
    const offByOne = [...states]
    offByOne[3] = render(days[2]! - 1)
    assert.equal(
      evaluateTypedStateDelta(
        input(
          mints,
          chain(
            offByOne,
            mints.map(m => m.mintId),
          ),
        ),
      ).ok,
      false,
    )
  })

  it('CT3: boolean / enum mints need the transition witness and a 1-bit integer domain credits 0 bits', () => {
    const toggle = evaluateTypedStateDelta(
      input([{ kind: 'boolean', mintId: 'b', value: true }], chain([false, true], ['b'])),
    )
    assert.deepEqual(toggle, {
      ok: false,
      reject: 'small_domain_needs_transition_witness',
      round: 0,
      bits: 0,
    })
    const members = Array.from({ length: 1024 }, (_, i) => `s${i}`)
    const enumRound = evaluateTypedStateDelta(
      input([{ kind: 'enum', mintId: 'e', members, value: 's7' }], chain(['s1', 's7'], ['e'])),
    )
    assert.equal(
      enumRound.ok === false && enumRound.reject,
      'small_domain_needs_transition_witness',
    )
    // 200 alternating 0/1 rounds: each round's value is forced by its baseline, so no entropy accrues. Values repeat,
    // so the ledger stops at the first repeat; either way it never confirms.
    const ids = Array.from({ length: 200 }, (_, i) => `t${i}`)
    const bits = ids.map((mintId, i) => intMint(mintId, String((i + 1) % 2), '0', '1'))
    const r = evaluateTypedStateDelta(
      input(
        bits,
        chain(
          Array.from({ length: 201 }, (_, i) => i % 2),
          ids,
        ),
      ),
    )
    assert.equal(r.ok, false)
    assert.equal(r.bits, 0)
  })

  it('CT6: a readback or create response that binds the victim id only by value never confirms', () => {
    const rounds = chain(intStates(), INT_IDS)
    const html = rounds.map((r, i) =>
      i === 1 ? { ...r, readback: { kind: 'html_document' } as const } : r,
    )
    assert.deepEqual(evaluateTypedStateDelta(input(INT_MINTS, html)), {
      ok: false,
      reject: 'readback_entity_unbound',
      round: 1,
      bits: 52,
    })
    const moved = rounds.map((r, i) =>
      i === 0 ? { ...r, readback: json({ total: 5, data: { amount: Number(INT_VALUES[0]) } }) } : r,
    )
    assert.equal(evaluateTypedStateDelta(input(INT_MINTS, moved)).ok, false)
    const foreign = chain(intStates(), INT_IDS, 6)
    assert.deepEqual(evaluateTypedStateDelta(input(INT_MINTS, foreign)), {
      ok: false,
      reject: 'baseline_entity_unbound',
      round: 0,
      bits: 0,
    })
    const htmlCreate = { createResponse: { kind: 'html_document' } as const }
    assert.deepEqual(evaluateTypedStateDelta(input(INT_MINTS, rounds, htmlCreate)), {
      ok: false,
      reject: 'entity_unbound',
      round: null,
      bits: 0,
    })
    assert.deepEqual(evaluateTypedStateDelta(input(INT_MINTS, rounds, { fieldPath: ID_PATH })), {
      ok: false,
      reject: 'field_is_entity_handle',
      round: null,
      bits: 0,
    })
  })

  it('fails closed on mint custody defects', () => {
    const rounds = chain(intStates(), INT_IDS)
    const reject = (mints: readonly HostDeltaMint[], rs = rounds) => {
      const r = evaluateTypedStateDelta(input(mints, rs))
      return r.ok ? 'confirmed' : `${r.reject}@${r.round}`
    }
    assert.equal(reject([]), 'unminted_round@0')
    assert.equal(reject([...INT_MINTS, intMint('m1', INT_VALUES[1])]), 'ambiguous_mint@1')
    assert.equal(
      reject(INT_MINTS, rounds.map(r => ({ ...r, mintId: 'm0' })).slice(0, 2)),
      'mint_reused@1',
    )
    const outside = [INT_MINTS[0]!, intMint('m1', INT_VALUES[1], '0', '100'), INT_MINTS[2]!]
    assert.equal(reject(outside), 'mint_outside_domain@1')
    const nonCanonical = [intMint('m0', `0${INT_VALUES[0]}`), ...INT_MINTS.slice(1)]
    assert.equal(reject(nonCanonical), 'mint_outside_domain@0')
    const degenerate = [intMint('m0', '7', '7', '7'), ...INT_MINTS.slice(1)]
    assert.equal(reject(degenerate), 'degenerate_domain@0')
    const badAlphabet: HostDeltaMint = {
      kind: 'string',
      mintId: 'm0',
      alphabet: 'aab',
      length: 1,
      value: 'a',
    }
    assert.equal(reject([badAlphabet, ...INT_MINTS.slice(1)]), 'mint_outside_domain@0')
  })

  it('fails closed on alternation defects', () => {
    const run = (states: readonly unknown[], mints = INT_MINTS) => {
      const r = evaluateTypedStateDelta(
        input(
          mints,
          chain(
            states,
            mints.map(m => m.mintId),
          ),
        ),
      )
      return r.ok ? 'confirmed' : `${r.reject}@${r.round}`
    }
    const [a, b, c] = INT_VALUES.map(Number) as [number, number, number]
    assert.equal(run([0, a, b + 1, c]), 'readback_mismatch@1')
    assert.equal(run([0, a, b, 2 ** 60]), 'readback_mismatch@2')
    // Baseline already holds the minted value: no write was observed.
    assert.equal(run([a, a, b, c]), 'no_alternation@0')
    const broken = chain([0, a, b, c], INT_IDS)
    broken[1] = { ...broken[1]!, baseline: entityDoc(5, 42) }
    const r = evaluateTypedStateDelta(input(INT_MINTS, broken))
    assert.equal(r.ok === false && `${r.reject}@${r.round}`, 'alternation_chain_broken@1')
    const repeat = [INT_MINTS[0]!, INT_MINTS[1]!, intMint('m2', INT_VALUES[0])]
    assert.equal(run([0, a, b, a], repeat), 'duplicate_round_value@2')
    const missing = chain([0, a, b, c], INT_IDS)
    missing[0] = { ...missing[0]!, readback: json({ data: { id: 5 } }) }
    const m = evaluateTypedStateDelta(input(INT_MINTS, missing))
    assert.equal(m.ok === false && m.reject, 'readback_field_unread')
    assert.equal(evaluateTypedStateDelta(input(INT_MINTS, [])).ok, false)
  })
})
