/**
 * DJBLH W1-A0 projector builders: the zero-transcript slot table, the exchange-id slot builder and the fact-graph /
 * witness-pointer builder place host facts exactly and fail closed (`unknown_intent_key`, `ambiguous_slot`,
 * `missing_slot`) before any kernel call; a settlement is a `kis` snapshot or a family-stamped `direct` verdict, and
 * the generator's builder list is exactly the builders' exports. Synthetic kernel input shapes; < 1s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { PROJECTOR_BUILDERS } from '../scripts/gen-oracle-module-index.mts'
import type { BoundKernel } from '../src/server/kernel/index.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import * as idBuilders from '../src/server/verify/coding-prove/projector/exchange-id-projector.ts'
import * as slotBuilders from '../src/server/verify/coding-prove/projector/universal-fact-projector.ts'
import {
  HOST_CUSTODY_ARM,
  defineSlotProjector,
  type ProjectionOutcome,
  type ProveFact,
} from '../src/server/verify/coding-prove/projector/universal-fact-projector.ts'
import {
  defineGraphProjector,
  defineIdSlotProjector,
} from '../src/server/verify/coding-prove/projector/exchange-id-projector.ts'
import {
  MINIMAL_KOVO_SDK,
  type MinimalProveRequest,
} from '../src/server/verify/coding-prove/sdk-minimal-surface.ts'

interface Ex {
  readonly exchangeId: string
  readonly actorPersona: string | null
}
const META = { opId: null, failedStage: null, personas: [] }
/** The builders never touch the kernel themselves: `settle` (the test's) receives it verbatim. */
const KERNEL = {} as BoundKernel
const ex = (exchangeId: string, actorPersona: string | null = 'alice'): Ex => ({
  exchangeId,
  actorPersona,
})
const fact = (id: string, ...arms: (string | [string, number])[]): ProveFact<Ex> => ({
  exchange: ex(id),
  arms: arms.map(a =>
    typeof a === 'string' ? { key: a, ordinal: 0 } : { key: a[0], ordinal: a[1] },
  ),
})
const base = { anonControls: { kind: 'explicit' } as const, meta: META, kernel: KERNEL }
const refusal = (out: ProjectionOutcome): unknown =>
  out.kind === 'refused' ? out.refusal : out.kind
const direct = (out: ProjectionOutcome): unknown => {
  assert.equal(out.kind, 'projected', JSON.stringify(out))
  assert.ok(out.kind === 'projected' && out.result.kind === 'direct')
  return out.result.verdict
}

/** A burst-shaped kernel input: exchange slots, three required singles, no transcript (no anon controls). */
interface BurstInput {
  readonly burst: readonly Ex[]
  readonly spoofed: Ex
  readonly followUp: Ex
  readonly postControl: Ex
  readonly validControl: Ex | null
  readonly preControl?: Ex | null
  readonly policy: string
}

describe('defineSlotProjector without a derived transcript', () => {
  const burst = defineSlotProjector<'fixture_burst', BurstInput, Ex>({
    family: 'fixture_burst',
    slots: {
      burst: { kind: 'many', transcript: 'keep' },
      spoofed: { kind: 'one', required: true, transcript: 'keep' },
      followUp: { kind: 'one', required: true, transcript: 'keep' },
      postControl: { kind: 'one', required: true, transcript: 'keep' },
      validControl: { kind: 'one', required: false, absent: 'null', transcript: 'keep' },
      preControl: { kind: 'one', required: false, transcript: 'keep' },
    },
    sdkAliases: { probe: 'spoofed' },
    settle: input => ({ kind: 'direct', verdict: input }),
  })

  test('places every slot; a nullable slot left empty is null, an optional one is omitted', () => {
    const out = burst.project({
      ...base,
      custody: { policy: 'p' },
      facts: [
        fact('b2', ['burst', 1]),
        fact('b1', ['burst', 0]),
        fact('s', 'spoofed'),
        fact('f', 'followUp'),
        fact('c', 'postControl'),
        fact('m', HOST_CUSTODY_ARM),
      ],
    })
    assert.deepEqual(direct(out), {
      policy: 'p',
      burst: [ex('b1'), ex('b2')],
      spoofed: ex('s'),
      followUp: ex('f'),
      postControl: ex('c'),
      validControl: null,
    })
    assert.deepEqual(burst.intentKeys, [
      'burst',
      'spoofed',
      'followUp',
      'postControl',
      'validControl',
      'preControl',
    ])
  })

  test('fails closed on an unknown arm, two facts on a single slot and a missing required slot', () => {
    const facts = [fact('s', 'spoofed'), fact('f', 'followUp'), fact('c', 'postControl')]
    const project = (extra: ProveFact<Ex>[], keep = facts) =>
      refusal(burst.project({ ...base, custody: { policy: 'p' }, facts: [...keep, ...extra] }))
    assert.deepEqual(project([fact('x', 'transcript')]), {
      code: 'unknown_intent_key',
      key: 'transcript',
      exchangeId: 'x',
    })
    assert.deepEqual(project([fact('s2', 'spoofed')]), {
      code: 'ambiguous_slot',
      slot: 'spoofed',
      exchangeIds: ['s', 's2'],
    })
    assert.deepEqual(project([], facts.slice(1)), { code: 'missing_slot', slot: 'spoofed' })
  })

  test('a malformed table throws at module load', () => {
    interface Two {
      readonly a: readonly Ex[]
      readonly b: readonly Ex[]
      readonly p: Ex
      readonly q: Ex
      readonly anon: readonly Ex[]
    }
    const define = (slots: Record<string, unknown>) => () =>
      defineSlotProjector<'fixture_bad', Two, Ex>({
        family: 'fixture_bad',
        slots: slots as never,
        sdkAliases: {},
        settle: () => ({ kind: 'direct', verdict: null }),
      })
    const one = { kind: 'one', required: true, transcript: 'keep' }
    const transcript = { kind: 'derived_transcript' }
    assert.throws(define({ a: transcript, b: transcript, p: one, q: one }), /derived_transcript/)
    const anon = { kind: 'anon_controls', transcript: 'keep' }
    assert.throws(define({ a: transcript, p: one, q: one, anon }), /anon_controls/)
    assert.doesNotThrow(define({ a: transcript, p: one, q: one }))
  })
})

/** An exchange-id kernel input: one transcript plus the exchanges it reads, named by id. */
interface IdInput {
  readonly transcript: readonly Ex[]
  readonly mutationId: string
  readonly beforeId: string | null
  readonly afterId?: string
  readonly bridgeIds: readonly string[]
  readonly vaultHandles: readonly string[]
  readonly premise: string
}

describe('defineIdSlotProjector', () => {
  const ids = defineIdSlotProjector<
    'fixture_ids',
    IdInput,
    Ex,
    'mutationId' | 'beforeId' | 'afterId' | 'bridgeIds',
    'transcript'
  >({
    family: 'fixture_ids',
    ids: {
      mutationId: { kind: 'one', required: true },
      beforeId: { kind: 'one', required: false, absent: 'null' },
      afterId: { kind: 'one', required: false },
      bridgeIds: { kind: 'many' },
    },
    transcript: 'transcript',
    sdkAliases: { probe: 'mutationId', before: 'beforeId' },
    settle: input => ({ kind: 'direct', verdict: input }),
  })
  const custody = { premise: 'p', vaultHandles: ['h1'] }

  test('fills id slots with exchange ids and derives the transcript from every non-custody fact', () => {
    const out = ids.project({
      ...base,
      custody,
      facts: [
        fact('r0'),
        fact('bridge-b', ['bridgeIds', 1]),
        fact('mint', HOST_CUSTODY_ARM),
        fact('m', 'mutationId'),
        fact('bridge-a', ['bridgeIds', 0]),
      ],
    })
    assert.deepEqual(direct(out), {
      premise: 'p',
      vaultHandles: ['h1'],
      mutationId: 'm',
      beforeId: null,
      bridgeIds: ['bridge-a', 'bridge-b'],
      transcript: [ex('r0'), ex('bridge-b'), ex('m'), ex('bridge-a')],
    })
    assert.deepEqual(ids.intentKeys, ['mutationId', 'beforeId', 'afterId', 'bridgeIds'])
  })

  test('fails closed on an unknown arm, an ambiguous id slot and a missing required id', () => {
    const project = (facts: ProveFact<Ex>[]) => refusal(ids.project({ ...base, custody, facts }))
    assert.deepEqual(project([fact('m', 'mutationId'), fact('v', 'vaultHandles')]), {
      code: 'unknown_intent_key',
      key: 'vaultHandles',
      exchangeId: 'v',
    })
    assert.deepEqual(project([fact('m', 'mutationId'), fact('m2', 'mutationId')]), {
      code: 'ambiguous_slot',
      slot: 'mutationId',
      exchangeIds: ['m', 'm2'],
    })
    assert.deepEqual(project([fact('b', 'beforeId')]), { code: 'missing_slot', slot: 'mutationId' })
  })
})

/** A fact-graph kernel input: a host-built graph, an optional claim and one witness pointer. */
interface GraphInput {
  readonly graph: { readonly nodes: number }
  readonly claim: string | null
  readonly witnessId: string
}

describe('defineGraphProjector', () => {
  const snapshot = { outcome: 'confirmed' } as unknown as KernelInputSnapshotV1
  const graph = defineGraphProjector<'fixture_graph', GraphInput, 'witnessId'>({
    family: 'fixture_graph',
    inputs: { graph: 'required', claim: 'optional' },
    pointers: { witnessId: { kind: 'one', required: true } },
    sdkAliases: { probe: 'witnessId' },
    settle: input =>
      input.claim === 'kis' ? { kind: 'kis', snapshot } : { kind: 'direct', verdict: input },
  })

  test('settles host custody plus the witness pointer, as a direct verdict or a KIS', () => {
    const facts = [fact('w', 'witnessId'), fact('other')]
    const custody = { graph: { nodes: 2 }, claim: null }
    assert.deepEqual(direct(graph.project({ ...base, custody, facts })), {
      graph: { nodes: 2 },
      claim: null,
      witnessId: 'w',
    })
    const out = graph.project({ ...base, custody: { ...custody, claim: 'kis' }, facts })
    assert.deepEqual(out, { kind: 'projected', result: { kind: 'kis', snapshot } })
  })

  test('a direct verdict carries the family the builder stamped', () => {
    const out = graph.project({
      ...base,
      custody: { graph: { nodes: 1 }, claim: null },
      facts: [fact('w', 'witnessId')],
    })
    assert.ok(out.kind === 'projected' && out.result.kind === 'direct')
    assert.equal(out.result.family, 'fixture_graph')
  })

  test('fails closed on a missing host input, a missing or ambiguous pointer and an unknown arm', () => {
    const project = (custody: unknown, facts: ProveFact<Ex>[]) =>
      refusal(graph.project({ ...base, custody: custody as Omit<GraphInput, 'witnessId'>, facts }))
    const ok = { graph: { nodes: 1 }, claim: null }
    assert.deepEqual(project({ claim: null }, [fact('w', 'witnessId')]), {
      code: 'missing_slot',
      slot: 'graph',
    })
    assert.deepEqual(project(ok, []), { code: 'missing_slot', slot: 'witnessId' })
    assert.deepEqual(project(ok, [fact('w', 'witnessId'), fact('w2', 'witnessId')]), {
      code: 'ambiguous_slot',
      slot: 'witnessId',
      exchangeIds: ['w', 'w2'],
    })
    assert.deepEqual(project(ok, [fact('w', 'witnessId'), fact('g', 'graph')]), {
      code: 'unknown_intent_key',
      key: 'graph',
      exchangeId: 'g',
    })
  })
})

describe('auto-discovered builder projectors through the minimal SDK', () => {
  test('a graph family without its host fact graph and an id family without its probe fail closed', () => {
    const graphRound = {
      oracle: 'field_scope_rls',
      ...base,
      custody: {},
      facts: [],
    } as unknown as MinimalProveRequest
    assert.deepEqual(refusal(MINIMAL_KOVO_SDK.prove(graphRound)), {
      code: 'missing_slot',
      slot: 'graph',
    })
    const idRound = {
      oracle: 'self_role_grant',
      ...base,
      custody: {},
      facts: [{ exchange: { exchangeId: 'a' }, arms: [{ key: 'probe', ordinal: 0 }] }],
    } as unknown as MinimalProveRequest
    assert.deepEqual(refusal(MINIMAL_KOVO_SDK.prove(idRound)), {
      code: 'missing_slot',
      slot: 'superiorControlGId',
    })
  })

  test('the generator accepts exactly the exported projector builders', () => {
    const exported = [...Object.keys(slotBuilders), ...Object.keys(idBuilders)]
      .filter(k => k.startsWith('define') && k.endsWith('Projector'))
      .sort()
    assert.deepEqual([...PROJECTOR_BUILDERS].sort(), exported)
  })
})
