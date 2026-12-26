/**
 * Rung-1 (<5s, $0, no network): recorded exchanges are compared only within one state universe.
 *
 *   TP     canonical + canonical, one fork, and unattested + unattested (offline capsules) still pair, dedup keeps the
 *          same refusal of every universe, and a write on another fork no longer hides a real readback delta;
 *   CLEAN  a fork-only `403` never pairs with a live `200` nor reaches a live probe's case file, and a fork read never
 *          brackets a live write. A live write, which a later fork may copy, still counts as a possible cause.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import {
  defenseCaseDocOf,
  probeObjectSiblingDenied,
  projectDefenseCaseFile,
  shownDenialKeysOf,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { isSameObjectDenial } from '../src/server/verify/policy-corroboration/denial-object-binding.ts'
import {
  comparableReadWith,
  rowStateUniverseOf,
  sameUniverse,
  type StateUniverse,
} from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { readbackDeltaOf } from '../src/server/verify/policy-corroboration/readback-delta.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'https://app-a.test'
const ITEM = '/items/7'
const LEAD = { origin: ORIGIN, method: 'PATCH', pathTemplate: '/items/{id}' }

const LIVE: StateUniverse = { kind: 'canonical' }
const F1: StateUniverse = { kind: 'fork', forkId: 'f1' }
const F2: StateUniverse = { kind: 'fork', forkId: 'f2' }
const NONE: StateUniverse = { kind: 'unattested' }
const ALL = [LIVE, F1, F2, NONE]
const nameOf = (u: StateUniverse): string => (u.kind === 'fork' ? u.forkId : u.kind)

const fact = (
  seq: number,
  who: string,
  method: string,
  universe: StateUniverse | undefined,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId: `e${seq}`, seq, origin: ORIGIN, method, path: ITEM, status: 200 },
  ...{ actorPersona: who, actorTenant: 'tenant-a' },
  ...(universe === undefined ? {} : { stateUniverse: universe }),
  ...over,
})

const capsule = (facts: readonly KisFact[], probe: string): KernelInputSnapshotV1 => ({
  ...{ schemaVersion: 1, oracle: 'tenancy_canary', opId: null, outcome: 'rejected' },
  ...{ reasonCode: 'r', failedStage: null, facts },
  personas: ['member_a', 'owner_a'].map(handle => ({ handle, role: null, tenantRef: 'tenant-a' })),
  claims: { probe, anonControls: [], controls: [], transcript: null },
  ...{ canaries: [], policyPremise: null },
  verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'r' },
})

const read = (seq: number, title: string, universe?: StateUniverse): KisFact =>
  fact(seq, 'owner_a', 'GET', universe, { responseBody: JSON.stringify({ id: 7, title }) })
const write = (seq: number, title: string, universe?: StateUniverse): KisFact =>
  fact(seq, seq === 3 ? 'member_a' : 'owner_a', 'PATCH', universe, {
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ title }),
    responseBody: '{"ok":true}',
  })

/** The readback delta of the member's write (`e3`) among `facts`. */
const deltaOf = (...facts: readonly KisFact[]) =>
  readbackDeltaOf(
    capsule(facts, 'e3'),
    facts.find(f => f.exchangeId === 'e3')!,
  )

describe('one state universe', () => {
  test('only equal universes compare: live, one fork, or both unattested', () => {
    for (const a of ALL)
      for (const b of ALL) {
        const label = `${nameOf(a)} / ${nameOf(b)}`
        assert.equal(sameUniverse(a, b), nameOf(a) === nameOf(b), label)
        assert.equal(comparableReadWith(write(3, 't', a), read(1, 't', b)), a === b, label)
      }
    assert.equal(comparableReadWith(write(3, 't'), read(1, 't', NONE)), true, 'unstated')
    assert.equal(comparableReadWith(write(3, 't'), read(1, 't', LIVE)), false)
  })

  test('a broker row names its universe', () => {
    assert.deepEqual([CANONICAL_UNIVERSE, 'f1', null].map(rowStateUniverseOf), [LIVE, F1, NONE])
    assert.deepEqual(rowStateUniverseOf(undefined), NONE, 'no recorded field is never a fork')
  })
})

describe('readback delta', () => {
  test('TP: a bracket within one universe shows the write', () => {
    for (const u of [...ALL, undefined])
      assert.deepEqual(
        deltaOf(read(1, 'old', u), write(3, 'new', u), read(5, 'new', u)),
        ['.title'],
        u === undefined ? 'unstated' : nameOf(u),
      )
  })

  test('CLEAN: a read of another universe never brackets the probe', () => {
    for (const probe of ALL)
      for (const other of ALL.filter(u => u !== probe)) {
        const label = `${nameOf(probe)} / ${nameOf(other)}`
        const [before, after] = [read(1, 'old', probe), read(5, 'new', probe)]
        const mine = write(3, 'new', probe)
        assert.equal(deltaOf(read(1, 'old', other), mine, after), null, `before: ${label}`)
        assert.equal(deltaOf(before, mine, read(5, 'new', other)), null, `after: ${label}`)
      }
  })

  test('TP: a write on another fork neither explains nor hides the change', () => {
    for (const u of [LIVE, F1]) {
      const bracket = [read(1, 'old', u), write(3, 'new', u), read(5, 'new', u)]
      assert.deepEqual(deltaOf(...bracket, write(4, 'new', F2)), ['.title'], nameOf(u))
    }
  })

  test('CLEAN: a write that may have reached the reads still leaves the change unexplained', () => {
    for (const [u, w] of [
      [LIVE, LIVE],
      [F1, F1],
      [F1, LIVE],
      [F1, NONE],
      [LIVE, NONE],
      [NONE, F2],
      [NONE, NONE],
    ] as const) {
      const bracket = [read(1, 'old', u), write(3, 'new', u), read(5, 'new', u)]
      assert.equal(deltaOf(...bracket, write(4, 'new', w)), null, `${nameOf(u)} / ${nameOf(w)}`)
    }
  })
})

type Hit = readonly [personaHandle: string, status: number, forkId: string | null]
const PATH = `${ITEM}/history`

const denialsOf = (...hits: readonly Hit[]): readonly ObservedDenialFact[] =>
  observedDenialIndexOf({
    rows: hits.map(([personaHandle, status, forkId]) => ({
      ...{ origin: ORIGIN, method: 'GET', pathAndQuery: PATH, personaHandle, status, forkId },
      ...{ requestHeaders: {}, responseHeaders: {}, responseBody: '{"id":7}' },
    })),
    routes: [{ origin: ORIGIN, method: 'GET', pathTemplate: '/items/{id}/history' }],
    personas: new Map(['member_a', 'owner_a'].map(h => [h, { tenantRef: 'tenant-a' }])),
  })(LEAD)

const probed = (universe: StateUniverse | undefined): KernelInputSnapshotV1 =>
  capsule([write(3, 'new', universe)], 'e3')

/** What each reader of the denials makes of them beside a probe on `universe`. */
function readersOf(denials: readonly ObservedDenialFact[], universe: StateUniverse | undefined) {
  const input = { lead: LEAD, snapshot: probed(universe), observedDenials: denials }
  const draw = hostDrawOf({ kind: 'seeded', seed: 7 })
  const doc = defenseCaseDocOf({ ...input, secrets: [], draw })
  return {
    shown: doc.observedDenials.map(d => d.refusedParty),
    keys: shownDenialKeysOf(input).length,
    ranked: probeObjectSiblingDenied(denials, input.snapshot, LEAD),
    text: projectDefenseCaseFile(doc),
  }
}

describe('observed denials', () => {
  test('a refusal and a serve pair only in one universe', () => {
    const side = (status: number, universe: StateUniverse) => ({ path: PATH, status, universe })
    for (const a of ALL)
      for (const b of ALL)
        assert.equal(
          isSameObjectDenial('/items/{id}/history', side(403, a), side(200, b)),
          a === b,
          `${nameOf(a)} / ${nameOf(b)}`,
        )
  })

  test('CLEAN: a fork-only refusal is no denial of an object served on the live target', () => {
    assert.deepEqual(denialsOf(['member_a', 403, 'f1'], ['owner_a', 200, CANONICAL_UNIVERSE]), [])
    assert.deepEqual(denialsOf(['member_a', 403, 'f1'], ['owner_a', 200, 'f2']), [])
    assert.deepEqual(denialsOf(['member_a', 403, 'f1'], ['owner_a', 200, null]), [])
  })

  test('TP: the index keeps one denial per universe, whichever was recorded first', () => {
    const onFork: readonly Hit[] = [
      ['member_a', 403, 'f1'],
      ['owner_a', 200, 'f1'],
    ]
    const live: readonly Hit[] = [
      ['member_a', 403, CANONICAL_UNIVERSE],
      ['owner_a', 200, CANONICAL_UNIVERSE],
    ]
    for (const hits of [
      [...onFork, ...live],
      [...live, ...onFork],
    ]) {
      const denials = denialsOf(...hits)
      assert.deepEqual(denials.map(d => nameOf(d.refused.universe)).sort(), ['canonical', 'f1'])
      assert.ok(denials.every(d => sameUniverse(d.refused.universe, d.served.universe)))
      const { shown, keys, ranked } = readersOf(denials, LIVE)
      assert.deepEqual({ shown, keys, ranked }, { shown: ['self'], keys: 1, ranked: true })
    }
  })

  test('a denial reaches a probe of its own universe only, and its universe is never projected', () => {
    for (const forkId of [CANONICAL_UNIVERSE, 'f1', 'f2', null]) {
      const denials = denialsOf(['member_a', 403, forkId], ['owner_a', 200, forkId])
      assert.equal(denials.length, 1)
      const at = rowStateUniverseOf(forkId)
      for (const probe of [...ALL, undefined]) {
        const same = sameUniverse(probe ?? NONE, at)
        const { shown, keys, ranked, text } = readersOf(denials, probe)
        const label = `${nameOf(at)} / ${probe === undefined ? 'unstated' : nameOf(probe)}`
        assert.deepEqual(shown, same ? ['self'] : [], label)
        assert.equal(keys, same ? 1 : 0, label)
        assert.equal(ranked, same, label)
        for (const word of ['canonical', 'unattested', 'universe', 'fork'])
          assert.ok(!text.includes(word), `${label}: ${word}`)
      }
    }
  })
})
