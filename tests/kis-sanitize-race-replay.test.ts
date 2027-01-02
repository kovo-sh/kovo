/**
 * A race proof keeps its verdict in storage: the race leaf copies each racer's request, readback and served code off the
 * wire, so the stored copy must be scrubbed together with the ledger. One scrubbed alone loses the finding on replay
 * (`causal_spec_malformed`), or leaves a raw invite token beside its sealed one.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { noiseSeedOf } from '../scripts/lib/clean-twin-noise-lane.mts'
import { observePersisted, observeSnapshot } from '../scripts/lib/clean-twin-obligation.mts'
import { persistedPins } from '../scripts/lib/clean-twin-persisted-lane.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  type KernelInputSnapshotV1,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const FIXTURE = 'r305-race-code-fork-custody-a65e5fc173c8-fp.json'
const TP = 'race-codes-on-forks-tp'
const TOKEN = 'inv-'

const { sealerPins } = loadAllCorpusSeeds()
const racePins = sealerPins.filter(p => p.fixture.includes(FIXTURE))
const nameOf = (fixture: string): string => fixture.slice(fixture.indexOf('#') + 1)

const captureOf = (p: (typeof racePins)[number]): Extract<FuzzSubject, { kind: 'kis' }> => {
  const { subject } = noiseSeedOf(p.caseId, p.pin).capture()
  assert.ok(subject.kind === 'kis')
  return subject
}
const snapshotOf = (p: (typeof racePins)[number]) => captureOf(p).snapshot as KernelInputSnapshotV1
const raceOf = (s: KernelInputSnapshotV1) => {
  assert.ok(s.causal?.family === 'mixed_op_race')
  return s.causal
}
/** The kernel's whole answer, down to the reason inside a reject code. */
const answerOf = (s: KernelInputSnapshotV1): unknown => {
  const r = createKernel().evaluateCausalProof(s.causal!)
  return r.ok ? { ok: true } : JSON.parse(JSON.stringify({ code: r.rejectCode, unsat: r.unsat }))
}
const pinNamed = (id: string) => {
  const pin = sealerPins.find(p => nameOf(p.fixture) === id)
  assert.ok(pin, id)
  return pin
}
const roundTrip = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 =>
  JSON.parse(JSON.stringify(sanitizeKernelInputSnapshot(s))) as KernelInputSnapshotV1

test('the fixture holds the true positive and its three clean twins', () => {
  assert.equal(racePins.length, 4)
  assert.equal(racePins.filter(p => nameOf(p.fixture) === TP).length, 1)
})

for (const pin of racePins)
  test(`${nameOf(pin.fixture)}: the stored verdict is the live one, and no raw token is stored`, () => {
    const subject = captureOf(pin)
    const live = subject.snapshot as KernelInputSnapshotV1
    const stored = roundTrip(live)
    const judged = observeSnapshot(subject)
    assert.deepEqual(observeSnapshot({ ...subject, snapshot: stored }), judged)
    assert.equal(judged.kind, nameOf(pin.fixture) === TP ? 'confirmed' : 'rejected')
    assert.ok(!JSON.stringify(judged).includes('causal_spec_malformed'))
    assert.deepEqual(answerOf(stored), answerOf(live), 'the exact reason')
    const persisted = observePersisted(subject)
    assert.equal(persisted.kind, judged.kind)
    if (judged.kind === 'rejected' && persisted.kind === 'rejected')
      assert.equal(persisted.guard, judged.guard)

    assert.ok(JSON.stringify(raceOf(live).race).includes(TOKEN), 'the live race carries raw tokens')
    assert.ok(!JSON.stringify(stored).includes(TOKEN))
    assert.deepEqual(sanitizeKernelInputSnapshot(stored), stored, 'idempotent')
  })

test('the production store reports no drift on any of the four', () => {
  const report = persistedPins(racePins)
  assert.deepEqual([report.capsules, report.drift, report.uncapturable], [4, [], []])
})

test('every stored slot request is its own stored exchange body', () => {
  for (const pin of racePins) {
    const { ledger, race } = raceOf(roundTrip(snapshotOf(pin)))
    const bodyOf = new Map(ledger.map(e => [e.exchangeId, e.requestBody]))
    for (const run of [race.invariant.burst, ...race.invariant.sequential])
      for (const slot of run.slots) assert.equal(slot.requestText, bodyOf.get(slot.id))
  }
})

test('a slot text or a readback document that is no copy of its exchange stays none in storage', () => {
  const live = snapshotOf(pinNamed(TP))
  const forge = (edit: (race: ReturnType<typeof raceOf>['race']) => void) => {
    const forged = structuredClone(live)
    edit(raceOf(forged).race)
    return forged
  }
  type Writable = { requestText: string; document: unknown }
  const forgeries = [
    // Another credential in the slot than the one sent.
    forge(race => {
      const slot = race.invariant.burst.slots[0]! as unknown as Writable
      slot.requestText = slot.requestText.replace(/inv-[a-z0-9]+/, 'inv-zz9y8x7w6v5u')
    }),
    // The sanitized spelling of the sent body, which is not what was sent.
    forge(race => {
      const slot = race.invariant.burst.slots[0]!
      const stored = raceOf(roundTrip(live)).race.invariant.burst.slots[0]!
      ;(slot as unknown as Writable).requestText = stored.requestText
    }),
    forge(race => {
      ;(race.invariant.burst.settled as unknown as Writable).document = { kind: 'json', root: {} }
    }),
  ]
  for (const forged of forgeries) {
    const answer = answerOf(forged)
    assert.notDeepEqual(answer, { ok: true })
    assert.deepEqual(answerOf(roundTrip(forged)), answer)
  }
})

test('a readback that serves a credential is stored as its own sanitized response', () => {
  const live = structuredClone(snapshotOf(pinNamed(TP)))
  const { ledger, race } = raceOf(live)
  for (const run of [race.invariant.burst, ...race.invariant.sequential])
    for (const read of [run.baseline, run.settled]) {
      assert.ok(read.kind === 'whole' && read.document.kind === 'json')
      const root = { ...(read.document.root as object), token: 'inv-shared5board7key' }
      Object.assign(read.document, { root })
      const arm = ledger.find(e => e.exchangeId === read.id)!
      Object.assign(arm, { responseBody: JSON.stringify(root) })
    }
  const stored = roundTrip(live)
  assert.deepEqual(answerOf(stored), answerOf(live))
  assert.ok(!JSON.stringify(stored).includes(TOKEN))
})
