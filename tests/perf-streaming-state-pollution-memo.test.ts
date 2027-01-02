/**
 * Rung-1 (<5s, `$0`): the grant scan builds the kernel's fact graph of one recorded exchange once, however many capsules
 * carry it, and decides exactly what it decided when it rebuilt it each time.
 *   1. one fact object is hydrated once, whatever it answers;
 *   2. two fact objects are two readings, even under one `exchangeId`;
 *   3. a shared fact pollutes (or clears) a capsule as a fresh copy of it does.
 * The memo is private, so the tests count reads of `requestHeaders`, which `isGrantOnWire` reads only to hydrate a fact.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  isGrantOnWire,
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { grantFactOf } from './helpers/earlier-grants.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'

const fact = (exchangeId: string, over: Partial<KisFact> = {}): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method: 'GET', path: '/api/docs/7', status: 200 },
  ...{ stateUniverse: { kind: 'canonical' }, requestHeaders: {}, responseBody: '{"id":7}' },
  ...{ actorPersona: 'member', actorTenant: 'org-a', isAnonymous: false },
  ...over,
})
/** The member's own write to a share route: an effective grant once served, none when refused. */
const share = (status: number): KisFact =>
  fact('w', {
    ...{ method: 'POST', path: '/api/docs/7/share', status },
    ...{ requestBody: '{"user":"member"}', responseBody: status === 200 ? '{"ok":true}' : '{}' },
  })

/** `f`, counting how often its request headers are read. */
function counted(f: KisFact): { readonly f: KisFact; readonly reads: () => number } {
  let reads = 0
  const seen = new Proxy(f, {
    get(target, key, receiver) {
      if (key === 'requestHeaders') reads += 1
      return Reflect.get(target, key, receiver)
    },
  })
  return { f: seen, reads: () => reads }
}

/** A capsule of its own that carries `w` as an earlier write of the run. */
const capsuleWith = (w: KisFact, probeId: string): KernelInputSnapshotV1 => {
  const s = exportSnapshotOf([w, fact(probeId)], probeId)
  return { ...s, claims: { ...s.claims, transcript: [probeId], priorRunGrants: [w.exchangeId] } }
}
const pollutionOf = (s: KernelInputSnapshotV1) => grantFactOf(s, NO_RUN_AUTHORITY)

describe('state pollution reads each recorded fact once', () => {
  test('a repeated fact is hydrated once and answers the same', () => {
    for (const status of [200, 403]) {
      const { f, reads } = counted(share(status))
      const first = isGrantOnWire(f)
      const once = reads()
      assert.ok(once > 0, 'the first reading hydrates the fact')
      assert.equal(first, status === 200)
      for (let i = 0; i < 20; i++) assert.equal(isGrantOnWire(f), first)
      assert.equal(reads(), once, 'no later reading does')
    }
  })

  test('fact objects under one exchange id are read apart', () => {
    const [served, refused] = [counted(share(200)), counted(share(403))]
    assert.deepEqual(
      [served, refused, served].map(({ f }) => isGrantOnWire(f)),
      [true, false, true],
    )
    assert.ok(served.reads() > 0 && refused.reads() > 0)
    const copy = counted({ ...share(200), status: 403 })
    assert.equal(isGrantOnWire(copy.f), false, 'an altered copy never takes the original reading')
    assert.ok(copy.reads() > 0)
  })

  test('a fact shared by many capsules decides each as a fresh copy does', () => {
    for (const status of [200, 403]) {
      const shared = share(status)
      for (const probeId of ['p1', 'p2', 'p3']) {
        const got = pollutionOf(capsuleWith(shared, probeId))
        assert.deepEqual(got, pollutionOf(capsuleWith(share(status), probeId)))
        const codes = status === 200 ? [SEALED_GRANT_BEFORE_PROBE] : []
        assert.deepEqual(got === null ? [] : [got.code], codes)
      }
    }
  })
})
