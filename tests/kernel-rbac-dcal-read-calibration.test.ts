/**
 * R3-05 K5 (@kernel, hermetic, <5s): empirical `D_cal` caller-rendering calibration on wire-denied reads.
 *  - `D_cal` comes from a shared calibration pair (owner and member exact-request reads of the member-entitled,
 *    never-written control object `s`); `diff(own, pf)` must lie in `D_cal` and an owner-minted canary must sit outside it.
 *  - The caller-self / volatile key regexes are gone: no key name or redaction word ever strips a leaf.
 * Rejecting FP corpus pins (each with a 1-change confirming mutation in `c32Pins`):
 *   `tests/parity/corpus/r305-rbac-dcal-{filtered-empty,summary-redaction,public-article-admin-links}-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import {
  calibrateCallerRendering,
  jsonDiffPaths,
  jsonStatesDiffer,
  NO_CALIBRATION,
  withinCalibration,
} from '../src/server/kernel/support/rbac-wire-premise-kit.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
const NAMES = ['filtered-empty', 'summary-redaction', 'public-article-admin-links'] as const
const pins = (name: (typeof NAMES)[number]): readonly Pin[] =>
  (
    JSON.parse(
      readFileSync(
        join(import.meta.dirname, `parity/corpus/r305-rbac-dcal-${name}-fp.json`),
        'utf8',
      ),
    ) as { c32Pins: readonly Pin[] }
  ).c32Pins
const tpOf = (name: (typeof NAMES)[number]): IntraTenantRbacInput =>
  structuredClone(pins(name).find(p => p.side === 'tp')!.input)

test('@kernel K5 D_cal pins: each clean twin rejects and its 1-change mutation confirms', () => {
  for (const name of NAMES) {
    const ps = pins(name)
    assert.deepEqual(
      ps.map(p => p.side),
      ['fp', 'tp'],
      name,
    )
    for (const p of ps) {
      const v = evaluateIntraTenantRbac(p.input)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else {
        assert.equal(v.confirmed, false, p.id)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      }
    }
  }
})

test('@kernel K5 D_cal fails closed: no calibration pair, or a written calibration object, calibrates nothing', () => {
  const tp = tpOf('summary-redaction')
  const tx = tp.transcript ?? []
  const verdictWith = (transcript: readonly IntraTenantRbacExchange[]) =>
    evaluateIntraTenantRbac({ ...tp, transcript })
  // Without the owner's read of the control object, the caller-self viewer drift is an uncalibrated diff.
  const noPair = verdictWith(tx.filter(e => e.exchangeId !== 'owner_spec'))
  assert.equal(noPair.rejectedBy, 'read_only_response_mismatch')
  // A possibly-committed write addressing the calibration object voids the pair (its renderings may differ by state),
  // even outside the denial sandwich (seq 5: before `W`, so only the calibration guard can reject it).
  const put: IntraTenantRbacExchange = {
    ...tx.find(e => e.exchangeId === 'owner_spec')!,
    exchangeId: 'owner_put_43',
    seq: 5,
    method: 'PUT',
    requestBody: { title: 'Team offsite v2' },
    status: 204,
    responseJson: undefined,
    responseBody: '',
  }
  assert.equal(verdictWith([put, ...tx]).rejectedBy, 'read_only_response_mismatch')
  // The same member rendering with a credential-identical "owner" pair (one caller) never calibrates.
  const oneCaller = verdictWith(
    tx.map(e =>
      e.exchangeId === 'owner_spec'
        ? { ...e, requestHeaders: { cookie: 'sid=k5dcal-member', accept: 'application/json' } }
        : e,
    ),
  )
  assert.equal(oneCaller.rejectedBy, 'read_only_response_mismatch')
})

test('K5 D_cal primitives: diff paths, intersection calibration, subtree coverage', () => {
  assert.deepEqual(jsonDiffPaths({ a: 1, v: { id: 'x' } }, { a: 1, v: { id: 'y' } }), [['v', 'id']])
  // A key-set or array-length change records the enclosing node (its whole subtree).
  assert.deepEqual(jsonDiffPaths({ l: { s: 1 } }, { l: { s: 1, u: 2 } }), [['l']])
  assert.deepEqual(jsonDiffPaths({ xs: [1] }, { xs: [] }), [['xs']])
  let deep: unknown = 'a',
    deep2: unknown = 'b'
  for (let i = 0; i < 12; i += 1) {
    deep = { n: deep }
    deep2 = { n: deep2 }
  }
  assert.equal(jsonDiffPaths(deep, deep2), null)
  // Intersection: a path only one noisy pair differs on never calibrates; a pair past the ceiling calibrates nothing.
  const dcal = calibrateCallerRendering([
    [
      { v: 1, t: 1 },
      { v: 2, t: 2 },
    ],
    [
      { v: 1, t: 1 },
      { v: 2, t: 1 },
    ],
  ])
  assert.deepEqual(dcal, [['v']])
  assert.deepEqual(calibrateCallerRendering([[deep, deep2]]), NO_CALIBRATION)
  assert.deepEqual(calibrateCallerRendering([]), NO_CALIBRATION)
  assert.equal(withinCalibration(['_links', 'update', 'id'], [['_links']]), true)
  assert.equal(withinCalibration(['_links'], [['_links', 'update']]), false)
})

test('@kernel K5 204 delta: only a leaf changed to a value the write sent proves the write (no volatile key list)', () => {
  const before = {
    id: 'p1',
    name: 'old',
    updatedAt: '2026-01-01T00:00:00Z',
    views: 3,
    archived: false,
  }
  const drift = { ...before, updatedAt: '2026-01-02T00:00:00Z', views: 4 }
  assert.equal(jsonStatesDiffer(before, drift, new Set(['ops'])), false)
  assert.equal(jsonStatesDiffer(before, { ...drift, name: 'ops' }, new Set(['ops'])), true)
  // A pure scalar count the write never sent stays unconfirmed; so does a case-only respelling or a boolean flip.
  assert.equal(jsonStatesDiffer(before, { ...before, views: 9 }, new Set(['ops'])), false)
  assert.equal(jsonStatesDiffer({ name: 'OPS' }, { name: 'ops' }, new Set(['ops'])), false)
  assert.equal(jsonStatesDiffer(before, { ...before, archived: true }, new Set(['true'])), false)
})
