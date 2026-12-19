/**
 * @kernel
 * First-sight wire provenance (`support/first-sight.ts`): a value the wire shows only as an object key whose value is
 * a nested object, `null`, or an empty container (no scalar leaf carries that key) is still a sighting. A credential-free
 * key-only sighting is `public` (veto), a first key-only sighting is `unslotted`, and a key beside an exact leaf in the
 * first response collides. Each rejecting arm has a twin that still mints, so the guard is exact.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import { firstSight, type ValueProvenance } from '../src/server/kernel/support/first-sight.ts'
import {
  foldRequestHeaders,
  type AddressRequest,
} from '../src/server/kernel/support/object-address-planes.ts'

const ID = 'doc_7xq2mfa9'
const get = (target: string): AddressRequest => ({
  method: 'GET',
  target,
  attestedAuthHeaders: [],
  body: null,
  headers: foldRequestHeaders({}),
})
interface Arm {
  readonly principal: string | null
  readonly target: string
  readonly text: string
}
const json = (principal: string | null, target: string, body: unknown): Arm => ({
  principal,
  target,
  text: JSON.stringify(body),
})

function sight(
  arms: readonly Arm[],
  value = ID,
): {
  readonly p: ValueProvenance
  readonly refs: readonly AttestedExchangeRef[]
} {
  const inputs: SealInput[] = arms.map((a, i) => ({
    exchangeId: `k${i}`,
    epoch: { id: 'epoch-1' },
    seq: i + 1,
    sent: i * 10 + 1,
    done: i * 10 + 5,
    target: a.target,
    status: 200,
    responseBody: {
      kind: 'raw_wire',
      text: a.text,
      wireBytes: Buffer.byteLength(a.text),
      declaredBytes: null,
      captureTruncated: false,
    },
  }))
  const view = sealLiveEvidenceView(inputs)
  const ledger = arms.map((a, i) => {
    const ref = view.ref(`k${i}`)
    assert.ok(!('kind' in ref))
    return { ref: ref as AttestedExchangeRef, principal: a.principal, request: get(a.target) }
  })
  return { p: firstSight(view, value, ledger, 'attacker'), refs: ledger.map(l => l.ref) }
}

const mint = json('victim', '/api/docs/latest', { id: ID, title: 't' })

test('mint twin: one exact leaf to one other principal is server_minted', () => {
  const r = sight([mint])
  assert.equal(r.p.kind, 'server_minted')
  assert.ok('at' in r.p && r.p.at === r.refs[0])
})

test('credential-free key-only sighting (object / null / empty values) is public, never a later mint', () => {
  const keyOnlyBodies: readonly unknown[] = [
    { docs: { [ID]: { title: 't' } } },
    { docs: { [ID]: null } },
    { docs: { [ID]: [] } },
    { docs: { [ID]: {} } },
    { [ID]: [null, {}] },
  ]
  for (const body of keyOnlyBodies) {
    const anon = json(null, '/api/public/index', body)
    const r = sight([anon, mint])
    assert.equal(r.p.kind, 'public', JSON.stringify(body))
    assert.ok('at' in r.p && r.p.at === r.refs[0])
  }
})

test('a first key-only sighting is unslotted; a key-only sighting to another principal collides', () => {
  const keyOnly = json('victim', '/api/docs/map', { docs: { [ID]: null } })
  assert.deepEqual(sight([keyOnly]).p, { kind: 'unplaceable', why: 'unslotted' })
  const carol = json('carol', '/api/feed', { seen: { [ID]: {} } })
  assert.deepEqual(sight([mint, carol]).p, { kind: 'value_collision', reason: 'multi_principal' })
})

test('a key-only sighting beside the exact leaf in the first response is multi_slot', () => {
  const both = json('victim', '/api/docs', { id: ID, perms: { [ID]: [] } })
  assert.deepEqual(sight([both]).p, { kind: 'value_collision', reason: 'multi_slot' })
})

test('a raw-byte occurrence no decoded slot carries is seen, never none', () => {
  const r = sight(
    [
      { principal: null, target: '/api/public/stats', text: '{"v":1.50}' },
      json('victim', '/api/stats/mine', { id: '1.50' }),
    ],
    '1.50',
  )
  // `1.50` decodes to the leaf 1.5; the raw bytes still show the value to an anonymous caller first.
  assert.equal(r.p.kind, 'public')
  assert.ok('at' in r.p && r.p.at === r.refs[0])
})

test('R3-05 review: exact leaf alongside base64 leaf, reformatted numeral, boolean or null collides (multi_slot)', () => {
  const b64WithId = Buffer.from(JSON.stringify({ after: ID })).toString('base64')
  assert.deepEqual(sight([json('victim', '/api/docs', { id: ID, cursor: b64WithId })]).p, {
    kind: 'value_collision',
    reason: 'multi_slot',
  })
  // Twin: an unrelated base64 leaf alongside the sole exact leaf still mints.
  const b64Other = Buffer.from(JSON.stringify({ after: 'other_9999' })).toString('base64')
  assert.equal(
    sight([json('victim', '/api/docs', { id: ID, cursor: b64Other, ok: true, deletedAt: null })]).p
      .kind,
    'server_minted',
  )

  for (const [text, value] of [
    ['{"id":"1.50","v":1.50}', '1.50'],
    ['{"id":"\\u0031.50","v":1.50}', '1.50'],
    ['{"id":"1e2","v":1E2}', '1e2'],
    ['{"id":"true","ok":true}', 'true'],
    ['{"id":"null","deletedAt":null}', 'null'],
  ] as const) {
    assert.deepEqual(
      sight([{ principal: 'victim', target: '/api/stats', text }], value).p,
      { kind: 'value_collision', reason: 'multi_slot' },
      text,
    )
  }
  // Boolean-only sighting never mints; twin with sole exact leaf `1.50` and unrelated boolean/null still mints.
  assert.deepEqual(sight([json('victim', '/api/flags', { ok: true })], 'true').p, {
    kind: 'unplaceable',
    why: 'unslotted',
  })
  assert.equal(
    sight([json('victim', '/api/stats', { id: '1.50', ok: true, deletedAt: null })], '1.50').p.kind,
    'server_minted',
  )
})
