/**
 * Structural baseline-id harvest: a collection row's id column is found by sibling-row uniqueness, not by key name
 * (`key` / `urn` / `handle` all qualify), while singleton numeric lookups and ambiguous / repeated columns stay
 * unharvested (0 FP), and single-object rows keep kernel record-id key (`isRecordIdKey`) / `pk` parity.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { createContractScope, withContractScope } from '../src/server/core/contracts/index.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import {
  baselineIdKeyKind,
  extractBaselineObjectIds,
  registerBaselineIdsFromExchange,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const A = 'k7Qx2mPz9vLw'
const B = 'r4Tn8cHy3bJd'
const C = 'w5Fs1gKe6uMa'

test('sibling-unique string columns under any key name are row ids', () => {
  for (const key of ['key', 'urn', 'handle']) {
    const rows = [A, B, C].map((v, i) => ({
      [key]: `${key}:${v}`,
      title: `Row ${i}`,
      status: 'open',
    }))
    assert.deepEqual(
      extractBaselineObjectIds({ data: rows }),
      rows.map(r => r[key]),
      key,
    )
  }
})

test('repeated, ambiguous, single-row and canary columns are not harvested', () => {
  // A value repeated across rows is a scope container.
  assert.deepEqual(
    extractBaselineObjectIds([
      { key: A, scope: C },
      { key: A, scope: C },
    ]),
    [],
  )
  // Two distinct id-shaped columns: the row id is ambiguous (fail closed).
  assert.deepEqual(
    extractBaselineObjectIds([
      { key: A, owner: B },
      { key: B, owner: C },
    ]),
    [],
  )
  // A single row is no sibling evidence.
  assert.deepEqual(extractBaselineObjectIds([{ key: A, title: 'x' }]), [])
  // Low-entropy distinct values never pass the kernel gate.
  assert.deepEqual(extractBaselineObjectIds([{ key: 'alpha' }, { key: 'beta' }]), [])
  // Host canaries are seeded content, not ids.
  const tc = [
    'kovo_tc_5b2e8f1a9c3d47e6b0a4f7c2d9e1b836',
    'kovo_tc_c4a91e7f2b6d4038a5e1f9b3d7c2a610',
  ]
  assert.deepEqual(extractBaselineObjectIds(tc.map(name => ({ name }))), [])
})

test('rows with a self-identifier keep key-grammar extraction only', () => {
  assert.deepEqual(
    extractBaselineObjectIds([
      { id: A, ref: B },
      { id: B, ref: C },
    ]),
    [A, B],
  )
})

test('single-object rows keep kernel record-id key / pk parity', () => {
  assert.equal(baselineIdKeyKind('pk'), 'self')
  assert.deepEqual(extractBaselineObjectIds({ pk: A, handle: B }), [A])
  assert.deepEqual(extractBaselineObjectIds({ handle: B, title: 'x' }), [])
})

test('a walk clipped by its depth ceiling trips a diagnostic; a whole one, scalars at the ceiling included, does not', () => {
  const nested = (levels: number): unknown =>
    levels === 0 ? { id: A } : { next: nested(levels - 1) }
  const trips = (doc: unknown) => {
    const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
    const ids = withContractScope(scope, () => extractBaselineObjectIds(doc))
    return { ids, trips: scope.trips().map(t => t.first.id) }
  }
  assert.deepEqual(trips(nested(8)), { ids: [A], trips: [] })
  assert.deepEqual(trips({ id: B, deep: nested(8) }), {
    ids: [B],
    trips: ['verify.baseline_ids.walk_not_depth_clipped'],
  })
})

const rpcRead = (input: Record<string, unknown>, responseJson: unknown): HostCanaryMintRecord[] => {
  const ledger: HostCanaryMintRecord[] = []
  registerBaselineIdsFromExchange(ledger, {
    exchangeId: 'ex1',
    method: 'GET',
    status: 200,
    pathAndQuery: `/api/trpc/invoice.get?input=${encodeURIComponent(JSON.stringify({ json: input }))}`,
    responseJson,
    actorPersona: 'owner_a',
    actorTenant: 'tenant-a',
  })
  return ledger
}

test('numeric-argument reads register only non-echoing collections', () => {
  const single = rpcRead(
    { invoiceNumber: 1042 },
    { result: { data: { json: { id: A, invoiceNumber: 1042 } } } },
  )
  assert.deepEqual(single, [])
  const echoArray = rpcRead(
    { invoiceNumber: 1042 },
    {
      result: { data: { json: [{ id: A, invoiceNumber: 1042 }] } },
    },
  )
  assert.deepEqual(echoArray, [])
  const listed = rpcRead({ invoiceNumber: 1042 }, { result: { data: { json: [{ id: A }] } } })
  assert.deepEqual(
    listed.map(m => m.canary),
    [A],
    'the same read admits once it is a non-echoing collection',
  )
  const page = rpcRead({ first: 5 }, { result: { data: { json: [{ id: A }, { id: B }] } } })
  assert.deepEqual(
    page.map(m => m.canary),
    [A, B],
  )
})
