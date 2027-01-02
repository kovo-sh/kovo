/**
 * pmr-53c591189f57: `oracle-upper-bound --dump-snapshot` exports the capsule of the settled verdict, whichever judge of the
 * route sealed it. Rounds run over the production in-process seam on loopback forks, and the dump reads the run's own store.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  capsuleSealableByRoute,
  extractRunKernelSnapshot,
} from '../scripts/lib/upper-bound-snapshot-dump.ts'
import { readKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import {
  crossScript,
  ONE_WORKSPACE,
  proveOnForks,
  readScript,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  type AuthzLoopbackRound,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

/** Proves the round and reads its dump back exactly as an offline replay does (`null`: nothing was exported). */
async function dumpOf(round: AuthzLoopbackRound, confirmed: boolean) {
  const { out, stored, why } = await proveOnForks(round)
  assert.equal(out.confirmed, confirmed, why)
  const attempt = {
    kind: 'attributed',
    oracle: round.oracle,
    confirmed,
    detail: {},
    familyOrRule: null,
  } as const
  const dump = extractRunKernelSnapshot(stored.storage, stored.runId, attempt)
  assert.notEqual(dump, null, `the run sealed a capsule and the dump dropped it: ${why}`)
  const read = readKernelInputSnapshot(JSON.stringify(dump), KIS_INLINE_ONLY)
  assert.ok(read.ok, why)
  assert.equal(read.snapshot.verdict.confirmed, confirmed, why)
  return read.snapshot
}

const rbac = { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE }
const cross = { oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES }

const CONFIRMED = [
  ['wire_rbac', { ...rbac, script: readScript(true), guard: 'raw_path' }],
  ['authz_effect', { ...cross, script: crossScript(true), guard: 'raw_path' }],
] as const
for (const [family, round] of CONFIRMED)
  test(`a confirmation of the ${family} core is exported and replays`, async () => {
    const snapshot = await dumpOf(round, true)
    assert.equal(snapshot.oracle, family)
    assert.deepEqual(evaluateSnapshot(snapshot), snapshot.verdict)
  })

test('clean twin: a guarded RBAC round exports its host-gap rejection', async () => {
  const round = { ...rbac, script: readScript(true), guard: 'decoded_path' } as const
  const snapshot = await dumpOf(round, false)
  assert.equal(snapshot.oracle, 'access_control')
  assert.equal(snapshot.custody, 'host_gap')
})

test('no route adopts the capsule of another settlement', () => {
  for (const [capsule, own, other] of [
    ['wire_rbac', 'intra_tenant_rbac', 'cross_tenant_read'],
    ['access_control', 'intra_tenant_rbac', 'cross_tenant_read'],
    ['authz_effect', 'cross_tenant_read', 'intra_tenant_rbac'],
  ] as const) {
    assert.equal(capsuleSealableByRoute(capsule, own), true)
    assert.equal(capsuleSealableByRoute(capsule, other), false)
  }
})
