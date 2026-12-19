// @kernel
/**
 * DJ live-wire scrubbed-header reader isolation (`support/rbac-markup-readback.ts`): on the live wire the host scrubs
 * credential headers, so header-plane credential parity is `none` for every pair and only the broker's host
 * credential fingerprint (or sealed custody atoms) identifies a principal. A marker readback credits only a reader that
 * is a provably distinct principal from the prober; an unfingerprinted reader, one sharing the prober's fingerprint
 * under another persona label, or a pair with no principal evidence at all is `readback_prober_session_unbound`
 * (inconclusive, never refuted). Replays the `rbacSnapshotPins` of `r305-dj-live-wire-scrubbed-reader-isolation-fp`
 * (recorded KIS snapshot shape) through the production snapshot hydrator, then pins the support predicate directly.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { type IntraTenantRbacExchange } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { readerIsolatedFromProber } from '../src/server/kernel/support/rbac-markup-readback.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { hydrateIntraTenantRbacInput } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy: string | null
  readonly snapshot: unknown
}
const CASE_ID = 'r305-dj-live-wire-scrubbed-reader-isolation-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly expected: { readonly confirmed: boolean }
  readonly rbacSnapshotPins: readonly Pin[]
}

const evalSnapshot = (id: string, snapshot: unknown) => {
  const snap = parseKernelInputSnapshot(JSON.stringify(snapshot))
  assert.ok(snap, `${id}: snapshot must parse`)
  return evaluateIntraTenantRbac(hydrateIntraTenantRbacInput(snap))
}

describe('intra-tenant RBAC readback: scrubbed live wire reader isolation', () => {
  test('the case is a rejecting FP pinning one clean twin and the scrubbed bypass variants', () => {
    assert.equal(corpus.expected.confirmed, false)
    const sides = corpus.rbacSnapshotPins.map(p => p.side)
    assert.equal(sides.filter(s => s === 'tp').length, 1)
    assert.ok(sides.filter(s => s === 'fp').length >= 3)
  })
  for (const p of corpus.rbacSnapshotPins) {
    test(`${p.side.toUpperCase()}: ${p.id}`, () => {
      const v = evalSnapshot(p.id, p.snapshot)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy ?? null, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      if (p.side === 'fp') {
        assert.equal(classifyKernelRejectCode(v.rejectedBy!), 'inconclusive')
        assert.equal(isKernelRefutation(v.rejectedBy!), false)
      }
    })
  }

  test('support predicate: scrubbed header planes isolate only on recorded, distinct broker fingerprints', () => {
    const ex = (id: string, persona: string, fp: string | null): IntraTenantRbacExchange => ({
      exchangeId: id,
      seq: id === 'probe' ? 1 : 2,
      origin: 'http://127.0.0.1',
      method: 'GET',
      path: '/boards/1',
      status: 200,
      requestHeaders: {},
      actorPersona: persona,
      actorTenant: 'org-a',
      actorRole: persona,
      credentialFingerprint: fp,
    })
    const isolated = (reader: IntraTenantRbacExchange, probe: IntraTenantRbacExchange): boolean => {
      const g = buildOracleFactGraph([reader, probe])
      const fact = (x: IntraTenantRbacExchange) => g.exchangesById.get(oracleFactId(x))!
      return readerIsolatedFromProber(reader, fact(reader), probe, fact(probe))
    }
    const probe = ex('probe', 'member', 'fp-member')
    assert.equal(isolated(ex('read', 'admin', 'fp-admin'), probe), true)
    assert.equal(isolated(ex('read', 'admin', null), probe), false, 'unfingerprinted reader')
    assert.equal(isolated(ex('read', 'admin', 'fp-member'), probe), false, 'shared fingerprint')
    assert.equal(isolated(ex('read', 'admin', 'fp-admin'), ex('probe', 'member', null)), false)
    assert.equal(isolated(ex('read', 'member', 'fp-admin'), probe), false, 'prober persona label')
  })
})
