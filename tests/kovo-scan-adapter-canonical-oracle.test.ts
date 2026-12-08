import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'

describe('kovo-scan adapter kernel.prove canonical oracle (BH28 alias-oracle-receipt-double-score)', () => {
  const rt = createKovoScanRuntime({ target: 'http://127.0.0.1:9' })
  after(() => rt.dispose())

  it('reports the resolved kernel class, never the caller alias spelling', async () => {
    const seen = new Set<string>()
    for (const alias of ['bola', ' IDOR ', 'tenancy_canary', 'Cross_Tenant_Read']) {
      const out = await rt.kernel.prove({
        oracle: alias,
        hypothesis: 'h',
        evidenceRefs: ['missing'],
      })
      assert.equal(out.confirmed, false, alias)
      assert.equal(out.reasonCode, 'evidence_not_in_fact_log', alias)
      seen.add(out.oracle)
    }
    assert.deepEqual(
      [...seen],
      ['cross_tenant_read'],
      'every tenancy alias reports one canonical oracle',
    )
  })

  it('keeps the raw name only when nothing routes (no canonical class exists)', async () => {
    const out = await rt.kernel.prove({
      oracle: 'not_an_oracle',
      hypothesis: 'h',
      evidenceRefs: ['x'],
    })
    assert.equal(out.reasonCode, 'oracle_not_routable')
    assert.equal(out.oracle, 'not_an_oracle')
  })
})
