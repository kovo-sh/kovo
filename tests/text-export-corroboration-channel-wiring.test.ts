/**
 * The kernel's dedicated text-export owner-corroboration channel (`terminalImpact.textExportCorroborationExchangeIds`)
 * survives every downstream receipt consumer: the shared citation enumeration carries it (row serialization,
 * persistence, portable export with transcript slices).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { buildPortableCompositeReceiptRecord } from '../src/server/app/export/receipt-export-composite.ts'
import {
  compositeProofReceiptSchema,
  type CompositeProofReceipt,
} from '../src/server/composite-receipt.ts'
import { terminalImpactExchangeIds } from '../src/server/verify/receipt-exchange-ids.ts'

const ORIGIN = 'http://127.0.0.1:9'

function receipt(corroboration?: string[]): CompositeProofReceipt {
  return compositeProofReceiptSchema.parse({
    chainId: 'chain-text-export-corrob',
    terminalVulnClass: 'cross_tenant_read',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/files/export/t-b/report.csv' },
        exchangeIds: ['ex-term'],
        claimedDelta: 'foreign-path export read',
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      claimedImpact: 'foreign-path export read',
      preChainControlExchangeIds: ['ex-ctrl'],
      postChainReadbackExchangeIds: [],
      ...(corroboration ? { textExportCorroborationExchangeIds: corroboration } : {}),
    },
  })
}

describe('text-export corroboration channel wiring', () => {
  it('shared citation enumeration carries the corroboration channel', () => {
    assert.deepEqual(terminalImpactExchangeIds(receipt(['ex-owner']).terminalImpact), [
      'ex-ctrl',
      'ex-owner',
    ])
    assert.deepEqual(terminalImpactExchangeIds(receipt().terminalImpact), ['ex-ctrl'])
  })

  it('portable export keeps corroboration ids and their transcript slices; legacy records stay unchanged', () => {
    const row = (id: string) => ({
      id,
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/files/export/t-b/report.csv',
      personaHandle: 'member_b',
      status: 200,
      mediaType: 'text/csv',
      reqHeaders: {},
      respHeaders: {},
      bodyPreview: 'id,name',
      bodySha256: 'a'.repeat(64),
      durationMs: 1,
      createdAt: 1_700_000_000_000,
    })
    const exchangesById = new Map(['ex-term', 'ex-ctrl', 'ex-owner'].map(id => [id, row(id)]))
    const ctx = { secrets: [], zdr: false, exchangesById } as unknown as Parameters<
      typeof buildPortableCompositeReceiptRecord
    >[1]
    const rec = buildPortableCompositeReceiptRecord({ receipt: receipt(['ex-owner']) }, ctx)
    assert.deepEqual(rec.terminalImpact.textExportCorroborationExchangeIds, ['ex-owner'])
    assert.ok(rec.transcriptSlices.some(s => s.exchangeId === 'ex-owner'))
    const legacy = buildPortableCompositeReceiptRecord({ receipt: receipt() }, ctx)
    assert.equal('textExportCorroborationExchangeIds' in legacy.terminalImpact, false)
    assert.ok(!legacy.transcriptSlices.some(s => s.exchangeId === 'ex-owner'))
  })
})
