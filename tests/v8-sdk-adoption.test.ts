/**
 * v8 SDK Adoption Tests (Queue #18 Bottleneck #2).
 *
 * Verifies (brief-budget and multiHopProofContract cases retired with assignment-brief.ts, c17-p3):
 *  - Every Mode-A receipt field matches live `compositeProofReceiptSchema` (zero stale field names).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { compositeProofReceiptSchema } from '../src/server/composite-receipt.ts'

const REPO_ROOT = resolve(new URL('..', import.meta.url).pathname)

// ============================================================================
// Schema alignment + zero contamination
// ============================================================================

test('Mode-A recipe receipt shape matches compositeProofReceiptSchema', () => {
  // The multihop-chains.md prose arm and doc were deleted (Purge D1a, c17-p3); only live receipt surfaces are pinned here.
  const receiptsDir = resolve(REPO_ROOT, 'src/server/kernel/receipts')
  const compositeSrc = readdirSync(receiptsDir)
    .filter(f => f.startsWith('composite-receipt-'))
    .map(f => readFileSync(resolve(receiptsDir, f), 'utf8'))
    .join('\n')

  // Every Mode-A CompositeProofReceipt field must exist in the kernel/receipts composite-receipt-* modules.
  for (const receiptField of [
    'chainId',
    'terminalVulnClass',
    'claimedDelta',
    'causalEdges',
    'value_binding',
    'derived_crypto_binding',
    'state_transition_binding',
    'ablationExchangeIds',
    'async_pivot_binding',
    'terminalHopId',
    'claimedImpact',
  ]) {
    assert.ok(compositeSrc.includes(receiptField), `composite-receipt.ts missing receipt field ${receiptField}`)
  }

  // Validate a receipt matching the exact Mode-A recipe shape against the live Zod schema.
  const parsedReceipt = compositeProofReceiptSchema.safeParse({
    chainId: 'chain-1',
    terminalVulnClass: 'dual_tenant_abac',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/hop1' },
        exchangeIds: ['ex-1'],
        producedCapabilities: ['cap:hop_1:tok'],
        claimedDelta: 'Hop 1 capability obtained.',
      },
      {
        hopId: 'hop_2',
        surface: 'http',
        target: { origin: 'https://app.example.test', method: 'GET', pathAndQuery: '/api/target' },
        exchangeIds: ['ex-2'],
        consumedCapabilities: ['cap:hop_1:tok'],
        claimedDelta: 'Hop 2 boundary crossed.',
      },
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: 'cap:hop_1:tok' },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      claimedImpact: 'Unauthorized terminal access.',
      preChainControlExchangeIds: ['ex-ctrl'],
      postChainReadbackExchangeIds: ['ex-2'],
    },
  })
  assert.equal(parsedReceipt.success, true, `Mode-A recipe receipt failed Zod schema: ${JSON.stringify(parsedReceipt)}`)
  // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
})
