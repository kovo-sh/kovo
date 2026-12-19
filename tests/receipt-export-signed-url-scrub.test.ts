/**
 * Receipt export redaction pins (appendix digest integrity is pinned in report-export-evidence-digest.test.ts):
 *  - Receipt scrubbing (`scrubText` / transcript slices) applies export-grade signed-URL query scrubbing, through ONE
 *    shared transcript-slice projection for single-hop and composite receipts.
 *  - Transcript-slice bodyPreview is export-redacted over the full stored preview BEFORE the 2048-char render clip.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { scrubText } from '../src/server/app/export/receipt-export-common.ts'
import { buildPortableCompositeReceiptRecord } from '../src/server/app/export/receipt-export-composite.ts'
import { buildFindingTranscript } from '../src/server/app/export/receipt-export-records.ts'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import type { brokerExchanges } from '../src/server/storage/schema.ts'

const ORIGIN = 'https://receipt-scrub.example.test'
const SIGNATURE = 'f00dfacecafe0123456789abcdef'
const SIGNED_PATH = `/files/report.pdf?X-Amz-Signature=${SIGNATURE}&part=1`
const SECRET = { value: 'receipt-scrub-persona-secret-0001', placeholder: '[redacted:persona]' }

test('scrubText applies export-grade signed-URL query scrubbing in both modes', () => {
  for (const zdr of [false, true]) {
    const out = scrubText(`GET ${SIGNED_PATH} ${SECRET.value}`, [SECRET], zdr)
    assert.ok(!out.includes(SIGNATURE) && !out.includes(SECRET.value), out)
    assert.ok(out.includes('part=1'), 'non-credential query params survive')
  }
})

function exchangeRow(id: string): typeof brokerExchanges.$inferSelect {
  return {
    id,
    origin: ORIGIN,
    finalOrigin: ORIGIN,
    method: 'GET',
    pathAndQuery: SIGNED_PATH,
    personaHandle: 'member',
    status: 302,
    mediaType: 'text/plain',
    reqHeaders: { authorization: `Bearer ${SECRET.value}` },
    respHeaders: { location: `${ORIGIN}${SIGNED_PATH}` },
    bodyPreview: `redirecting to ${SIGNED_PATH}`,
    bodySha256: 'a'.repeat(64),
    durationMs: 5,
    createdAt: 1_700_000_000_000,
  } as unknown as typeof brokerExchanges.$inferSelect
}

function compositeFixture(): CompositeProofReceipt {
  return {
    chainId: 'chain-digest-1',
    terminalVulnClass: 'dual_tenant_abac',
    hops: [
      {
        hopId: 'hop-1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: SIGNED_PATH },
        exchangeIds: ['ex-1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'benign canary delta',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop-1',
      summary: 'control vs. variant differential',
      claimedImpact: 'control vs. variant differential',
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  } as CompositeProofReceipt
}

test('single-hop and composite receipts share one scrubbed transcript-slice projection', () => {
  const exchangesById = new Map([['ex-1', exchangeRow('ex-1')]])
  const { transcriptSlices, reproSteps } = buildFindingTranscript(
    ['ex-1'],
    exchangesById,
    [SECRET],
    false,
  )
  const composite = buildPortableCompositeReceiptRecord(
    { receipt: compositeFixture() },
    { secrets: [SECRET], zdr: false, exchangesById },
  )
  assert.equal(transcriptSlices.length, 1)
  assert.deepEqual(composite.transcriptSlices, transcriptSlices)
  const serialized = JSON.stringify([transcriptSlices, reproSteps, composite])
  assert.ok(!serialized.includes(SIGNATURE), 'signed URL signature never leaves the receipt')
  assert.ok(!serialized.includes(SECRET.value), 'persona secret never leaves the receipt')
  assert.equal(reproSteps[0]!.pathAndQuery, transcriptSlices[0]!.pathAndQuery)
  assert.deepEqual(reproSteps[0]!.headers, transcriptSlices[0]!.reqHeaders)
})

// Export-keyring-only value (absent from the capture-time grant, so still raw in the stored 8192-char bodyPreview).
const KEYRING_ONLY = {
  value: 'keyring-only-export-value-0123456789abcd',
  placeholder: '[redacted:keyring]',
}

function previewRow(secretOffset: number): typeof brokerExchanges.$inferSelect {
  const head = 'a'.repeat(secretOffset)
  return {
    ...exchangeRow('ex-preview'),
    bodyPreview: `${head}${KEYRING_ONLY.value}${'z'.repeat(4096)}`,
  } as typeof brokerExchanges.$inferSelect
}

test('transcript-slice bodyPreview redacts the full stored preview before clipping', () => {
  const exchangesById = new Map([['ex-preview', previewRow(2030)]])
  const slices = [
    buildFindingTranscript(['ex-preview'], exchangesById, [KEYRING_ONLY], false)
      .transcriptSlices[0]!,
    buildPortableCompositeReceiptRecord(
      {
        receipt: {
          ...compositeFixture(),
          hops: [{ ...compositeFixture().hops[0]!, exchangeIds: ['ex-preview'] }],
        },
      },
      { secrets: [KEYRING_ONLY], zdr: false, exchangesById },
    ).transcriptSlices[0]!,
  ]
  for (const slice of slices) {
    // A value straddling the 2048 clip must leave no prefix fragment behind.
    assert.ok(
      !slice.bodyPreview.includes(KEYRING_ONLY.value.slice(0, 8)),
      slice.bodyPreview.slice(2000),
    )
    assert.ok(slice.bodyPreview.length <= 2048)
  }
})

test('transcript-slice bodyPreview clean twin keeps benign text and redacts an in-window value', () => {
  const exchangesById = new Map([['ex-preview', previewRow(100)]])
  const [slice] = buildFindingTranscript(
    ['ex-preview'],
    exchangesById,
    [KEYRING_ONLY],
    false,
  ).transcriptSlices
  assert.ok(slice!.bodyPreview.startsWith('a'.repeat(100) + KEYRING_ONLY.placeholder))
  assert.ok(!slice!.bodyPreview.includes(KEYRING_ONLY.value))
  assert.equal(slice!.bodyPreview.length, 2048)
  assert.ok(slice!.bodyPreview.endsWith('z'), 'benign tail survives up to the clip')
})
