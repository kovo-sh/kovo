/**
 * Export integrity + redaction pins:
 *  - Markdown evidence appendix SHA-256 is computed over the JSON block AFTER the whole-document export redaction pass
 *    (signed-URL query scrub; ZDR PII scrub), so every published digest matches the shipped bytes.
 *  - Receipt scrubbing (`scrubText` / transcript slices) applies export-grade signed-URL query scrubbing, through ONE
 *    shared transcript-slice projection for single-hop and composite receipts.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import {
  appendCoverageAndEvidenceSections,
  restoreVerifiedPatchDiffs,
} from '../src/server/app/export/report-export-appendix.ts'
import type { ReportExportContext } from '../src/server/app/export/report-export-context.ts'
import type { Attachment } from '../src/server/app/export/report-export-markdown.ts'
import { scrubText } from '../src/server/app/export/receipt-export-common.ts'
import { buildPortableCompositeReceiptRecord } from '../src/server/app/export/receipt-export-composite.ts'
import { buildFindingTranscript } from '../src/server/app/export/receipt-export-records.ts'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import { redactExportText } from '../src/server/redact.ts'
import type { brokerExchanges } from '../src/server/storage/schema.ts'

const ORIGIN = 'https://export-digest.example.test'
const SIGNATURE = 'f00dfacecafe0123456789abcdef'
const SIGNED_PATH = `/files/report.pdf?X-Amz-Signature=${SIGNATURE}&part=1`
const PII_EMAIL = 'digest.owner@example.test'
const SECRET = { value: 'export-digest-persona-secret-0001', placeholder: '[redacted:persona]' }

function renderAppendix(json: string): string {
  const lines: string[] = []
  const attachment: Attachment = {
    number: 1,
    origin: ORIGIN,
    kind: 'exchange',
    label: 'Redacted HTTP exchange',
    json,
  }
  const ctx = {
    run: { sourceMode: 'live' },
    secrets: [SECRET],
    body: { coverage: [], gaps: [] },
    approved: new Set([ORIGIN]),
    runRetests: [],
  } as unknown as ReportExportContext
  appendCoverageAndEvidenceSections(
    lines,
    ctx,
    { findings: [] } as unknown as Parameters<typeof appendCoverageAndEvidenceSections>[2],
    { attachments: new Map([['ex:1', attachment]]), evidenceLinks: () => '' },
    {
      patchProposals: [],
      openProofGaps: [],
      operationalGaps: { totalGaps: 0 },
    } as unknown as Parameters<typeof appendCoverageAndEvidenceSections>[4],
  )
  return lines.join('\n')
}

for (const zdr of [false, true]) {
  test(`evidence appendix SHA-256 covers the shipped post-redaction JSON (zdr=${zdr})`, () => {
    const json = JSON.stringify(
      { pathAndQuery: `${ORIGIN}${SIGNED_PATH}`, contact: PII_EMAIL },
      null,
      2,
    )
    const policy = { zdr, secrets: [SECRET] }
    // Same order as exportReportMarkdown: whole-document export redaction, then post-redaction finalization.
    const md = restoreVerifiedPatchDiffs(
      redactExportText(renderAppendix(json), policy),
      new Map(),
      [SECRET],
      zdr,
    )
    const match =
      /\*\*SHA-256 of the JSON below\*\* `([0-9a-f]{64})`\n\n~~~json\n([\s\S]*?)\n~~~\n/.exec(md)
    assert.ok(match, 'appendix carries a stamped 64-hex digest')
    const [, published, shipped] = match
    assert.ok(!md.includes('kovo-evidence-sha256'), 'no placeholder survives finalization')
    assert.ok(
      !shipped!.includes(SIGNATURE),
      'signed URL signature is scrubbed from the shipped JSON',
    )
    assert.equal(shipped!.includes(PII_EMAIL), !zdr, 'ZDR scrubs PII from the shipped JSON')
    assert.notEqual(
      shipped,
      json,
      'export redaction rewrote the block, so a pre-redaction digest would be stale',
    )
    assert.equal(published, createHash('sha256').update(shipped!).digest('hex'))
  })
}

test('evidence digest stamping fails closed when a JSON block loses its closing fence', () => {
  const md = renderAppendix('{}').replace(/\n~~~\n/, '\n')
  assert.throws(() => restoreVerifiedPatchDiffs(md, new Map(), [], false), /closing fence/)
})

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
