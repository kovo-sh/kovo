/**
 * Systemic Move Q8: receipt-export.ts reads structured patchBrokeHopId & compositeVerdict of legacy composite retest rows
 * without regex scraping (ignoring misleading summary text when structured fields exist, failing closed on non-fixed
 * verdicts, and keeping the legacy fallback for pre-Q8 fixed records). Gate 6 itself refuses those rows
 * (`tests/patch-workflow-gate6-fail-closed.test.ts`).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { eq } from 'drizzle-orm'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import {
  buildPortableCompositeReceiptRecord,
  extractStoreCompositeReceipts,
} from '../src/server/receipt-export.ts'
import { replaySpecs } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')

function makeTempDir(prefix: string, t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-q8-${prefix}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function enableLocalLabEnv(t: { after: (fn: () => void) => void }): void {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
}

function makeStoreWithRun(t: { after: (fn: () => void) => void }, origin: string) {
  enableLocalLabEnv(t)
  const dataDir = makeTempDir('store', t)
  const storage = new Store(dataDir)
  t.after(() => storage.close())
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'Sys Q8 Composite Retest Project',
    seeds: [origin],
    environment: 'local-lab',
  })
  const run = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Verify Q8 composite patch retest in Gate-6',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 50,
    maxRpsPerOrigin: 10,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  storage.command({ requestId: randomUUID(), runId: run.id, action: 'discover', consent: true })
  const asset = storage.run(run.id).candidates[0]!
  storage.command({
    requestId: randomUUID(),
    runId: run.id,
    action: 'scope',
    expectedScopeRevision: 0,
    assetIds: [asset.id],
    consent: true,
    capabilityTier: 2,
  })
  const hydratedRun = storage.run(run.id)
  const worker = storage.makeWorker(hydratedRun, 'investigation', asset, 'Probe', 'Q8 worker')
  return { storage, project, run: hydratedRun, worker }
}

function makePlaceholderReplaySpec(origin: string, writeOnly = false): DeclarativeReplaySpec {
  if (writeOnly) {
    return {
      version: 1,
      kind: 'race_burst',
      origin,
      title: 'Multi-hop write-only approval bypass',
      category: 'business-logic',
      cwe: 'CWE-840',
      severity: 'high',
      severityRationale: 'Multi-hop state transition chain.',
      impact: 'Unauthorized approval.',
      remediation: 'Enforce creator != approver.',
      recheckInstructions: 'Replay composite DAG.',
      assertionsJq: 'true',
      burst: [
        { origin, method: 'POST', pathAndQuery: '/api/v1/drafts', persona: 'bob', followRedirects: false },
        { origin, method: 'POST', pathAndQuery: '/api/v1/drafts/draft-42/approve', persona: 'bob', followRedirects: false },
      ],
    }
  }
  return {
    version: 1,
    kind: 'http_chain',
    origin,
    title: 'Multi-hop cross-tenant export disclosure',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'Chained directory + token mint + cross-tenant download.',
    impact: 'Foreign tenant invoice export disclosed to member of another org.',
    remediation: 'Verify tenant ownership before serving export download.',
    recheckInstructions: 'Replay 3-hop composite DAG.',
    assertionsJq: '.steps | length > 0',
    spaCatchallControl: false,
    steps: [
      { id: 'c1', role: 'control', description: 'owner directory read', request: { origin, method: 'GET', pathAndQuery: '/api/v1/org/directory', persona: 'alice', followRedirects: false } },
      { id: 'p1', role: 'probe', description: 'foreign download', request: { origin, method: 'GET', pathAndQuery: '/api/v1/exports/exp-900/download', persona: 'bob', followRedirects: false } },
    ],
  }
}

function seedThreeHopCompositeFinding(params: {
  storage: Store
  run: ReturnType<Store['run']>
  worker: ReturnType<Store['makeWorker']>
  origin: string
  writeOnly?: boolean
}) {
  const { storage, run, worker, origin, writeOnly = false } = params
  const findingId = `finding-${randomUUID().slice(0, 8)}`
  const exBase = {
    runId: run.id,
    assignmentId: worker.id,
    scopeRevision: run.scopeRevision,
    origin,
    finalOrigin: origin,
    redirectOrigins: [] as string[],
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: { 'content-type': 'application/json' },
    durationMs: 4,
  }

  const exCtrl = storage.recordExchange({
    ...exBase,
    method: writeOnly ? 'POST' : 'GET',
    pathAndQuery: '/api/v1/exports/exp-900/download',
    personaHandle: 'bob',
    status: 403,
    body: JSON.stringify({ error: 'forbidden' }),
    extent: 'whole',
  })
  const ex1 = storage.recordExchange({
    ...exBase,
    method: writeOnly ? 'POST' : 'GET',
    pathAndQuery: '/api/v1/org/directory',
    personaHandle: 'bob',
    status: 200,
    body: JSON.stringify({ tenant: 'org-b', directoryToken: 'dir-tok-123' }),
    extent: 'whole',
  })
  const ex2 = storage.recordExchange({
    ...exBase,
    method: 'POST',
    pathAndQuery: '/api/v1/exports/mint',
    personaHandle: 'bob',
    status: 200,
    body: JSON.stringify({ exportToken: 'exp-tok-900' }),
    extent: 'whole',
  })
  const ex3 = storage.recordExchange({
    ...exBase,
    method: writeOnly ? 'POST' : 'GET',
    pathAndQuery: '/api/v1/exports/exp-900/download',
    personaHandle: 'bob',
    status: 200,
    body: JSON.stringify({ tenantId: 'org-a', invoiceId: 'inv-100', amount: 9500 }),
    extent: 'whole',
  })

  const cap1 = 'cap:hop-1:directory_token'
  const cap2 = 'cap:hop-2:export_token'
  const compositeReceipt: CompositeProofReceipt = {
    chainId: `chain-q8-${randomUUID().slice(0, 8)}`,
    terminalVulnClass: 'dual_tenant_abac',
    hops: [
      {
        hopId: 'hop-1',
        surface: 'http',
        target: { origin, method: writeOnly ? 'POST' : 'GET', pathAndQuery: '/api/v1/org/directory' },
        exchangeIds: [ex1.id],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Benign directory lookup returns org directory token',
        producedCapabilities: [cap1],
        consumedCapabilities: [],
      },
      {
        hopId: 'hop-2',
        surface: 'http',
        target: { origin, method: 'POST', pathAndQuery: '/api/v1/exports/mint' },
        exchangeIds: [ex2.id],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Export mint endpoint issues download token',
        producedCapabilities: [cap2],
        consumedCapabilities: [cap1],
      },
      {
        hopId: 'hop-3',
        surface: 'http',
        target: { origin, method: writeOnly ? 'POST' : 'GET', pathAndQuery: '/api/v1/exports/exp-900/download' },
        exchangeIds: [ex3.id],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Download endpoint leaks foreign tenant org-a invoice data',
        producedCapabilities: [],
        consumedCapabilities: [cap2],
      },
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop-1', toHopId: 'hop-2', capabilityHandle: cap1, sourceExchangeId: ex1.id, targetExchangeId: ex2.id },
      { kind: 'value_binding', fromHopId: 'hop-2', toHopId: 'hop-3', capabilityHandle: cap2, sourceExchangeId: ex2.id, targetExchangeId: ex3.id },
    ],
    terminalImpact: {
      terminalHopId: 'hop-3',
      summary: 'Foreign org-a invoice records exported across tenant boundary by org-b member',
      claimedImpact: 'Foreign org-a invoice records exported across tenant boundary by org-b member',
      preChainControlExchangeIds: [exCtrl.id],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }

  const spec = makePlaceholderReplaySpec(origin, writeOnly)
  const specRow = storage.createReplaySpec(run, worker, findingId, spec, [origin])

  const proofPayload = {
    receipt: {
      vulnClass: 'dual_tenant_abac',
      target: { origin, method: 'GET', pathAndQuery: '/api/v1/exports/exp-900/download' },
      exchangeIds: [ex1.id, ex2.id, ex3.id],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'Foreign org-a invoice records exported across tenant boundary',
    },
    verification: {
      confirmed: true,
      vulnClass: 'dual_tenant_abac',
      rule: 'composite:fresh_clean_replay',
      reason: '3-hop composite chain confirmed',
      observed: '3-hop CompositeProofReceipt',
      expected: 'tenant isolation enforced',
    },
    compositeReceipt,
    compositeVerification: {
      confirmed: true,
      chainId: compositeReceipt.chainId,
      terminalVulnClass: 'dual_tenant_abac',
      replayMode: 'fresh_clean_replay',
      modeBVerified: false,
      hopCount: 3,
      verifiedEdges: [
        { edgeIndex: 0, kind: 'value_binding', fromHopId: 'hop-1', toHopId: 'hop-2', verified: true, reason: 'ok' },
        { edgeIndex: 1, kind: 'value_binding', fromHopId: 'hop-2', toHopId: 'hop-3', verified: true, reason: 'ok' },
      ],
      reason: 'CompositeProofReceipt confirmed',
    },
    hopActors: { 'hop-1': 'bob', 'hop-2': 'bob', 'hop-3': 'bob' },
  }

  storage.db
    .update(replaySpecs)
    .set({ proofReceipt: proofPayload as unknown as typeof specRow.proofReceipt })
    .where(eq(replaySpecs.id, specRow.id))
    .run()

  const finding: Finding & { codeLocations?: Array<{ repo: string; file: string; startLine: number; endLine: number }> } = {
    id: findingId,
    origin,
    title: 'Multi-hop cross-tenant export disclosure',
    cwe: 'CWE-639',
    category: 'broken-access-control',
    severity: 'high',
    status: 'confirmed',
    reason: '3-hop chain leaks foreign org-a invoice data.',
    remediation: 'Verify caller tenant equals export owner tenant.',
    evidenceIds: [],
    scopeRevision: run.scopeRevision,
    replaySpecId: specRow.id,
    codeLocations: [{ repo: 'svc', file: 'src/export.ts', startLine: 2, endLine: 2 }],
  }

  return { finding, specRow, spec, compositeReceipt, ex1, ex2, ex3, exCtrl }
}

// ============================================================================
// receipt-export.ts Structured Extraction Without Regex Scraping
// ============================================================================

test('Q8-6: receipt-export.ts reads structured patchBrokeHopId/compositeVerdict directly, ignores misleading summary prose, and preserves legacy fallback', (t) => {
  const origin = 'http://127.0.0.1:4485'
  const { storage, run, worker } = makeStoreWithRun(t, origin)
  const { finding, specRow, compositeReceipt } = seedThreeHopCompositeFinding({ storage, run, worker, origin })
  const freshSpecRow = storage.getReplaySpec(run.id, specRow.id)

  // Case A: Retest record with structured patchBrokeHopId & compositeVerdict MUST override misleading summary text!
  const structuredFixedRetest = {
    id: randomUUID(),
    projectId: run.projectId,
    runId: run.id,
    findingId: finding.id,
    replaySpecId: specRow.id,
    scopeRevision: run.scopeRevision,
    verdict: 'fixed' as const,
    summary: 'Prose mentions patchBrokeHopId=wrong-hop-from-prose',
    evidenceIds: [] as string[],
    exchangeIds: [] as string[],
    createdAt: Date.now(),
    patchBrokeHopId: 'hop-2',
    compositeVerdict: 'fixed' as const,
  }
  const extractedFixed = extractStoreCompositeReceipts([freshSpecRow], [structuredFixedRetest]).receipts
  assert.equal(extractedFixed.length, 1)
  assert.equal(extractedFixed[0]!.patchBrokeHopId, 'hop-2', 'structured patchBrokeHopId must win over summary text')
  assert.equal(extractedFixed[0]!.compositeVerdict, 'fixed')
  assert.equal(extractedFixed[0]!.patchRetestVerdict, 'fixed')

  // Case B: Retest record with structured compositeVerdict='precondition_changed' MUST fail closed
  // (patchRetestVerdict='inconclusive', patchBrokeHopId=undefined) even if summary mentions a hop ID!
  const structuredDriftRetest = {
    ...structuredFixedRetest,
    id: randomUUID(),
    verdict: 'inconclusive' as const,
    summary: 'Route drifted: patchBrokeHopId=hop-3',
    patchBrokeHopId: 'hop-3',
    compositeVerdict: 'precondition_changed' as const,
  }
  const extractedDrift = extractStoreCompositeReceipts([freshSpecRow], [structuredDriftRetest]).receipts
  assert.equal(extractedDrift.length, 1)
  assert.equal(extractedDrift[0]!.compositeVerdict, 'precondition_changed')
  assert.equal(extractedDrift[0]!.patchRetestVerdict, 'inconclusive')
  assert.equal(extractedDrift[0]!.patchBrokeHopId, undefined)

  // buildPortableCompositeReceiptRecord also enforces fail-closed on non-fixed compositeVerdict
  const portableDrift = buildPortableCompositeReceiptRecord({
    receipt: compositeReceipt,
    patchBrokeHopId: 'hop-3',
    compositeVerdict: 'precondition_changed',
  })
  assert.equal(portableDrift.compositeVerdict, 'precondition_changed')
  assert.equal(portableDrift.patchRetestVerdict, 'inconclusive')
  assert.equal(portableDrift.patchBrokeHopId, null)

  // Case C: Legacy pre-Q8 record without structured fields falls back cleanly ONLY when verdict === 'fixed'
  const legacyFixedRetest = {
    id: randomUUID(),
    projectId: run.projectId,
    runId: run.id,
    findingId: finding.id,
    replaySpecId: specRow.id,
    scopeRevision: run.scopeRevision,
    verdict: 'fixed' as const,
    summary: 'Legacy summary: patchBrokeHopId=hop-3',
    evidenceIds: [] as string[],
    exchangeIds: [] as string[],
    createdAt: Date.now(),
  }
  const extractedLegacy = extractStoreCompositeReceipts([freshSpecRow], [legacyFixedRetest]).receipts
  assert.equal(extractedLegacy[0]!.patchBrokeHopId, 'hop-3')
  assert.equal(extractedLegacy[0]!.patchRetestVerdict, 'fixed')

  // Legacy record with verdict === 'inconclusive' MUST NOT extract patchBrokeHopId from summary!
  const legacyInconclusive = { ...legacyFixedRetest, id: randomUUID(), verdict: 'inconclusive' as const }
  const extractedLegacyInconclusive = extractStoreCompositeReceipts([freshSpecRow], [legacyInconclusive]).receipts
  assert.equal(extractedLegacyInconclusive[0]!.patchBrokeHopId, undefined)
  assert.equal(extractedLegacyInconclusive[0]!.patchRetestVerdict, 'inconclusive')

  // Static guard: PATCH_BROKE_HOP_RE regex scraping is eliminated from receipt-export.ts & zero new RegExp in receipt-export.ts
  const exportSrc = readFileSync(join(repoRoot, 'src/server/receipt-export.ts'), 'utf8')
  assert.equal(exportSrc.includes('PATCH_BROKE_HOP_RE'), false, 'PATCH_BROKE_HOP_RE regex scraping must be removed')
  assert.equal(/\bnew\s+RegExp\s*\(/.test(exportSrc), false, 'receipt-export.ts must have zero dynamic new RegExp()')
})
