/**
 * Report export evidence-digest contract: every appendix entry's printed SHA-256 labels exactly the fenced JSON
 * bytes shipped. Entry JSON is redacted structurally under the full export policy (signed-URL query scrub, ZDR PII,
 * secrets) before hashing, and the whole-document prose pass never edits a hashed block afterwards.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { exportReportMarkdown } from '../src/server/report-export.ts'
import { eq } from 'drizzle-orm'
import { findings as findingsTable, replaySpecs, reports } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { holdEnv } from './helpers/env-hold.ts'

type After = { after: (fn: () => void) => void }

const ORIGIN = 'http://127.0.0.1:4495'

function seedReport(t: After, exchange: { pathAndQuery: string; body: string }) {
  // Refcounted: a test seeds twice and `t.after` releases its holds in registration (non-LIFO) order.
  const env = holdEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-report-digest-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'Evidence digest',
    seeds: [ORIGIN],
    environment: 'local-lab',
  })
  const created = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Evidence digest contract',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 50,
    maxRpsPerOrigin: 10,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  storage.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
  const asset = storage.run(created.id).candidates[0]!
  storage.command({
    requestId: randomUUID(),
    runId: created.id,
    action: 'scope',
    expectedScopeRevision: 0,
    assetIds: [asset.id],
    consent: true,
    capabilityTier: 2,
  })
  const run = storage.run(created.id)
  const worker = storage.makeWorker(run, 'investigation', asset, 'Probe', 'digest worker')
  const ex = storage.recordExchange({
    runId: run.id,
    assignmentId: worker.id,
    scopeRevision: run.scopeRevision,
    origin: ORIGIN,
    finalOrigin: ORIGIN,
    redirectOrigins: [],
    mediaType: 'application/json',
    respHeaders: { 'content-type': 'application/json' },
    durationMs: 1,
    method: 'GET',
    pathAndQuery: exchange.pathAndQuery,
    personaHandle: 'bob',
    reqHeaders: {},
    status: 200,
    body: exchange.body,
    extent: 'whole',
  })
  const findingId = `finding-${randomUUID().slice(0, 8)}`
  const spec: DeclarativeReplaySpec = {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: 'Download link exposure',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'read',
    impact: 'read',
    remediation: 'scope the link',
    recheckInstructions: 'replay',
    assertionsJq: '.steps | length > 0',
    spaCatchallControl: false,
    steps: [
      {
        id: 'p1',
        role: 'probe',
        description: 'read',
        request: {
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/files/report.pdf',
          persona: 'bob',
          followRedirects: false,
        },
      },
    ],
  }
  const specRow = storage.createReplaySpec(run, worker, findingId, spec, [ORIGIN])
  storage.db
    .update(replaySpecs)
    .set({ lastVerificationDiff: { verdict: 'confirmed' } as never })
    .where(eq(replaySpecs.id, specRow.id))
    .run()
  const finding: Finding = {
    id: findingId,
    origin: ORIGIN,
    title: 'Download link exposure',
    cwe: 'CWE-639',
    category: 'broken-access-control',
    severity: 'high',
    status: 'confirmed',
    reason: 'observed',
    remediation: 'scope the link',
    evidenceIds: [],
    exchangeIds: [ex.id],
    scopeRevision: run.scopeRevision,
    replaySpecId: specRow.id,
  }
  storage.db
    .insert(findingsTable)
    .values({
      id: findingId,
      runId: run.id,
      assetId: asset.id,
      goalRevision: run.goalRevision,
      checkId: 'chain',
      caseId: `case-${findingId}`,
      findingKind: 'multi_step_chain',
      replaySpecId: specRow.id,
      provenance: 'agent_only',
      verificationClass: 'runtime_confirmed',
      sourceOrigins: [ORIGIN],
      verificationTier: 'runtime_confirmed',
      fingerprintHash: createHash('sha256').update(findingId).digest('hex'),
      status: 'confirmed',
      severity: 'high',
      cwe: 'CWE-639',
      origin: ORIGIN,
      finding,
    })
    .run()
  const reportId = randomUUID()
  storage.db
    .insert(reports)
    .values({
      id: reportId,
      runId: run.id,
      version: 1,
      partial: false,
      body: {
        goal: 'Evidence digest contract',
        capabilityTier: 2,
        scope: [asset],
        scopeRevision: run.scopeRevision,
        goalRevision: run.goalRevision,
        findings: [finding],
        coverage: [],
        gaps: [],
        nextSteps: [],
      } as never,
      createdAt: Date.now() + 1000,
    })
    .run()
  return { storage, runId: run.id, reportId }
}

interface HashedBlock {
  readonly sha: string
  readonly json: string
}

function hashedBlocks(markdown: string): HashedBlock[] {
  const re = /\*\*SHA-256 of the JSON below\*\* `([0-9a-f]{64})`\n\n~~~json\n([\s\S]*?)\n~~~/g
  return [...markdown.matchAll(re)].map(m => ({ sha: m[1]!, json: m[2]! }))
}

function assertDigestsLabelShippedBytes(markdown: string): HashedBlock[] {
  const blocks = hashedBlocks(markdown)
  assert.ok(blocks.length > 0, 'export must carry at least one hashed evidence block')
  for (const block of blocks) {
    assert.equal(createHash('sha256').update(block.json).digest('hex'), block.sha)
    assert.doesNotThrow(() => JSON.parse(block.json), 'hashed fenced block must stay valid JSON')
  }
  assert.doesNotMatch(
    markdown,
    /\[\[kovo-hashed-evidence /,
    'every hashed-block token must be restored',
  )
  return blocks
}

const SIGNED_PATH = '/files/report.pdf?sig=feedface9876abcd&v=1'
// The signed URL ends right before a JSON quote, which serializes as `\"` inside the entry's bodyPreview string.
const SIGNED_BODY = '{"download":"https://cdn.test/f?sig=c0ffee5555aaaa","owner":"alice@corp.test"}'

test('report export evidence digest matches signed-URL and ZDR-scrubbed fenced JSON', t => {
  for (const zdr of [false, true]) {
    const { storage, runId, reportId } = seedReport(t, {
      pathAndQuery: SIGNED_PATH,
      body: SIGNED_BODY,
    })
    const md = exportReportMarkdown(storage, runId, reportId, { zdr }).content
    const [block] = assertDigestsLabelShippedBytes(md)
    const entry = JSON.parse(block!.json) as { pathAndQuery: string; bodyPreview: string }
    assert.equal(entry.pathAndQuery, '/files/report.pdf?sig=[redacted]&v=1')
    assert.equal(entry.bodyPreview.includes('c0ffee5555aaaa'), false)
    assert.match(entry.bodyPreview, /\?sig=\[redacted\]"/)
    assert.doesNotMatch(md, /feedface9876abcd|c0ffee5555aaaa/)
    if (zdr) {
      assert.doesNotMatch(md, /alice@corp\.test/)
      assert.match(entry.bodyPreview, /\[pii:email\]/)
    } else {
      assert.match(entry.bodyPreview, /alice@corp\.test/)
    }
  }
})

test('report export evidence digest keeps clean-twin entry JSON byte-identical', t => {
  const clean = {
    pathAndQuery: '/files/report.pdf?v=1',
    body: '{"download":"https://cdn.test/f?v=2"}',
  }
  for (const zdr of [false, true]) {
    const { storage, runId, reportId } = seedReport(t, clean)
    const [block] = assertDigestsLabelShippedBytes(
      exportReportMarkdown(storage, runId, reportId, { zdr }).content,
    )
    const entry = JSON.parse(block!.json) as { pathAndQuery: string; bodyPreview: string }
    assert.equal(entry.pathAndQuery, clean.pathAndQuery)
    assert.equal(entry.bodyPreview, clean.body)
    assert.equal(
      JSON.stringify(entry, null, 2),
      block!.json,
      'nothing to scrub: canonical bytes unchanged',
    )
  }
})
