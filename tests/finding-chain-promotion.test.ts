/**
 * Coherent chain-merge assessment promotion (`src/server/core/dedup/finding-chain-promotion.ts`) through the
 * real store chokepoint (`FindingsRepository.upsertChainFinding` -> `findings-chain-upsert.ts`):
 *  a) a confirmed High chain merged with a confirmed Critical composite on one shared `RootViolationEdge`
 *     persists the Critical terminal's whole assessment (severity + CVSS v3.1 triple), never the stale High;
 *  b) a rejected or inconclusive revision leaves the existing row's assessment snapshot exactly unchanged;
 *  c) a floor-confirmed row stays immutable against a Critical agent revision;
 *  d) duplicate delivery of one revision (either order) leaves exactly one active finding identity;
 *  e) `chain_from_floor` provenance requires the chain to differ from EVERY floor parent (a partial match is
 *     the same finding re-discovered).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { eq } from 'drizzle-orm'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import {
  resolveFindingChainPromotion,
  type FindingAssessmentSnapshot,
} from '../src/server/core/dedup/finding-chain-promotion.ts'
import * as tables from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import type { CvssV31Components } from '../src/shared/cvss-v31.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4993'
type EvidenceFinding = Finding & { evidence?: Record<string, unknown> }

const HIGH_CVSS = {
  cvssScore: 7.1,
  cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N',
  cvssComponents: {
    AV: 'N',
    AC: 'L',
    PR: 'L',
    UI: 'N',
    S: 'U',
    C: 'H',
    I: 'L',
    A: 'N',
  } as CvssV31Components,
}
const CRITICAL_CVSS = {
  cvssScore: 9.9,
  cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
  cvssComponents: {
    AV: 'N',
    AC: 'L',
    PR: 'L',
    UI: 'N',
    S: 'C',
    C: 'H',
    I: 'H',
    A: 'H',
  } as CvssV31Components,
}

async function setupStore(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-chain-promotion-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage, {
    seeds: [ORIGIN],
    environment: 'local-lab',
    tier: 3,
  })
  const run = storage.run(runId)
  const worker = storage.makeWorker(
    run,
    'investigation',
    run.candidates[0]!,
    'Worker',
    'chain promotion',
  )
  return { storage, run, worker, assetId: run.candidates[0]!.id }
}
type Ctx = Awaited<ReturnType<typeof setupStore>>

/** Two-hop composite rooted at `POST rootPath` minting entity `entityId`, terminating at `method path`. */
function chainReceipt(entityId: string, method: string, path: string, rootPath = '/v1/grants') {
  return {
    chainId: `chain-${method}-${path}`,
    terminalVulnClass: 'bola',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'h1',
        entityId,
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: rootPath },
        producedCapabilities: ['grant_handle'],
      },
      { hopId: 'ht', target: { origin: ORIGIN, method, pathAndQuery: path } },
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'h1', toHopId: 'ht', capabilityHandle: 'grant_handle' },
    ],
    terminalImpact: { terminalHopId: 'ht' },
  }
}

function confirmedSpec(
  ctx: Ctx,
  findingId: string,
  receipt: unknown,
  verdict: 'confirmed' | 'inconclusive' = 'confirmed',
) {
  const verification = {
    confirmed: verdict === 'confirmed',
    chainId: (receipt as { chainId: string }).chainId,
    hopCount: 2,
  }
  const spec = {
    version: 1,
    kind: 'http_chain',
    steps: [],
    compositeReceipt: receipt,
    compositeVerification: verification,
  }
  if (verdict !== 'confirmed') {
    return ctx.storage.createReplaySpec(
      ctx.run,
      ctx.worker,
      findingId,
      spec as unknown as DeclarativeReplaySpec,
      [ORIGIN],
    )
  }
  return ctx.storage.createReplaySpec(
    ctx.run,
    ctx.worker,
    findingId,
    spec as unknown as DeclarativeReplaySpec,
    [ORIGIN],
    {
      initialAttemptCount: 1,
      verifiedInline: true,
      proof: {
        replaySpecId: '',
        findingId,
        verdict: 'confirmed',
        runtime: 'ts',
        scriptSha256: randomUUID().replace(/-/g, ''),
        artifactId: randomUUID(),
        receipt: {
          compositeReceipt: receipt,
          compositeVerification: verification,
        } as unknown as never,
        createdAt: Date.now(),
      },
    },
  )
}

function chainFinding(opts: {
  id: string
  status?: Finding['status']
  severity: Finding['severity']
  cvss?: typeof HIGH_CVSS
  receipt: ReturnType<typeof chainReceipt>
  evidenceId: string
  fingerprintHash?: string
  confidenceRationale?: string
}): EvidenceFinding {
  return {
    id: opts.id,
    origin: ORIGIN,
    title: `Chain ${opts.receipt.chainId}`,
    status: opts.status ?? 'confirmed',
    severity: opts.severity,
    category: 'broken-access-control',
    cwe: 'CWE-639',
    reason: `reason ${opts.receipt.chainId}`,
    remediation: 'Enforce object ownership.',
    verification: `ProofReceipt (Composite) ${opts.receipt.chainId}`,
    evidenceIds: [opts.evidenceId],
    scopeRevision: 1,
    findingKind: 'multi_step_chain',
    ...(opts.fingerprintHash ? { fingerprintHash: opts.fingerprintHash } : {}),
    ...(opts.confidenceRationale ? { confidenceRationale: opts.confidenceRationale } : {}),
    ...(opts.cvss ?? {}),
    evidence: { compositeReceipt: opts.receipt, hopCount: 2, multiStepChain: true },
  } as EvidenceFinding
}

function snapshotOfRow(f: Finding): FindingAssessmentSnapshot & { status: Finding['status'] } {
  return {
    status: f.status,
    severity: f.severity,
    cvss:
      typeof f.cvssScore === 'number'
        ? {
            kind: 'scored',
            score: f.cvssScore,
            vector: f.cvssVector!,
            components: f.cvssComponents!,
          }
        : { kind: 'unscored' },
    rationale: f.confidenceRationale ?? null,
    evidenceRefs: [...f.evidenceIds],
  }
}

function runRows(ctx: Ctx) {
  return ctx.storage.db
    .select()
    .from(tables.findings)
    .where(eq(tables.findings.runId, ctx.run.id))
    .all()
}

const READ = chainReceipt('g-1', 'GET', '/v1/projects/7/settings')
const WRITE = chainReceipt('g-1', 'PUT', '/v1/projects/7/owner')

test('a) confirmed High + Critical composite on a shared RootViolationEdge persists the Critical assessment whole', async t => {
  const ctx = await setupStore(t)
  const id = randomUUID()
  const existing = chainFinding({
    id,
    severity: 'high',
    cvss: HIGH_CVSS,
    receipt: READ,
    evidenceId: 'ev-read',
    confidenceRationale: 'read-only',
  })
  const readSpec = confirmedSpec(ctx, id, READ)
  ctx.storage.upsertChainFinding(ctx.run, ctx.assetId, existing, readSpec.id, [ORIGIN])

  const incoming = chainFinding({
    id,
    severity: 'critical',
    cvss: CRITICAL_CVSS,
    receipt: WRITE,
    evidenceId: 'ev-write',
  })
  const promotion = resolveFindingChainPromotion(existing, {
    ...incoming,
    replaySpecId: 'spec-write',
  })
  assert.equal(promotion.kind, 'superseded')
  assert.equal(promotion.basis, 'root_violation_impact')

  const writeSpec = confirmedSpec(ctx, id, WRITE)
  const saved = ctx.storage.upsertChainFinding(ctx.run, ctx.assetId, incoming, writeSpec.id, [
    ORIGIN,
  ]) as EvidenceFinding
  const rows = runRows(ctx)
  assert.equal(rows.length, 1)
  const row = rows[0]!
  for (const f of [saved, row.finding]) {
    assert.equal(f.severity, 'critical')
    assert.ok((f.cvssScore ?? 0) >= 9.0, `cvssScore ${f.cvssScore}`)
    assert.equal(f.cvssVector, CRITICAL_CVSS.cvssVector)
    assert.deepEqual(f.cvssComponents, CRITICAL_CVSS.cvssComponents)
    assert.equal(
      f.confidenceRationale ?? null,
      null,
      'rationale comes from the winning side, never the stale one',
    )
    assert.deepEqual([...f.evidenceIds].sort(), ['ev-read', 'ev-write'])
  }
  assert.equal(row.severity, 'critical')
  // Identity stays on the canonical row.
  assert.equal(row.finding.title, existing.title)
  const blast = (row.finding as EvidenceFinding).evidence?.blastRadius as
    | Array<{ method: string }>
    | undefined
  assert.deepEqual(
    blast?.map(b => b.method),
    ['GET'],
    'the superseded read terminal is rolled into the blast radius',
  )
})

test('b) rejected or inconclusive revisions leave the existing assessment snapshot unchanged', async t => {
  for (const status of ['inconclusive', 'dismissed'] as const) {
    const ctx = await setupStore(t)
    const id = randomUUID()
    const existing = chainFinding({
      id,
      severity: 'high',
      cvss: HIGH_CVSS,
      receipt: READ,
      evidenceId: 'ev-read',
      confidenceRationale: 'proved',
    })
    const readSpec = confirmedSpec(ctx, id, READ)
    const before = ctx.storage.upsertChainFinding(ctx.run, ctx.assetId, existing, readSpec.id, [
      ORIGIN,
    ])
    // The losing revision carries no CVSS: its absence must not strip nor mix the winning triple.
    const losing = chainFinding({
      id,
      status,
      severity: 'critical',
      receipt: WRITE,
      evidenceId: 'ev-losing',
      confidenceRationale: 'guess',
    })
    assert.equal(resolveFindingChainPromotion(before, losing).kind, 'unchanged')
    const spec = confirmedSpec(ctx, id, WRITE, 'inconclusive')
    const after = ctx.storage.upsertChainFinding(ctx.run, ctx.assetId, losing, spec.id, [ORIGIN])
    assert.deepEqual(snapshotOfRow(after), snapshotOfRow(before), status)
    assert.deepEqual(snapshotOfRow(runRows(ctx)[0]!.finding), snapshotOfRow(before), status)
  }
})

test('c) a floor-confirmed row stays immutable against a Critical agent revision', async t => {
  const ctx = await setupStore(t)
  const id = randomUUID()
  const floor = chainFinding({
    id,
    severity: 'high',
    cvss: HIGH_CVSS,
    receipt: READ,
    evidenceId: 'ev-floor',
    fingerprintHash: 'fp-floor',
  })
  const spec = confirmedSpec(ctx, id, READ)
  const before = ctx.storage.upsertChainFinding(ctx.run, ctx.assetId, floor, spec.id, [ORIGIN], {
    provenance: 'floor',
    verificationClass: 'runtime_confirmed',
  })
  const agent = chainFinding({
    id,
    severity: 'critical',
    cvss: CRITICAL_CVSS,
    receipt: WRITE,
    evidenceId: 'ev-agent',
    fingerprintHash: 'fp-floor',
  })
  const after = ctx.storage.upsertChainFinding(
    ctx.run,
    ctx.assetId,
    agent,
    confirmedSpec(ctx, id, WRITE).id,
    [ORIGIN],
    {
      provenance: 'agent_only',
    },
  )
  assert.deepEqual(snapshotOfRow(after), snapshotOfRow(before))
  const rows = runRows(ctx)
  assert.equal(rows.length, 1)
  assert.equal(rows[0]!.provenance, 'floor')
  assert.equal(rows[0]!.severity, 'high')
})

test('d) duplicate delivery of one revision, in either order, leaves exactly one active finding identity', async t => {
  for (const order of ['existing-first', 'incoming-first'] as const) {
    const ctx = await setupStore(t)
    const id = randomUUID()
    const high = chainFinding({
      id,
      severity: 'high',
      cvss: HIGH_CVSS,
      receipt: READ,
      evidenceId: 'ev-read',
    })
    const critical = chainFinding({
      id,
      severity: 'critical',
      cvss: CRITICAL_CVSS,
      receipt: WRITE,
      evidenceId: 'ev-write',
    })
    const deliveries =
      order === 'existing-first'
        ? [high, critical, critical, high]
        : [critical, high, critical, high]
    const specs = new Map([
      [high, confirmedSpec(ctx, id, READ).id],
      [critical, confirmedSpec(ctx, id, WRITE).id],
    ])
    for (const f of deliveries)
      ctx.storage.upsertChainFinding(ctx.run, ctx.assetId, f, specs.get(f)!, [ORIGIN])
    const rows = runRows(ctx)
    assert.equal(rows.length, 1, order)
    assert.equal(rows[0]!.id, id)
    assert.equal(rows[0]!.finding.severity, 'critical', order)
    assert.equal(rows[0]!.finding.cvssScore, CRITICAL_CVSS.cvssScore, order)
    assert.equal(
      new Set(rows[0]!.finding.evidenceIds).size,
      rows[0]!.finding.evidenceIds.length,
      'no double-counted refs',
    )
  }
})

test('e) chain_from_floor requires a key distinct from every floor parent (partial matches stay agent_only)', async t => {
  const ctx = await setupStore(t)
  const floorIds = [randomUUID(), randomUUID()]
  const floorFps = ['fp-parent-a', 'fp-parent-b']
  const floorRoutes = ['alpha', 'bravo'] // digit-free: numeric segments normalize to `:id` and would collapse
  floorIds.forEach((fid, i) => {
    const receipt = chainReceipt(
      `g-p${i}`,
      'GET',
      `/v1/${floorRoutes[i]}/items`,
      `/v1/roots-${floorRoutes[i]}`,
    )
    ctx.storage.upsertChainFinding(
      ctx.run,
      ctx.assetId,
      chainFinding({
        id: fid,
        severity: 'high',
        receipt,
        evidenceId: `ev-p${i}`,
        fingerprintHash: floorFps[i]!,
      }),
      confirmedSpec(ctx, fid, receipt).id,
      [ORIGIN],
      { provenance: 'floor', verificationClass: 'runtime_confirmed' },
    )
  })
  // Parent A was floor-confirmed under an earlier goal revision: it still anchors provenance, but the current
  // revision's duplicate lookup no longer sees it, so only the floor-parent key check can reject a re-discovery.
  ctx.storage.db
    .update(tables.findings)
    .set({ goalRevision: ctx.run.goalRevision - 1 })
    .where(eq(tables.findings.id, floorIds[0]!))
    .run()
  const childOf = (fingerprintHash: string) => {
    const id = randomUUID()
    const receipt = chainReceipt(
      `g-${fingerprintHash}`,
      'DELETE',
      `/v1/children-${fingerprintHash}/x`,
      `/v1/roots-${fingerprintHash}`,
    )
    const saved = ctx.storage.upsertChainFinding(
      ctx.run,
      ctx.assetId,
      chainFinding({
        id,
        status: 'pending',
        severity: 'high',
        receipt,
        evidenceId: `ev-${fingerprintHash}`,
        fingerprintHash,
      }),
      confirmedSpec(ctx, id, receipt).id,
      [ORIGIN],
      { parentFindingIds: floorIds },
    )
    return runRows(ctx).find(r => r.id === saved.id)!.provenance
  }
  assert.equal(
    runRows(ctx).filter(r => r.provenance === 'floor').length,
    2,
    'both floor parents persist',
  )
  assert.equal(childOf('fp-child-distinct'), 'chain_from_floor')
  // Re-discovers parent A under two floor parents: `.some` accepted it because parent B differs.
  assert.equal(childOf('fp-parent-a'), 'agent_only')
})
