// @kernel @fixes R4-H-8, R4-H-9, R4-H-10
/**
 * R4 WS-12 Class-Level Guards — Gate-4 Baseline Custody (R4-H-9),
 * Proposal-Scoped Gate-6 Isolation & Newest-by-createdAt Export (R4-H-10),
 * and No Run-less Repo-mounting backend.run Syntax Checks in patch-workflow (R4-H-8).
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { eq } from 'drizzle-orm'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import {
  generateAndReviewPatch,
  createPatchAuthorSession,
  synthesizeGate6BaselineCaller,
} from '../src/server/remediation/patch-workflow.ts'
import {
  exportRunReceiptBundle,
} from '../src/server/receipt-export.ts'
import { exportReportMarkdown } from '../src/server/report-export.ts'
import { findings as findingsTable, replaySpecs, reports, retestRuns } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import type { WorkerBackend, WorkerSessionOptions } from '../src/server/runtime/sandbox/worker-backend.ts'
import { startScriptedPatchLab } from './helpers/scripted-patch-lab.ts'
import { withEnv } from './helpers/with-env.ts'
import { verifyProofReceiptBundle } from './helpers/receipt-bundle-verify.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'

function makeTempDir(prefix: string, t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-r4-g6-${prefix}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function enableLocalLabEnv(t: { after: (fn: () => void) => void }): void {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
}

function makeGrant(origin: string): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => {},
    personas: new Map([
      ['alice', { id: 'p-alice', handle: 'alice', roleLabel: 'member (org-a)', originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization', secret: 'Bearer tok-alice', canaryMarkers: [] }],
      ['bob', { id: 'p-bob', handle: 'bob', roleLabel: 'member (org-b)', originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization', secret: 'Bearer tok-bob', canaryMarkers: [] }],
    ]),
  }
}

function makeStoreWithRun(t: { after: (fn: () => void) => void }, origin: string) {
  enableLocalLabEnv(t)
  const dataDir = makeTempDir('store', t)
  const storage = new Store(dataDir)
  t.after(() => storage.close())
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'R4 Gate6 Retest Guard Project',
    seeds: [origin],
    environment: 'local-lab',
  })
  const run = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Verify R4-H-8/9/10 Gate-6 composite retest & export guards',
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
  const worker = storage.makeWorker(hydratedRun, 'investigation', asset, 'Probe', 'R4 Gate6 worker')
  return { storage, project, run: hydratedRun, asset, worker }
}

function makeStubBackend(onRun?: (options?: WorkerSessionOptions) => void): WorkerBackend {
  return stubWorkerBackend({
    async run(_job, _signal, options) {
      onRun?.(options)
      return { exitCode: 0, stdout: 'syntax-ok\n', stderr: '', outputs: {}, durationMs: 1, timedOut: false }
    },
  })
}

/** Source repo for the patch author + a real scripted lab serving the same vulnerable tree on a loopback origin. */
async function makeRepoAndLab(t: { after: (fn: () => void | Promise<void>) => void }) {
  const reposDir = makeTempDir('repos', t)
  const repoDir = join(reposDir, 'svc')
  mkdirSync(join(repoDir, 'src'), { recursive: true })
  const vulnCode = 'export function downloadExport(ownerTenant: string, callerTenant: string) {\n  return { ok: true, ownerTenant }\n}\n'
  writeFileSync(join(repoDir, 'src/export.ts'), vulnCode)
  const lab = await startScriptedPatchLab(t, { files: { 'src/export.ts': vulnCode } })
  return { reposDir, liveDir: lab.liveDir, vulnCode, lab, origin: lab.origin }
}

function makeHttpReplaySpec(origin: string): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin,
    title: 'Multi-hop cross-tenant export disclosure',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'Multi-hop directory + mint + download chain.',
    impact: 'Foreign tenant invoice export disclosed.',
    remediation: 'Verify caller tenant equals export owner tenant.',
    recheckInstructions: 'Replay composite DAG.',
    assertionsJq: '.steps | length > 0',
    spaCatchallControl: false,
    steps: [
      { id: 'c1', role: 'control', description: 'owner directory read', request: { origin, method: 'GET', pathAndQuery: '/api/v1/org/directory', persona: 'alice', followRedirects: false } },
      { id: 'p1', role: 'probe', description: 'foreign download', request: { origin, method: 'GET', pathAndQuery: '/api/v1/exports/exp-900/download', persona: 'bob', followRedirects: false } },
    ],
  }
}

function seedCompositeFinding(params: {
  storage: Store
  run: ReturnType<Store['run']>
  assetId: string
  worker: ReturnType<Store['makeWorker']>
  origin: string
}) {
  const { storage, run, assetId, worker, origin } = params
  const findingId = `finding-r4-${randomUUID().slice(0, 8)}`
  const exBase = {
    runId: run.id,
    assignmentId: worker.id,
    scopeRevision: run.scopeRevision,
    origin,
    finalOrigin: origin,
    redirectOrigins: [] as string[],
    mediaType: 'application/json',
    respHeaders: { 'content-type': 'application/json' },
    durationMs: 3,
  }
  const origDirTok = 'dir-nonce-orig-111'
  const origExpTok = 'exp-nonce-orig-222'
  const ex2RawBody = JSON.stringify({ directoryToken: origDirTok, exportId: 'exp-900' })
  const ex3Path = '/api/v1/exports/exp-900/download'
  const ex3Headers = { 'x-export-token': origExpTok }

  const exCtrl = storage.recordExchange({
    ...exBase,
    method: 'GET',
    pathAndQuery: '/api/v1/exports/exp-900/download',
    personaHandle: 'bob',
    reqHeaders: {},
    status: 403,
    body: JSON.stringify({ error: 'forbidden' }),
    extent: 'whole',
  })
  const ex1 = storage.recordExchange({
    ...exBase,
    method: 'GET',
    pathAndQuery: '/api/v1/org/directory',
    personaHandle: 'bob',
    reqHeaders: {},
    status: 200,
    body: JSON.stringify({ tenant: 'org-b', directoryToken: origDirTok }),
    extent: 'whole',
  })
  const ex2 = storage.recordExchange({
    ...exBase,
    method: 'POST',
    pathAndQuery: '/api/v1/exports/mint',
    personaHandle: 'bob',
    reqHeaders: { 'content-type': 'application/json', 'content-length': String(ex2RawBody.length) },
    status: 200,
    body: JSON.stringify({ exportToken: origExpTok }),
    extent: 'whole',
  })
  const ex3 = storage.recordExchange({
    ...exBase,
    method: 'GET',
    pathAndQuery: ex3Path,
    personaHandle: 'bob',
    reqHeaders: ex3Headers,
    status: 200,
    body: JSON.stringify({ tenantId: 'org-a', invoiceId: 'inv-100', amount: 9500 }),
    extent: 'whole',
  })

  const cap1 = 'cap:hop-1:directory_token'
  const cap2 = 'cap:hop-2:export_token'
  const compositeReceipt: CompositeProofReceipt = {
    chainId: `chain-r4-${randomUUID().slice(0, 8)}`,
    terminalVulnClass: 'dual_tenant_abac',
    hops: [
      {
        hopId: 'hop-1',
        surface: 'http',
        target: { origin, method: 'GET', pathAndQuery: '/api/v1/org/directory' },
        exchangeIds: [ex1.id],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Directory lookup returns dynamic token',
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
        claimedDelta: 'Mint endpoint requires JSON body + fresh directory token',
        producedCapabilities: [cap2],
        consumedCapabilities: [cap1],
      },
      {
        hopId: 'hop-3',
        surface: 'http',
        target: { origin, method: 'GET', pathAndQuery: ex3Path },
        exchangeIds: [ex3.id],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Download endpoint leaks foreign tenant org-a invoice when given fresh export token',
        producedCapabilities: [],
        consumedCapabilities: [cap2],
      },
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop-1',
        toHopId: 'hop-2',
        capabilityHandle: cap1,
        sourceExchangeId: ex1.id,
        targetExchangeId: ex2.id,
      },
      {
        kind: 'value_binding',
        fromHopId: 'hop-2',
        toHopId: 'hop-3',
        capabilityHandle: cap2,
        sourceExchangeId: ex2.id,
        targetExchangeId: ex3.id,
      },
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

  const spec = makeHttpReplaySpec(origin)
  const specRow = storage.createReplaySpec(run, worker, findingId, spec, [origin])
  const proofPayload = {
    receipt: {
      vulnClass: 'dual_tenant_abac',
      target: { origin, method: 'GET', pathAndQuery: ex3Path },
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
    exchangeIds: [ex1.id, ex2.id, ex3.id],
    scopeRevision: run.scopeRevision,
    replaySpecId: specRow.id,
    codeLocations: [{ repo: 'svc', file: 'src/export.ts', startLine: 2, endLine: 2 }],
  }

  storage.db.insert(findingsTable).values({
    id: findingId,
    runId: run.id,
    assetId,
    goalRevision: run.goalRevision,
    checkId: 'chain',
    caseId: `r4-g6-${findingId}`,
    findingKind: 'multi_step_chain',
    replaySpecId: specRow.id,
    provenance: 'agent_only',
    verificationClass: 'runtime_confirmed',
    sourceOrigins: [origin],
    verificationTier: 'runtime_confirmed',
    fingerprintHash: createHash('sha256').update(findingId).digest('hex'),
    status: 'confirmed',
    severity: 'high',
    cwe: 'CWE-639',
    origin,
    finding,
  }).run()

  return { finding, specRow, spec, ex1, ex2, ex3 }
}

// ============================================================================
// Guard 3 (R4-H-10): Candidate Gate-6 never pollutes finding records + newest Verify Fix wins in exports
// ============================================================================

test('R4-H-10 Guard 3: a legacy composite row is refused by Gate 6 and never writes retest_runs or replay_specs.proof_receipt; newer reproduced retest wins in receipt-export and report-export', async (t) => {
  const { reposDir, liveDir, lab, origin } = await makeRepoAndLab(t)
  const { storage, run, asset, worker } = makeStoreWithRun(t, origin)
  const labRunner = lab.attach(run.id)
  const seeded = seedCompositeFinding({ storage, run, assetId: asset.id, worker, origin })

  const sent: string[] = []
  const broker = lab.broker(url => {
    sent.push(url)
    return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
  })

  const withheldPatch = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: run.id,
    finding: seeded.finding,
    repo: 'svc',
    reposDir,
    candidatePatch: {
      fixBefore: '  return { ok: true, ownerTenant }',
      fixAfter: '  if (ownerTenant !== callerTenant) return { ok: false, error: "forbidden" }\n  return { ok: true, ownerTenant }',
      codeLocations: [{ repo: 'svc', file: 'src/export.ts', startLine: 2, endLine: 2 }],
      rationale: 'Enforce the tenant check.',
    },
    labRetest: {
      labRunner,
      runId: run.id,
      sanitizedRepoDir: liveDir,
      replaySpec: seeded.spec,
      replaySpecId: seeded.specRow.id,
      broker,
      grant: makeGrant(origin),
      signal: new AbortController().signal,
      storage,
      assignmentId: worker.id,
      baselineCaller: { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
        origin, method: 'GET', pathAndQuery: '/api/v1/org/directory', persona: 'alice' },
      baselineExpectStatus: [200],
    },
  })

  assert.equal(withheldPatch.status, 'withheld')
  assert.equal(withheldPatch.dynamicRetestVerdict, 'skipped')
  assert.match(withheldPatch.dynamicRetestSummary ?? '', /holds a legacy composite receipt that Gate 6 no longer replays/)
  assert.deepEqual(sent, [], 'the refusal lands before any baseline or exploit replay')

  // 1) Finding-level retest_runs and replay_specs.proof_receipt MUST be untouched!
  const rtRowsBefore = storage.db.select().from(retestRuns).where(eq(retestRuns.findingId, seeded.finding.id)).all()
  assert.equal(rtRowsBefore.length, 0, 'refused Gate-6 candidate patch must NEVER write to retest_runs')
  const specProofBefore = storage.getReplaySpec(run.id, seeded.specRow.id).proofReceipt as unknown as Record<string, unknown>
  assert.equal(specProofBefore.compositeVerdict, undefined, 'refused Gate-6 candidate patch must NEVER mutate replay_specs.proof_receipt')
  assert.equal(specProofBefore.patchBrokeHopId, undefined)

  // 2) Even if a legacy DB had stale fixed metadata on replay_specs.proof_receipt, a subsequent authoritative
  //    finding-level "reproduced" Verify Fix retest MUST win in BOTH receipt-export.ts AND report-export.ts!
  storage.db.update(replaySpecs).set({
    proofReceipt: {
      ...specProofBefore,
      patchBrokeHopId: 'hop-3',
      compositeVerdict: 'fixed',
      compositeRetest: {
        retestId: 'legacy-stale-rt',
        verdict: 'fixed',
        compositeVerdict: 'fixed',
        patchBrokeHopId: 'hop-3',
        retestRunId: 'legacy-old-retest-row',
      },
    } as unknown as typeof seeded.specRow.proofReceipt,
  }).where(eq(replaySpecs.id, seeded.specRow.id)).run()

  // Insert an older fixed retest AND a newer reproduced retest to verify newest-by-createdAt ordering too!
  const tOld = Date.now() - 10_000
  const tNew = Date.now()
  storage.db.insert(retestRuns).values([
    {
      id: 'legacy-old-retest-row',
      projectId: run.projectId,
      runId: run.id,
      findingId: seeded.finding.id,
      replaySpecId: seeded.specRow.id,
      scopeRevision: run.scopeRevision,
      verdict: 'fixed',
      summary: 'Old retest: patchBrokeHopId=hop-3',
      evidenceIds: [],
      exchangeIds: [seeded.ex3.id],
      createdAt: tOld,
    },
    {
      id: 'newer-authoritative-reproduced-row',
      projectId: run.projectId,
      runId: run.id,
      findingId: seeded.finding.id,
      replaySpecId: seeded.specRow.id,
      scopeRevision: run.scopeRevision,
      verdict: 'reproduced',
      summary: 'Latest Verify Fix retest still reproduced foreign tenant export.',
      evidenceIds: [],
      exchangeIds: [seeded.ex1.id, seeded.ex2.id, seeded.ex3.id],
      createdAt: tNew,
    },
  ]).run()

  const secret = 'r4-h10-export-hmac-secret'
  const bundle = exportRunReceiptBundle(storage, run.id, { signing: { algorithm: 'hmac-sha256', secret } })
  assert.equal(verifyProofReceiptBundle(bundle, { secret }).valid, true)
  assert.equal(bundle.payload.compositeReceipts?.length, 1)
  const comp = bundle.payload.compositeReceipts![0]!
  assert.equal(comp.patchRetestVerdict, 'reproduced', 'receipt-export must prefer newer reproduced retest over stale spec fixed verdict')
  assert.equal(comp.patchBrokeHopId, null, 'reproduced verdict must clear patchBrokeHopId')
  assert.equal(comp.compositeVerdict, undefined, 'stale compositeVerdict=fixed must not leak onto reproduced export')
  const rec = bundle.payload.records.find(r => r.findingId === seeded.finding.id)!
  assert.equal(rec.patchRetests[0]?.verdict, 'reproduced')

  const reportId = randomUUID()
  storage.db.insert(reports).values({
    id: reportId,
    runId: run.id,
    version: 1,
    partial: false,
    body: {
      goal: 'Verify R4-H-10 report export',
      capabilityTier: 2,
      scope: [asset],
      scopeRevision: run.scopeRevision,
      goalRevision: run.goalRevision,
      findings: [seeded.finding],
      coverage: [],
      gaps: [],
      nextSteps: [],
    } as never,
    createdAt: Date.now() + 1000,
  }).run()

  const md = exportReportMarkdown(storage, run.id, reportId).content
  assert.match(md, /Latest Verify Fix retest\*\* Still reproducible/i, 'report-export must show newest reproduced Verify Fix retest')
  assert.ok(!md.includes('`patchBrokeHopId`: `hop-3`'), 'report-export must NOT show stale hop-3 fixed badge when latest retest is reproduced')
  assert.match(md, /- \*\*Patch retest\*\* reproduced/i)
})

// ============================================================================
// Guard 4 (R4-H-8): patch-workflow never mounts the repo via a run-less backend.run syntax check
// (syntax is host-local; the repo's own toolchain runs only through kovo.repoExec)
// ============================================================================

test('R4-H-8 Guard 4: author and full workflow decide Gate 1 host-locally and never call backend.run', async (t) => {
  const { reposDir, origin } = await makeRepoAndLab(t)
  const observedRunIds: Array<string | undefined> = []
  const backend = makeStubBackend(opts => { observedRunIds.push(opts?.runId) })

  const finding: Finding & { codeLocations?: Array<{ repo: string; file: string; startLine: number; endLine: number }> } = {
    id: 'finding-r4-h8',
    origin,
    title: 'Missing tenant check',
    cwe: 'CWE-639',
    category: 'broken-access-control',
    severity: 'high',
    status: 'confirmed',
    reason: 'Missing check.',
    remediation: 'Add check.',
    evidenceIds: [],
    scopeRevision: 1,
    codeLocations: [{ repo: 'svc', file: 'src/export.ts', startLine: 2, endLine: 2 }],
  }
  const candidatePatch = {
    fixBefore: '  return { ok: true, ownerTenant }',
    fixAfter: '  if (ownerTenant !== callerTenant) return { ok: false, error: "forbidden" }\n  return { ok: true, ownerTenant }',
    codeLocations: [{ repo: 'svc', file: 'src/export.ts', startLine: 2, endLine: 2 }],
    rationale: 'Add tenant check.',
  }

  // 1) Direct author session: host applicability + offline syntax check, no worker job.
  const authorOut = await createPatchAuthorSession({
    registryPolicy: 'allow_public',
    runId: 'run-r4-h8-author',
    finding,
    repo: 'svc',
    reposDir,
    backend,
    candidatePatch,
  }).propose()
  assert.ok(authorOut)
  assert.equal(authorOut.applicability?.applicable, true)
  assert.equal(authorOut.syntaxCheck.kind, 'passed')

  // 2) Full generateAndReviewPatch: host static gates 1-3 approve; Gate 4 stays unverified without a lab baseline.
  const full = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: 'run-r4-h8-full',
    finding,
    repo: 'svc',
    reposDir,
    backend,
    candidatePatch,
  })
  assert.equal(full.status, 'approved', full.reviewNotes)
  assert.equal(full.gates.find(g => g.gate === 1)?.passed, true)
  assert.equal(full.callerCompatibility, 'needs_operator_step')
  assert.deepEqual(observedRunIds, [], 'no repo-mounting backend.run (with or without runId) may be issued for syntax checks')
})

test('R4-H-9 Guard 6: explicit Gate-4 baseline caller never replays a probe arm or authMutation step', () => {
  const origin = 'http://127.0.0.1:4011'
  const step = (id: string, role: string, pathAndQuery: string, extra: Record<string, unknown> = {}) => ({
    id, role, description: id, request: { origin, method: 'GET', pathAndQuery, persona: 'alice', ...extra },
  })
  const replaySpec = {
    version: 1, kind: 'http_chain', origin, title: 'baseline custody',
    steps: [
      step('rotate', 'control', '/api/session/rotate', { authMutation: { kind: 'logout' } }),
      step('ctrl', 'control', '/api/items/1'),
      step('probe', 'probe', '/api/items/2'),
    ],
  } as unknown as DeclarativeReplaySpec
  const grant = { canRead: () => true } as unknown as Grant
  const pick = (pathAndQuery: string) =>
    synthesizeGate6BaselineCaller({
      explicitBaselineCaller: { origin, method: 'GET', pathAndQuery, persona: 'alice' },
      replaySpec, grant,
    } as Parameters<typeof synthesizeGate6BaselineCaller>[0])
  for (const excluded of ['/api/items/2', '/api/session/rotate']) {
    const got = pick(excluded)
    assert.equal(got?.source, 'spec_control', excluded)
    assert.equal(got?.caller.pathAndQuery, '/api/items/1', excluded)
  }
  assert.equal(pick('/api/items/1')?.source, 'explicit')
})
