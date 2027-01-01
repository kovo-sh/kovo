/**
 * Report/SARIF composite export contracts and persona sign-in verification fail-closed contracts:
 * - Markdown composites are keyed by (findingId, chainId), never by the model-supplied chainId alone.
 * - SARIF composites resolve structured `composite_patch_retest` artifacts like Markdown + receipt bundle.
 * - testPersonaAuth never reports signed-in when the anonymous differential failed or when only a
 *   target-supplied `signed-in` status header vouches for an identical public response.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { chmodSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { eq } from 'drizzle-orm'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import { exportRunReceiptBundle } from '../src/server/receipt-export.ts'
import { exportReportMarkdown } from '../src/server/report-export.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import {
  findings as findingsTable,
  replaySpecs,
  reports,
  retestRuns,
} from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { testPersonaAuth } from '../src/server/worker-session-reader.ts'
import { withEnv } from './helpers/with-env.ts'

type After = { after: (fn: () => void) => void }

const ORIGIN = 'http://127.0.0.1:4494'

function makeStore(t: After): Store {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-report-export-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  return storage
}

function makeRun(storage: Store) {
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'Export contracts',
    seeds: [ORIGIN],
    environment: 'local-lab',
  })
  const created = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Composite export contracts',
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
  const worker = storage.makeWorker(run, 'investigation', asset, 'Probe', 'export worker')
  return { run, asset, worker }
}

function seedComposite(
  storage: Store,
  ctx: ReturnType<typeof makeRun>,
  chainId: string,
  label: string,
): { finding: Finding; specId: string } {
  const { run, asset, worker } = ctx
  const findingId = `finding-${label}-${randomUUID().slice(0, 8)}`
  const exchange = (pathAndQuery: string) =>
    storage.recordExchange({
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
      pathAndQuery,
      personaHandle: 'bob',
      reqHeaders: {},
      status: 200,
      body: '{}',
      extent: 'whole',
    })
  const ex1 = exchange(`/api/${label}/list`)
  const ex2 = exchange(`/api/${label}/read`)
  const cap = `cap:${label}:id`
  const receipt: CompositeProofReceipt = {
    chainId,
    terminalVulnClass: 'idor',
    hops: [
      {
        hopId: 'hop-1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/api/${label}/list` },
        exchangeIds: [ex1.id],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: `${label} list leaks id`,
        producedCapabilities: [cap],
        consumedCapabilities: [],
      },
      {
        hopId: 'hop-2',
        surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/api/${label}/read` },
        exchangeIds: [ex2.id],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: `${label} read accepts foreign id`,
        producedCapabilities: [],
        consumedCapabilities: [cap],
      },
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop-1',
        toHopId: 'hop-2',
        capabilityHandle: cap,
        sourceExchangeId: ex1.id,
        targetExchangeId: ex2.id,
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop-2',
      summary: `Impact ${label}`,
      claimedImpact: `Impact ${label}`,
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  const spec: DeclarativeReplaySpec = {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: `Chain ${label}`,
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'chain',
    impact: 'chain',
    remediation: 'check owner',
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
          pathAndQuery: `/api/${label}/read`,
          persona: 'bob',
          followRedirects: false,
        },
      },
    ],
  }
  const specRow = storage.createReplaySpec(run, worker, findingId, spec, [ORIGIN])
  storage.db
    .update(replaySpecs)
    .set({
      proofReceipt: {
        compositeReceipt: receipt,
        compositeVerification: { confirmed: true },
      } as unknown as typeof specRow.proofReceipt,
    })
    .where(eq(replaySpecs.id, specRow.id))
    .run()
  const finding: Finding = {
    id: findingId,
    origin: ORIGIN,
    title: `Chain ${label}`,
    cwe: 'CWE-639',
    category: 'broken-access-control',
    severity: 'high',
    status: 'confirmed',
    reason: 'chain',
    remediation: 'check owner',
    evidenceIds: [],
    exchangeIds: [ex1.id, ex2.id],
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
  return { finding, specId: specRow.id }
}

function insertReport(
  storage: Store,
  ctx: ReturnType<typeof makeRun>,
  findings: Finding[],
): string {
  const reportId = randomUUID()
  storage.db
    .insert(reports)
    .values({
      id: reportId,
      runId: ctx.run.id,
      version: 1,
      partial: false,
      body: {
        goal: 'Composite export contracts',
        capabilityTier: 2,
        scope: [ctx.asset],
        scopeRevision: ctx.run.scopeRevision,
        goalRevision: ctx.run.goalRevision,
        findings,
        coverage: [],
        gaps: [],
        nextSteps: [],
      } as never,
      createdAt: Date.now() + 1000,
    })
    .run()
  return reportId
}

test('Markdown export keeps same-chainId composites from different findings (keyed by findingId + chainId)', t => {
  const storage = makeStore(t)
  const ctx = makeRun(storage)
  const a = seedComposite(storage, ctx, 'chain-shared', 'alpha')
  const b = seedComposite(storage, ctx, 'chain-shared', 'beta')
  const reportId = insertReport(storage, ctx, [a.finding, b.finding])

  const md = exportReportMarkdown(storage, ctx.run.id, reportId).content
  assert.match(md, /Impact alpha/, 'first finding composite must render')
  assert.match(
    md,
    /Impact beta/,
    'second finding composite with the same chainId must not be overwritten',
  )
})

test('Markdown export renders store composites only for runtime-confirmed findings (receipt-bundle parity)', t => {
  const storage = makeStore(t)
  const ctx = makeRun(storage)
  const kept = seedComposite(storage, ctx, 'chain-confirmed', 'kept')
  const lead = seedComposite(storage, ctx, 'chain-lead', 'lead')
  // Downgrade the second finding to an unverified lead; its spec row keeps compositeVerification.confirmed.
  const leadFinding: Finding = { ...lead.finding, status: 'needs_review' }
  storage.db
    .update(findingsTable)
    .set({ status: 'needs_review', finding: leadFinding })
    .where(eq(findingsTable.id, leadFinding.id))
    .run()
  const reportId = insertReport(storage, ctx, [kept.finding, leadFinding])

  const md = exportReportMarkdown(storage, ctx.run.id, reportId).content
  assert.ok(md.includes('Impact kept'), 'confirmed finding composite must render')
  assert.ok(
    !md.includes('Impact lead') && !md.includes('chain-lead'),
    'unverified lead composite must not render a [Mode-A Verified] chain',
  )
  const verifiedBadges = md.match(/\[Mode-A Verified\]/g) ?? []
  assert.equal(verifiedBadges.length, 1, 'exactly one verified chain (the confirmed finding)')

  const bundle = exportRunReceiptBundle(storage, ctx.run.id)
  const bundleChains = (bundle.payload.compositeReceipts ?? []).map(r => r.chainId).sort()
  assert.deepEqual(bundleChains, ['chain-confirmed'], 'Markdown and signed bundle agree on chains')
})

/** A composite finding whose retest verdict and broken hop are only in a linked artifact. */
function seedRetestedComposite(storage: Store, ctx: ReturnType<typeof makeRun>) {
  const seeded = seedComposite(storage, ctx, 'chain-retest', 'gamma')
  const artifact = storage.addArtifact(
    ctx.run,
    ctx.worker,
    'replay',
    'Composite Verify Fix retest',
    JSON.stringify({
      kind: 'composite_patch_retest',
      findingId: seeded.finding.id,
      compositeVerdict: 'fixed',
      patchBrokeHopId: 'hop-2',
    }),
    `composite-retest:${randomUUID()}`,
    [],
  )
  const retestId = `rt-${randomUUID().slice(0, 8)}`
  storage.db
    .insert(retestRuns)
    .values({
      id: retestId,
      projectId: ctx.run.projectId,
      runId: ctx.run.id,
      findingId: seeded.finding.id,
      replaySpecId: seeded.specId,
      scopeRevision: ctx.run.scopeRevision,
      verdict: 'fixed',
      summary: 'Verify Fix retest broke hop-2.',
      evidenceIds: [artifact.id],
      exchangeIds: [],
      createdAt: Date.now(),
    })
    .run()
  return { finding: seeded.finding, artifactId: artifact.id, retestId }
}

test('SARIF export resolves structured composite_patch_retest artifacts for patchBrokeHopId', t => {
  const storage = makeStore(t)
  const ctx = makeRun(storage)
  const seeded = seedRetestedComposite(storage, ctx)
  const reportId = insertReport(storage, ctx, [seeded.finding])

  const sarif = exportReportSarif(storage, ctx.run.id, reportId).content
  assert.match(
    sarif,
    /patchBrokeHopId=hop-2/,
    'SARIF code flow must carry the artifact-backed patchBrokeHopId',
  )
  const md = exportReportMarkdown(storage, ctx.run.id, reportId).content
  assert.match(md, /hop-2/, 'Markdown parity: the same artifact-backed hop is reported')
})

test(
  'a retest artifact that cannot be read is named by all three exports; one of another kind is not',
  { skip: process.getuid?.() === 0 && 'root ignores file modes' },
  t => {
    const storage = makeStore(t)
    const ctx = makeRun(storage)
    const { finding, artifactId, retestId } = seedRetestedComposite(storage, ctx)
    const note = storage.addArtifact(ctx.run, ctx.worker, 'replay', 'note', 'plain text')
    storage.db
      .update(retestRuns)
      .set({ evidenceIds: [note.id, artifactId] })
      .where(eq(retestRuns.id, retestId))
      .run()
    storage.flushNow()
    const reportId = insertReport(storage, ctx, [finding])
    const read = () => ({
      bundle: exportRunReceiptBundle(storage, ctx.run.id).payload,
      md: exportReportMarkdown(storage, ctx.run.id, reportId).content,
      notifications: sarifReading(storage, ctx.run.id, reportId).notifications,
    })

    const clean = read()
    assert.equal(clean.bundle.compositeReceipts?.[0]?.compositeVerdict, 'fixed')
    assert.equal('unreadableRetestArtifacts' in clean.bundle, false)
    assert.doesNotMatch(clean.md, /Unreadable Retest Artifacts/)
    assert.deepEqual(clean.notifications, [])

    const bucket = createHash('sha256').update(artifactId).digest('hex').slice(0, 2)
    const file = join(storage.directory, 'artifacts', ctx.run.id, bucket, `${artifactId}.txt`)
    chmodSync(file, 0o000)
    const locked = read()
    const item = { findingId: finding.id, retestId, artifactId, code: 'EACCES' }
    assert.deepEqual(locked.bundle.unreadableRetestArtifacts, [item])
    const section = locked.md.split('## Unreadable Retest Artifacts')[1] ?? ''
    assert.ok(section.includes(artifactId) && section.includes('EACCES'))
    assert.deepEqual(
      locked.notifications.map(n => n.properties),
      [item],
    )
  },
)

type StoredProof = Record<string, unknown> & { compositeReceipt: Record<string, unknown> }

/** The finding's `backingKind` and the tool notifications one SARIF export carries. */
function sarifReading(storage: Store, runId: string, reportId: string) {
  const run = exportReportSarif(storage, runId, reportId).log.runs[0]!
  return {
    backing: run.results.map(r => r.properties.kovo.backingKind).filter(kind => kind !== undefined),
    codeFlows: run.results.flatMap(r => r.codeFlows ?? []).length,
    notifications: run.invocations[0]!.toolExecutionNotifications ?? [],
  }
}

for (const damage of [
  {
    name: 'receipt',
    path: 'compositeReceipt.replayMode',
    apply: (p: StoredProof) => ({
      ...p,
      compositeReceipt: { ...p.compositeReceipt, replayMode: 'drifted_mode' },
    }),
  },
  {
    name: 'verification',
    path: 'compositeVerification.confirmed',
    apply: (p: StoredProof) => ({ ...p, compositeVerification: { confirmed: 'yes' } }),
  },
]) {
  test(`a damaged stored composite ${damage.name} loses composite backing and is named by all three exports`, t => {
    const storage = makeStore(t)
    const ctx = makeRun(storage)
    const intact = seedComposite(storage, ctx, 'chain-intact', 'intact')
    const damaged = seedComposite(storage, ctx, 'chain-damaged', 'damaged')
    const reportId = insertReport(storage, ctx, [intact.finding, damaged.finding])

    // Clean twin: both chains decode, so no export carries a diagnostic.
    const cleanBundle = exportRunReceiptBundle(storage, ctx.run.id).payload
    assert.equal(cleanBundle.compositeReceipts?.length, 2)
    assert.equal('undecodableCompositeReceipts' in cleanBundle, false)
    const cleanMd = exportReportMarkdown(storage, ctx.run.id, reportId).content
    assert.doesNotMatch(cleanMd, /Undecodable Composite Receipts/)
    const cleanSarif = sarifReading(storage, ctx.run.id, reportId)
    assert.deepEqual(cleanSarif.backing, ['composite_receipt', 'composite_receipt'])
    assert.deepEqual(cleanSarif.notifications, [])

    const isDamaged = eq(replaySpecs.id, damaged.specId)
    const stored = storage.db.select().from(replaySpecs).where(isDamaged).get()!.proofReceipt
    const proofReceipt = damage.apply(stored as unknown as StoredProof) as never
    storage.db.update(replaySpecs).set({ proofReceipt }).where(isDamaged).run()

    const bundle = exportRunReceiptBundle(storage, ctx.run.id).payload
    assert.deepEqual(
      bundle.compositeReceipts?.map(r => r.chainId),
      ['chain-intact'],
    )
    const [undecodable, ...others] = bundle.undecodableCompositeReceipts ?? []
    assert.equal(others.length, 0)
    assert.equal(undecodable?.findingId, damaged.finding.id)
    assert.equal(undecodable.replaySpecId, damaged.specId)
    assert.ok(undecodable.issues[0]?.startsWith(`${damage.path}: `), undecodable.issues.join('\n'))
    const backing = new Map(bundle.records.map(r => [r.findingId, r.backingKind]))
    assert.equal(backing.size, 2, 'the finding itself stays confirmed and exported')
    assert.equal(backing.get(intact.finding.id), 'composite_receipt')
    assert.notEqual(backing.get(damaged.finding.id), 'composite_receipt')

    const md = exportReportMarkdown(storage, ctx.run.id, reportId).content
    const section = md.split('## Undecodable Composite Receipts')[1] ?? ''
    assert.ok(section.includes(damaged.finding.id) && section.includes(damage.path))
    assert.ok(!md.includes('Impact damaged') && md.includes('Impact intact'))

    const sarif = sarifReading(storage, ctx.run.id, reportId)
    assert.equal(sarif.backing.filter(kind => kind === 'composite_receipt').length, 1)
    assert.ok(sarif.codeFlows < cleanSarif.codeFlows)
    assert.equal(sarif.notifications.length, 1)
    assert.equal(sarif.notifications[0]!.properties.findingId, damaged.finding.id)
    assert.ok(sarif.notifications[0]!.message.text.includes(damage.path))
  })
}

test('an undecodable composite on an unconfirmed finding stays out of the exports', t => {
  const storage = makeStore(t)
  const ctx = makeRun(storage)
  const lead = seedComposite(storage, ctx, 'chain-lead', 'lead')
  const finding: Finding = { ...lead.finding, status: 'needs_review' }
  storage.db
    .update(findingsTable)
    .set({ status: 'needs_review', finding })
    .where(eq(findingsTable.id, finding.id))
    .run()
  storage.db
    .update(replaySpecs)
    .set({ proofReceipt: { compositeReceipt: { chainId: 'chain-lead' } } as never })
    .where(eq(replaySpecs.id, lead.specId))
    .run()
  const reportId = insertReport(storage, ctx, [finding])

  const bundle = exportRunReceiptBundle(storage, ctx.run.id).payload
  assert.equal(bundle.undecodableCompositeReceipts, undefined)
  const md = exportReportMarkdown(storage, ctx.run.id, reportId).content
  assert.doesNotMatch(md, /Undecodable Composite Receipts/)
  assert.deepEqual(sarifReading(storage, ctx.run.id, reportId).notifications, [])
})

test('the report lists a page a proof left unjudged, until a later proof judges it', t => {
  const storage = makeStore(t)
  const ctx = makeRun(storage)
  const page = (path: string) => ({ claim: 'universal', origin: ORIGIN, method: 'GET', path })
  const notJudged = (path: string, got: object) =>
    storage.event(ctx.run.id, 'coding_prove.page_not_judged', 'Not judged.', {
      ...page(path),
      ...got,
    })
  notJudged('/throttled', { status: 429 })
  notJudged('/broken', { status: 500 })
  notJudged('/silent', { noResponse: 'ECONNRESET' })
  notJudged('/retried', { status: 503 })
  storage.event(ctx.run.id, 'coding_prove.page_judged', 'Judged.', page('/retried'))
  const { finding } = seedComposite(storage, ctx, 'chain-a', 'alpha')
  const reportId = insertReport(storage, ctx, [finding])

  const md = exportReportMarkdown(storage, ctx.run.id, reportId).content
  const rows = md.split('\n').filter(line => line.startsWith('| `not_judged` |'))
  assert.equal(rows.length, 3, rows.join('\n'))
  for (const [path, got] of [
    ['/throttled', 'HTTP 429'],
    ['/broken', 'HTTP 500'],
    ['/silent', 'no answer (ECONNRESET)'],
  ] as const) {
    const row = rows.find(r => r.includes(`\`GET ${path}\``))
    assert.ok(row?.includes('was not judged') && row.includes(got), rows.join('\n'))
  }
})

async function verifySignIn(
  t: After,
  respond: (authed: boolean) => { status: number; headers: Record<string, string>; body: string },
) {
  const storage = makeStore(t)
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Sign-in',
    seeds: [ORIGIN],
    environment: 'local-lab',
  })
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'alice',
    roleLabel: 'Member',
    originAllowlist: [ORIGIN],
    authKind: 'cookie',
    secret: 'sid=session_alice_77',
    canaryMarkers: [],
  })
  const broker = new RequestBroker({
    transport: async (_url, _addr, _sig, opts) => {
      const cookie =
        Object.entries(opts?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? ''
      return respond(cookie.includes('session_alice_77'))
    },
  })
  return testPersonaAuth(storage, broker, {
    projectId,
    personaId: persona.id,
    origin: ORIGIN,
    path: '/home',
  })
}

test('testPersonaAuth fails closed (inconclusive) when the anonymous differential request fails', async t => {
  const res = await verifySignIn(t, authed => {
    if (!authed) throw new Error('anonymous differential transport failure')
    return {
      status: 200,
      headers: { 'content-type': 'text/html' },
      body: '<html><body>Welcome</body></html>',
    }
  })
  assert.equal(res.ok, false)
  assert.equal(res.outcome, 'inconclusive')
  assert.match(res.authHint, /Inconclusive: anonymous comparison request failed/)
})

test('testPersonaAuth does not trust a target-supplied signed-in status header over an identical anonymous response', async t => {
  const res = await verifySignIn(t, () => ({
    status: 200,
    headers: { 'content-type': 'text/html', 'x-clerk-auth-status': 'signed-in' },
    body: '<html><body><div id="app"></div></body></html>',
  }))
  assert.equal(res.ok, false)
  assert.equal(res.outcome, 'inconclusive')
  assert.match(res.authHint, /identical HTTP 200/)
})
