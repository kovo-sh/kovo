/**
 * The run pages say what the engine did: a finished run, stored through the real store and report writer the way a close
 * stores it, then read in a real browser on a real server. `KOVO_UI_SHOTS_DIR=<dir>` keeps a picture of each page.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import type { Page } from '@playwright/test'
import { eq } from 'drizzle-orm'
import { isSweepCloseGap, isThreatRanking } from '../../src/components/run/model.ts'
import { readRoutes, recordedRoutes } from '../../src/components/run/route-reading.ts'
import type { Finding } from '../../src/domain.ts'
import { createSeamTrace } from '../../src/server/core/ports/run-graph.ts'
import { TIER2_JUDGED_EVENT } from '../../src/server/orchestration/run-session-judged.ts'
import { reconcileOpenLeads } from '../../src/server/orchestration/run-session-leads.ts'
import { createLlmTurnSource } from '../../src/server/orchestration/run-session-turn-sources.ts'
import { findings } from '../../src/server/storage/schema.ts'
import type { Store } from '../../src/server/store.ts'
import type { RunCoverageSummary } from '../../src/shared/coverage-summary.ts'
import { spawnKovoServer } from '../helpers/kovo-server.ts'
import { evidenceOf, sealRecordedRound } from '../helpers/lead-witness.ts'
import { storeScratchDir } from '../helpers/store-scratch-root.ts'
import { openPrimedStore } from '../helpers/store-template.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'
import { assertLayoutGates, settleUi } from './_gates.ts'
import { ensureUiBuilt, resolveSharedChromium } from './shared-browser-fixture.ts'
import { placeWorker } from '../helpers/place-worker.ts'

const SHOTS_DIR = process.env.KOVO_UI_SHOTS_DIR ?? ''
const APP = 'http://127.0.0.1:4310'
const DIGEST = 'd'.repeat(64)
const GRADE = {
  score: 4.3,
  severity: 'medium',
  effectDataClass: 'metadata',
  vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N',
} as const
const CASE = 'Only an editor may change a note, but this route changes any note.'
const FINDING_TITLE = 'Any member can read every invoice'
const LOST =
  'The last 38 of 117 proof attempts could not be finished because the target stopped answering. Kovo may have missed problems.'
const OLD_WORDS =
  /Option 7|v9_sweep|crown-jewel|Threat model ranking|Low-risk surface|Verification pending|Check details unavailable|Verified steps|multi-step chain|· chain|Verified patch/

const SUMMARY: RunCoverageSummary = {
  schemaVersion: 2,
  strata: [{ label: 'routes', known: 4, observed: 3 }],
  complete: false,
  settledByTier: { tier0: 0, tier1: 1, tier2: 0, unattributed: 0 },
  outcomes: {
    ...{ confirmed: 1, enforced_control: 0, not_applicable: 0 },
    ...{ blocked_missing_prereq: 0, transient_error: 0, open: 0 },
  },
  stopReason: 'finished',
  gtC: null,
  surface: {
    ...{ kind: 'recorded', found: 4, requested: 3, proved: 2 },
    notRequested: ['GET /billing/export'],
  },
  sensorHealth: { kind: 'not_recorded' },
}

/** What a new run leaves behind: one worker for the whole swarm, one lead, one finding and the notes of its close. */
async function seedFinishedRun(store: Store): Promise<string> {
  const { run } = await setupApprovedRun(store, { seeds: [APP] })
  const { title, objective } = createLlmTurnSource().worker
  const worker = store.makeWorker(run, 'investigation', run.candidates[0]!, title, objective)
  const send = (as: string, status: number): string =>
    store.recordExchange({
      ...{ runId: run.id, assignmentId: worker.id, scopeRevision: run.scopeRevision },
      ...{ origin: APP, finalOrigin: APP, redirectOrigins: [], method: 'PUT' },
      ...{ pathAndQuery: '/notes/7', personaHandle: as, status, durationMs: 5 },
      ...{
        mediaType: 'application/json',
        body: '{"ok":true}',
        extent: 'whole',
        respHeaders: {},
        secrets: [],
      },
      ...{ reqHeaders: { 'content-type': 'application/json' } },
      reqBody: { text: '{"text":"x"}', wireBytes: 12, truncated: false },
      attribution: { forkId: 'fork-1' },
    }).id
  const probe = send('ann', 200)
  const personas = new Map(['ann', 'eve'].map(h => [h, { privilege: 'member' }]))
  sealRecordedRound(store, run.id, [probe, send('eve', 403)], personas)
  const evidence = evidenceOf({ storage: store, trace: createSeamTrace() }, run.id)
  const [lead] = reconcileOpenLeads({ storage: store }, run, evidence)
  evidence.release()
  assert.ok(lead)
  store.recordPolicyCorroboratedAssessment(
    run.id,
    lead,
    {
      ...{ tier: 'judged', ciExitPolicy: 0, label: 'EXPLICIT_RESTRICTION_VIOLATED' },
      reasoning: 'Notes may be shared.',
      citedSpans: [
        {
          ...{ spanId: 's1', path: 'src/notes.js', startLine: 1, endLine: 2 },
          ...{ commitSha: 'c'.repeat(40), fileSha256: DIGEST, spanSha256: DIGEST },
        },
      ],
      packetSha256: DIGEST,
    } as unknown as Parameters<Store['recordPolicyCorroboratedAssessment']>[2],
    GRADE,
  )
  store.event(run.id, TIER2_JUDGED_EVENT.leadJudged, 'Tier 2 Judged lead judged.', {
    ...{ leadId: lead.id, packetSha256: DIGEST, confidence: 'high', reasoning: CASE },
    effect: { kind: 'state_delta', probeExchangeId: probe, changed: ['text'] },
  })

  const findingId = randomUUID()
  const finding = {
    ...{ id: findingId, origin: APP, title: FINDING_TITLE, status: 'confirmed', severity: 'high' },
    ...{ cwe: 'CWE-639', category: 'broken-access-control', reason: 'The invoice came back.' },
    ...{ remediation: 'Check the owner.', evidenceIds: [], exchangeIds: [probe] },
    ...{ scopeRevision: run.scopeRevision, findingKind: 'baseline_check' },
  } as unknown as Finding
  store.upsertFindingRecord({
    ...{ runId: run.id, findingId, finding, assetId: run.approved[0]! },
    ...{ goalRevision: run.goalRevision, checkId: 'invoice-owner', caseId: 'a' },
    ...{ findingKind: 'baseline_check', sourceOrigins: [APP] },
    verificationClass: 'runtime_confirmed',
  } as Parameters<Store['upsertFindingRecord']>[0])

  // The store takes a chain only with its sealed proof; the pages must not call this one-request finding a chain.
  store.db
    .update(findings)
    .set({ findingKind: 'multi_step_chain' })
    .where(eq(findings.id, findingId))
    .run()

  const route = { runId: run.id, scopeRevision: run.scopeRevision, origin: APP }
  store.noteEndpointProbe({
    ...{ ...route, method: 'PUT', pathAndQuery: '/notes/7', status: 200 },
    ...{ testedClass: 'v9_option7', source: 'surface_probe' },
  })
  store.upsertEndpoint({
    ...{ ...route, method: 'GET', pathTemplate: '/billing/export', source: 'openapi' },
  } as Parameters<Store['upsertEndpoint']>[0])
  const threat = [{ origin: APP, riskTier: 'low' as const, surfaceTags: [], rationale: 'Listed.' }]
  store.saveThreatModel(store.run(run.id), threat, 'Saved.')
  placeWorker(store, worker.id, { status: 'complete', turnsUsed: 75, outcome: 'Finished.' })
  for (let i = 0; i < 117; i += 1)
    store.recordProofAttempt(run.id, i < 79 ? 'fairTry' : 'originOutage')
  store.setStatus(store.run(run.id), 'complete')
  store.writeReport(store.run(run.id), false, { coverageSummary: SUMMARY })
  return run.id
}

test('the route list a report saved is read as it is, and a missing one is never zero', () => {
  const rows = [{ testedClasses: ['v9_option7'] }, { testedClasses: [] }]
  assert.deepEqual(readRoutes({ coverageSummary: SUMMARY }, rows), SUMMARY.surface)
  assert.equal(recordedRoutes({}), null)
  assert.deepEqual(readRoutes({}, rows), { kind: 'listed', listed: 2, requested: 1 })
  const torn = { ...SUMMARY, surface: { ...SUMMARY.surface, requested: 9 } }
  assert.deepEqual(readRoutes({ coverageSummary: torn }, []).kind, 'listed')
})

test('only the notes of the closing sweep and lists without a ranking are left out', () => {
  assert.equal(isSweepCloseGap({ proofGapReason: 'v9_sweep_no_candidate_formed' }), true)
  assert.equal(isSweepCloseGap({ proofGapReason: 'No second account was available.' }), false)
  assert.equal(isSweepCloseGap({ proofGapReason: null }), false)
  assert.equal(isThreatRanking([{ surfaceTags: [] }]), false)
  assert.equal(isThreatRanking([{ surfaceTags: [] }, { surfaceTags: ['orders'] }]), true)
})

test('a finished run in the browser: report, surface, endpoints, leads and workflow', async t => {
  const chromium = await resolveSharedChromium()
  if (!chromium) return t.skip('Chromium is not available')
  ensureUiBuilt()
  const dataDir = storeScratchDir('kovo-ui-audit-s2-')
  const store = openPrimedStore(dataDir)
  const runId = await seedFinishedRun(store)
  const [saved] = store.runDetail(runId).reports
  assert.deepEqual(saved?.body.gaps, [], 'a finished host leaves no line about a missing worker')
  store.close()

  const server = await spawnKovoServer({
    dataDir,
    cwd: resolve(import.meta.dirname, '../..'),
    env: { KOVO_ALLOW_LOCAL_LAB: '1', KOVO_PUBLIC_ORIGIN: '' },
  })
  t.after(() => server.stop())
  const browser = await chromium.launch()
  t.after(() => browser.close())
  const page = await (await browser.newContext()).newPage()
  const pageErrors: string[] = []
  page.on('pageerror', error => pageErrors.push(String(error)))
  const secret = encodeURIComponent(await server.readBootstrapSecret())
  await page.goto(`${server.origin}/?bootstrap=${secret}`)
  await page.getByRole('heading', { name: 'Projects', level: 1 }).waitFor()
  const main = page.locator('main')
  const open = async (query: string, ready: string): Promise<string> => {
    await page.goto(`${server.origin}/runs/${runId}?${query}`)
    await main.locator(ready).first().waitFor()
    await settleUi(page)
    return main.innerText()
  }

  const report = await open('view=report', '[data-slot="judged-title"]')
  assert.doesNotMatch(report, OLD_WORDS)
  assert.match(report, /Kovo found 4 routes and requested 3\. A proof attempt reached a result/)
  assert.ok(report.includes(LOST), report)
  await checkLayout(page, 'report')

  const overview = await open('view=overview', '[data-ov-unfinished]')
  assert.ok(overview.includes(LOST), overview)
  await checkLayout(page, 'overview')

  const surface = await open('view=surface', '[data-slot="surface-leads"] [role="button"]')
  assert.doesNotMatch(surface, OLD_WORDS)
  assert.match(surface, new RegExp(FINDING_TITLE))
  assert.match(surface, /1 of 2 endpoints requested/)
  assert.match(surface, /Tier 2 impact 4\.3 Medium/)
  await page.getByRole('button', { name: /^Not requested/ }).click()
  await page.getByText('GET /billing/export').waitFor()
  await checkLayout(page, 'surface')
  await main.locator('[data-slot="surface-leads"] [role="button"]').click()
  await main.locator('[data-slot="judged-assessment-card"]').waitFor()

  await open('view=surface&mode=endpoints', '[data-ep-requested]')
  const requested = await main.locator('[data-ep-requested]').allInnerTexts()
  assert.deepEqual(requested.toSorted(), ['No', 'Yes'])
  await checkLayout(page, 'endpoints')

  const strip = await open('view=findings', '[data-findings-tab]')
  assert.match(strip, /3 of 4 routes requested/)
  assert.doesNotMatch(strip, /confidence|Static advisory/)
  await page.getByRole('tab', { name: /Reviewed leads/ }).click()
  const card = main.locator('[data-slot="judged-assessment-card"]')
  await card.waitFor()
  assert.match(await card.locator('[data-slot="judged-title"]').innerText(), /\(PUT \/notes\//)
  assert.equal(await card.locator('[data-slot="judged-reason"]').innerText(), CASE)
  const impact = await card.locator('[data-slot="judged-impact"]').innerText()
  assert.match(impact, /4\.3 Medium · calibrated, advisory/)
  assert.ok(impact.includes(GRADE.vector))
  assert.match(await main.innerText(), /does not block CI/)
  assert.ok((await card.locator('[data-slot="judged-fix"]').innerText()).length > 0)
  await card.getByRole('button', { name: /^Show the steps/ }).click()
  await card.getByText('PUT /notes/7', { exact: true }).first().waitFor()
  assert.doesNotMatch(await card.innerText(), /EXPLICIT_RESTRICTION_VIOLATED/)
  await checkLayout(page, 'leads')

  const workflow = await open('view=workflow', '[data-wf-row]')
  assert.match(workflow, /Root agent and provers/)
  const swarm = main.locator('[data-wf-row]', { hasText: 'Root agent and provers' })
  assert.equal((await swarm.locator('[data-wf-turns]').innerText()).trim(), '75 turns')
  assert.doesNotMatch(workflow, /150|Option 7/)
  await checkLayout(page, 'workflow')
  assert.deepEqual(pageErrors, [])
})

test('the server renders an endpoint of the surface with the name and place of each parameter', async t => {
  ensureUiBuilt()
  const dataDir = storeScratchDir('kovo-ui-surface-params-')
  const store = openPrimedStore(dataDir)
  const { run } = await setupApprovedRun(store, { seeds: [APP] })
  const route = {
    runId: run.id,
    scopeRevision: run.scopeRevision,
    origin: APP,
    source: 'openapi' as const,
  }
  store.upsertEndpoint({ ...route, method: 'POST', pathTemplate: '/api/orders' })
  const order = store.upsertEndpoint({
    ...{ ...route, method: 'GET', pathTemplate: '/api/orders/{orderId}' },
  })
  const param = { runId: run.id, endpointId: order.id, source: 'openapi' as const }
  store.upsertEndpointParam({ ...param, name: 'orderId', location: 'path', isObjectId: true })
  store.upsertEndpointParam({ ...param, name: 'include', location: 'query' })
  store.close()

  const server = await spawnKovoServer({
    dataDir,
    cwd: resolve(import.meta.dirname, '../..'),
    env: { KOVO_ALLOW_LOCAL_LAB: '1', KOVO_PUBLIC_ORIGIN: '' },
  })
  t.after(() => server.stop())
  const session = readFileSync(join(dataDir, 'local-session'), 'utf8').trim()
  const response = await fetch(
    `${server.origin}/runs/${run.id}?view=surface&sel=endpoint:${order.id}`,
    { headers: { Cookie: `kovo_local=${session}` } },
  )
  assert.equal(response.status, 200)
  const page = (await response.text()).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ')
  assert.match(page, /\/api\/orders\/\{orderId\}/)
  assert.match(page, /\borderId path · object id\b/)
  assert.match(page, /\binclude query\b/)
})

/** Both sizes and themes, with a picture of each when asked for. */
async function checkLayout(page: Page, name: string): Promise<void> {
  if (SHOTS_DIR) mkdirSync(SHOTS_DIR, { recursive: true })
  for (const [width, height] of [
    [1280, 720],
    [1440, 900],
  ] as const)
    for (const theme of ['light', 'dark'] as const) {
      await page.setViewportSize({ width, height })
      await page.evaluate(value => {
        Object.assign(document.documentElement.dataset, { appearance: value, theme: value })
      }, theme)
      await settleUi(page)
      const label = `ui-audit-s2-${name}-${width}-${theme}`
      await assertLayoutGates(page, { label })
      if (SHOTS_DIR) await page.screenshot({ path: join(SHOTS_DIR, `${label}.png`) })
    }
}
