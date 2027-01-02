/**
 * A call to the server that fails is said on the page, never shown as an answer (<20s, no browser): the run list and the older
 * events of a run, the health of the model pool, a copied cURL, and a new run that stayed at its consent step. Real pages over
 * a real store; only the wire fails.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import test, { type TestContext } from 'node:test'
import { answer, openPage, settle, showTab, takeCopied } from './helpers/web-page.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import { modelsRpc } from '../src/server/app/rpc/models.ts'
import { projectsRpc } from '../src/server/app/rpc/projects.ts'
import { runProjectionRpc } from '../src/server/app/rpc/run-projection.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import { getGithubAuthStatus } from '../src/server/github-auth.ts'
import { listModelProfiles } from '../src/server/runtime/llm/model-settings.ts'
import { brokerExchanges, findings } from '../src/server/storage/schema.ts'
import { newRun, type Finding } from '../src/domain.ts'
import { closeScan } from './helpers/close-scan.ts'
import { insertWorker } from './helpers/place-worker.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'

// After the helper has run: a static import would load the real `@tanstack/react-start` before its hooks are there.
const actions = await import('../src/actions.ts')
const { getWorkspaceAccessAction } = await import('../src/actions-pro.ts')
const { getTelemetryStateAction } = await import('../src/actions-telemetry.ts')
const { MAX_CLIENT_RUN_EVENTS } = await import('../src/components/run/data.tsx')
const { Route: runRoute } = await import('../src/routes/runs.$runId.tsx')
const { Route: settingsRoute } = await import('../src/routes/settings.tsx')

const OFFLINE = 'Kovo is unreachable. Check that the local server is running.'
const ORIGIN = 'https://app-a.example'
const TOASTS = '[data-testid="toast-region"]'
const fail = (): never => {
  throw new TypeError('Failed to fetch')
}

/** One run with a cited exchange and a finding that also names its request in a receipt; every page call is answered. */
async function scanned(t: TestContext) {
  const { storage, runId } = await closeScan(t)
  const ctx = createActionContext({ store: () => storage })
  const at = { runId, scopeRevision: 0, createdAt: Date.now() }
  const assignmentId = randomUUID()
  const exchangeId = randomUUID()
  const findingId = randomUUID()
  insertWorker(storage, {
    ...{ ...at, id: assignmentId, phase: 'investigation', status: 'complete', goalRevision: 0 },
    ...{ sessionId: 's', parentFactIds: [], sourceOrigins: [], title: 't', objective: 'o' },
  })
  storage.db
    .insert(brokerExchanges)
    .values({
      ...{ ...at, id: exchangeId, assignmentId, origin: ORIGIN, finalOrigin: ORIGIN },
      ...{ redirectOrigins: [], method: 'GET', pathAndQuery: '/api/orders/42', status: 200 },
      ...{ reqHeaders: { 'x-tenant': 'a' }, respHeaders: {}, mediaType: '', bodyPreview: '' },
      ...{ bodySha256: createHash('sha256').digest('hex'), extent: 'whole', durationMs: 1 },
    })
    .run()
  const finding = {
    ...{ id: findingId, origin: ORIGIN, title: 'Orders of another tenant', cwe: 'CWE-639' },
    ...{ category: 'broken-access-control', severity: 'high', status: 'needs_review', reason: 'r' },
    ...{ impact: 'i', remediation: 'm', recheck: 'c', confidence: 'high', evidenceIds: [] },
    ...{ exchangeIds: [exchangeId], scopeRevision: 0, findingKind: 'multi_step_chain' },
  }
  storage.db
    .insert(findings)
    .values({
      ...{ id: findingId, runId, assetId: 'a', goalRevision: 0, findingKind: 'multi_step_chain' },
      ...{ sourceOrigins: [ORIGIN], status: 'needs_review', severity: 'high', origin: ORIGIN },
      finding: finding as unknown as Finding,
    })
    .run()
  answer(actions.runData, data => runProjectionRpc.runData(ctx, data))
  answer(actions.runShellData, data => runProjectionRpc.runShellData(ctx, data))
  answer(actions.readRunEventsPage, data => runProjectionRpc.readRunEventsPage(ctx, data))
  answer(actions.readExchange, data => runsRpc.readExchange(ctx, data))
  answer(actions.findingReproductionsAction, () => [])
  const open = (query: string, state?: object) =>
    openPage(t, runRoute, '/runs/$runId', `/runs/${runId}?${query}`, state)
  return { storage, ctx, runId, assignmentId, exchangeId, findingId, open }
}

const BANNER = '[data-testid="run-error-banner"]'

test('a run list that cannot be loaded is said, until it loads', async t => {
  const { open } = await scanned(t)
  const fine = await open('view=activity')
  assert.equal(fine.textOf(BANNER), null)

  const load = answer(actions.runShellData, fail)
  const page = await open('view=activity')
  assert.ok(page.textOf(BANNER)?.includes(`Kovo could not refresh the run list. ${OFFLINE}`))
  await page.click('Retry refresh')
  assert.ok(page.textOf(BANNER)?.includes(OFFLINE), 'the run itself loads, the list still does not')
  answer(actions.runShellData, load!)
  await page.click('Retry refresh')
  assert.equal(page.textOf(BANNER), null)
})

test('"Load older" that fails is said, and the next try clears it', async t => {
  const { storage, runId, open } = await scanned(t)
  // The page opens with the newest events only, so the ones before these are left to load.
  storage.client.exec('BEGIN')
  for (let n = 1; n <= MAX_CLIENT_RUN_EVENTS; n += 1)
    storage.event(runId, 'broker.allowed', `Allowed ${n}`, {})
  storage.client.exec('COMMIT')
  const page = await open('view=activity')
  await settle(600)
  const load = answer(actions.readRunEventsPage, fail)
  await page.click('Load older')
  assert.ok(page.textOf(BANNER)?.includes(`Kovo could not load older events. ${OFFLINE}`))
  answer(actions.readRunEventsPage, load!)
  await page.click('Load older')
  assert.equal(page.textOf(BANNER), null)
  assert.ok(!page.text().includes('Load older'), 'every event is there')
})

test('a copied cURL says that the recorded request could not be read', async t => {
  const broken = await scanned(t)
  answer(actions.readExchange, fail)
  const unread = await broken.open(`view=exchanges&sel=exchange:${broken.exchangeId}`)
  takeCopied()
  await unread.click('Copy as cURL')
  const [summaryOnly = ''] = takeCopied()
  const why = `Kovo could not read the recorded request: ${OFFLINE}`
  assert.ok(summaryOnly.startsWith(`# The request headers are missing. ${why}\ncurl `), summaryOnly)
  assert.ok(summaryOnly.includes('/api/orders/42'))

  const { open, exchangeId } = await scanned(t)
  const page = await open(`view=exchanges&sel=exchange:${exchangeId}`)
  await page.click('Copy as cURL')
  const [full = ''] = takeCopied()
  assert.match(full, /^curl /)
  assert.ok(full.includes('x-tenant'), full)
})

test('a finding whose request cannot be read copies nothing and shows the reason', async t => {
  const { storage, runId, assignmentId, findingId, open } = await scanned(t)
  const target = { origin: ORIGIN, method: 'POST', pathAndQuery: '/receipt' }
  storage.client
    .prepare(
      `INSERT INTO replay_specs (id, run_id, finding_id, assignment_id, scope_revision, goal_revision, spec, spec_sha256,
         source_origins, proof_verdict, proof_receipt, attempt_count, created_at)
       VALUES ('rs-1', ?, ?, ?, 0, 0, '{"version":1,"kind":"http_chain"}', 'sha', '[]', 'inconclusive', ?, 1, 1)`,
    )
    .run(runId, findingId, assignmentId, JSON.stringify({ target }))
  // A run too large for the page: it gets the finding without the exchange it cites.
  const whole = answer(actions.runData, fail)!
  answer(actions.runData, async data => ({
    ...((await whole(data)) as object),
    exchangesSummary: [],
  }))
  const load = answer(actions.readExchange, fail)
  const page = await open(`view=findings&sel=finding:${findingId}`)
  await settle(200)
  takeCopied()
  for (const button of ['Copy fix prompt', 'Copy the redacted cURL command']) {
    await page.click(button)
    assert.deepEqual(takeCopied(), [], button)
    assert.ok(page.textOf(TOASTS)?.includes(OFFLINE), `${button}: ${page.textOf(TOASTS)}`)
  }
  assert.ok(!page.text().includes('did not record this exact request'))

  answer(actions.readExchange, load!)
  await page.click('Copy the redacted cURL command')
  const [curl = ''] = takeCopied()
  assert.ok(curl.includes('/api/orders/42') && !curl.includes('/receipt'), curl)
  await page.click('Copy fix prompt')
  const [prompt = ''] = takeCopied()
  assert.ok(prompt.startsWith('# Fix: ') && prompt.includes('/api/orders/42'), prompt)
})

test('a model pool that could not be refreshed says so, until it is', async t => {
  const { storage } = await closeScan(t)
  const ctx = createActionContext({ store: () => storage })
  await seedEnabledModelProfile(storage)
  storage.client.exec(
    "UPDATE model_profiles SET health_state = 'open', cooldown_until = (unixepoch() + 600) * 1000",
  )
  const pool = () => listModelProfiles(storage)
  answer(actions.listModels, pool)
  answer(actions.listProviders, () => modelsRpc.listProviders(ctx))
  answer(actions.getGithubStatus, () => getGithubAuthStatus(storage.directory))
  answer(actions.workspaceData, () => projectsRpc.workspaceData(ctx))
  answer(getTelemetryStateAction, fail)
  answer(getWorkspaceAccessAction, () => ({ actor: { kind: 'unclaimed' } }))
  const page = await openPage(t, settingsRoute, '/settings', '/settings')
  const note = `Model health may be out of date; Kovo could not refresh it. ${OFFLINE}`
  await showTab()
  assert.ok(page.text().includes('unavailable') && !page.text().includes(note), page.text())
  answer(actions.listModels, fail)
  await showTab()
  assert.ok(
    page.text().includes('unavailable') && page.text().includes(note),
    'the last pool stays',
  )
  answer(actions.listModels, pool)
  await showTab()
  assert.ok(!page.text().includes(note))
})

test('a new run that stayed at its consent step says why', async t => {
  const { storage, ctx } = await scanned(t)
  await seedEnabledModelProfile(storage)
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'app-b', seeds: ['http://app-b.localhost:3000'] },
  })
  mountSourceRepo(storage.directory, projectId)
  const create = () =>
    runsRpc.createRun(ctx, newRun.parse({ requestId: randomUUID(), projectId, goal: 'g' }))
  const open = ({ id, reviewError }: Awaited<ReturnType<typeof create>>) =>
    openPage(t, runRoute, '/runs/$runId', `/runs/${id}?view=overview`, { reviewError })
  const fine = await create()
  assert.equal(fine.reviewError, null)
  assert.equal(storage.run(fine.id).phase, 'review')
  assert.ok(!(await open(fine)).text().includes('could not open the scope review'))

  storage.client.exec(`CREATE TRIGGER full_disk BEFORE INSERT ON events
    WHEN NEW.kind = 'discovery.consented' BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
  const stuck = await create()
  assert.equal(storage.run(stuck.id).phase, 'consent', 'the run is there all the same')
  assert.match(stuck.reviewError ?? '', /database or disk is full/)
  const page = (await open(stuck)).text()
  assert.ok(page.includes('Approve discovery'), page)
  assert.ok(page.includes('Kovo could not open the scope review by itself: '), page)
  assert.ok(page.includes('database or disk is full'), page)
})
