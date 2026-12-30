/**
 * A finished run with one confirmed finding, its source on disk and a priced model on loopback, so a patch can be asked
 * for with any amount of the budget left. The model answers as told, and counts what reached it.
 */
import { randomUUID } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { eq } from 'drizzle-orm'
import type { Finding } from '../../src/domain.ts'
import { projectReposDir } from '../../src/server/remediation/github-repo-sync-api.ts'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import { findings, reports } from '../../src/server/storage/schema.ts'
import type { Store } from '../../src/server/store.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'
import { withEnv } from './with-env.ts'

export const REPO = 'acme/app'
export const FINDING_TITLE = 'Cross-tenant invoice read on GET /api/invoices/:id'
const ORIGIN = 'https://app.patch-budget.example'
const VULNERABLE_LINE = '  return db.invoice(req.params.id)'
const APP_SOURCE = `export function getInvoice(req, db) {\n${VULNERABLE_LINE}\n}\n`

/** One reply of the patch author that fixes the finding. */
const PATCH_REPLY = JSON.stringify({
  coverageInventory: [],
  fixBefore: VULNERABLE_LINE,
  fixAfter: '  return db.invoiceForOwner(req.params.id, req.user.tenantId)',
  codeLocations: [{ file: 'app.js', startLine: 2, endLine: 2 }],
  rationale: 'Scope the lookup to the caller tenant.',
})

export type ModelAnswer = 'patch' | 'refuses_the_key'

function patchStream(): string {
  const text = { type: 'output_text', text: PATCH_REPLY, annotations: [] }
  const item = { type: 'message', id: 'm1', role: 'assistant', content: [text] }
  const at = { output_index: 0, content_index: 0, item_id: item.id }
  const usage = { input_tokens: 10, output_tokens: 10, total_tokens: 20, cost: 0.001 }
  const done = { id: 'r1', status: 'completed', output: [item], usage }
  return [
    { type: 'response.created', response: { id: 'r1' } },
    { type: 'response.output_item.added', output_index: 0, item: { ...item, content: [] } },
    { type: 'response.content_part.added', ...at, part: { ...text, text: '' } },
    { type: 'response.output_text.delta', ...at, delta: PATCH_REPLY },
    { type: 'response.output_item.done', output_index: 0, item },
    { type: 'response.completed', response: done },
  ]
    .map(e => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`)
    .join('')
}

/** A model on loopback. `calls` counts the requests that reached it. */
export async function loopbackModel(first: ModelAnswer) {
  const state = { answer: first, calls: 0 }
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      state.calls += 1
      if (state.answer === 'patch') {
        res.writeHead(200, { 'content-type': 'text/event-stream' }).end(patchStream())
        return
      }
      const body = JSON.stringify({ error: { message: 'Invalid API key.' } })
      res.writeHead(401, { 'content-type': 'application/json' }).end(body)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  const close = (): void => {
    server.closeAllConnections()
    server.close()
  }
  return { state, endpoint: `http://127.0.0.1:${port}/v1`, close }
}

/** The model of the runs. One call can cost about $0.05 at most: 4,096 output tokens at $10 per million, and its prompt. */
export async function seedPricedModel(storage: Store, endpoint: string): Promise<void> {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
  await saveModelProfile(
    {
      ...{ name: 'Priced model', endpoint, model: 'priced-model', protocol: 'responses' },
      ...{ key: `sk-fixture-${randomUUID()}`, priority: 100, enabled: true },
      ...{ contextWindow: 128_000, maxTokens: 4_096, thinkingLevel: 'off', roleAffinity: 'any' },
      ...{ inputCostPerMtok: 1, cachedInputCostPerMtok: 0.1, outputCostPerMtok: 10 },
    },
    storage,
    { skipConnectionCheck: true },
  )
}

/** A stopped run with a budget of $5, `leftUsd` of it not spent. */
export async function seedPatchRun(storage: Store, leftUsd: number) {
  const budgetUsd = 5
  const { runId } = await setupApprovedRun(storage, {
    ...{ budgetUsd, environment: 'public', seeds: [ORIGIN] },
  })
  const run = storage.run(runId)
  const repoDir = join(projectReposDir(storage.directory, run.projectId), REPO)
  mkdirSync(repoDir, { recursive: true })
  writeFileSync(join(repoDir, 'app.js'), APP_SOURCE)

  const findingId = randomUUID()
  const codeLocations = [{ repo: REPO, file: 'app.js', startLine: 2, endLine: 2 }]
  const replaySpecId = randomUUID()
  const finding = {
    ...{ id: findingId, origin: ORIGIN, title: FINDING_TITLE, status: 'confirmed' },
    ...{ severity: 'high', cwe: 'CWE-639', category: 'broken-access-control' },
    ...{ reason: 'Responses differ.', impact: 'Another tenant’s invoices can be read.' },
    ...{ remediation: 'Scope the lookup by tenant.', evidenceIds: [], exchangeIds: [] },
    ...{ scopeRevision: run.scopeRevision, findingKind: 'baseline_check' },
    ...{ codeLocations, replaySpecId },
  } as unknown as Finding
  storage.upsertFindingRecord({
    ...{ runId, findingId, finding, assetId: run.approved[0]!, goalRevision: run.goalRevision },
    ...{ checkId: 'tenant-isolation', caseId: 'invoice', findingKind: 'baseline_check' },
    ...{ sourceOrigins: [ORIGIN], verificationClass: 'runtime_confirmed' },
  } as Parameters<Store['upsertFindingRecord']>[0])
  const located = { codeLocations, replaySpecId }
  storage.db.update(findings).set(located).where(eq(findings.id, findingId)).run()
  storage.recordLlmSpend(runId, { usd: budgetUsd - leftUsd })
  storage.updateRun(runId, { status: 'stopped' })
  const scope = run.candidates.filter(c => run.approved.includes(c.id))
  const body = {
    ...{ goal: 'Check invoices', capabilityTier: 2, scope, scopeRevision: run.scopeRevision },
    ...{ goalRevision: run.goalRevision, coverage: [], findings: [finding], gaps: [] },
  }
  storage.db
    .insert(reports)
    .values({ id: randomUUID(), runId, version: 1, partial: false, body, createdAt: 1 } as never)
    .run()
  return { runId, findingId }
}
