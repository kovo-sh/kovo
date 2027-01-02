/**
 * The exact message that the store writes into the event list of a scan for what happens to findings, follow-ups, approvals,
 * the scope, hosts and projects. Real `Store`; a credential of a known shape stands in a title and in a path, so the hidden
 * form is part of what is pinned.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { Store } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://app.localhost'
// Made up; only its shape is that of a credential.
const KEY = 'ghp_Example0Example1Example2Example3'

async function approvedRun(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-event-messages-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId, projectId } = await setupApprovedRun(store, { seeds: [ORIGIN], tier: 2 })
  const run = store.run(runId)
  const asset = run.candidates[0]!
  const author = store.makeWorker(run, 'investigation', asset, 'Author', 'Author the spec')
  /** The stored messages of `kind`, oldest first, for the run or for the project. */
  const messages = (kind: string) =>
    store.client
      .prepare('SELECT message FROM events WHERE kind = ? ORDER BY id')
      .all(kind)
      .map(row => row.message)
  return { store, runId, projectId, run, asset, author, messages }
}

type Ctx = Awaited<ReturnType<typeof approvedRun>>

/** Stores a finding with a replay spec, as a check does. */
function storeFinding(
  { store, run, asset, author }: Ctx,
  status: 'pending' | 'confirmed',
  cwe: string,
) {
  const findingId = randomUUID()
  const copy = {
    ...{ origin: ORIGIN, title: `Export opens with ${KEY}`, severity: 'high' as const, cwe },
    ...{ category: 'broken-access-control' as const, remediation: 'Check the owner' },
  }
  const step = (id: string, role: 'control' | 'probe') => ({
    ...{ id, role, description: 'Read the export' },
    request: {
      origin: ORIGIN,
      method: 'GET' as const,
      pathAndQuery: '/export',
      followRedirects: false,
    },
  })
  const spec = store.createReplaySpec(
    ...([run, author, findingId] as const),
    {
      ...copy,
      ...{ version: 1, kind: 'http_chain', severityRationale: 'Rows', impact: 'Reads rows' },
      ...{ recheckInstructions: 'Replay', assertionsJq: '.status == 200' },
      ...{ spaCatchallControl: false, steps: [step('c-1', 'control'), step('p-1', 'probe')] },
    },
    [ORIGIN],
    status === 'confirmed'
      ? {
          verifiedInline: true,
          lastVerificationDiff: {
            ...{ verdict: 'confirmed', controlPassed: true, retriesRemaining: 0 },
            assertionSummary: { observed: 'confirmed', expected: 'confirmed' },
            stepStatuses: [{ id: 'p-1', role: 'probe', status: 200, bodyLen: 11 }],
          },
        }
      : {},
  )
  store.upsertChainFinding(
    ...([run, asset.id] as const),
    {
      ...copy,
      ...{ id: findingId, status, reason: 'Replayed', evidenceIds: [] },
      scopeRevision: run.scopeRevision,
      ...(status === 'confirmed' ? { verificationTier: 'runtime_confirmed' as const } : {}),
    },
    spec.id,
    [ORIGIN],
  )
  return findingId
}

const command = (
  { store, runId }: Ctx,
  rest:
    | { action: 'cancel_step'; stepId: string }
    | { action: 'retest_finding'; findingId: string }
    | { action: 'rename_run'; label: string }
    | { action: 'revise'; goal: string },
) => store.command({ requestId: randomUUID(), runId, ...rest })

test('a finding that is proposed, updated, proven and queued for a retest', async t => {
  const ctx = await approvedRun(t)
  const { store, run, messages } = ctx
  const proposed = storeFinding(ctx, 'pending', 'CWE-862')
  store.updateProposedFinding(run, proposed, { finding: { status: 'inconclusive' } })
  const proven = storeFinding(ctx, 'confirmed', 'CWE-639')
  command(ctx, { action: 'retest_finding', findingId: proven })
  const title = 'Export opens with [redacted]'
  assert.deepEqual(messages('finding.proposed'), [`[pending] HIGH ${title} (${ORIGIN})`])
  assert.deepEqual(messages('finding.updated'), [`Updated finding "${title}" (inconclusive).`])
  assert.deepEqual(messages('finding.verified'), [`[confirmed] HIGH ${title} (${ORIGIN})`])
  assert.deepEqual(messages('retest.queued'), [`Queued Verify Fix retest for "${title}".`])
})

test('a follow-up that is created and canceled', async t => {
  const ctx = await approvedRun(t)
  const { store, run, asset, messages } = ctx
  const { id } = store.addChainStep(run, {
    ...{ title: `Read the export with ${KEY}`, hypothesis: 'The export is open' },
    targetAssetIds: [asset.id],
  })
  command(ctx, { action: 'cancel_step', stepId: id })
  const title = 'Read the export with [redacted]'
  assert.deepEqual(messages('chain_step.created'), [`Follow-up #1: ${title}`])
  assert.deepEqual(messages('chain_step.canceled'), [`Canceled step #1: ${title}`])
})

test('an approval names the request without the secrets of the run', async t => {
  const { store, run, author, messages } = await approvedRun(t)
  const decide = (decision: 'approved' | 'denied', pathAndQuery: string) =>
    store.recordAutoApprovalDecision(run, author, {
      ...{ origin: ORIGIN, method: 'delete', pathAndQuery, personaHandle: null, rationale: 'Lab' },
      ...{ decision, decidedBy: 'auto-review:local-lab', riskLevel: 'high', policyNote: 'Lab' },
      secrets: [{ placeholder: '[member]', value: 'plum-orchard-17-west' }],
    })
  decide('approved', `/rows/plum-orchard-17-west/${KEY}`)
  decide('denied', `/rows/${'a'.repeat(100)}`)
  const by = '(auto-review:local-lab) for DELETE'
  assert.deepEqual(messages('approval.auto_approved'), [
    `Tier 3 probe auto-approved ${by} ${ORIGIN}/rows/[member]/[redacted].`,
  ])
  assert.deepEqual(messages('approval.auto_denied'), [
    `Tier 3 probe auto-denied ${by} ${ORIGIN}/rows/${'a'.repeat(74)}.`,
  ])
})

test('a scope revision, a goal revision and a renamed run', async t => {
  const ctx = await approvedRun(t)
  command(ctx, { action: 'rename_run', label: `Nightly ${KEY}` })
  command(ctx, { action: 'revise', goal: 'Another goal' })
  assert.deepEqual(ctx.messages('scope.approved'), ['Recorded scope revision 1 (Tier 2).'])
  assert.deepEqual(ctx.messages('goal.revised'), ['Goal revision 1 recorded.'])
  assert.deepEqual(ctx.messages('run.renamed'), ['Run renamed to "Nightly [redacted]".'])
})

test('a host that is added and removed, and a renamed project', async t => {
  const { store, projectId, messages } = await approvedRun(t)
  const requestId = randomUUID
  const origin = 'https://extra.app.localhost'
  const host = { origin, source: 'Operator', thirdParty: false, includeSubdomains: false }
  const added = store.addProjectAsset({ requestId: requestId(), projectId, ...host })
  const { projectsRepo } = store
  projectsRepo.deleteProjectAsset({ requestId: requestId(), projectId, assetId: added.id })
  projectsRepo.updateProject({ requestId: requestId(), projectId, name: 'Second name' })
  assert.deepEqual(messages('inventory.asset_scope_updated'), [
    `Approved manually added host ${origin}.`,
  ])
  assert.deepEqual(messages('inventory.asset_deleted'), [
    `Removed host ${origin} from project inventory.`,
  ])
  assert.deepEqual(messages('project.updated'), ['Updated project Second name.'])
})
