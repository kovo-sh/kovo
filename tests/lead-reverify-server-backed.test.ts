/**
 * Re-verify of a stored verification lead is server-backed and atomic: the coordinator hint and target asset come
 * from the stored row (client-echoed lead strings are ignored), and the `reverify_requested` disposition commits
 * only together with the queued `inject_hint` command.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { createActionContext } from '../src/server/app/action-context.ts'
import type { Execution } from '../src/server/execution.ts'
import { leadsRpc } from '../src/server/app/rpc/leads.ts'
import {
  operatorSeverityOverrides,
  operatorTriageStatuses,
  patchProposalReviewStatuses,
} from '../src/server/app/rpc/triage-vocabulary.ts'
import * as codec from '../src/server/core/dedup/finding-codec.ts'
import * as remediation from '../src/server/storage/repos/findings-remediation.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4417'

async function leadFixture(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-lead-reverify-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const lead = storage.upsertVerificationLead({
    runId: run.id,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/notes/:id',
    operationKey: 'GET /api/notes/:id',
    vulnClass: 'bola',
    oracle: 'tenancy_canary',
    rejectCode: 'no_delta',
    missingFact: 'second persona object id',
  })
  let wakes = 0
  const ctx = createActionContext({
    store: () => storage,
    execution: () => ({ wake: () => void wakes++ }) as unknown as Execution,
  })
  const hints = () =>
    storage.client
      .prepare(`SELECT detail FROM events WHERE run_id = ? AND kind = 'hint.injected'`)
      .all(run.id)
      .map(
        row =>
          JSON.parse(String((row as { detail: string }).detail)) as {
            hint: string
            targetAssetId: string | null
          },
      )
  const disposition = () =>
    storage
      .listVerificationLeadsForRun(run.id, { includeSuperseded: true })
      .find(l => l.id === lead.id)!.operatorDisposition
  return { storage, run, lead, ctx, hints, disposition, wakes: () => wakes }
}

const forged = {
  title: 'forged client title',
  origin: 'http://203.0.113.9:1',
  missingFact: 'forged missing fact',
  rejectCode: 'forged_code',
  targetAssetId: 'forged-asset',
}

test('reverifyLead composes the hint and target from the stored lead, then marks it reverify_requested', async t => {
  const f = await leadFixture(t)
  leadsRpc.reverifyLead(f.ctx, {
    runId: f.run.id,
    leadId: f.lead.id,
    ...forged,
    note: 'retry with persona B',
  })
  const [hint] = f.hints()
  assert.ok(hint, 'one inject_hint queued')
  assert.match(hint.hint, /bola lead on GET \/api\/notes\/:id" on 127\.0\.0\.1:4417/)
  assert.match(hint.hint, /Missing fact: second persona object id\./)
  assert.match(hint.hint, /Previous reject code: no_delta\./)
  assert.match(hint.hint, /Operator note: retry with persona B/)
  assert.doesNotMatch(hint.hint, /forged/)
  assert.equal(hint.targetAssetId, f.run.candidates.find(c => f.run.approved.includes(c.id))!.id)
  assert.equal(f.disposition(), 'reverify_requested')
  assert.equal(f.wakes(), 1)
})

test('reverifyLead leaves the lead open when the inject_hint command is rejected', async t => {
  const f = await leadFixture(t)
  f.storage.client.prepare(`UPDATE runs SET phase = 'complete' WHERE id = ?`).run(f.run.id)
  assert.throws(
    () => leadsRpc.reverifyLead(f.ctx, { runId: f.run.id, leadId: f.lead.id, title: 'x' }),
    /completed run/,
  )
  assert.equal(f.disposition(), 'open')
  assert.deepEqual(f.hints(), [])
  assert.equal(f.wakes(), 0)
})

test('reverifyLead fails closed on unknown and already-confirmed (superseded) leads', async t => {
  const f = await leadFixture(t)
  assert.throws(
    () => leadsRpc.reverifyLead(f.ctx, { runId: f.run.id, leadId: 'missing-lead', title: 'x' }),
    /not found/,
  )
  f.storage.supersedeVerificationLeadByOperation(
    f.run.id,
    ORIGIN,
    'GET /api/notes/:id',
    'finding-1',
  )
  assert.throws(
    () => leadsRpc.reverifyLead(f.ctx, { runId: f.run.id, leadId: f.lead.id, title: 'x' }),
    /already confirmed/,
  )
  assert.equal(f.disposition(), 'open')
  assert.deepEqual(f.hints(), [])
})

test('triage vocabulary literals match the server vocabularies exactly', () => {
  assert.deepEqual(operatorTriageStatuses, codec.operatorTriageStatuses)
  assert.deepEqual(operatorSeverityOverrides, codec.operatorSeverityOverrides)
  assert.deepEqual(patchProposalReviewStatuses, remediation.patchProposalReviewStatuses)
})
