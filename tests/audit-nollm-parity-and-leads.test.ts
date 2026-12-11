/**
 * Run-detail lead parity (audit P1 #19): `runDetail` projects the SAME live `verification_leads` rows (and rollup
 * `leadsCount`) the Leads tab lists. (The `--no-llm` matrix-sweep parity cases retired with the `$0` Autorize stage:
 * `--no-llm` now runs the coding swarm's `disabled_no_llm` floor, `tests/no-llm-coding-prove-parity.test.ts`.)
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { Store } from '../src/server/store.ts'
import { openLeadCount, projectRunLeads } from '../src/report-summary.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

test('runDetail leads / leadsCount match the live verification_leads rows the Leads tab lists', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-audit-detail-leads-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, { environment: 'local-lab' })

  const empty = storage.runDetail(run.id)
  assert.deepEqual(empty.leads, [])
  assert.equal(empty.leadsCount, 0)

  const origin = 'http://127.0.0.1:9'
  const lead = (opKey: string, vulnClass = 'bola') =>
    storage.upsertVerificationLead({
      runId: run.id,
      origin,
      method: 'GET',
      pathTemplate: `/api/${opKey}/{id}`,
      operationKey: `GET /api/${opKey}/{id}`,
      vulnClass,
      oracle: 'tenancy_canary',
      rejectCode: 'missing_victim_canary',
      missingFact: 'victim_canary',
      exchangeIds: [`ex_${opKey}`],
    })
  const open = lead('notes')
  const reverify = lead('invoices', 'bfla')
  const dismissed = lead('teams')
  const superseded = lead('orgs')
  storage.setVerificationLeadDisposition(run.id, reverify.id, 'reverify_requested')
  storage.setVerificationLeadDisposition(run.id, dismissed.id, 'dismissed')
  storage.supersedeVerificationLeadByOperation(run.id, origin, superseded.operationKey, 'finding_x')

  const detail = storage.runDetail(run.id)
  const live = storage
    .listVerificationLeadsForRun(run.id)
    .filter(l => l.operatorDisposition !== 'dismissed')
  assert.deepEqual(
    detail.leads.map(l => l.leadId).sort(),
    [open.id, reverify.id].sort(),
    'only live (non-superseded, non-dismissed) stored leads',
  )
  assert.deepEqual(detail.leads.map(l => l.leadId).sort(), live.map(l => l.id).sort())
  assert.equal(detail.leadsCount, 2)
  assert.equal(detail.leadsCount, storage.countVerificationLeadsForRun(run.id))

  // The UI projection reads `detail.leads`: its open count now agrees with the Leads tab / rollup count.
  const projected = projectRunLeads({ leads: detail.leads, findings: [] })
  assert.equal(openLeadCount(projected), detail.leadsCount)
  const notes = projected.find(l => l.id === `lead:${open.id}`)
  assert.ok(notes, 'one lead identity (`lead:<leadId>`) across surfaces')
  assert.equal(notes.origin, origin)
  assert.equal(notes.rejectCode, 'missing_victim_canary')
  assert.equal(notes.missingFact, 'victim_canary')
  assert.deepEqual(
    notes.trace.map(x => x.exchangeId),
    ['ex_notes'],
  )
})
