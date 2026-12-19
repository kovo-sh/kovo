/**
 * c111 W0-D: Tier-2 stored `verification_leads` reach SARIF only through the existing opt-in `includeLeads` review
 * path, exactly once each, as `kind: 'review'` / `level: 'none'` rows; they never inflate confirmed counts, never raise
 * CI exit 2, and never mask the incomplete-run exit 1 (BH1-02 SARIF-derived exit code kept for confirmed findings).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { determineExitCodeFromSarif, sarifReportableFindings } from '../scripts/cli.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4431'
const REPO_ROOT = join(import.meta.dirname, '..')

async function approvedRun(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-sarif-tier-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  return { storage, run }
}

type RunRow = Awaited<ReturnType<typeof approvedRun>>['run']

function storeLead(storage: Store, run: RunRow, operationKey: string, origin = ORIGIN) {
  const [method, pathTemplate] = operationKey.split(' ') as [string, string]
  return storage.upsertVerificationLead({
    runId: run.id,
    origin,
    method,
    pathTemplate,
    operationKey,
    vulnClass: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    rejectCode: 'missing_role_restriction_premise',
    admitClass: 'premise_gap',
    exchangeIds: ['ex_probe'],
  })
}

function insertConfirmedFinding(storage: Store, run: RunRow, id: string): void {
  const finding = {
    origin: ORIGIN,
    title: `Finding ${id}`,
    status: 'confirmed',
    severity: 'high',
    reason: 'r',
    remediation: 'r',
    category: 'misconfiguration',
    evidenceIds: [],
    exchangeIds: ['ex_1'],
    scopeRevision: run.scopeRevision,
    id,
  }
  storage.client
    .prepare(
      `INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, source_origins, finding)
     VALUES (?, ?, ?, ?, 'hsts', ?, 'baseline_check', ?, ?)`,
    )
    .run(
      id,
      run.id,
      run.candidates[0]!.id,
      run.goalRevision,
      randomUUID(),
      JSON.stringify([ORIGIN]),
      JSON.stringify(finding),
    )
}

const reviewRows = (log: ReturnType<typeof exportReportSarif>['log']) =>
  log.runs[0]!.results.filter(r => r.kind === 'review')

test('stored verification leads project once as SARIF review rows and exit 0 with zero confirmed findings', async t => {
  const { storage, run } = await approvedRun(t)
  const live = storeLead(storage, run, 'POST /api/orgs/:id/rotate')
  // Replaying the same lead (write-through + settlement) must not duplicate the SARIF row.
  storeLead(storage, run, 'POST /api/orgs/:id/rotate')
  const dismissed = storeLead(storage, run, 'DELETE /api/orgs/:id')
  storage.setVerificationLeadDisposition(run.id, dismissed.id, 'dismissed', 'benign')
  storeLead(storage, run, 'GET /api/other', 'http://127.0.0.1:9')

  const off = exportReportSarif(storage, run.id)
  assert.equal(reviewRows(off.log).length, 0, 'default export: no review rows')

  const on = exportReportSarif(storage, run.id, undefined, [], { includeLeads: true })
  const rows = reviewRows(on.log)
  assert.equal(rows.length, 1, 'one live, in-scope stored lead -> exactly one review row')
  const [row] = rows
  assert.equal(row!.level, 'none')
  assert.ok(row!.ruleId.startsWith('KOVO-LEAD-'))
  const kovo = row!.properties!.kovo as Record<string, unknown>
  assert.equal(kovo.leadId, live.id)
  assert.equal(kovo.findingId, null)
  assert.equal(kovo.tierSection, 'unverified_lead')
  assert.equal(kovo.runtimeConfirmed, false)
  const props = on.log.runs[0]!.properties as Record<string, unknown>
  assert.equal(props.confirmedCount, 0)
  assert.equal(props.reportableCount, 0)
  assert.equal(props.storedVerificationLeadsIncluded, 1)
  assert.deepEqual(sarifReportableFindings(on.log), [])
  assert.equal(determineExitCodeFromSarif(on.log, 'low', 'complete'), 0)
  assert.equal(
    determineExitCodeFromSarif(on.log, 'low', 'paused'),
    1,
    'leads never override incomplete exit 1',
  )
  // Even a hand-forged review row claiming the confirmed tier is never reportable.
  const forged = structuredClone(on.log)
  ;(reviewRows(forged)[0]!.properties!.kovo as Record<string, unknown>).tierSection = 'confirmed'
  assert.equal(determineExitCodeFromSarif(forged, 'low', 'complete'), 0)
})

test('review leads never inflate confirmed counts or change the confirmed exit 2', async t => {
  const { storage, run } = await approvedRun(t)
  insertConfirmedFinding(storage, run, 'cf-1')
  storeLead(storage, run, 'POST /api/orgs/:id/rotate')
  storeLead(storage, run, 'PATCH /api/orgs/:id/members')
  const off = exportReportSarif(storage, run.id)
  const on = exportReportSarif(storage, run.id, undefined, [], { includeLeads: true })
  assert.equal(reviewRows(on.log).length, 2)
  for (const log of [off.log, on.log]) {
    const props = log.runs[0]!.properties as Record<string, unknown>
    assert.equal(props.confirmedCount, 1)
    assert.deepEqual(sarifReportableFindings(log), [
      { id: 'cf-1', severity: 'high', runtimeConfirmed: true },
    ])
    assert.equal(determineExitCodeFromSarif(log, 'high', 'complete'), 2)
  }
})

test('real CLI process documents the opt-in --sarif-include-leads flag', async t => {
  const res = await spawnAsync(
    t,
    process.execPath,
    [
      '--disable-proto=delete',
      '--enable-experimental-regexp-engine-on-excessive-backtracks',
      '--regexp-backtracks-before-fallback=10000',
      join(REPO_ROOT, 'scripts', 'cli.ts'),
      '--help',
    ],
    { cwd: REPO_ROOT, signal: t.signal },
  )
  assert.equal(res.status, 0, res.stderr)
  assert.match(res.stdout, /--sarif-include-leads/)
  assert.match(res.stdout, /never change the exit code/)
})
