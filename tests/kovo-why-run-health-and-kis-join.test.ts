import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { KovoWhyReport } from '../scripts/kovo-why.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'

const CLI = fileURLToPath(new URL('../scripts/kovo-why.ts', import.meta.url))
const nativeRun = 'run-native'
const legacyRun = 'run-legacy'
const secret = 'Bearer private-fixture-value'
const verifyKind = 'v9.option7.verify_result'

function seed(path: string): void {
  using db = new DatabaseSync(path)
  db.exec(`
    CREATE TABLE events (id INTEGER PRIMARY KEY, run_id TEXT, kind TEXT, message TEXT, detail TEXT);
    CREATE INDEX events_run ON events (run_id, id);
    CREATE TABLE findings (id TEXT PRIMARY KEY, run_id TEXT, verification_class TEXT,
      superseded_by_finding_id TEXT, triage_status TEXT NOT NULL);
    CREATE INDEX findings_run ON findings (run_id);
    CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT, attempt_index INTEGER,
      oracle TEXT, op_id TEXT, outcome TEXT, reason_code TEXT, snapshot_json TEXT);
    CREATE INDEX kernel_input_snapshots_run ON kernel_input_snapshots (run_id, attempt_index);
    CREATE TABLE verification_leads (id TEXT PRIMARY KEY, run_id TEXT, admit_class TEXT, oracle TEXT,
      reject_code TEXT, missing_fact TEXT, kis_snapshot_id TEXT, kis_id TEXT,
      superseded_by_finding_id TEXT, operator_disposition TEXT NOT NULL);
  `)

  const events = db.prepare(
    'INSERT INTO events (run_id, kind, message, detail) VALUES (?, ?, ?, ?)',
  )
  const event = (runId: string, kind: string, detail: Record<string, unknown>) =>
    events.run(runId, kind, secret, JSON.stringify(detail))
  event(legacyRun, verifyKind, { verified: false, errorCode: 'legacy_rejection' })
  event(legacyRun, 'v9.option7.failed', { errorName: 'TypeError', error: secret, probes: 2 })
  const reject = (oracleId: string, opId: string, failedStage: string) =>
    event(nativeRun, verifyKind, {
      verified: false,
      errorCode: 'missing_contract_fact',
      oracleId,
      opId,
      failedStage,
    })
  reject('oracle_z', 'GET /z', 'kernel')
  reject('oracle_a', 'GET /z', 'kernel')
  reject('oracle_a', 'GET /a', 'stage_z')
  reject('oracle_a', 'GET /a', 'stage_a')
  event(nativeRun, verifyKind, { verified: true })
  event(nativeRun, 'v9.option7.submit_verify_script', {
    confirmed: false,
    errorCode: 'script_rejected',
    oracleId: 'script_oracle',
    opId: 'POST /contract',
  })
  event(nativeRun, 'v9.option7.counters_checkpoint', { probes: 1 })
  event(nativeRun, 'v9.option7.counters_checkpoint', { probes: 3, turnsExecuted: 4 })
  event(nativeRun, 'v9.option7.completed', {
    terminationReason: 'completed',
    probes: 5,
    confirmedCount: 1,
  })
  event(nativeRun, 'broker.persona_auth.degraded', { persona: secret, reason: secret })
  event(nativeRun, 'broker.persona_auth.healed', { persona: secret })
  event(nativeRun, 'v11.kis.persist_failed', { reason: secret })
  event(nativeRun, 'v9.lead.settled', {
    evaluated: 4,
    admitted: 2,
    persisted: 1,
    failed: 1,
    suppressedByConfirmed: 0,
  })
  event(nativeRun, 'v9.lead.persist_failed', { failed: 1 })
  event(legacyRun, 'broker.persona_auth.degraded', { persona: secret })

  const snapshot: KernelInputSnapshotV1 = {
    schemaVersion: 1,
    oracle: 'oracle_a',
    opId: 'GET /a',
    outcome: 'rejected',
    reasonCode: 'missing_contract_fact',
    failedStage: 'kernel',
    facts: [],
    personas: [],
    claims: { probe: 'contract', anonControls: [], controls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode: null,
      rejectedBy: null,
      reason: secret,
      missingFact: 'scope_binding',
    },
  }
  db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(
    'kis-current',
    nativeRun,
    0,
    snapshot.oracle,
    snapshot.opId,
    snapshot.outcome,
    snapshot.reasonCode,
    JSON.stringify(snapshot),
  )
  const lead = db.prepare(`INSERT INTO verification_leads VALUES
    (?, ?, 'oracle_gap', NULL, NULL, NULL, 'kis-current', 'unused-link', ?, ?)`)
  lead.run('lead-d', nativeRun, null, 'open')
  lead.run('lead-a', nativeRun, 'finding-live', 'open')
  lead.run('lead-b', nativeRun, null, 'dismissed')
  lead.run('lead-c', legacyRun, null, 'open')

  const finding = db.prepare('INSERT INTO findings VALUES (?, ?, ?, ?, ?)')
  finding.run('finding-live', legacyRun, 'runtime_confirmed', null, 'open')
  finding.run('finding-old', legacyRun, 'runtime_confirmed', 'finding-live', 'open')
  finding.run('finding-fp', legacyRun, 'runtime_confirmed', null, 'false_positive')
  finding.run('finding-other-run', nativeRun, 'runtime_confirmed', null, 'open')
}

test(
  'kovo-why joins live leads to KIS and reports event rejections and health per run',
  { timeout: 5000 },
  async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-why-run-health-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const db = join(dir, 'kovo.sqlite')
    seed(db)
    const why = (run: string, ...args: string[]) => {
      const result = spawnSync(process.execPath, [CLI, '--db', db, '--run', run, ...args], {
        encoding: 'utf8',
        timeout: 1500,
        env: { ...process.env, NODE_TEST_CONTEXT: '' },
      })
      assert.ifError(result.error)
      assert.equal(result.status, 0, result.stderr)
      assert.doesNotMatch(result.stdout, /private-fixture-value/)
      return result.stdout
    }

    const native = JSON.parse(why(nativeRun, '--json')) as KovoWhyReport
    assert.equal(native.mode, 'kis')
    assert.equal(native.modeReason, 'kernel_input_snapshots_present')
    assert.equal(native.kis.analysis.totalRejected, 1)
    assert.equal(native.events.rejected, 5)
    assert.equal(native.events.verifyResultRejects, 4)
    assert.equal(native.events.submitVerifyScriptRejects, 1)
    assert.equal(native.events.confirmed, 1)
    assert.equal(native.kisCoverage, 0.25)
    assert.deepEqual(
      native.events.topRejectTuples.map(t => [t.reasonCode, t.oracle, t.opId, t.failedStage]),
      [
        ['missing_contract_fact', 'oracle_a', 'GET /a', 'stage_a'],
        ['missing_contract_fact', 'oracle_a', 'GET /a', 'stage_z'],
        ['missing_contract_fact', 'oracle_a', 'GET /z', 'kernel'],
        ['missing_contract_fact', 'oracle_z', 'GET /z', 'kernel'],
        ['script_rejected', 'script_oracle', 'POST /contract', 'unknown'],
      ],
    )
    assert.deepEqual(native.unverifiedLeadsOracleGaps, {
      present: true,
      leads: 1,
      joinedSnapshots: 1,
      truncated: false,
      rows: [
        {
          admitClass: 'oracle_gap',
          oracle: 'oracle_a',
          rejectCode: 'missing_contract_fact',
          missingFact: 'scope_binding',
          count: 1,
        },
      ],
    })
    assert.deepEqual(native.runHealth, {
      completed: 1,
      failed: 0,
      countersCheckpoints: 2,
      personaAuthDegraded: 1,
      personaAuthHealed: 1,
      kisPersistFailed: 1,
      leadSettled: 1,
      leadPersistFailed: 1,
      terminal: {
        outcome: 'completed',
        terminationReason: 'completed',
        errorName: null,
        probes: 5,
        confirmedCount: 1,
      },
      lastCheckpoint: { probes: 3, turnsExecuted: 4 },
      lastLeadSettlement: {
        evaluated: 4,
        admitted: 2,
        persisted: 1,
        failed: 1,
        suppressedByConfirmed: 0,
      },
    })

    const legacy = JSON.parse(why(legacyRun, '--json')) as KovoWhyReport
    assert.equal(legacy.mode, 'legacy')
    assert.equal(legacy.modeReason, 'no_kernel_input_snapshots_rows_for_run')
    assert.equal(legacy.kisCoverage, 0)
    assert.equal(legacy.legacy.rejected, 1)
    assert.deepEqual(legacy.legacy.findings, {
      total: 1,
      byVerificationClass: { runtime_confirmed: 1 },
    })
    assert.equal(legacy.unverifiedLeadsOracleGaps.joinedSnapshots, 0)
    assert.equal(legacy.runHealth.terminal?.outcome, 'failed')
    assert.equal(legacy.runHealth.terminal?.errorName, 'TypeError')
    assert.equal(legacy.runHealth.leadSettled, 0)

    const text = why(nativeRun, '--top', '1')
    assert.match(text, /submit_verify_script rejects 1/)
    assert.match(text, /KIS coverage 25\.0% \(1\/4\)/)
    assert.match(text, /RUN HEALTH/)
    assert.match(text, /scope_binding/)

    const { readEventRows } = await import(
      new URL('../scripts/recall-factory.mjs', import.meta.url).href
    )
    const page = await readEventRows(db, 1, 1, nativeRun)
    assert.equal(page.truncated, true)
    assert.equal(page.rows.length, 1)
    assert.equal(page.rows[0].runId, nativeRun, 'scope is applied before the cap')
    assert.equal(JSON.parse(page.rows[0].detail).oracleId, 'oracle_z')
  },
)
