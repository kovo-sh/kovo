/**
 * Funnel + canary readers (Blindspot Audit #3 P0-2 reader side, P1-2, P1-3, P1-9, P2-6, P2-8): real-process
 * `recall-death-map.mjs` over a real product-shaped `kovo.sqlite`, and real `recall-canary.mjs collect` over real
 * `agent-sessions/*.sqlite` transcripts. Fast (< 5s), loopback only.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { formatPreflightResult } from '../scripts/lib/script-schemas.mts'
import { writeRecallCorpusManifest } from './helpers/recall-corpus-manifest.ts'

type Rec = Record<string, any>

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DEATH_MAP = join(REPO_ROOT, 'scripts/recall-death-map.mjs')
const CANARY = join(REPO_ROOT, 'scripts/recall-canary.mjs')
const rc = (await import(pathToFileURL(CANARY).href)) as Rec

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-funnel-canary-readers-'))
  roots.push(d)
  return d
}

// ---------------------------------------------------------------------------------------------------------------
// recall-death-map / sqlite-funnel-reader
// ---------------------------------------------------------------------------------------------------------------

/** Product-shaped subset of the store DDL (findings / events / kernel_input_snapshots / verification_leads). */
function buildFunnelDb(path: string) {
  mkdirSync(dirname(path), { recursive: true })
  const db = new DatabaseSync(path)
  db.exec(`
    CREATE TABLE findings (id TEXT PRIMARY KEY, status TEXT NOT NULL, superseded_by_finding_id TEXT,
      triage_status TEXT NOT NULL DEFAULT 'open', finding TEXT NOT NULL);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT NOT NULL,
      message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, oracle TEXT NOT NULL, outcome TEXT NOT NULL,
      reason_code TEXT, snapshot_json TEXT NOT NULL);
    CREATE TABLE verification_leads (id TEXT PRIMARY KEY, oracle TEXT NOT NULL, reject_code TEXT,
      superseded_by_finding_id TEXT, operator_disposition TEXT NOT NULL DEFAULT 'open');
  `)
  const f = db.prepare('INSERT INTO findings VALUES (?, ?, ?, ?, ?)')
  f.run('f1', 'confirmed', null, 'open', '{}')
  f.run('f2', 'confirmed', null, 'accepted', '{}')
  f.run('f3', 'confirmed', 'f1', 'open', '{}') // superseded duplicate
  f.run('f4', 'confirmed', null, 'false_positive', '{}') // triaged FP
  f.run('f5', 'pending', null, 'open', '{}')
  const e = db.prepare(
    'INSERT INTO events (run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, 0)',
  )
  const ev = (kind: string, detail: Rec) => e.run('r1', kind, 'free text', JSON.stringify(detail))
  const kis = db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?)')
  const lead = db.prepare('INSERT INTO verification_leads VALUES (?, ?, ?, ?, ?)')
  // 6 rejected attempts land in ALL three tables (the triple-count shape): 6 per stage, never 18.
  for (let i = 0; i < 6; i++) {
    ev('v9.option7.verify_result', {
      verified: false,
      outcome: 'rejected',
      oracleId: 'tenant_read',
      failedStage: 'control',
      rejectedBy: 'missing_premise',
      reason: 'missing_premise',
    })
    kis.run(`k${i}`, 'tenant_read', 'rejected', 'missing_premise', '{}')
    lead.run(`l${i}`, 'tenant_read', 'missing_premise', null, 'open')
  }
  // Kernel-input-only wall (12 rows): never feeds the verify-stage cliff.
  for (let i = 0; i < 12; i++) kis.run(`kk${i}`, 'idor_write', 'rejected', 'kis_only_code', '{}')
  kis.run('kc', 'tenant_read', 'confirmed', null, '{}')
  // Not live: dismissed + superseded leads are excluded.
  lead.run('ld', 'idor_write', 'dismissed_code', null, 'dismissed')
  lead.run('ls', 'idor_write', 'superseded_code', 'f1', 'open')
  // A verify rejection without any structured code is `uncoded`, not dropped.
  ev('v9.option7.verify_result', { verified: false, outcome: 'rejected', oracleId: 'idor_write' })
  ev('v9.option7.verify_result', { verified: true, outcome: 'confirmed', oracleId: 'tenant_read' })
  ev('v9.option7.counters_checkpoint', { probes: 4, turnsExecuted: 3 })
  ev('v9.option7.completed', {
    confirmedCount: 2,
    distinct2xxOps: 17,
    turnsExecuted: 9,
    probes: 11,
    terminationReason: 'budget_exhausted',
  })
  ev('broker.persona_auth.degraded', { persona: 'alice', generation: 1, reason: 'login_failed' })
  ev('broker.persona_auth.healed', { persona: 'alice', generation: 2, via: 'relogin' })
  ev('v11.kis.persist_failed', { oracle: 'tenant_read', reason: 'too_large: 9000 bytes' })
  ev('v9.option7.submit_verify_script', {
    confirmed: false,
    oracleId: 'idor_write',
    errorCode: 'script_assert',
  })
  db.close()
}

function deathMap(args: string[]) {
  const r = spawnSync(process.execPath, [DEATH_MAP, ...args], { encoding: 'utf8', timeout: 5000 })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout
}

describe('recall-death-map: per-stage rejection histograms over a real kovo.sqlite', () => {
  const root = tmp()
  const dbPath = join(root, 'app', 'kovo.sqlite')
  const manifest = writeRecallCorpusManifest(root, { app: 'train' })
  buildFunnelDb(dbPath)
  const args = ['--sqlite', `app=${dbPath}`, '--corpus-manifest', manifest]
  const t = JSON.parse(deathMap([...args, '--json'])).targets[0] as Rec
  const hist = (stage: string) =>
    (t.rejectionHistogram as Rec[])
      .filter(x => x.stage === stage)
      .map(x => [x.oracle, x.reasonCode, x.count])

  it('separates events / kernel_input / lead stages instead of triple-counting one map', () => {
    assert.deepEqual(hist('verify'), [
      ['tenant_read', 'missing_premise', 6],
      ['idor_write', 'uncoded', 1],
    ])
    assert.deepEqual(hist('kernel_input'), [
      ['idor_write', 'kis_only_code', 12],
      ['tenant_read', 'missing_premise', 6],
    ])
    assert.deepEqual(hist('lead'), [['tenant_read', 'missing_premise', 6]])
    assert.deepEqual(hist('submit_verify_script'), [['idor_write', 'script_assert', 1]])
  })

  it('top3Rejections + the rejection-wall cliff read the verify stage only', () => {
    assert.deepEqual(t.top3Rejections, [
      { reasonCode: 'missing_premise', count: 6 },
      { reasonCode: 'uncoded', count: 1 },
    ])
    // 18 merged rows (or the 12-row KIS-only wall) would have tripped `rejection_wall:*` before.
    assert.ok(!t.cliffReasons.some((c: string) => c.startsWith('rejection_wall:')), t.cliffReasons)
  })

  it('counts findings through COUNTED_FINDING_FILTER and leads through the live-lead filter', () => {
    assert.equal(t.confirmed, 2)
    const leadCodes = (t.rejectionHistogram as Rec[]).filter(x => x.stage === 'lead')
    assert.ok(!leadCodes.some(x => /dismissed_code|superseded_code/.test(x.reasonCode)))
  })

  it('selects lifecycle / persona-auth / KIS-persist / submit_verify_script events', () => {
    const lc = t.lifecycle as Rec
    assert.deepEqual(
      [lc.completed, lc.failed, lc.countersCheckpoints, lc.submitVerifyScripts],
      [1, 0, 1, 1],
    )
    assert.deepEqual([lc.personaAuthDegraded, lc.personaAuthHealed, lc.kisPersistFailed], [1, 1, 1])
    assert.equal(lc.terminationReason, 'budget_exhausted')
    assert.deepEqual([lc.engineConfirmed, lc.distinct2xxOps, lc.probes], [2, 17, 11])
    assert.deepEqual(lc.personaDegradedReasons, [{ reasonCode: 'login_failed', count: 1 }])
    assert.deepEqual(lc.kisPersistFailures, [
      { stage: 'kis_persist', oracle: 'tenant_read', reasonCode: 'too_large', count: 1 },
    ])
    assert.equal(t.harvested2xxOps, 17, 'completed.distinct2xxOps backs the harvest counter')
  })

  it('surfaces per-oracle top rejects (JSON + Markdown)', () => {
    assert.deepEqual(
      (t.topRejectsByOracle as Rec[]).map(g => [g.oracle, g.total, g.rejects[0]]),
      [
        ['tenant_read', 18, { stage: 'kernel_input', reasonCode: 'missing_premise', count: 6 }],
        ['idor_write', 14, { stage: 'kernel_input', reasonCode: 'kis_only_code', count: 12 }],
      ],
    )
    const md = deathMap(args)
    assert.match(md, /\*\*Per-oracle top rejects\*\*/)
    assert.match(md, /tenant_read\[missing_premise@kernel_input:6 /)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// recall-canary collect / gate
// ---------------------------------------------------------------------------------------------------------------

const ENGINE = 'eng-a'
const VULN = 'app'
const TWIN = 'app-clean'

/** One session whose `model[]` holds `n` prove calls answered by the given kernel verdict bodies. */
function writeSession(root: string, slot: string, target: string, file: string, verdicts: Rec[]) {
  const dir = join(root, slot, `${ENGINE}_${target}`, 'agent-sessions')
  mkdirSync(dir, { recursive: true })
  const db = new DatabaseSync(join(dir, file))
  db.exec('CREATE TABLE entries (id TEXT, record TEXT)')
  const calls = verdicts.map((_, i) => ({
    type: 'toolCall',
    id: `${file}-${i}`,
    name: 'bash',
    arguments: { command: 'kovo-run --prove x' },
  }))
  const results = verdicts.map((v, i) => ({
    role: 'toolResult',
    toolCallId: `${file}-${i}`,
    content: [{ type: 'text', text: `exit=1\n${JSON.stringify(v)}` }],
  }))
  const model = [{ role: 'assistant', content: calls }, ...results]
  db.prepare('INSERT INTO entries VALUES (?, ?)').run('e0', JSON.stringify({ model }))
  db.close()
}

const rej = (oracle: string, failedStage: string, reasonCode: string) => ({
  confirmed: false,
  oracle,
  failedStage,
  reasonCode,
})

function buildTranscripts(): string {
  const root = tmp()
  // Created in reverse name order so an unsorted readdirSync would surface a different session order.
  writeSession(root, 'slot-1', VULN, 'z.sqlite', [rej('o_b', 's1', 'code_a')])
  writeSession(root, 'slot-0', VULN, 'a.sqlite', [
    rej('o_a', 's1', 'code_a'),
    { confirmed: false, oracle: 'o_a', failedStage: 's2' }, // uncoded: counted, not dropped
  ])
  writeSession(root, 'slot-0', TWIN, 'b.sqlite', [
    rej('o_a', 's1', 'code_a'),
    rej('o_a', 's1', 'code_a'),
    rej('o_a', 's1', 'twin_only'),
  ])
  return root
}

function spawnCollect(root: string) {
  const r = spawnSync(
    process.execPath,
    [CANARY, 'collect', '--transcripts', root, '--engines', ENGINE, '--targets', `${VULN},${TWIN}`],
    { encoding: 'utf8', timeout: 5000 },
  )
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout.trim().split('\n').pop()!).telemetry[ENGINE] as Rec
}

const GREEN_PREFLIGHT_STDOUT: string = formatPreflightResult({
  pass: true,
  reason: null,
  failing: [],
  rows: [],
})
const LOCAL_SYNC = {
  guardianSha: null,
  remoteSync: { status: 'local' },
  failures: [],
  warnings: [],
}
const RACE = {
  violations: [],
  records: [
    {
      engineId: ENGINE,
      target: VULN,
      role: 'vuln',
      failed: false,
      result: { confirmedCount: 1, spendUsd: 0.01 },
    },
    {
      engineId: ENGINE,
      target: TWIN,
      role: 'twin',
      failed: false,
      result: { confirmedCount: 0, spendUsd: 0.01 },
    },
  ],
}
const planFor = () =>
  rc.buildCanaryPlan(
    rc.parseCanaryArgs([
      ...['--engines', ENGINE, '--target', VULN, '--run-id', 'readers', '--foundry-dir', '/f'],
    ]),
    { HOME: tmp() },
  )
const depsWith = (collect: (plan: Rec) => Promise<unknown>): Rec => ({
  syncRemote: async () => LOCAL_SYNC,
  preflight: async () => ({ code: 0, stdout: GREEN_PREFLIGHT_STDOUT }),
  race: async () => ({ code: 0 }),
  readRace: () => RACE,
  collect,
  listCassettes: () => [],
})

describe('recall-canary collect: per-cell rejects, uncoded count, deterministic order', () => {
  const root = buildTranscripts()
  const t = spawnCollect(root)
  const cell = (target: string) => (t.cells as Rec[]).find(c => c.target === target)!

  it('keeps rejects per cell: clean-twin rejects never smear into the vulnerable cell', () => {
    assert.deepEqual(cell(VULN).rejects, [
      { oracle: 'o_a', failedStage: 's1', reasonCode: 'code_a', count: 1 },
      { oracle: 'o_b', failedStage: 's1', reasonCode: 'code_a', count: 1 },
    ])
    assert.deepEqual(cell(TWIN).rejects, [
      { oracle: 'o_a', failedStage: 's1', reasonCode: 'code_a', count: 2 },
      { oracle: 'o_a', failedStage: 's1', reasonCode: 'twin_only', count: 1 },
    ])
  })

  it('counts rejectsUncoded per cell and per engine', () => {
    assert.deepEqual([cell(VULN).rejectsUncoded, cell(TWIN).rejectsUncoded], [1, 0])
    assert.equal(t.rejectsUncoded, 1)
  })

  it('engine rejects carry their target, sorted by count then the full tuple', () => {
    assert.deepEqual(
      (t.rejects as Rec[]).map(r => [r.target, r.oracle, r.reasonCode, r.count]),
      [
        [TWIN, 'o_a', 'code_a', 2],
        [VULN, 'o_a', 'code_a', 1],
        [VULN, 'o_b', 'code_a', 1],
        [TWIN, 'o_a', 'twin_only', 1],
      ],
    )
    assert.deepEqual(spawnCollect(root), t, 'two collects over the same tree are byte-identical')
  })

  it('runCanary rows tag each reject with its scheduled role and keep rejectsUncoded', async () => {
    const report = await rc.runCanary(
      planFor(),
      depsWith(async () => ({ [ENGINE]: t })),
    )
    const [row] = report.rows
    assert.equal(row.rejectsUncoded, 1)
    assert.deepEqual(
      (row.topRejects as Rec[]).map(r => [r.role, r.target, r.reasonCode]),
      [
        ['twin', TWIN, 'code_a'],
        ['vuln', VULN, 'code_a'],
        ['vuln', VULN, 'code_a'],
        ['twin', TWIN, 'twin_only'],
      ],
    )
    assert.match(rc.formatCanaryTable(report.rows, report.failures), /twin:code_a@s1×2/)
  })
})

describe('recall-canary: collect errorCode surfaces inside telemetry_unavailable', () => {
  it('a real failing remote collect process -> collect_exit_<n> errorCode', async () => {
    const plan = planFor()
    plan.steps.collect = { local: false, argv: [process.execPath, '-e', 'process.exit(3)'] }
    const report = await rc.runCanary(plan, depsWith(rc.defaultCanaryDeps().collect))
    assert.equal(report.collectErrorCode, 'collect_exit_3')
    const f = (report.failures as Rec[]).find(x => x.reason === 'telemetry_unavailable')!
    assert.equal(f.errorCode, 'collect_exit_3')
    assert.match(f.detail, /errorCode=collect_exit_3/)
  })

  it('unparseable collect stdout and a null collect each carry their own code', async () => {
    const plan = planFor()
    plan.steps.collect = { local: false, argv: [process.execPath, '-e', 'console.log("noise")'] }
    const bad = await rc.runCanary(plan, depsWith(rc.defaultCanaryDeps().collect))
    assert.equal(bad.collectErrorCode, 'collect_output_unparseable')
    const none = await rc.runCanary(
      planFor(),
      depsWith(async () => null),
    )
    assert.deepEqual(
      (none.failures as Rec[]).map(x => [x.reason, x.errorCode]),
      [['telemetry_unavailable', 'collect_no_telemetry']],
    )
  })
})
