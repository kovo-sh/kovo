/**
 * recall-canary certification (<5s, $0, no network / Docker / LLM): every scored scorecard record is bound to its
 * exact scheduled `(engine, target, role)` cell, fairness is mandatory, and per-cell telemetry + stop reasons stay
 * attributed to their own cell. Pure helpers, `runCanary` with injected steps, and one real-process CLI run
 * (real babysitter -> stub foundry race, playback mode so no provider preflight) per verdict.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  bindScheduledRecords,
  engineRowsFromCells,
  fairnessGateFailures,
  scheduledCanaryCells,
} from '../scripts/lib/recall-canary-fairness.mts'
import { formatPreflightResult } from '../scripts/lib/script-schemas.mts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CANARY = join(REPO_ROOT, 'scripts/recall-canary.mjs')
const rc = (await import(pathToFileURL(CANARY).href)) as Rec
// The canary target is operator config (no target-app name is baked into the script).
process.env.KOVO_RECALL_CANARY_TARGET = 'formapp'
const collect = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/recall-canary-collect.mjs')).href
)) as Rec

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-canary-cert-test-'))
  roots.push(d)
  return d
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
const ENGINE = 'eng-a'
const VULN = 'formapp'
const TWIN = 'formapp-clean'

const record = (target: string, role: string, result: Rec, engineId = ENGINE): Rec => ({
  engineId,
  target,
  role,
  failed: false,
  result: { spendUsd: 0.05, ...result },
})
const vulnRec = (over: Rec = {}) =>
  record(VULN, 'vuln', { confirmedCount: 1, stopReason: 'budget', ...over })
const twinRec = (over: Rec = {}) =>
  record(TWIN, 'twin', { confirmedCount: 0, stopReason: 'time', ...over })
const raceDoc = (records: Rec[], violations: Rec[] = []): Rec => ({
  verdict: 'NO_WINNER',
  reason: null,
  violations,
  records,
})
/** Per-cell transcript counts, deliberately different per cell so any smearing is visible. */
const TELEMETRY = {
  [ENGINE]: {
    proveCalls: 5,
    exit127: 0,
    sessions: 2,
    unreadableSessions: 0,
    rejects: [],
    cells: [
      { target: VULN, proveCalls: 4, exit127: 0, sessions: 1, unreadableSessions: 0 },
      { target: TWIN, proveCalls: 1, exit127: 0, sessions: 1, unreadableSessions: 0 },
    ],
  },
}

const planFor = () =>
  rc.buildCanaryPlan(
    rc.parseCanaryArgs(['--engines', ENGINE, '--run-id', 'cert', '--foundry-dir', '/f']),
    { HOME: tmp() },
  )
const runWith = (doc: Rec | null) =>
  rc.runCanary(planFor(), {
    syncRemote: async () => LOCAL_SYNC,
    preflight: async () => ({ code: 0, stdout: GREEN_PREFLIGHT_STDOUT }),
    race: async () => ({ code: 0 }),
    readRace: () => doc,
    collect: async () => TELEMETRY,
    listCassettes: () => [],
  })
const reasons = (r: Rec) => r.failures.map((f: Rec) => f.reason)

describe('canary certification: mandatory fairness', () => {
  it('an absent or unavailable fairness block is a certification failure, never 0 failures', () => {
    assert.deepEqual(
      fairnessGateFailures(null).map(f => f.reason),
      ['fairness_unavailable'],
    )
    assert.deepEqual(
      fairnessGateFailures(undefined).map(f => f.reason),
      ['fairness_unavailable'],
    )
    assert.deepEqual(
      fairnessGateFailures({ kind: 'unavailable', reason: 'race_scorecard_missing_violations' }),
      [
        {
          engine: null,
          reason: 'fairness_unavailable',
          detail: 'race_scorecard_missing_violations',
        },
      ],
    )
  })

  it('runCanary: a scorecard without violations[] / with a malformed violation / without records[] FAILS', async () => {
    const { violations: _v, ...noViolations } = raceDoc([vulnRec(), twinRec()])
    assert.deepEqual(reasons(await runWith(noViolations)), ['fairness_unavailable'])
    const malformed = raceDoc([vulnRec(), twinRec()], [{ engineId: ENGINE }])
    assert.deepEqual(reasons(await runWith(malformed)), ['fairness_unavailable'])
    const { records: _r, ...noRecords } = raceDoc([])
    const r = await runWith(noRecords)
    assert.equal(r.verdict, 'FAIL')
    assert.ok(reasons(r).includes('cell_binding_unavailable'))
    assert.ok(reasons(r).includes('fairness_unavailable'))
  })

  it('evaluateCanaryGate without fairness or cellBinding fails closed', () => {
    const row = { ...engineRowsFromCells([], [ENGINE])[0] }
    const g = rc.evaluateCanaryGate([row], { engines: [ENGINE] })
    assert.equal(g.pass, false)
    assert.ok(reasons(g).includes('cell_binding_unavailable'))
    assert.ok(reasons(g).includes('fairness_unavailable'))
  })
})

describe('canary certification: scheduled (engine, target, role) cell identity', () => {
  const schedule = scheduledCanaryCells({ engines: [ENGINE], target: VULN, twin: TWIN })

  it('a foreign twin substituted for the scheduled twin FAILS (never scored as the twin)', async () => {
    const foreign = record('other-app-clean', 'twin', { confirmedCount: 0 })
    const bound = bindScheduledRecords(raceDoc([vulnRec(), foreign]), schedule)
    assert.deepEqual(
      bound.failures.map(f => f.reason),
      ['foreign_cell'],
    )
    assert.equal(bound.cells[1]!.record, null)
    const r = await runWith(raceDoc([vulnRec(), foreign]))
    assert.equal(r.verdict, 'FAIL')
    assert.deepEqual(reasons(r), ['foreign_cell', 'twin_cell_failed'])
    assert.equal(r.rows[0].twinRan, false)
    // A role swap (vuln record on the twin target) and a foreign engine are foreign too.
    const swapped = bindScheduledRecords(
      raceDoc([vulnRec(), record(TWIN, 'vuln', { confirmedCount: 0 }), twinRec()]),
      schedule,
    )
    assert.deepEqual(
      swapped.failures.map(f => f.reason),
      ['foreign_cell'],
    )
    const other = bindScheduledRecords(
      raceDoc([vulnRec(), twinRec(), record(VULN, 'vuln', { confirmedCount: 9 }, 'eng-x')]),
      schedule,
    )
    assert.deepEqual(
      other.failures.map(f => [f.engine, f.reason]),
      [['eng-x', 'foreign_cell']],
    )
  })

  it('a duplicated vuln cell FAILS and its confirmations are never summed', async () => {
    const r = await runWith(raceDoc([vulnRec(), vulnRec({ confirmedCount: 3 }), twinRec()]))
    assert.equal(r.verdict, 'FAIL')
    assert.deepEqual(reasons(r), ['duplicate_cell', 'confirmed_zero'])
    assert.equal(r.rows[0].confirmed, 0)
    assert.equal(r.rows[0].cells[0].status, 'missing')
  })

  it('a valid matched pair with clean fairness PASSES with ordered, per-cell telemetry + stop reasons', async () => {
    const r = await runWith(
      raceDoc([twinRec({ kernel: { prove_calls: 2 } }), vulnRec({ kernel: { prove_calls: 7 } })]),
    )
    assert.equal(r.verdict, 'PASS', JSON.stringify(r.failures))
    assert.deepEqual(r.failures, [])
    const [row] = r.rows
    assert.deepEqual(
      [row.confirmed, row.twinFp, row.proveCalls, row.proveCallsSource],
      [1, 0, 9, 'cell'],
    )
    // Schedule order (vuln, twin) regardless of record order; each cell keeps only its own counters.
    assert.deepEqual(
      row.cells.map((c: Rec) => [c.target, c.role, c.status, c.stopReason, c.proveCalls]),
      [
        [VULN, 'vuln', 'scored', 'budget', 7],
        [TWIN, 'twin', 'scored', 'time', 2],
      ],
    )
    assert.deepEqual(
      row.cells.map((c: Rec) => [c.transcript.target, c.transcript.proveCalls]),
      [
        [VULN, 4],
        [TWIN, 1],
      ],
    )
  })

  it('collectTranscriptTelemetry attributes counts to each target cell (no cross-cell smear)', () => {
    const root = tmp()
    const write = (target: string, proves: number) => {
      const dir = join(root, 'c0', collect.cellDirName(ENGINE, target), 'agent-sessions')
      mkdirSync(dir, { recursive: true })
      const db = new DatabaseSync(join(dir, 's.sqlite'))
      db.exec('CREATE TABLE entries (id TEXT, record TEXT)')
      const content = Array.from({ length: proves }, (_, i) => ({
        type: 'toolCall',
        id: `p${i}`,
        name: 'run_proof_script',
        arguments: {},
      }))
      const model = [{ role: 'assistant', content }]
      db.prepare('INSERT INTO entries VALUES (?, ?)').run('e0', JSON.stringify({ model }))
      db.close()
    }
    write(VULN, 3)
    write(TWIN, 1)
    const t = collect.collectTranscriptTelemetry(root, { engines: [ENGINE], targets: [VULN, TWIN] })
    assert.equal(t[ENGINE].proveCalls, 4)
    assert.deepEqual(
      t[ENGINE].cells.map((c: Rec) => [c.target, c.proveCalls, c.sessions]),
      [
        [VULN, 3, 1],
        [TWIN, 1, 1],
      ],
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Real process: `recall-canary.mjs` CLI -> real run-babysitter -> stub foundry race (playback: no provider pool)
// ---------------------------------------------------------------------------------------------------------------

const STUB_RACE = `import { writeFileSync } from 'node:fs'
const argv = process.argv.slice(2)
if (argv.includes('--help')) { console.log('--cell-timeout-sec --playback-cassettes'); process.exit(0) }
const at = f => argv[argv.indexOf(f) + 1]
const [vuln, twin] = at('--targets').split(',')
const swapTwin = process.env.STUB_FOREIGN_TWIN
const records = at('--engines').split(',').flatMap(engineId => [
  { engineId, target: vuln, role: 'vuln', failed: false, result: { confirmedCount: 1, spendUsd: 0.02 } },
  { engineId, target: swapTwin || twin, role: 'twin', failed: false, result: { confirmedCount: 0, spendUsd: 0.01 } },
])
writeFileSync(at('--out'), JSON.stringify({ verdict: 'NO_WINNER', reason: 'stub', violations: [], records }))
`

describe('canary certification: real process', () => {
  const runCli = (runId: string, foreignTwin: string) => {
    const home = tmp()
    const foundry = join(home, 'foundry')
    mkdirSync(join(foundry, 'scripts'), { recursive: true })
    writeFileSync(join(foundry, 'scripts', 'arena-cluster-race.mjs'), STUB_RACE)
    const engine = 'coding-swarm-coordinator'
    const transcripts = join(home, '.cache', 'kovo', 'arena-cluster', runId, 'transcripts')
    for (const target of [VULN, TWIN]) {
      const dir = join(transcripts, 'c0', collect.cellDirName(engine, target), 'agent-sessions')
      mkdirSync(dir, { recursive: true })
      const db = new DatabaseSync(join(dir, 's.sqlite'))
      db.exec('CREATE TABLE entries (id TEXT, record TEXT)')
      const model = [
        {
          role: 'assistant',
          content: [{ type: 'toolCall', id: 'p1', name: 'run_proof_script', arguments: {} }],
        },
      ]
      db.prepare('INSERT INTO entries VALUES (?, ?)').run('e0', JSON.stringify({ model }))
      db.close()
    }
    const cassettes = join(home, 'cassettes')
    mkdirSync(cassettes)
    // PATH `node` shim: the babysitter's LLM diagnostic (`node kovo-dispatch.mjs`) is refused, never dispatched.
    const bin = join(home, 'bin')
    mkdirSync(bin)
    writeFileSync(
      join(bin, 'node'),
      `#!/bin/sh\ncase "$*" in *kovo-dispatch.mjs*) exit 1;; esac\nexec '${process.execPath}' "$@"\n`,
      { mode: 0o755 },
    )
    const out = join(home, 'canary.json')
    const child = spawnSync(
      process.execPath,
      [CANARY, '--host', 'local', '--run-id', runId, '--engines', 'coordinator'].concat([
        '--playback-cassettes',
        cassettes,
        '--out',
        out,
      ]),
      {
        encoding: 'utf8',
        timeout: 5000,
        env: {
          ...process.env,
          HOME: home,
          PATH: `${bin}:${process.env.PATH}`,
          KOVO_FOUNDRY_DIR: foundry,
          STUB_FOREIGN_TWIN: foreignTwin,
        },
      },
    )
    return { child, report: existsSync(out) ? JSON.parse(readFileSync(out, 'utf8')) : null }
  }

  it('matched pair PASSES; a foreign twin substituted by the race FAILS certification', () => {
    const green = runCli('canary-cert-green', '')
    assert.equal(green.child.status, 0, green.child.stderr + green.child.stdout)
    assert.equal(green.report.verdict, 'PASS')
    assert.deepEqual(
      green.report.rows[0].cells.map((c: Rec) => [c.target, c.status, c.transcript.proveCalls]),
      [
        [VULN, 'scored', 1],
        [TWIN, 'scored', 1],
      ],
    )
    const swapped = runCli('canary-cert-foreign', 'other-app-clean')
    assert.equal(swapped.child.status, 1, swapped.child.stderr + swapped.child.stdout)
    assert.equal(swapped.report.verdict, 'FAIL')
    assert.deepEqual(
      swapped.report.failures.map((f: Rec) => f.reason),
      ['foreign_cell', 'twin_cell_failed'],
    )
    assert.match(swapped.child.stdout, /RECALL_CANARY_FAIL/)
  })
})
