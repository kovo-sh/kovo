/**
 * recall-canary + tight-loop: hermetic, $0-LLM, no network / ssh / Docker. Pure gate / plan / table helpers,
 * the worker-side transcript collector over a synthetic durable-transcript SQLite, `runCanary` with injected
 * steps, both `--dry-run` CLIs, and `runTightLoop` with an injected step runner (green, fix -> green, kernel stop).
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CANARY = join(REPO_ROOT, 'scripts/recall-canary.mjs')
const LOOP = join(REPO_ROOT, 'scripts/tight-loop.mjs')
const rc = (await import(pathToFileURL(CANARY).href)) as Rec
const tl = (await import(pathToFileURL(LOOP).href)) as Rec

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-recall-canary-test-'))
  roots.push(d)
  return d
}

const ENGINES = ['eng-a', 'eng-b']
const goodRow = (engine: string): Rec => ({
  engine,
  confirmed: 2,
  twinFp: 0,
  spendUsd: 0.21,
  twinRan: true,
  vulnRan: true,
  telemetry: true,
  proveCalls: 3,
  exit127: 0,
  sessions: 1,
  unreadableSessions: 0,
  topRejects: [],
})

describe('evaluateCanaryGate', () => {
  it('passes only when every engine is green', () => {
    const g = rc.evaluateCanaryGate(ENGINES.map(goodRow), { engines: ENGINES })
    assert.deepEqual(g, { pass: true, failures: [] })
  })

  it('fails closed with the exact reason per violated invariant', () => {
    const cases: Array<[Rec, string]> = [
      [{ confirmed: 0 }, 'confirmed_zero'],
      [{ twinFp: 1 }, 'twin_fp'],
      [{ exit127: 2 }, 'exit_127'],
      [{ proveCalls: 0 }, 'prove_calls_zero'],
      [{ twinRan: false }, 'twin_cell_failed'],
      [{ telemetry: false, proveCalls: null, exit127: null }, 'telemetry_unavailable'],
      [{ sessions: 0, proveCalls: 0 }, 'telemetry_unavailable'],
      [{ sessions: undefined }, 'telemetry_unavailable'],
      [{ unreadableSessions: 1 }, 'transcript_unreadable'],
      [{ unreadableSessions: undefined }, 'transcript_unreadable'],
    ]
    for (const [patch, reason] of cases) {
      const rows = [{ ...goodRow('eng-a'), ...patch }, goodRow('eng-b')]
      const g = rc.evaluateCanaryGate(rows, { engines: ENGINES })
      assert.equal(g.pass, false, reason)
      assert.deepEqual(
        g.failures.map((f: Rec) => [f.engine, f.reason]),
        [['eng-a', reason]],
      )
    }
  })

  it('a requested engine missing from the scorecard fails closed', () => {
    const g = rc.evaluateCanaryGate([goodRow('eng-a')], { engines: ENGINES })
    assert.deepEqual(
      g.failures.map((f: Rec) => f.reason),
      ['missing_result'],
    )
  })

  it('without a clean twin the twin-ran check is skipped', () => {
    const g = rc.evaluateCanaryGate([{ ...goodRow('eng-a'), twinRan: false }], {
      engines: ['eng-a'],
      includeCleanTwin: false,
    })
    assert.equal(g.pass, true)
  })
})

describe('buildCanaryPlan / formatCanaryTable / scorecard rows', () => {
  const env = { HOME: '/home/op' }
  const opts = rc.parseCanaryArgs(['--run-id', 'canary-t', '--foundry-dir', '/f'])

  it('defaults: formbricks + clean twin on kovo-worker-1, 3 engines, 180s, $0.35, cassettes under ~/.cache', () => {
    const plan = rc.buildCanaryPlan(opts, env)
    assert.deepEqual(plan.targets, ['formbricks', 'formbricks-clean'])
    assert.equal(plan.host, 'kovo-worker-1')
    assert.equal(plan.engines.length, 3)
    assert.equal(plan.cassetteDir, '/home/op/.cache/kovo/canaries/canary-t/cassettes')
    const race = plan.steps.race as string[]
    assert.ok(race[1].endsWith('scripts/run-babysitter.mjs'))
    assert.deepEqual(race.slice(race.indexOf('--nodes'), race.indexOf('--nodes') + 2), [
      '--nodes',
      'kovo-worker-1',
    ])
    const at = (f: string) => race[race.indexOf(f) + 1]
    assert.equal(at('--cell-timeout-sec'), '180')
    assert.equal(at('--budget'), '0.35')
    assert.equal(at('--clones'), '3')
    assert.deepEqual(JSON.parse(at('--hosts')), {
      'kovo-worker-1': ['formbricks', 'formbricks-clean'],
    })
    assert.ok(race.includes('/f/scripts/arena-cluster-race.mjs'))
    assert.ok(!plan.cassetteDir.startsWith('/tmp'))
  })

  it('rejects bad flags with a usage error', () => {
    for (const argv of [
      ['--timeout-sec', '0'],
      ['--engines', ''],
      ['--target', 'formbricks-clean'],
      ['--bogus'],
    ])
      assert.throws(() => rc.parseCanaryArgs(argv), rc.CanaryUsageError, argv.join(' '))
  })

  it('maps arena-cluster records to per-engine rows (twin confirmations are FPs)', () => {
    const plan = { engines: ENGINES }
    const doc = {
      records: [
        {
          engineId: 'eng-a',
          role: 'vuln',
          failed: false,
          result: { confirmedCount: 2, spendUsd: 0.1 },
        },
        {
          engineId: 'eng-a',
          role: 'twin',
          failed: false,
          result: { confirmedCount: 1, spendUsd: 0.05 },
        },
        {
          engineId: 'eng-b',
          role: 'vuln',
          failed: false,
          result: { confirmedCount: 0, spendUsd: 0.2 },
        },
        { engineId: 'eng-b', role: 'twin', failed: true, result: null },
      ],
    }
    const [a, b] = rc.engineRowsFromRace(doc, plan)
    assert.deepEqual([a.confirmed, a.twinFp, a.spendUsd, a.twinRan], [2, 1, 0.15, true])
    assert.deepEqual([b.confirmed, b.twinRan, b.cellErrors], [0, false, 1])
  })

  it('renders one markdown row per engine with verdict and top rejects', () => {
    const rows = [
      { ...goodRow('eng-a'), topRejects: [{ reasonCode: 'r1', failedStage: 's1', count: 4 }] },
      { ...goodRow('eng-b'), confirmed: 0 },
    ]
    const g = rc.evaluateCanaryGate(rows, { engines: ENGINES })
    const md = rc.formatCanaryTable(rows, g.failures)
    assert.match(
      md,
      /^\| ENGINE \| CONFIRMED \| TWIN_FP \| PROVE_CALLS \| EXIT_127 \| SPEND_USD \| TOP_3_REJECTS \| VERDICT \|/,
    )
    assert.match(md, /\| eng-a \| 2 \| 0 \| 3 \| 0 \| \$0\.2100 \| r1@s1×4 \| PASS \|/)
    assert.match(md, /\| eng-b \| 0 .*FAIL \(confirmed_zero\) \|/)
  })
})

describe('collectTranscriptTelemetry (worker side)', () => {
  it('counts prove calls, exit=127 results and rejection tuples inside SQLite', () => {
    const root = tmp()
    const sessions = join(root, 'slot-0', 'eng-a_formbricks', 'agent-sessions')
    mkdirSync(sessions, { recursive: true })
    const db = new DatabaseSync(join(sessions, 'arena-x.sqlite'))
    db.exec('CREATE TABLE entries (id TEXT, record TEXT)')
    const call = (command: string) => ({
      type: 'toolCall',
      id: 'c',
      name: 'bash',
      arguments: { command },
    })
    const result = (text: string) => ({ role: 'toolResult', content: [{ type: 'text', text }] })
    const rejection = JSON.stringify({
      confirmed: false,
      oracle: 'oracle_x',
      failedStage: 'round2',
      reasonCode: 'no_diff',
    })
    const model = [
      {
        role: 'assistant',
        content: [
          call('kovo-run --prove --oracle oracle_x'),
          call('kovo-run --op list'),
          call('ls'),
        ],
      },
      result(`exit=1\n${rejection}`),
      result('exit=127\nbash: retired builtin'),
      result('exit=0\nok'),
      result(`exit=1\n${rejection}`),
    ]
    db.prepare('INSERT INTO entries VALUES (?, ?)').run('e1', JSON.stringify({ model }))
    db.close()
    const t = rc.collectTranscriptTelemetry(root, {
      engines: ['eng-a', 'eng-b'],
      targets: ['formbricks'],
    })
    assert.equal(t['eng-a'].proveCalls, 1)
    assert.equal(t['eng-a'].exit127, 1)
    assert.deepEqual(t['eng-a'].rejects, [
      { oracle: 'oracle_x', failedStage: 'round2', reasonCode: 'no_diff', count: 2 },
    ])
    assert.deepEqual([t['eng-b'].sessions, t['eng-b'].proveCalls], [0, 0])
  })

  it('an unreadable session reaches the row and fails the gate closed (never read as exit127=0)', () => {
    const root = tmp()
    const sessions = join(root, 'slot-0', 'eng-a_formbricks', 'agent-sessions')
    mkdirSync(sessions, { recursive: true })
    writeFileSync(join(sessions, 'corrupt.sqlite'), 'not a sqlite database')
    const t = rc.collectTranscriptTelemetry(root, { engines: ['eng-a'], targets: ['formbricks'] })
    assert.deepEqual([t['eng-a'].sessions, t['eng-a'].unreadableSessions], [0, 1])
    const [row] = rc.mergeCanaryRows([{ ...goodRow('eng-a'), telemetry: undefined }], t)
    assert.deepEqual([row.sessions, row.unreadableSessions], [0, 1])
    const g = rc.evaluateCanaryGate([row], { engines: ['eng-a'] })
    assert.deepEqual(
      g.failures.map((f: Rec) => f.reason),
      ['telemetry_unavailable'],
    )
    const mixed = rc.evaluateCanaryGate([{ ...row, sessions: 2 }], { engines: ['eng-a'] })
    assert.ok(mixed.failures.some((f: Rec) => f.reason === 'transcript_unreadable'))
  })
})

describe('runCanary (injected steps)', () => {
  const planFor = () =>
    rc.buildCanaryPlan(
      rc.parseCanaryArgs(['--engines', 'eng-a', '--run-id', 'c1', '--foundry-dir', '/f']),
      {
        HOME: tmp(),
      },
    )
  const race = {
    records: [
      {
        engineId: 'eng-a',
        role: 'vuln',
        failed: false,
        result: { confirmedCount: 1, spendUsd: 0.1 },
      },
      {
        engineId: 'eng-a',
        role: 'twin',
        failed: false,
        result: { confirmedCount: 0, spendUsd: 0.1 },
      },
    ],
  }
  const deps = (over: Rec = {}): Rec => ({
    preflight: async () => ({ code: 0, stdout: '{"verdict":"PASS"}' }),
    race: async () => ({ code: 0 }),
    readRace: () => race,
    collect: async () => ({
      'eng-a': { proveCalls: 2, exit127: 0, sessions: 1, unreadableSessions: 0, rejects: [] },
    }),
    listCassettes: () => [],
    ...over,
  })

  it('PASS with structured rows; an unrecorded cassette is a warning, not a claim', async () => {
    const r = await rc.runCanary(planFor(), deps())
    assert.equal(r.verdict, 'PASS')
    assert.deepEqual(r.failures, [])
    assert.ok(r.warnings.includes('cassettes_not_recorded'))
    assert.match(r.cassetteDir, /cassettes$/)
  })

  it('a red provider preflight stops before the race', async () => {
    let raced = false
    const r = await rc.runCanary(
      planFor(),
      deps({
        preflight: async () => ({ code: 1, stdout: '' }),
        race: async () => ((raced = true), { code: 0 }),
      }),
    )
    assert.equal(r.verdict, 'FAIL')
    assert.equal(raced, false)
    assert.equal(r.failures[0].reason, 'preflight_failed')
  })

  it('missing transcript telemetry fails closed', async () => {
    const r = await rc.runCanary(planFor(), deps({ collect: async () => null }))
    assert.deepEqual(
      r.failures.map((f: Rec) => f.reason),
      ['telemetry_unavailable'],
    )
  })
})

describe('CLI --dry-run', () => {
  const run = (script: string, args: string[]) =>
    spawnSync(process.execPath, [script, ...args], {
      encoding: 'utf8',
      env: { ...process.env, HOME: tmp() },
    })

  it('recall-canary prints the plan and spawns nothing', () => {
    const r = run(CANARY, ['--dry-run', '--host', 'local'])
    assert.equal(r.status, 0, r.stderr)
    const { plan } = JSON.parse(r.stdout)
    assert.equal(plan.steps.collect.local, true)
    assert.equal(plan.steps.race.includes('--nodes'), false)
  })

  it('tight-loop prints the plan; usage errors exit 2', () => {
    const r = run(LOOP, ['--dry-run', '--auto-fix', '--fast-diag'])
    assert.equal(r.status, 0, r.stderr)
    const { plan } = JSON.parse(r.stdout)
    assert.deepEqual(plan.sync.slice(-2), ['--nodes', 'kovo-worker-1'])
    assert.equal(plan.diagModel, 'fable')
    assert.ok(plan.fix.argv.includes('--auto-merge'))
    assert.equal(run(LOOP, ['--budget-usd', 'x']).status, 2)
  })
})

describe('runTightLoop (injected step runner)', () => {
  const plan = () => ({ ...tl.buildLoopPlan(tl.parseLoopArgs(['--auto-fix']), { HOME: tmp() }) })
  const canaryReport = (verdict: string) => ({
    verdict,
    cassetteDir: '/c/cassettes',
    failures: verdict === 'PASS' ? [] : [{ engine: 'eng-a', reason: 'confirmed_zero' }],
  })
  const diagnosis = (over: Rec = {}) => ({
    rootCause: 'premise not bound',
    fileLine: 'src/server/engine/x.ts:10',
    isKernelFile: false,
    fixLease: ['src/server/engine/x.ts'],
    fixSummary: 'bind it',
    ...over,
  })
  const steps = (verdicts: string[], diag: Rec | null, calls: string[]): Rec => ({
    sync: async () => (calls.push('sync'), 0),
    canary: async (_p: Rec, attempt: number) => {
      calls.push(`canary${attempt}`)
      const v = verdicts[attempt - 1]
      return {
        code: v === 'PASS' ? 0 : 1,
        report: canaryReport(v),
        path: `/c/canary-${attempt}.json`,
      }
    },
    diagnose: async () => (calls.push('diagnose'), { code: 0, diagnosis: diag }),
    writeFixBrief: () => calls.push('brief'),
    fix: async () => (calls.push('fix'), 0),
    loadKernelFiles: () => new Set(['src/server/verify/kernel-file.ts']),
  })

  it('green first try: zero diagnoses, zero fix dispatches', async () => {
    const calls: string[] = []
    const r = await tl.runTightLoop(plan(), steps(['PASS'], null, calls))
    assert.equal(r.status, 'green')
    assert.equal(r.fixDispatches, 0)
    assert.deepEqual(calls, ['sync', 'canary1'])
  })

  it('non-kernel fail -> diagnose -> cassette-guided fix -> re-sync -> re-canary -> green', async () => {
    const calls: string[] = []
    const r = await tl.runTightLoop(plan(), steps(['FAIL', 'PASS'], diagnosis(), calls))
    assert.equal(r.status, 'green')
    assert.equal(r.fixDispatches, 1)
    assert.deepEqual(calls, ['sync', 'canary1', 'diagnose', 'brief', 'fix', 'sync', 'canary2'])
    assert.equal(r.attempts[0].cassetteDir, '/c/cassettes')
  })

  it('kernel-manifest lease fails closed with requires_r305_review (never dispatches a fix)', async () => {
    for (const d of [
      diagnosis({ fixLease: ['src/server/verify/kernel-file.ts'] }),
      diagnosis({ isKernelFile: true }),
    ]) {
      const calls: string[] = []
      const r = await tl.runTightLoop(plan(), steps(['FAIL'], d, calls))
      assert.equal(r.status, 'requires_r305_review')
      assert.equal(r.fixDispatches, 0)
      assert.ok(!calls.includes('fix'))
      assert.ok(!r.kernelReview.suggestedCommand.includes('--auto-merge'))
    }
  })

  it('an unreadable kernel manifest fails closed too', async () => {
    const s = steps(['FAIL'], diagnosis(), [])
    s.loadKernelFiles = () => {
      throw new Error('missing')
    }
    const r = await tl.runTightLoop(plan(), s)
    assert.equal(r.status, 'requires_r305_review')
  })

  it('a fix that does not turn the canary green ends still_red after ONE re-run', async () => {
    const calls: string[] = []
    const r = await tl.runTightLoop(plan(), steps(['FAIL', 'FAIL'], diagnosis(), calls))
    assert.equal(r.status, 'still_red')
    assert.equal(calls.filter(c => c.startsWith('canary')).length, 2)
  })

  it('parseDiagnosis takes the last fenced JSON and treats a missing isKernelFile as kernel', () => {
    const d = tl.parseDiagnosis(
      'notes\n```json\n{"rootCause":"r","fixLease":["./a.ts"],"fixSummary":"s"}\n```',
    )
    assert.deepEqual([d.isKernelFile, d.fixLease], [true, ['a.ts']])
    assert.equal(tl.parseDiagnosis('no json here'), null)
  })
})
