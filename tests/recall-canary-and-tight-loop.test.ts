/**
 * recall-canary + tight-loop: hermetic, $0-LLM, no network / Docker. Pure gate / plan / table helpers,
 * the worker-side transcript collector over a synthetic durable-transcript SQLite, `runCanary` with injected
 * steps, both `--dry-run` CLIs, `runTightLoop` with an injected step runner (green, fix -> green, kernel stop),
 * and the remote guardianSha sync over `ssh` / `scp` shims that run against local "remote" git checkouts.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  type Dirent,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'
import { formatPreflightResult } from '../scripts/lib/script-schemas.mts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CANARY = join(REPO_ROOT, 'scripts/recall-canary.mjs')
const LOOP = join(REPO_ROOT, 'scripts/tight-loop.mjs')
const rc = (await import(pathToFileURL(CANARY).href)) as Rec
/** A green provider preflight as the real producer formats it (`kovo.preflight-canary/v1`). */
const GREEN_PREFLIGHT_STDOUT: string = formatPreflightResult({
  pass: true,
  reason: null,
  failing: [],
  rows: [],
})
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
/** Canonical `syncRemote` port stub: a `--host local` race of an unknown local sha. */
const LOCAL_SYNC = {
  guardianSha: null,
  remoteSync: { status: 'local' },
  failures: [],
  warnings: [],
}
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
  cells: [],
})

/** A certified race: present fairness with no violations and an empty cell-binding failure list. */
const CERTIFIED: Rec = {
  fairness: {
    kind: 'scorecard',
    verdict: 'NO_WINNER',
    reason: null,
    codes: [],
    violations: [],
    cells: [],
  },
  cellBinding: [],
}

describe('evaluateCanaryGate', () => {
  const scorecard = (codes: string[], engineId: string | null = 'eng-a'): Rec => ({
    kind: 'scorecard',
    verdict: 'INCONCLUSIVE',
    reason: null,
    codes,
    violations: codes.map(code => ({ code, engineId, target: 't', host: 'h1', detail: 'd' })),
    cells: [],
  })

  it('every blocking race fairness code fails the gate as fairness_violation (inconclusive never passes)', () => {
    const rows = ENGINES.map(goodRow)
    for (const code of [
      'TARGET_LIVENESS_LOST',
      'PREMATURE_NON_BUDGET_STOP',
      'TWIN_CELL_FAILED',
      'VULN_CELL_FAILED',
      'COHORT_ASYMMETRY',
    ]) {
      const g = rc.evaluateCanaryGate(rows, {
        ...CERTIFIED,
        engines: ENGINES,
        fairness: scorecard([code]),
      })
      assert.equal(g.pass, false, code)
      assert.deepEqual(g.failures, [
        { engine: 'eng-a', reason: 'fairness_violation', detail: `${code} target=t host=h1 d` },
      ])
    }
    const race = rc.evaluateCanaryGate(rows, {
      ...CERTIFIED,
      engines: ENGINES,
      fairness: scorecard(['COHORT_ASYMMETRY'], null),
    })
    assert.deepEqual(
      race.failures.map((f: Rec) => [f.engine, f.reason]),
      [[null, 'fairness_violation']],
    )
  })

  it('an empty or non-blocking fairness block leaves a green gate green', () => {
    const rows = ENGINES.map(goodRow)
    for (const fairness of [scorecard([]), scorecard(['ADVISORY_ONLY'])])
      assert.equal(
        rc.evaluateCanaryGate(rows, { ...CERTIFIED, engines: ENGINES, fairness }).pass,
        true,
      )
  })

  it('passes only when every engine is green', () => {
    const g = rc.evaluateCanaryGate(ENGINES.map(goodRow), { ...CERTIFIED, engines: ENGINES })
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
      const g = rc.evaluateCanaryGate(rows, { ...CERTIFIED, engines: ENGINES })
      assert.equal(g.pass, false, reason)
      assert.deepEqual(
        g.failures.map((f: Rec) => [f.engine, f.reason]),
        [['eng-a', reason]],
      )
    }
  })

  it('a requested engine missing from the scorecard fails closed', () => {
    const g = rc.evaluateCanaryGate([goodRow('eng-a')], { ...CERTIFIED, engines: ENGINES })
    assert.deepEqual(
      g.failures.map((f: Rec) => f.reason),
      ['missing_result'],
    )
  })

  it('without a clean twin the twin-ran check is skipped', () => {
    const g = rc.evaluateCanaryGate([{ ...goodRow('eng-a'), twinRan: false }], {
      ...CERTIFIED,
      engines: ['eng-a'],
      includeCleanTwin: false,
    })
    assert.equal(g.pass, true)
  })
})

describe('buildCanaryPlan / formatCanaryTable / scorecard rows', () => {
  const env = { HOME: '/home/op' }
  const opts = rc.parseCanaryArgs(['--run-id', 'canary-t', '--foundry-dir', '/f'])

  it('defaults: formbricks + clean twin on kovo-worker-1, the coordinator engine, 180s, $0.35, cassettes under ~/.cache', () => {
    const plan = rc.buildCanaryPlan(opts, env)
    assert.deepEqual(plan.targets, ['formbricks', 'formbricks-clean'])
    assert.equal(plan.host, 'kovo-worker-1')
    assert.deepEqual(plan.engines, ['coding-swarm-coordinator'])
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
    assert.equal(at('--clones'), '1') // one clone per engine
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
    const plan = { engines: ENGINES, target: 't', twin: 't-clean' }
    const doc = {
      records: [
        {
          engineId: 'eng-a',
          target: 't',
          role: 'vuln',
          failed: false,
          result: { confirmedCount: 2, spendUsd: 0.1 },
        },
        {
          engineId: 'eng-a',
          target: 't-clean',
          role: 'twin',
          failed: false,
          result: { confirmedCount: 1, spendUsd: 0.05 },
        },
        {
          engineId: 'eng-b',
          target: 't',
          role: 'vuln',
          failed: false,
          result: { confirmedCount: 0, spendUsd: 0.2 },
        },
        { engineId: 'eng-b', target: 't-clean', role: 'twin', failed: true, result: null },
      ],
    }
    const { rows, failures } = rc.engineRowsFromRace(doc, plan)
    assert.deepEqual(failures, [])
    const [a, b] = rows
    assert.deepEqual([a.confirmed, a.twinFp, a.spendUsd, a.twinRan], [2, 1, 0.15, true])
    assert.deepEqual([b.confirmed, b.twinRan, b.cellErrors], [0, false, 1])
  })

  it('renders one markdown row per engine with verdict and top rejects', () => {
    const rows = [
      { ...goodRow('eng-a'), topRejects: [{ reasonCode: 'r1', failedStage: 's1', count: 4 }] },
      { ...goodRow('eng-b'), confirmed: 0 },
    ]
    const g = rc.evaluateCanaryGate(rows, { ...CERTIFIED, engines: ENGINES })
    const md = rc.formatCanaryTable(rows, g.failures)
    assert.match(
      md,
      /^\| ENGINE \| CONFIRMED \| TWIN_FP \| PROVE_CALLS \| EXIT_127 \| SPEND_USD \| TOP_3_REJECTS \| VERDICT \|/,
    )
    assert.match(md, /\| eng-a \| 2 \| 0 \| 3 \| 0 \| \$0\.2100 \| r1@s1×4 \| PASS \|/)
    assert.match(md, /\| eng-b \| 0 .*FAIL \(confirmed_zero\) \|/)
  })
})

describe('prove-call source (cell host counter vs transcript)', () => {
  const rec = (role: string, result: Rec) => ({
    engineId: 'eng-a',
    target: role === 'twin' ? 't-clean' : 't',
    role,
    failed: false,
    result: { spendUsd: 0, ...result },
  })
  const t = { proveCalls: 4, exit127: 0, sessions: 1, unreadableSessions: 0, rejects: [] }

  it('fails closed when a twin scorecard record renames confirmedCount', () => {
    const plan = { engines: ['eng-a'], target: 't', twin: 't-clean' }
    const records = [rec('vuln', { confirmedCount: 1 }), rec('twin', { confirmed: 3 })]
    const bound = rc.engineRowsFromRace({ records }, plan)
    const [raw] = bound.rows
    assert.deepEqual([raw.confirmed, raw.twinRan, raw.cellErrors], [1, false, 1])
    const rows = rc.mergeCanaryRows([raw], { 'eng-a': t })
    const gate = { ...CERTIFIED, ...plan, cellBinding: bound.failures }
    assert.deepEqual(
      rc.evaluateCanaryGate(rows, gate).failures.map((f: Rec) => f.reason),
      ['twin_cell_failed'],
    )

    // A second (valid) record for the same twin cell never masks the first: duplicate_cell, cell unscored.
    records.push(rec('twin', { confirmedCount: 0 }))
    const dup = rc.engineRowsFromRace({ records }, plan)
    const mixed = rc.mergeCanaryRows(dup.rows, { 'eng-a': t })
    assert.deepEqual(
      rc
        .evaluateCanaryGate(mixed, { ...gate, cellBinding: dup.failures })
        .failures.map((f: Rec) => f.reason),
      ['duplicate_cell', 'twin_cell_failed'],
    )
  })

  it('prefers the cell JSON host counter when every scored cell reports it', () => {
    const doc = {
      records: [
        rec('vuln', { confirmedCount: 1, kernel: { prove_calls: 32 } }),
        rec('twin', { confirmedCount: 0, proveCalls: 28 }),
      ],
    }
    const [raw] = rc.engineRowsFromRace(doc, {
      engines: ['eng-a'],
      target: 't',
      twin: 't-clean',
    }).rows
    assert.equal(raw.cellProveCalls, 60)
    const [row] = rc.mergeCanaryRows([raw], { 'eng-a': t })
    assert.deepEqual([row.proveCalls, row.proveCallsSource], [60, 'cell'])
  })

  it('falls back to the transcript count when any scored cell lacks the counter', () => {
    const doc = {
      records: [
        rec('vuln', { confirmedCount: 1, counters: { 'kernel.prove_calls': 7 } }),
        rec('twin', { confirmedCount: 0 }),
      ],
    }
    const [raw] = rc.engineRowsFromRace(doc, {
      engines: ['eng-a'],
      target: 't',
      twin: 't-clean',
    }).rows
    assert.equal(raw.cellProveCalls, null)
    const [row] = rc.mergeCanaryRows([raw], { 'eng-a': t })
    assert.deepEqual([row.proveCalls, row.proveCallsSource], [4, 'transcript'])
    const [gone] = rc.mergeCanaryRows([{ ...raw, cellProveCalls: 9 }], null)
    assert.deepEqual([gone.proveCalls, gone.telemetry], [null, false])
  })
})

it('every versioned harness parser has a production importer', () => {
  const contract = 'scripts/lib/harness-contracts.mts'
  const parseFile = (path: string, source: string) =>
    ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true)
  const sf = parseFile(contract, readFileSync(join(REPO_ROOT, contract), 'utf8'))
  const exportedNames = sf.statements.flatMap(stmt => {
    if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause))
      return stmt.exportClause.elements.map(specifier => specifier.name.text)
    if (
      !ts.canHaveModifiers(stmt) ||
      !ts.getModifiers(stmt)?.some(mod => mod.kind === ts.SyntaxKind.ExportKeyword)
    )
      return []
    if (ts.isFunctionDeclaration(stmt) && stmt.name) return [stmt.name.text]
    if (ts.isVariableStatement(stmt))
      return stmt.declarationList.declarations.flatMap(decl =>
        ts.isIdentifier(decl.name) ? [decl.name.text] : [],
      )
    return []
  })
  const unimported = new Set(exportedNames.filter(name => /^parse\w+V1$/.test(name)))
  assert.ok(unimported.size > 0)
  // Hand-rolled walk: never descend into dependency/build/state trees or symlinked dirs (a poisoned
  // `worker/node_modules/node_modules` self-link ELOOPs a blind `readdirSync({ recursive: true })`).
  const SKIP_DIRS = new Set(['node_modules', '.git', 'build', '.kovo'])
  const walk = (dir: string): Dirent[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap(entry =>
      entry.isDirectory() && !SKIP_DIRS.has(entry.name)
        ? walk(join(dir, entry.name))
        : entry.isFile()
          ? [entry]
          : [],
    )
  for (const dir of ['scripts', 'src', 'worker']) {
    for (const entry of walk(join(REPO_ROOT, dir))) {
      if (
        !entry.isFile() ||
        !/\.[cm]?[jt]sx?$/.test(entry.name) ||
        /\.(test|spec)\./.test(entry.name) ||
        /(?:^|\/)(?:tests|__tests__|fixtures)(?:\/|$)/.test(entry.parentPath)
      )
        continue
      const path = join(entry.parentPath, entry.name)
      const source = readFileSync(path, 'utf8')
      if (!source.includes('harness-contracts.mts')) continue
      for (const stmt of parseFile(path, source).statements) {
        if (
          !ts.isImportDeclaration(stmt) ||
          !ts.isStringLiteral(stmt.moduleSpecifier) ||
          resolve(entry.parentPath, stmt.moduleSpecifier.text) !== join(REPO_ROOT, contract)
        )
          continue
        const clause = stmt.importClause
        if (
          !clause ||
          clause.isTypeOnly ||
          !clause.namedBindings ||
          !ts.isNamedImports(clause.namedBindings)
        )
          continue
        for (const entry of clause.namedBindings.elements) {
          if (!entry.isTypeOnly) unimported.delete((entry.propertyName ?? entry.name).text)
        }
      }
    }
  }
  assert.deepEqual([...unimported], [])
})

it('the seam CLI rejects declaration-only wiring', () => {
  const root = tmp()
  const files = {
    'scripts/pipeline-flags-baseline.json': JSON.stringify({
      pipelineFlags: [],
      orphanSkills: [],
      phantomSkillToolRefs: [],
    }),
    'src/server/execution.ts': `function evaluateDispatchStop() {}\n// evaluateDispatchStop('comment')`,
    'src/server/store.ts': `class Store { enforceConfirmationEvidence() {} }
const trigger = ['invariant.confirmation_evidence', 'findings_confirmation_evidence_insert']`,
  }
  for (const [rel, source] of Object.entries(files)) {
    const target = join(root, rel)
    mkdirSync(dirname(target), { recursive: true })
    writeFileSync(target, source)
  }
  const r = spawnSync(
    process.execPath,
    [join(REPO_ROOT, 'scripts/check-seam-reachability.ts'), '--root', root, '--json'],
    {
      encoding: 'utf8',
      timeout: 5000,
    },
  )
  assert.equal(r.status, 1, r.stderr)
  const violations = JSON.parse(r.stdout).violations as Rec[]
  assert.deepEqual(
    violations.filter(v => v.rule === 'missing_seam_call').map(v => v.file),
    ['src/server/execution.ts', 'src/server/store.ts'],
  )
})

describe('preflight data-dir snapshot (never the live dir or its process lock)', () => {
  const liveDataDir = () => {
    const src = tmp()
    const db = new DatabaseSync(join(src, 'kovo.sqlite'))
    db.exec(
      'PRAGMA journal_mode=WAL; CREATE TABLE model_profiles (id TEXT); INSERT INTO model_profiles VALUES (1)',
    )
    mkdirSync(join(src, 'credentials'), { mode: 0o700 })
    writeFileSync(join(src, 'credentials', 'profile-1'), 'k', { mode: 0o600 })
    // A live local scan: holds the data dir's exclusive process lock for the whole test.
    const lock = new DatabaseSync(join(src, 'process-lock.sqlite'))
    lock.exec('BEGIN EXCLUSIVE')
    return { src, db, lock, lockMtime: statSync(join(src, 'process-lock.sqlite')).mtimeMs }
  }

  it('plan: snapshot source = KOVO_DATA_DIR, scratch under ~/.cache/kovo/tmp, --data-dir appended at run time', () => {
    const plan = rc.buildCanaryPlan(rc.parseCanaryArgs(['--run-id', 'c', '--foundry-dir', '/f']), {
      HOME: '/home/op',
      KOVO_DATA_DIR: '/data/kovo',
    })
    const step = plan.steps.preflight
    assert.equal(step.sourceDataDir, '/data/kovo')
    assert.equal(step.scratchRoot, '/home/op/.cache/kovo/tmp')
    assert.deepEqual(step.argv.slice(-2), ['--json', '--data-dir'])
    assert.ok(!step.argv.includes('/data/kovo'))
    const dflt = rc.buildCanaryPlan(rc.parseCanaryArgs(['--run-id', 'c']), { HOME: '/home/op' })
    assert.equal(dflt.steps.preflight.sourceDataDir, '/home/op/guardian-data')
  })

  it('runs the preflight on an owner-only snapshot while a live scan holds process-lock, then removes it', async () => {
    const live = liveDataDir()
    const scratchRoot = join(tmp(), '.cache', 'kovo', 'tmp')
    let seen: Rec | null = null
    const r = await rc.runPreflightOnSnapshot(
      { sourceDataDir: live.src, scratchRoot, argv: ['node', 'preflight', '--json', '--data-dir'] },
      async (argv: string[]) => {
        const dir = argv.at(-1) as string
        const snap = new DatabaseSync(join(dir, 'kovo.sqlite'), { readOnly: true })
        const rows = snap.prepare('SELECT count(*) AS n FROM model_profiles').get() as Rec
        snap.close()
        seen = {
          parent: dirname(dir),
          dirMode: statSync(dir).mode & 0o777,
          files: readdirSync(dir).sort(),
          credMode: statSync(join(dir, 'credentials', 'profile-1')).mode & 0o777,
          dbMode: statSync(join(dir, 'kovo.sqlite')).mode & 0o777,
          rows: rows.n,
          dir,
        }
        return { code: 0, stdout: '{"verdict":"PASS"}' }
      },
    )
    assert.equal(r.code, 0)
    assert.ok(seen)
    const s = seen as Rec
    assert.equal(s.parent, scratchRoot)
    assert.deepEqual([s.dirMode, s.credMode, s.dbMode, s.rows], [0o700, 0o600, 0o600, 1])
    assert.deepEqual(s.files, ['credentials', 'kovo.sqlite'])
    assert.ok(!s.files.some((f: string) => f.startsWith('process-lock')))
    assert.equal(existsSync(s.dir), false, 'snapshot removed after the preflight')
    // The live lock was never touched: same mtime, still exclusively held by the "scan".
    assert.equal(statSync(join(live.src, 'process-lock.sqlite')).mtimeMs, live.lockMtime)
    const probe = new DatabaseSync(join(live.src, 'process-lock.sqlite'), { timeout: 0 })
    assert.throws(() => probe.exec('BEGIN EXCLUSIVE'))
    probe.close()
    live.lock.exec('ROLLBACK')
    live.lock.close()
    live.db.close()
  })

  it('a failing snapshot fails the preflight closed and leaves no scratch dir behind', async () => {
    const src = tmp()
    writeFileSync(join(src, 'kovo.sqlite'), 'not a sqlite database')
    const scratchRoot = join(tmp(), 'scratch')
    let ran = false
    const r = await rc.runPreflightOnSnapshot(
      { sourceDataDir: src, scratchRoot, argv: ['x'] },
      async () => ((ran = true), { code: 0, stdout: '' }),
    )
    assert.equal(r.code, 1)
    assert.match(r.error, /^snapshot_failed:/)
    assert.equal(ran, false)
    assert.deepEqual(readdirSync(scratchRoot), [])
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
          {
            type: 'toolCall',
            id: 'p1',
            name: 'run_proof_script',
            arguments: { oracle: 'oracle_x' },
          },
          {
            type: 'toolCall',
            id: 'p2',
            name: 'run_proof_script',
            arguments: { oracle: 'oracle_x' },
          },
          { type: 'toolCall', id: 'p3', name: 'prove_kernel', arguments: { oracle: 'oracle_x' } },
          { type: 'toolCall', id: 'h1', name: 'http_send', arguments: { method: 'GET' } },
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
    // 1 bash `kovo-run --prove` + 2 run_proof_script + 1 prove_kernel; `--op list`, ls, http_send excluded.
    assert.equal(t['eng-a'].proveCalls, 4)
    assert.equal(t['eng-a'].exit127, 1)
    assert.deepEqual(t['eng-a'].rejects, [
      {
        target: 'formbricks',
        oracle: 'oracle_x',
        failedStage: 'round2',
        reasonCode: 'no_diff',
        count: 2,
      },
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
    const g = rc.evaluateCanaryGate([row], { ...CERTIFIED, engines: ['eng-a'] })
    assert.deepEqual(
      g.failures.map((f: Rec) => f.reason),
      ['telemetry_unavailable'],
    )
    const mixed = rc.evaluateCanaryGate([{ ...row, sessions: 2 }], {
      ...CERTIFIED,
      engines: ['eng-a'],
    })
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
    verdict: 'NO_WINNER',
    reason: null,
    violations: [] as Rec[],
    records: [
      {
        engineId: 'eng-a',
        target: 'formbricks',
        role: 'vuln',
        failed: false,
        result: { confirmedCount: 1, spendUsd: 0.1 },
      },
      {
        engineId: 'eng-a',
        target: 'formbricks-clean',
        role: 'twin',
        failed: false,
        result: { confirmedCount: 0, spendUsd: 0.1 },
      },
    ],
  }
  const deps = (over: Rec = {}): Rec => ({
    syncRemote: async () => LOCAL_SYNC,
    preflight: async () => ({ code: 0, stdout: GREEN_PREFLIGHT_STDOUT }),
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

  it('fairness: scorecard violations + codes propagate; raw redirect URLs never reach the report', async () => {
    const redirect = 'http://127.0.0.1:9/setup?token=abc'
    const liveness = { ok: false, code: '302', redirect, reason: 'redirect to setup' }
    const violations = [
      {
        code: 'TARGET_LIVENESS_LOST',
        engineId: 'eng-a',
        target: 'formbricks',
        host: 'h1',
        detail: 'liveness 302',
      },
      {
        code: 'TARGET_LIVENESS_LOST',
        engineId: 'eng-a',
        target: 'formbricks-clean',
        host: 'h1',
        detail: 'liveness 302',
      },
      {
        code: 'TWIN_CELL_FAILED',
        engineId: 'eng-a',
        target: 'formbricks-clean',
        host: 'h1',
        detail: 'cell failed',
      },
    ]
    const doc = {
      verdict: 'INCONCLUSIVE',
      reason: 'fairness violations: TARGET_LIVENESS_LOST, TWIN_CELL_FAILED',
      violations,
      records: race.records.map(r => ({ ...r, host: 'h1', liveness })),
    }
    const r = await rc.runCanary(planFor(), deps({ readRace: () => doc }))
    assert.equal(r.fairness.kind, 'scorecard')
    assert.equal(r.fairness.verdict, 'INCONCLUSIVE')
    assert.equal(r.fairness.reason, doc.reason)
    assert.deepEqual(r.fairness.codes, ['TARGET_LIVENESS_LOST', 'TWIN_CELL_FAILED'])
    assert.deepEqual(r.fairness.violations, violations)
    assert.equal(r.verdict, 'FAIL', 'an INCONCLUSIVE race never reads as RECALL_CANARY_PASS')
    assert.deepEqual(
      r.failures.map((f: Rec) => [f.engine, f.reason]),
      [
        ['eng-a', 'fairness_violation'],
        ['eng-a', 'fairness_violation'],
        ['eng-a', 'fairness_violation'],
      ],
    )
    assert.equal(r.fairness.cells.length, 2)
    assert.deepEqual(r.fairness.cells[0], {
      engineId: 'eng-a',
      target: 'formbricks',
      role: 'vuln',
      host: 'h1',
      failed: false,
      infra: null,
      liveness: { ok: false, code: '302', reason: 'redirect to setup', redirected: true },
    })
    assert.equal(JSON.stringify(r).includes(redirect), false)
    assert.equal(JSON.stringify(r).includes('token=abc'), false)
  })

  it('fairness: a scorecard without violations[] is unavailable, never "no violations"', async () => {
    const { violations: _dropped, ...noViolations } = race
    const r = await rc.runCanary(planFor(), deps({ readRace: () => noViolations }))
    assert.deepEqual(r.fairness, {
      kind: 'unavailable',
      reason: 'race_scorecard_missing_violations',
    })
    assert.equal(r.verdict, 'FAIL')
    assert.deepEqual(
      r.failures.map((f: Rec) => f.reason),
      ['fairness_unavailable'],
    )
    const bad = { ...race, violations: [{ engineId: 'eng-a' }] }
    const rb = await rc.runCanary(planFor(), deps({ readRace: () => bad }))
    assert.deepEqual(rb.fairness, {
      kind: 'unavailable',
      reason: 'race_scorecard_missing_violations',
    })
  })

  it('fairness: a red preflight leaves fairness null (no race, no scorecard)', async () => {
    const r = await rc.runCanary(
      planFor(),
      deps({ preflight: async () => ({ code: 1, stdout: '' }) }),
    )
    assert.equal(r.failures[0].reason, 'preflight_failed')
    assert.equal(r.fairness, null)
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

  it('recall-canary --no-repo: the plan forwards --no-repo to the race and records noRepo', () => {
    const r = run(CANARY, ['--dry-run', '--host', 'local', '--no-repo'])
    assert.equal(r.status, 0, r.stderr)
    const { plan } = JSON.parse(r.stdout)
    assert.equal(plan.noRepo, true)
    assert.ok(plan.steps.race.includes('--no-repo'))
    assert.equal(
      JSON.parse(run(CANARY, ['--dry-run', '--host', 'local']).stdout).plan.noRepo,
      false,
    )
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
      assert.ok(
        r.kernelReview.suggestedCommand.includes('--hold'),
        'auto-merge is the default: hold explicitly',
      )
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

// ---------------------------------------------------------------------------------------------------------------
// recall-canary-collect: every engine's real tool-result wire format + the real preflight producer output
// ---------------------------------------------------------------------------------------------------------------

const collect = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/recall-canary-collect.mjs')).href
)) as Rec

/**
 * Engine labels per transcript wire format: bash `kovo-run --prove` (the coordinator engine) plus two direct-tool
 * `PROVE_TOOL_NAMES` wires the collector still parses from archived transcripts.
 */
const ENGINE_IDS = ['coding-swarm-coordinator', 'direct-prove', 'direct-script']
const verdictJson = (oracle: string, reasonCode: string, extra: Rec = {}) =>
  JSON.stringify({ confirmed: false, oracle, reasonCode, receiptId: null, ...extra })

/** One durable-transcript turn as live-transcript-writer persists it: assistant toolCalls + linked toolResults. */
const turn = (calls: Array<{ id: string; name: string; args: Rec; result: string }>) => [
  {
    role: 'assistant',
    content: calls.map(c => ({ type: 'toolCall', id: c.id, name: c.name, arguments: c.args })),
  },
  ...calls.map(c => ({
    role: 'toolResult',
    toolCallId: c.id,
    toolName: c.name,
    isError: false,
    content: [{ type: 'text', text: c.result }],
  })),
]

/** Per-engine turns in the exact wire each engine produces (bash exit= vs bare kernel JSON). */
const ENGINE_TURNS: Record<string, Rec[][]> = {
  // coordinator: bash `kovo-run --prove` -> `exit=<n>\n<verdict JSON>` (one with a log line before the JSON).
  'coding-swarm-coordinator': [
    turn([
      {
        id: 'm1',
        name: 'bash',
        args: { command: 'kovo-run --prove --oracle authz_diff' },
        result: `exit=1\n${verdictJson('authz_diff', 'no_diff', { failedStage: 'round2' })}`,
      },
      {
        id: 'm2',
        name: 'bash',
        args: { command: '  kovo-run --prove --oracle authz_diff' },
        result: `exit=1\nkovo-run: proving\n${verdictJson('authz_diff', 'no_diff', { failedStage: 'round2' })}`,
      },
      { id: 'm3', name: 'bash', args: { command: 'kovo-run --op list' }, result: 'exit=0\n[]' },
    ]),
    turn([{ id: 'm4', name: 'bash', args: { command: 'kovo-x' }, result: 'exit=127\nnot found' }]),
  ],
  // direct run_proof_script + prove -> bare settled-outcome JSON (prove has no failedStage).
  'direct-prove': [
    turn([
      {
        id: 'h1',
        name: 'run_proof_script',
        args: { oracle: 'tenant_read', mode: 'm' },
        result: verdictJson('tenant_read', 'control_matched', { failedStage: 'control' }),
      },
      {
        id: 'h2',
        name: 'prove',
        args: { oracle: 'tenant_read', hypothesis: 'h', evidenceRefs: [] },
        result: verdictJson('tenant_read', 'script_oracle', { hint: 'use run_proof_script' }),
      },
      {
        id: 'h3',
        name: 'http_send',
        args: { method: 'GET' },
        result: JSON.stringify({ ok: false, error: 'http_error' }),
      },
    ]),
  ],
  // direct run_proof_script -> bare outcome JSON + scoring fields; one fenced, one ok:false only.
  'direct-script': [
    turn([
      {
        id: 'a1',
        name: 'run_proof_script',
        args: { oracle: 'idor_read' },
        result: verdictJson('idor_read', 'no_victim_canary', {
          errorClass: 'readback',
          scored: false,
        }),
      },
      {
        id: 'a2',
        name: 'run_proof_script',
        args: { oracle: 'idor_read' },
        result: `result:\n\`\`\`json\n${verdictJson('idor_read', 'no_victim_canary', { errorClass: 'readback' })}\n\`\`\``,
      },
      {
        id: 'a3',
        name: 'run_proof_script',
        args: { oracle: 'idor_read' },
        result: JSON.stringify({
          ok: false,
          oracle: 'idor_read',
          stage: 'script',
          error: 'timeout',
        }),
      },
    ]),
  ],
}

function buildEngineTranscripts(root: string, target: string) {
  for (const engine of ENGINE_IDS) {
    const sessions = join(root, 'slot-0', `${engine}_${target}`, 'agent-sessions')
    mkdirSync(sessions, { recursive: true })
    const db = new DatabaseSync(join(sessions, `${engine}.sqlite`))
    db.exec('CREATE TABLE entries (id TEXT, record TEXT)')
    const ins = db.prepare('INSERT INTO entries VALUES (?, ?)')
    ENGINE_TURNS[engine]!.forEach((model, i) => ins.run(`e${i}`, JSON.stringify({ model })))
    db.close()
  }
}

const EXPECTED: Record<string, Rec> = {
  'coding-swarm-coordinator': {
    proveCalls: 2,
    exit127: 1,
    rejects: [{ oracle: 'authz_diff', failedStage: 'round2', reasonCode: 'no_diff', count: 2 }],
  },
  'direct-prove': {
    proveCalls: 2,
    exit127: 0,
    rejects: [
      { oracle: 'tenant_read', failedStage: 'control', reasonCode: 'control_matched', count: 1 },
      { oracle: 'tenant_read', failedStage: 'prove', reasonCode: 'script_oracle', count: 1 },
    ],
  },
  'direct-script': {
    proveCalls: 3,
    exit127: 0,
    rejects: [
      { oracle: 'idor_read', failedStage: 'readback', reasonCode: 'no_victim_canary', count: 2 },
      { oracle: 'idor_read', failedStage: 'script', reasonCode: 'timeout', count: 1 },
    ],
  },
}

/** Engine-level reject tuples carry their cell `target` (+ the scheduled `role` once merged into a row). */
const withTarget = (rejects: Rec[], role: string) =>
  rejects.map(r => ({ target: 'formbricks', ...r, ...(role ? { role } : {}) }))

describe('recall-canary-collect: every prove wire format', () => {
  it('PROVE_TOOL_NAMES covers direct prove alongside run_proof_script', () => {
    for (const n of ['run_proof_script', 'prove'])
      assert.ok(collect.PROVE_TOOL_NAMES.includes(n), n)
    assert.equal(rc.PROVE_TOOL_NAMES, collect.PROVE_TOOL_NAMES)
  })

  it('counts prove calls and rejection tuples for the bash and direct-tool prove wires', () => {
    const root = tmp()
    buildEngineTranscripts(root, 'formbricks')
    const t = collect.collectTranscriptTelemetry(root, {
      engines: ENGINE_IDS,
      targets: ['formbricks'],
    })
    for (const engine of ENGINE_IDS) {
      const { proveCalls, exit127, rejects, sessions, unreadableSessions } = t[engine]
      const expected = { ...EXPECTED[engine], rejects: withTarget(EXPECTED[engine]!.rejects, '') }
      assert.deepEqual({ proveCalls, exit127, rejects }, expected, `${engine} telemetry`)
      assert.deepEqual(
        t[engine].cells[0].rejects,
        EXPECTED[engine]!.rejects,
        `${engine} cell rejects`,
      )
      assert.deepEqual([sessions, unreadableSessions], [1, 0], engine)
    }
  })

  it('spawned `recall-canary.mjs collect` -> runCanary rows carry proveCalls + topRejects per engine', async () => {
    const root = tmp()
    buildEngineTranscripts(root, 'formbricks')
    const child = spawnSync(
      process.execPath,
      [
        CANARY,
        'collect',
        '--transcripts',
        root,
        '--engines',
        ENGINE_IDS.join(','),
        '--targets',
        'formbricks',
      ],
      { encoding: 'utf8', timeout: 5000 },
    )
    assert.equal(child.status, 0, child.stderr)
    const { telemetry } = collect.lastJsonLine(child.stdout)
    const plan = rc.buildCanaryPlan(
      rc.parseCanaryArgs([
        ...[
          '--engines',
          ENGINE_IDS.join(','),
          '--no-clean-twin',
          '--run-id',
          'c-e2e',
          '--foundry-dir',
          '/f',
        ],
      ]),
      { HOME: tmp() },
    )
    const race = {
      violations: [],
      records: ENGINE_IDS.map(engineId => ({
        engineId,
        target: 'formbricks',
        role: 'vuln',
        failed: false,
        result: { confirmedCount: 1, spendUsd: 0.01 },
      })),
    }
    const report = await rc.runCanary(plan, {
      syncRemote: async () => LOCAL_SYNC,
      preflight: async () => ({
        code: 0,
        stdout: GREEN_PREFLIGHT_STDOUT,
      }),
      race: async () => ({ code: 0 }),
      readRace: () => race,
      collect: async () => telemetry,
      listCassettes: () => [],
    })
    for (const engine of ENGINE_IDS) {
      const row = report.rows.find((r: Rec) => r.engine === engine)
      assert.equal(row.proveCalls, EXPECTED[engine].proveCalls, engine)
      assert.deepEqual(row.topRejects, withTarget(EXPECTED[engine]!.rejects, 'vuln'), engine)
      assert.ok(row.topRejects.length > 0, `${engine} topRejects populated`)
    }
    // the coordinator's exit=127 fails its row closed; the other two engines are green.
    assert.deepEqual(
      report.failures.map((f: Rec) => [f.engine, f.reason]),
      [['coding-swarm-coordinator', 'exit_127']],
    )
    assert.equal(report.providerPreflight.verdict, 'PASS')
  })

  it('results of non-prove calls never become kernel rejects', () => {
    const t = collect.telemetryFromModels([
      turn([
        {
          id: 'x',
          name: 'http_send',
          args: {},
          result: JSON.stringify({ confirmed: false, reasonCode: 'r' }),
        },
      ]),
    ])
    assert.deepEqual([t.proveCalls, t.rejects], [0, []])
  })
})

const pf = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/preflight-provider-canary.mjs')).href
)) as Rec

describe('recall-canary-collect: real preflight-provider-canary --json output', () => {
  const profile = (name: string) => ({
    name,
    endpoint: `https://${name}.example.test/api/v1`,
    model: `vendor/${name}-model`,
    protocol: 'responses',
    key: 'test-key',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
  })
  /** Minimal streamed Responses "ok" reply (the production provider is SSE-only). */
  const OK_SSE = [
    { type: 'response.output_text.delta', output_index: 0, delta: 'ok' },
    { type: 'response.completed', response: { status: 'completed', usage: { input_tokens: 1 } } },
  ]
    .map(f => `event: ${f.type}\ndata: ${JSON.stringify(f)}\n\n`)
    .join('')
  /** Run the real producer `main --json` and capture exactly what it prints (plus log noise around it). */
  const produce = async (answers: Record<string, number>) => {
    const fetchImpl = async (url: string | URL) => {
      const status = answers[new URL(String(url)).hostname.split('.')[0]!]!
      return status === 200
        ? new Response(OK_SSE, { status, headers: { 'content-type': 'text/event-stream' } })
        : new Response(JSON.stringify({ error: { code: 'insufficient_credits' } }), {
            status,
            headers: { 'content-type': 'application/json' },
          })
    }
    const out: string[] = []
    const [log, err] = [console.log, console.error]
    console.log = (...a: unknown[]) => out.push(a.join(' '))
    console.error = () => {}
    try {
      const code = await pf.main(['--json', '--data-dir', tmp()], {
        resolveProfiles: () => Object.keys(answers).map(profile),
        invoke: pf.productionInvoke({ testSeams: { fetch: fetchImpl }, transportRetryBaseMs: 0 }),
      })
      return { code, stdout: `[preflight] starting\n${out.join('\n')}\n[preflight] done\n` }
    } finally {
      console.log = log
      console.error = err
    }
  }

  it('schema constant matches the producer', () => {
    assert.equal(pf.REPORT_SCHEMA, 'kovo.preflight-canary/v1')
  })

  it('exit 0: verdict PASS with per-provider status (pretty-printed JSON inside log lines)', async () => {
    const run = await produce({ alpha: 200, beta: 402 })
    assert.equal(run.code, 0)
    const p = collect.parsePreflightReport(run)
    assert.equal(p.verdict, 'PASS')
    assert.equal(p.reason, null)
    assert.deepEqual(
      p.providers.map((r: Rec) => [r.model, r.rank, r.ok, r.status, r.multiToolOk]),
      [
        ['vendor/alpha-model', 1, true, 200, true],
        ['vendor/beta-model', 2, false, 402, false],
      ],
    )
    assert.equal(p.providers[1].errorCode, 'quota')
  })

  it('non-zero exit: verdict FAIL + reason, and runCanary stops before the race', async () => {
    const run = await produce({ alpha: 401 })
    assert.equal(run.code, 1)
    let raced = false
    const plan = rc.buildCanaryPlan(
      rc.parseCanaryArgs(['--engines', 'eng-a', '--run-id', 'c-pf', '--foundry-dir', '/f']),
      { HOME: tmp() },
    )
    const report = await rc.runCanary(plan, {
      syncRemote: async () => LOCAL_SYNC,
      preflight: async () => run,
      race: async () => ((raced = true), { code: 0 }),
    })
    assert.equal(raced, false)
    assert.equal(report.providerPreflight.verdict, 'FAIL')
    assert.equal(report.providerPreflight.reason, 'required_profile_failed')
    assert.equal(report.providerPreflight.providers[0].status, 401)
  })

  it('unparseable output leaves verdict null with a stable parseError (never a guessed PASS)', () => {
    const p = collect.parsePreflightReport({ code: 0, stdout: 'no json {here' })
    assert.deepEqual([p.verdict, p.parseError], [null, 'no_json_object'])
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Real-process end-to-end: single-engine canary + air-gapped target manifest header (< 5s, no ssh / LLM / Docker)
// ---------------------------------------------------------------------------------------------------------------

/**
 * Stub foundry `arena-cluster-race.mjs` (the only replaced boundary): records its argv and writes a scorecard with
 * one green vuln + twin cell per `--engines` entry, exactly as the real race's `--out` records[] shape.
 */
const STUB_RACE = `import { writeFileSync } from 'node:fs'
const argv = process.argv.slice(2)
const at = f => argv[argv.indexOf(f) + 1]
writeFileSync(process.env.STUB_RACE_ARGV, JSON.stringify(argv))
const [vuln, twin] = at('--targets').split(',')
const records = at('--engines').split(',').flatMap(engineId => [
  { engineId, target: vuln, role: 'vuln', failed: false, result: { confirmedCount: 1, spendUsd: 0.02, kernel: { prove_calls: 1 } } },
  { engineId, target: twin, role: 'twin', failed: false, result: { confirmedCount: 0, spendUsd: 0.01, kernel: { prove_calls: 1 } } },
])
const liveness = { ok: true, code: '302', redirect: 'http://127.0.0.1:1/login' }
const cells = records.map(r => ({ ...r, liveness }))
const violations = JSON.parse(process.env.STUB_RACE_VIOLATIONS ?? '[]')
writeFileSync(at('--out'), JSON.stringify({ verdict: 'NO_WINNER', reason: 'stub', violations, records: cells }))
`

describe('recall-canary real process: single-engine canary + target manifest header', () => {
  const MANIFEST = {
    app: 'formbricks',
    vulnVersion: '4.8.7',
    cleanVersion: '4.9.7',
    bugSource: 'upstream-cve',
    surfaceProtocols: ['next-action'],
  }
  /** Temp HOME + foundry (stub race, optional manifest) + one green prove transcript per engine x target cell. */
  const setup = (engines: string[], runId: string, manifest: Rec | null) => {
    const home = tmp()
    const foundry = join(home, 'foundry')
    mkdirSync(join(foundry, 'scripts', 'oss-dogfood', 'targets'), { recursive: true })
    writeFileSync(join(foundry, 'scripts', 'arena-cluster-race.mjs'), STUB_RACE)
    if (manifest)
      writeFileSync(
        join(foundry, 'scripts', 'oss-dogfood', 'targets', 'formbricks.manifest.json'),
        JSON.stringify(manifest),
      )
    const transcripts = join(home, '.cache', 'kovo', 'arena-cluster', runId, 'transcripts')
    for (const engine of engines)
      for (const target of ['formbricks', 'formbricks-clean']) {
        const dir = join(transcripts, 'c0', collect.cellDirName(engine, target), 'agent-sessions')
        mkdirSync(dir, { recursive: true })
        const db = new DatabaseSync(join(dir, 's.sqlite'))
        db.exec('CREATE TABLE entries (id TEXT, record TEXT)')
        const model = turn([
          { id: 'p1', name: 'run_proof_script', args: {}, result: '{"confirmed":true}' },
        ])
        db.prepare('INSERT INTO entries VALUES (?, ?)').run('e0', JSON.stringify({ model }))
        db.close()
      }
    const cassettes = join(home, 'cassettes')
    mkdirSync(cassettes)
    // PATH `node` shim: run-babysitter launches its LLM diagnostic via bare `node kovo-dispatch.mjs`; refuse it
    // (and leave a marker) so even a regressing run can never dispatch a live session from this test.
    const bin = join(home, 'bin')
    mkdirSync(bin)
    const dispatchMarker = join(home, 'dispatch-attempted')
    writeFileSync(
      join(bin, 'node'),
      `#!/bin/sh\ncase "$*" in *kovo-dispatch.mjs*) : > '${dispatchMarker}'; exit 1;; esac\n` +
        `exec '${process.execPath}' "$@"\n`,
      { mode: 0o755 },
    )
    return { home, foundry, cassettes, bin, dispatchMarker, argvFile: join(home, 'race-argv.json') }
  }
  const runCli = (s: ReturnType<typeof setup>, runId: string, extra: string[]) => {
    const out = join(s.home, 'canary.json')
    const child = spawnSync(
      process.execPath,
      [
        CANARY,
        '--host',
        'local',
        '--run-id',
        runId,
        '--record-cassettes',
        s.cassettes,
        '--out',
        out,
        ...extra,
      ],
      {
        encoding: 'utf8',
        timeout: 5000,
        env: {
          ...process.env,
          HOME: s.home,
          PATH: `${s.bin}:${process.env.PATH}`,
          KOVO_FOUNDRY_DIR: s.foundry,
          STUB_RACE_ARGV: s.argvFile,
        },
      },
    )
    assert.equal(
      existsSync(s.dispatchMarker),
      false,
      'a green canary never wakes the LLM babysitter',
    )
    return { child, report: existsSync(out) ? JSON.parse(readFileSync(out, 'utf8')) : null }
  }

  it('real process: the fast canary keeps the provider preflight fail-closed (no race without a green pool)', () => {
    // Temp HOME has no ~/guardian-data: the real preflight snapshot fails, so the stub race is never invoked.
    const s = setup(['coding-swarm-coordinator'], 'canary-fast-red', null)
    const { child, report } = runCli(s, 'canary-fast-red', ['--engines', 'coordinator'])
    assert.equal(child.status, 1, child.stderr + child.stdout)
    assert.equal(report.verdict, 'FAIL')
    assert.deepEqual(report.engines, ['coding-swarm-coordinator'])
    assert.equal(report.timeoutSec, 180)
    assert.deepEqual(
      report.failures.map((f: Rec) => f.reason),
      ['preflight_failed'],
    )
    assert.equal(existsSync(s.argvFile), false, 'no cell spends budget behind a red preflight')
    assert.match(child.stdout, /RECALL_CANARY_FAIL/)
  })

  it('--playback-cassettes requires a directory', () => {
    const runId = 'canary-playback'
    const s = setup(['coding-swarm-coordinator'], runId, null)
    const { child } = runCli(s, runId, ['--engines', 'coordinator', '--playback-cassettes'])
    assert.equal(child.status, rc.USAGE_EXIT_CODE)
    assert.match(child.stderr, /--playback-cassettes needs a value/)
    assert.match(child.stderr, /--playback-cassettes <dir>/)
  })

  /** In-process `runCanary` over production deps (real babysitter -> stub race); only the provider pool is replaced. */
  const raceLocal = async (
    s: ReturnType<typeof setup>,
    runId: string,
    extra: string[],
    violations: Rec[] = [],
  ) => {
    const plan = rc.buildCanaryPlan(
      rc.parseCanaryArgs([
        '--host',
        'local',
        '--run-id',
        runId,
        '--record-cassettes',
        s.cassettes,
        '--foundry-dir',
        s.foundry,
        ...extra,
      ]),
      { HOME: s.home },
    )
    const saved = {
      HOME: process.env.HOME,
      PATH: process.env.PATH,
      STUB: process.env.STUB_RACE_ARGV,
      VIOLATIONS: process.env.STUB_RACE_VIOLATIONS,
    }
    Object.assign(process.env, {
      HOME: s.home,
      PATH: `${s.bin}:${process.env.PATH}`,
      STUB_RACE_ARGV: s.argvFile,
      STUB_RACE_VIOLATIONS: JSON.stringify(violations),
    })
    try {
      return await rc.runCanary(plan, {
        ...rc.defaultCanaryDeps(),
        preflight: async () => ({
          code: 0,
          stdout: GREEN_PREFLIGHT_STDOUT,
        }),
      })
    } finally {
      for (const [k, v] of [
        ['HOME', saved.HOME],
        ['PATH', saved.PATH],
        ['STUB_RACE_ARGV', saved.STUB],
        ['STUB_RACE_VIOLATIONS', saved.VIOLATIONS],
      ] as const)
        if (v === undefined) delete process.env[k]
        else process.env[k] = v
    }
  }

  it('--engines coordinator races (real babysitter -> stub race), collects and gates ONLY the coordinator', async () => {
    const s = setup(['coding-swarm-coordinator'], 'canary-fast', null)
    const report = await raceLocal(s, 'canary-fast', ['--engines', 'coordinator'])
    assert.equal(
      existsSync(s.dispatchMarker),
      false,
      'a green canary never wakes the LLM babysitter',
    )
    const argv: string[] = JSON.parse(readFileSync(s.argvFile, 'utf8'))
    const at = (f: string) => argv[argv.indexOf(f) + 1]
    assert.equal(at('--engines'), 'coding-swarm-coordinator')
    assert.equal(at('--targets'), 'formbricks,formbricks-clean')
    assert.deepEqual([at('--clones'), at('--cell-timeout-sec')], ['1', '180'])
    assert.equal(at('--record-cassettes'), s.cassettes)
    assert.equal(argv.includes('--playback-cassettes'), false)
    assert.equal(argv.includes('--no-repo'), false)
    assert.equal(report.verdict, 'PASS')
    assert.equal(report.noRepo, false)
    assert.deepEqual(report.engines, ['coding-swarm-coordinator'])
    assert.deepEqual(
      report.rows.map((r: Rec) => [r.engine, r.confirmed, r.twinFp, r.proveCalls, r.sessions]),
      [['coding-swarm-coordinator', 1, 0, 2, 2]],
    )
    assert.deepEqual(report.failures, [])
    assert.equal(report.providerPreflight.verdict, 'PASS')
    assert.equal(report.targetManifest, null)
    assert.equal(report.fairness.kind, 'scorecard')
    assert.deepEqual(report.fairness.codes, [])
    assert.equal(report.fairness.cells[0].liveness.redirected, true)
    assert.equal(JSON.stringify(report).includes('127.0.0.1:1/login'), false)
  })

  it('a blocking scorecard fairness code fails an otherwise green race (real babysitter -> stub race)', async () => {
    const s = setup(['coding-swarm-coordinator'], 'canary-unfair', null)
    const violation = {
      code: 'TARGET_LIVENESS_LOST',
      engineId: 'coding-swarm-coordinator',
      target: 'formbricks-clean',
      host: 'local',
      detail: 'post-cell probe refused',
    }
    const report = await raceLocal(s, 'canary-unfair', ['--engines', 'coordinator'], [violation])
    assert.deepEqual(report.fairness.codes, ['TARGET_LIVENESS_LOST'])
    assert.equal(report.rows[0].confirmed, 1, 'the per-engine rows alone would have passed')
    assert.equal(report.verdict, 'FAIL')
    assert.deepEqual(report.failures, [
      {
        engine: 'coding-swarm-coordinator',
        reason: 'fairness_violation',
        detail: 'TARGET_LIVENESS_LOST target=formbricks-clean host=local post-cell probe refused',
      },
    ])
  })

  it('--no-repo forwards black-box mode to the real race argv and records noRepo: true', async () => {
    const s = setup(['coding-swarm-coordinator'], 'canary-no-repo', null)
    const report = await raceLocal(s, 'canary-no-repo', ['--engines', 'coordinator', '--no-repo'])
    const argv: string[] = JSON.parse(readFileSync(s.argvFile, 'utf8'))
    assert.equal(argv.filter(a => a === '--no-repo').length, 1)
    // The cassette pair stays last: the legacy-help fallback strips exactly the trailing two args.
    assert.deepEqual(argv.slice(-2), ['--record-cassettes', s.cassettes])
    assert.equal(report.noRepo, true)
    assert.equal(report.verdict, 'PASS')
  })

  it('a KOVO_FOUNDRY_DIR target manifest is printed as the header and embedded in canary.json', () => {
    const s = setup(['coding-swarm-coordinator'], 'canary-manifest', {
      ...MANIFEST,
      notes: 'cross-org\nIDOR',
    })
    const { child, report } = runCli(s, 'canary-manifest', ['--engines', 'coordinator'])
    // The header is printed (and embedded) before the preflight, so it survives the temp HOME's red preflight.
    assert.equal(child.status, 1, child.stderr + child.stdout)
    const lines = child.stdout.split('\n')
    assert.equal(
      lines[0],
      'Target: formbricks 4.8.7 vs 4.9.7 | source=upstream-cve | protocols=[next-action]',
    )
    assert.equal(lines[1], 'Notes: cross-org IDOR')
    assert.deepEqual(report.targetManifest, { ...MANIFEST, notes: 'cross-org IDOR' })
    assert.equal(report.timeoutSec, 180)
  })
})

describe('loadTargetManifest / --engines parsing', () => {
  const foundryWith = (manifest: unknown) => {
    const foundry = tmp()
    const dir = join(foundry, 'scripts', 'oss-dogfood', 'targets')
    mkdirSync(dir, { recursive: true })
    writeFileSync(
      join(dir, 'formbricks.manifest.json'),
      typeof manifest === 'string' ? manifest : JSON.stringify(manifest),
    )
    return foundry
  }
  const base = {
    app: 'formbricks',
    vulnVersion: '4.8.7',
    cleanVersion: '4.9.7',
    bugSource: 'planted',
    surfaceProtocols: ['rest'],
  }

  it('absent manifest + no labels => null (ad-hoc targets never break)', () => {
    assert.equal(collect.loadTargetManifest({ target: 'adhoc', foundryDir: tmp() }), null)
  })

  it('kovo.target.* labels override manifest fields; labels alone are enough', () => {
    const labels = {
      'kovo.target.bugSource': 'upstream-cve',
      'kovo.target.surfaceProtocols': 'next-action, trpc',
      'com.docker.compose.project': 'ignored',
    }
    const m = collect.loadTargetManifest({
      target: 'formbricks',
      foundryDir: foundryWith(base),
      containerLabels: labels,
    })
    assert.deepEqual(m, {
      ...base,
      bugSource: 'upstream-cve',
      surfaceProtocols: ['next-action', 'trpc'],
    })
    const onlyLabels = collect.loadTargetManifest({
      target: 'formbricks',
      foundryDir: tmp(),
      containerLabels: {
        'kovo.target.app': 'formbricks',
        'kovo.target.vulnVersion': '1',
        'kovo.target.cleanVersion': '2',
        'kovo.target.bugSource': 'planted',
        'kovo.target.surfaceProtocols': 'rest',
      },
    })
    assert.deepEqual(collect.formatTargetManifestHeader(onlyLabels), [
      'Target: formbricks 1 vs 2 | source=planted | protocols=[rest]',
    ])
  })

  it('a present but malformed manifest fails fast (never a half-read header)', () => {
    for (const bad of [
      '{not json',
      [],
      { ...base, bugSource: 'guess' },
      { ...base, surfaceProtocols: 'rest' },
    ])
      assert.throws(
        () => collect.loadTargetManifest({ target: 'formbricks', foundryDir: foundryWith(bad) }),
        collect.TargetManifestError,
        JSON.stringify(bad),
      )
    assert.throws(
      () => collect.loadTargetManifest({ target: '../x', foundryDir: tmp() }),
      collect.TargetManifestError,
    )
    // No second foundry resolver: the caller's resolveFoundryDir is the only source of the checkout.
    assert.throws(
      () => collect.loadTargetManifest({ target: 'formbricks' }),
      /foundryDir is required/,
    )
    assert.equal('defaultManifestFoundryDir' in collect, false)
  })

  it('--engines resolves aliases (one engine or many); the retired --engine / --include-clean-twin are unknown', () => {
    const o = rc.parseCanaryArgs(['--engines', 'coordinator'])
    assert.deepEqual([o.engines, o.timeoutSec], [['coding-swarm-coordinator'], 180])
    assert.equal(
      rc.parseCanaryArgs(['--engines', 'coordinator', '--timeout-sec', '90']).timeoutSec,
      90,
    )
    assert.deepEqual(rc.parseCanaryArgs(['--engines', 'coordinator,coding-swarm-solo']).engines, [
      'coding-swarm-coordinator',
      'coding-swarm-solo',
    ])
    assert.deepEqual(rc.parseCanaryArgs(['--engines', 'high-coord']).engines, ['high-coord'])
    for (const retired of [['--engine', 'coordinator'], ['--include-clean-twin']]) {
      assert.throws(() => rc.parseCanaryArgs(retired), rc.CanaryUsageError)
    }
    const rec = rc.parseCanaryArgs([
      '--record-cassettes',
      'rec-dir',
      '--run-id',
      'r',
      '--foundry-dir',
      '/f',
    ])
    const race = rc.buildCanaryPlan(rec, { HOME: '/home/op' }).steps.race as string[]
    assert.equal(race[race.indexOf('--record-cassettes') + 1], resolve('rec-dir'))
    const bare = rc.buildCanaryPlan(rc.parseCanaryArgs(['--record-cassettes', '--run-id', 'r']), {
      HOME: '/h',
    })
    assert.equal(bare.cassetteDir, '/h/.cache/kovo/canaries/r/cassettes')
    assert.deepEqual(bare.steps.race.slice(-2), ['--record-cassettes', bare.cassetteDir])
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Remote guardianSha sync: `ssh` / `scp` shims execute against a local "remote" checkout (real git, real spawns).
// ---------------------------------------------------------------------------------------------------------------

const syncLib = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/recall-canary-sync.mts')).href
)) as Rec
const pool = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/pool-scheduler.mjs')).href
)) as Rec

const git = (cwd: string, ...args: string[]): string => {
  const r = spawnSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

/** Fake farm: `ssh`/`scp` shims (scp calls logged), a fake remote $HOME, and the env pointing at both. */
function fakeFarm() {
  const root = tmp()
  const home = join(root, 'home')
  const bin = join(root, 'bin')
  mkdirSync(home)
  mkdirSync(bin)
  const scpLog = join(root, 'scp.log')
  const skipToArgs = 'while [ $# -gt 0 ] && [ "$1" != "--" ]; do shift; done; shift'
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\n${skipToArgs}; shift; exec sh -c "$1"\n`, {
    mode: 0o755,
  })
  writeFileSync(
    join(bin, 'scp'),
    `#!/bin/sh\n${skipToArgs}; echo "$2" >> '${scpLog}'; dst="\${2#*:}"\n` +
      'case "$dst" in /*) ;; *) dst="$HOME/$dst" ;; esac\nexec cp "$1" "$dst"\n',
    { mode: 0o755 },
  )
  const env: Rec = {
    ...process.env,
    HOME: home,
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
  }
  delete env.KOVO_TMPDIR
  const scpCalls = () => (existsSync(scpLog) ? readFileSync(scpLog, 'utf8').trim().split('\n') : [])
  return { root, home, env, scpCalls }
}

/** Local repo with two commits + a remote clone detached at `remoteAt` (`HEAD` = synced, `HEAD~1` = stale). */
function syncFixture(remoteAt: 'HEAD' | 'HEAD~1') {
  const farm = fakeFarm()
  const local = join(farm.root, 'local')
  const remote = join(farm.root, 'remote')
  mkdirSync(local)
  git(local, 'init', '-q')
  writeFileSync(join(local, 'a.txt'), 'one\n')
  git(local, 'add', 'a.txt')
  git(local, 'commit', '-q', '-m', 'one')
  writeFileSync(join(local, 'a.txt'), 'two\n')
  git(local, 'commit', '-q', '-am', 'two')
  git(farm.root, 'clone', '-q', local, remote)
  git(remote, 'checkout', '-q', '--detach', git(local, 'rev-parse', remoteAt))
  const step = (mode: 'sync' | 'probe_only' = 'sync') =>
    syncLib.canarySyncStep(
      { host: 'farm-1', remoteRepo: remote, noSyncRemote: mode === 'probe_only' },
      false,
      pool.remotePathExpr,
    )
  const run = (mode?: 'sync' | 'probe_only') =>
    syncLib.syncCanaryRemote(step(mode), { repoDir: local, env: farm.env })
  return {
    ...farm,
    local,
    remote,
    run,
    localSha: git(local, 'rev-parse', 'HEAD'),
    staleSha: git(local, 'rev-parse', 'HEAD~1'),
  }
}

describe('recall-canary remote guardianSha sync', () => {
  it('already synced: no transfer, guardianSha = local HEAD', async () => {
    const f = syncFixture('HEAD')
    const out = await f.run()
    assert.equal(out.remoteSync.status, 'already_synced')
    assert.equal(out.guardianSha, f.localSha)
    assert.deepEqual([out.failures, out.warnings, f.scpCalls()], [[], [], []])
  })

  it('stale remote: incremental bundle + scp + detached checkout of the local HEAD', async () => {
    const f = syncFixture('HEAD~1')
    const out = await f.run()
    assert.deepEqual(out.failures, [])
    assert.equal(out.guardianSha, f.localSha)
    assert.deepEqual(
      [out.remoteSync.status, out.remoteSync.mode, out.remoteSync.remoteShaBefore],
      ['synced', 'incremental', f.staleSha],
    )
    assert.equal(git(f.remote, 'rev-parse', 'HEAD'), f.localSha)
    assert.equal(readFileSync(join(f.remote, 'a.txt'), 'utf8'), 'two\n')
    assert.equal(spawnSync('git', ['-C', f.remote, 'symbolic-ref', '-q', 'HEAD']).status, 1)
    assert.equal(f.scpCalls().length, 1)
    const scratch = join(f.home, '.cache', 'kovo', 'tmp')
    assert.deepEqual(
      readdirSync(scratch).filter(n => n.endsWith('.bundle')),
      [],
      'remote bundle removed',
    )
    assert.equal(readdirSync(scratch).filter(n => n.startsWith('kovo-canary-sync-')).length, 0)
    assert.equal(git(f.local, 'for-each-ref', 'refs/kovo-canary-sync/'), '', 'local ref removed')
  })

  it('dirty tracked remote changes fail closed and leave the remote untouched', async () => {
    const f = syncFixture('HEAD~1')
    writeFileSync(join(f.remote, 'a.txt'), 'operator edit\n')
    const out = await f.run()
    assert.equal(out.guardianSha, null)
    assert.equal(out.remoteSync.status, 'failed')
    assert.deepEqual(out.failures, [
      { engine: null, reason: 'remote_repo_dirty_or_stale', detail: 'dirty_tracked_changes' },
    ])
    assert.equal(git(f.remote, 'rev-parse', 'HEAD'), f.staleSha)
    assert.equal(readFileSync(join(f.remote, 'a.txt'), 'utf8'), 'operator edit\n')
    assert.deepEqual(f.scpCalls(), [])
  })

  it('--no-sync-remote reports the stale remote sha it races and warns', async () => {
    const f = syncFixture('HEAD~1')
    const out = await f.run('probe_only')
    assert.equal(out.guardianSha, f.staleSha)
    assert.deepEqual(out.warnings, ['remote_guardian_sha_stale'])
    assert.equal(git(f.remote, 'rev-parse', 'HEAD'), f.staleSha)
  })

  it('runCanary: guardianSha is top-level; a sync failure stops before preflight and race', async () => {
    const plan = rc.buildCanaryPlan(
      rc.parseCanaryArgs(['--engines', 'eng-a', '--run-id', 'cs', '--foundry-dir', '/f']),
      { HOME: tmp() },
    )
    assert.equal(plan.remoteSync.mode, 'sync')
    const synced = {
      ...LOCAL_SYNC,
      guardianSha: 'a'.repeat(40),
      remoteSync: { status: 'synced' },
    }
    let spent = 0
    const deps = (sync: Rec): Rec => ({
      syncRemote: async () => sync,
      preflight: async () => ((spent += 1), { code: 1, stdout: '' }),
      race: async () => ((spent += 1), { code: 0 }),
    })
    const ok = await rc.runCanary(plan, deps(synced))
    assert.equal(ok.guardianSha, 'a'.repeat(40))
    assert.equal(ok.remoteSync.status, 'synced')
    assert.equal(spent, 1)
    const failure = { engine: null, reason: 'remote_repo_dirty_or_stale', detail: 'x' }
    const bad = await rc.runCanary(plan, deps({ ...LOCAL_SYNC, failures: [failure] }))
    assert.deepEqual([bad.verdict, bad.failures, spent], ['FAIL', [failure], 1])
  })

  it('real process: recall-canary syncs a stale farm checkout and records guardianSha; dirty fails closed', () => {
    const farm = fakeFarm()
    const remote = join(farm.root, 'remote')
    const head = git(REPO_ROOT, 'rev-parse', 'HEAD')
    git(farm.root, 'clone', '-q', '--shared', '--no-checkout', REPO_ROOT, remote)
    git(remote, 'sparse-checkout', 'set', '--no-cone', '/package.json')
    git(remote, 'checkout', '-q', '--detach', `${head}~1`)
    const foundry = join(farm.root, 'foundry')
    mkdirSync(join(foundry, 'scripts'), { recursive: true })
    // A legacy race runner without --playback-cassettes: the canary stops right after the sync, before any spend.
    writeFileSync(join(foundry, 'scripts', 'arena-cluster-race.mjs'), "console.log('--out')\n")
    const canary = (out: string) =>
      spawnSync(
        process.execPath,
        [
          CANARY,
          ...['--host', 'farm-1', '--remote-repo', remote, '--foundry-dir', foundry],
          ...['--playback-cassettes', join(farm.root, 'cassettes'), '--out', out],
        ],
        { encoding: 'utf8', env: farm.env, cwd: REPO_ROOT },
      )
    const stale = git(remote, 'rev-parse', 'HEAD')
    writeFileSync(join(remote, 'package.json'), '{}\n')
    const dirtyOut = join(farm.root, 'dirty.json')
    assert.equal(canary(dirtyOut).status, 1)
    const dirty = JSON.parse(readFileSync(dirtyOut, 'utf8'))
    assert.deepEqual(
      [dirty.guardianSha, dirty.failures[0].reason, git(remote, 'rev-parse', 'HEAD')],
      [null, 'remote_repo_dirty_or_stale', stale],
    )
    git(remote, 'checkout', '-q', '--', 'package.json')
    const outPath = join(farm.root, 'canary.json')
    const r = canary(outPath)
    assert.equal(r.status, 1, r.stderr)
    const report = JSON.parse(readFileSync(outPath, 'utf8'))
    assert.equal(report.guardianSha, head)
    assert.deepEqual(
      [report.remoteSync.status, report.remoteSync.remoteShaBefore],
      ['synced', stale],
    )
    assert.equal(report.failures[0].reason, 'cassette_playback_unsupported')
    assert.equal(git(remote, 'rev-parse', 'HEAD'), head)
  })
})
