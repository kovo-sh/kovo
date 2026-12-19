/**
 * Real-process E2Es for real-world recall on `~/runs/kovo-north-star.md`: the real `scripts/recall-cliff-detector.mts`
 * snapshot renders through `scripts/sync-priorities.mjs` (scripts/lib/north-star-recall.mts), the live org-bench
 * scoreboard headline lands in `<pino-facts>` and Section 1 even when the funnel snapshot is a Foundry hook wrapper
 * with no stage totals, a coordinator host reads an empty local scoreboard's farm twin over a PATH `ssh` shim under a
 * hard timeout, and the hook's detector invocation (`--json`, no `--death-map`) exits 0.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { writeRecallCorpusManifest } from './helpers/recall-corpus-manifest.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const SYNC = join(REPO, 'scripts', 'sync-priorities.mjs')
const DETECTOR = join(REPO, 'scripts', 'recall-cliff-detector.mts')

/** Verbatim first lines of Foundry `scripts/org-bench-scoreboard.mjs` output (renderScoreboard). */
const SCOREBOARD =
  '<pino-facts>45 org-bench apps · 44 completed · Exact 9/289 (3.1%) · Below-floor Low 0/1 · 0 Decoy FP · ' +
  '$61.20 total · Updated 2026-12-14T05:52:24Z</pino-facts>\n\n| App | Version | Status |\n|---|---|---|\n'
const EMPTY_SCOREBOARD =
  '<pino-facts>0 org-bench apps · 0 completed · Exact 0/0 · 0 Decoy FP · $0.00 total · ' +
  'Updated 2026-12-14T05:52:24Z</pino-facts>\n'
/** Foundry `scripts/lib/recall-cliff-hook.mjs` payload after the detector exited 2 (the observed live file). */
const HOOK_WRAPPER = {
  schema: 'kovo-recall-funnel-latest/v1',
  generatedAt: '2026-12-14T05:00:00.000Z',
  blindSafe: true,
  detector: { status: 'failed', reason: 'exit_2' },
  seederStatic: null,
  stageTotals: null,
  topCliffs: [],
}
const ORG_FACT = 'Org-bench Exact 9/289 (3.1%) · 45 apps · 0 Decoy FP'

function target(label: string, confirmed: number, ub: number, http2xx: number) {
  return {
    target: label,
    pairRole: 'target',
    confirmed,
    ubCeiling: ub,
    groundTruthCeiling: null,
    http2xx,
    httpTotal: http2xx + 5,
    stageRows: { endpoints: 1, swarmUnits: 0, verificationLeads: 0, kernelInputSnapshots: 0 },
    top3Rejections: confirmed ? [{ reasonCode: 'missing_valid_control', count: 4 }] : [],
  }
}
/** 15 bugs, 2 confirmed: alpha 2/10 (8 rejected), beta 0/5 (unreachable). */
const DEATH_MAP = {
  schema: 'kovo.recall-death-map/v1',
  truncated: false,
  targets: [target('dev-app-alpha', 2, 10, 50), target('dev-app-beta', 0, 5, 0)],
  control_cells: 0,
  unknown_pair_cells: 0,
}

function put(path: string, text: string) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}

function fixture(t: TestContext, extraEnv: Record<string, string> = {}) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-north-star-recall-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const runs = join(home, 'runs')
  const state = join(home, '.config', 'kovo')
  const board = join(runs, 'kovo-north-star.md')
  const snapshot = join(state, 'recall-funnel-latest.json')
  const bin = join(home, 'bin')
  const shim = (name: string, body: string) => {
    put(join(bin, name), `#!/bin/sh\n${body}\n`)
    chmodSync(join(bin, name), 0o700)
  }
  shim('git', `shift 2\ncase "$*" in 'rev-parse --verify HEAD') echo ${'cd'.repeat(20)} ;; esac`)
  const env = {
    ...process.env,
    HOME: home,
    KOVO_STATE_DIR: '',
    KOVO_GATE_STATE_DIR: '',
    KOVO_PRIORITIES_SYNC: '',
    KOVO_NORTH_STAR_SCOREBOARD_HOST: '',
    NODE_TEST_CONTEXT: '',
    PATH: `${bin}:${process.env.PATH}`,
    ...extraEnv,
  }
  const detector = (args: string[]) =>
    spawnSync(process.execPath, [DETECTOR, ...args], {
      cwd: REPO,
      encoding: 'utf8',
      env,
      timeout: 4_000,
    })
  function sync() {
    const r = spawnSync(
      process.execPath,
      [SYNC, '--quiet', '--repo', home, '--north-star', board],
      {
        encoding: 'utf8',
        env,
        timeout: 4_000,
      },
    )
    assert.ifError(r.error)
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stderr, '')
    return readFileSync(board, 'utf8')
  }
  return { home, runs, snapshot, shim, detector, sync }
}

test('a canonical detector snapshot renders recall into the board (no schema-mismatch note)', (t: TestContext) => {
  const f = fixture(t)
  put(join(f.home, 'dm.json'), JSON.stringify(DEATH_MAP))
  const manifest = writeRecallCorpusManifest(f.home, {
    'dev-app-alpha': 'train',
    'dev-app-beta': 'train',
  })
  const fold = f.detector(['--corpus-manifest', manifest, '--death-map', join(f.home, 'dm.json')])
  assert.equal(fold.status, 0, fold.stderr)
  assert.equal(JSON.parse(readFileSync(f.snapshot, 'utf8')).schema, 'kovo.recall-funnel/v1')
  const md = f.sync()
  assert.ok(!md.includes('not a kovo.recall-funnel/v1 snapshot'))
  assert.ok(!md.includes('dev-app-'), 'board leaked a target label')
  assert.match(md, /^<pino-facts>Real-world recall 13\.3% \(2\/15 · 10x goal ≥29%\) · /)
  assert.ok(
    md.includes(
      '| 2 / 15 = 13.3% | ≥ 5 / 15 = 33.3% | 0.0% (strict) | `recall-funnel-latest.json` |',
    ),
  )
  assert.ok(md.includes('| Stage 6 confirmed | 2 | 13.3% |'))
})

test('the live org-bench scoreboard renders 9/289 into pino-facts and Section 1 beside a stage-less hook wrapper', (t: TestContext) => {
  const f = fixture(t)
  put(f.snapshot, JSON.stringify(HOOK_WRAPPER))
  put(join(f.runs, 'org-bench-scoreboard.md'), SCOREBOARD)
  const md = f.sync()
  assert.ok(
    md.startsWith(`<pino-facts>${ORG_FACT} · Real-world recall unavailable · `),
    md.split('\n')[0],
  )
  assert.ok(md.includes('## 1. North Star — Real-World Recall % & Kovo-Confirmed Zero-Days'))
  assert.ok(
    md.includes(
      '**Org-Bench Scoreboard** · Exact 9/289 (3.1%) · 45 apps (44 completed) · 0 Decoy FP · `org-bench-scoreboard.md`',
    ),
  )
  // The foreign wrapper is named, never decoded into a number.
  assert.ok(md.includes('overwritten by a kovo-recall-funnel-latest/v1 hook wrapper'), md)
  assert.ok(md.includes('**Canary-10 Real-OSS Recall** · _no loop summary_'))

  // Scoreboard alone (no funnel inputs at all) still populates Section 1.
  rmSync(f.snapshot)
  const only = f.sync()
  assert.ok(only.startsWith(`<pino-facts>${ORG_FACT} · Advisory`), only.split('\n')[0])
  assert.ok(!only.includes('Real-world recall unavailable'))
})

test('a coordinator host with an empty local scoreboard reads the farm host over ssh; a hung ssh fails closed fast', (t: TestContext) => {
  const f = fixture(t, { KOVO_NORTH_STAR_SCOREBOARD_HOST: 'farm-host' })
  put(join(f.runs, 'org-bench-scoreboard.md'), EMPTY_SCOREBOARD)
  const remote = join(f.home, 'remote-scoreboard.md')
  put(remote, SCOREBOARD)
  const argsLog = join(f.home, 'ssh-args')
  f.shim('ssh', `echo "$*" > '${argsLog}'\ncat '${remote}'`)
  const md = f.sync()
  assert.equal(
    readFileSync(argsLog, 'utf8').trim(),
    '-o BatchMode=yes -o ConnectTimeout=2 farm-host cat runs/org-bench-scoreboard.md',
  )
  assert.ok(md.startsWith(`<pino-facts>${ORG_FACT} · Advisory`), md.split('\n')[0])
  assert.ok(md.includes('0 Decoy FP · `farm-host:runs/org-bench-scoreboard.md`'))

  f.shim('ssh', 'exec sleep 30')
  const started = Date.now()
  const hung = f.sync()
  checkPerfBudget({
    file: import.meta.filename,
    name: 'ssh-timeout-sync',
    ms: Date.now() - started,
    budgetMs: 3_900,
  })
  assert.ok(hung.startsWith('<pino-facts>Org-bench recall unavailable · '), hung.split('\n')[0])
  assert.ok(
    hung.includes('`farm-host:runs/org-bench-scoreboard.md`: ssh timed out after 2000ms'),
    hung,
  )
})

test("the hook's detector invocation (--json, no --death-map) reads the snapshot and exits 0", (t: TestContext) => {
  const f = fixture(t)
  const absent = f.detector(['--json'])
  assert.equal(absent.status, 0, absent.stderr)
  assert.deepEqual(JSON.parse(absent.stdout), { kind: 'absent' })

  put(join(f.home, 'dm.json'), JSON.stringify(DEATH_MAP))
  const manifest = writeRecallCorpusManifest(f.home, {
    'dev-app-alpha': 'train',
    'dev-app-beta': 'train',
  })
  assert.equal(
    f.detector(['--corpus-manifest', manifest, '--death-map', join(f.home, 'dm.json')]).status,
    0,
  )
  const before = readFileSync(f.snapshot, 'utf8')
  const ok = f.detector(['--json'])
  assert.equal(ok.status, 0, ok.stderr)
  const doc = JSON.parse(ok.stdout)
  assert.equal(doc.kind, 'ok')
  assert.equal(doc.schema, 'kovo.recall-funnel/v1')
  assert.ok(Array.isArray(doc.cliffs) && doc.cliffs.length > 0)
  assert.equal(readFileSync(f.snapshot, 'utf8'), before, 'read mode rewrote the snapshot')
  const text = f.detector([])
  assert.equal(text.status, 0, text.stderr)
  assert.match(text.stdout, /^### Recall Funnel \(Stage 0–6\) & Top Cliffs\n- Snapshot /)

  put(f.snapshot, JSON.stringify(HOOK_WRAPPER))
  const wrapped = f.detector(['--json'])
  assert.equal(wrapped.status, 0, wrapped.stderr)
  assert.equal(JSON.parse(wrapped.stdout).kind, 'invalid')
  assert.match(wrapped.stderr, /overwritten by a kovo-recall-funnel-latest\/v1 hook wrapper/)

  // Fold-only flags still need an input: a usage error, never a silent read.
  const usage = f.detector(['--append', join(f.home, 'x.md')])
  assert.equal(usage.status, 2)
  assert.match(usage.stderr, /--append requires --death-map <path>/)
})
