/**
 * Real-process E2Es for the Real-World Recall % North Star in `scripts/sync-priorities.mjs`: the per-bug death map
 * (with the Stage 0–6 funnel the real `scripts/recall-cliff-detector.mts` appends) or the newer funnel snapshot renders
 * recall, the 10x goal and the funnel into `<pino-facts>` and Section 1, never a per-target label; absent inputs leave
 * the board untouched.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { writeRecallCorpusManifest } from './helpers/recall-corpus-manifest.ts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const SYNC = join(REPO, 'scripts', 'sync-priorities.mjs')
const DETECTOR = join(REPO, 'scripts', 'recall-cliff-detector.mts')
const LABELS = ['sealed-app-omega', 'dev-app-alpha', 'dev-app-beta']

function target(label: string, confirmed: number, ub: number, http2xx: number, sealed = false) {
  return {
    target: label,
    pairRole: 'target',
    confirmed,
    ubCeiling: ub,
    groundTruthCeiling: null,
    harvested2xxOps: http2xx,
    tenantHeadersObserved: 0,
    http2xx,
    httpTotal: http2xx + 5,
    agentic2xxRate: http2xx / (http2xx + 5),
    turnsTotal: 9,
    firstProve: null,
    stageRows: { endpoints: 1, swarmUnits: 0, verificationLeads: 0, kernelInputSnapshots: 0 },
    toolCallsByTool: [],
    top3Rejections: confirmed ? [{ reasonCode: 'missing_valid_control', count: 4 }] : [],
    rejectionHistogram: [],
    topRejectsByOracle: [],
    storedLeadRejections: null,
    triggers: [],
    cliffReasons: [],
    cliffScore: 0,
    ...(sealed ? { heldOut: true, firewalled: true } : {}),
  }
}

/** 22 bugs, 3 confirmed: alpha 2/10 (8 rejected), beta 0/5 (unreachable), sealed omega 1/7. */
const DEATH_MAP = {
  schema: 'kovo.recall-death-map/v1',
  truncated: false,
  targets: [
    target('dev-app-alpha', 2, 10, 50),
    target('dev-app-beta', 0, 5, 0),
    target('sealed-app-omega', 1, 7, 10, true),
  ],
  rankedBottleneck: null,
  control_cells: 0,
  unknown_pair_cells: 0,
  findings_unavailable: 0,
  fp_safety: { status: 'pass', control_cells: 0, missing_control_cells: 0, fp_cells: [] },
}

function put(path: string, text: string) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}

function fixture(t: TestContext) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-real-world-recall-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const runs = join(home, 'runs')
  const state = join(home, '.config', 'kovo')
  const board = join(runs, 'kovo-north-star.md')
  const deathMap = join(runs, 'ryan-next-steps', 'per-bug-death-map.md')
  const snapshot = join(state, 'recall-funnel-latest.json')
  const bin = join(home, 'bin')
  put(
    join(bin, 'git'),
    `#!/bin/sh\nshift 2\ncase "$*" in 'rev-parse --verify HEAD') echo ${'cd'.repeat(20)} ;; esac\n`,
  )
  spawnSync('chmod', ['700', join(bin, 'git')])
  const env = {
    ...process.env,
    HOME: home,
    KOVO_STATE_DIR: '',
    KOVO_GATE_STATE_DIR: '',
    KOVO_PRIORITIES_SYNC: '',
    NODE_TEST_CONTEXT: '',
    PATH: `${bin}:${process.env.PATH}`,
  }
  /** The real producer: folds the raw per-target death map and appends its blind funnel section to the same file. */
  function detect(snapshotOut: string) {
    const raw = join(home, 'dm.json')
    put(raw, JSON.stringify(DEATH_MAP))
    put(
      deathMap,
      `# Per-bug death map\n\n| target | conf | ub |\n| --- | --- | --- |\n${LABELS.map(l => `| ${l} | 0 | 1 |`).join('\n')}\n`,
    )
    const manifest = writeRecallCorpusManifest(home, {
      'dev-app-alpha': 'train',
      'dev-app-beta': 'train',
    })
    const r = spawnSync(
      process.execPath,
      [
        DETECTOR,
        '--corpus-manifest',
        manifest,
        '--death-map',
        raw,
        '--append',
        deathMap,
        '--write-snapshot',
        snapshotOut,
      ],
      { encoding: 'utf8', env, timeout: 4_000 },
    )
    assert.equal(r.status, 0, r.stderr)
  }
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
  return { home, runs, deathMap, snapshot, detect, sync }
}

const assertBlind = (md: string) => {
  for (const label of LABELS) assert.ok(!md.includes(label), `board leaked ${label}`)
}

test('the per-bug death map renders recall, the 10x goal and the funnel in pino-facts and Section 1', (t: TestContext) => {
  const f = fixture(t)
  f.detect(join(f.home, 'elsewhere', 'snapshot.json'))
  put(
    join(f.runs, 'canary-auto-loop-w1', 'loop-summary.json'),
    JSON.stringify({ exactMatches: 2, totalExpected: 69, decoyFp: 0 }),
  )
  const md = f.sync()
  assertBlind(md)
  const facts = 'Real-world recall 13.6% (3/22 · 10x goal ≥29%) · Canary-10 2.9% (2/69 · 0 FP)'
  assert.ok(
    md.startsWith(`<pino-facts>${facts} · Advisory ledger unavailable ·`),
    md.split('\n')[0],
  )
  assert.ok(md.includes('## 1. North Star — Real-World Recall % & Kovo-Confirmed Zero-Days'))
  assert.ok(!md.includes('## 1. North Star — Kovo-Confirmed Zero-Days'))
  assert.ok(
    md.includes('| 3 / 22 = 13.6% | ≥ 7 / 22 = 31.8% | 0.0% (strict) | `per-bug-death-map.md` |'),
  )
  for (const stage of [
    'Stage 1 unreachable | 5 |',
    'Stage 5 right-oracle-rejected | 8 |',
    'Stage 6 confirmed | 3 | 13.6% |',
  ])
    assert.ok(md.includes(`| ${stage}`), stage)
  assert.ok(md.includes('**Canary-10 Real-OSS Recall** · 2 / 69 exact = 2.9% · 0 decoy FP\n'))
  // The advisory ledger section stays right below, and a second tick splices once (only the stamp moves).
  assert.match(md, /### Kovo-Confirmed Zero-Days\n\n_Advisory ledger unavailable/)
  const unstamped = (text: string) => text.replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/g, '<stamp>')
  assert.equal(unstamped(f.sync()), unstamped(md))
})

test('a newer funnel snapshot wins over the death map; both absent leaves the board untouched', (t: TestContext) => {
  const f = fixture(t)
  const base = f.sync()
  assert.match(base, /^<pino-facts>Advisory ledger unavailable ·/)
  assert.ok(base.includes('## 1. North Star — Kovo-Confirmed Zero-Days'))
  assert.ok(!base.includes('Real-world recall'))

  f.detect(f.snapshot)
  put(f.deathMap, '| Stage | Bugs |\n| --- | ---: |\n| Stage 6 confirmed | 99 |\n')
  utimesSync(f.deathMap, new Date(0), new Date(0))
  const md = f.sync()
  assertBlind(md)
  assert.match(md, /^<pino-facts>Real-world recall 13\.6% \(3\/22 · 10x goal ≥29%\) · Advisory/)
  assert.ok(md.includes('`recall-funnel-latest.json`'))
  assert.ok(md.includes('**Canary-10 Real-OSS Recall** · _no loop summary_'))

  // A newer, malformed death map fails open to an explicit note, never a guessed number or a raw row.
  put(f.deathMap, `| Stage | Bugs |\n| --- | ---: |\n| Stage 1 ${LABELS[0]} /api/x | 4 |\n`)
  const broken = f.sync()
  assertBlind(broken)
  assert.match(broken, /^<pino-facts>Real-world recall unavailable · /)
  assert.ok(
    broken.includes(
      '_Real-world recall unavailable (`per-bug-death-map.md`: malformed funnel row)._',
    ),
  )
})

/** Verbatim Section 1 of the real `~/runs/ryan-next-steps/per-bug-death-map.md` (Stages 1–6 + bold Total). */
const REAL_FUNNEL = `## 1. Overall Funnel (All Apps vs Dev vs Sealed Aggregate)

| Stage | All Bugs | % of All | Dev Apps | Sealed Apps (anonymous) |
| --- | ---: | ---: | ---: | ---: |
| 1. Unreachable in lab | 1 | 0.4% | 0 | 1 |
| 2. Never requested | 81 | 28.9% | 5 | 76 |
| 3. Requested, never attempted | 58 | 20.7% | 0 | 58 |
| 4. Wrong oracle | 4 | 1.4% | 0 | 4 |
| 5. Right oracle, rejected | 128 | 45.7% | 3 | 125 |
| 6. Confirmed | 8 | 2.9% | 1 | 7 |
| **Total** | **280** | **100.0%** | **9** | **271** |
`
/** The real map's later sections name apps per bug; none of it may reach the board. */
const PER_APP = `\n## 2. Per-App Deaths\n\n| App | Bug | Stage |\n| --- | --- | --- |\n${LABELS.map(
  l => `| ${l} | /api/x | 5. Right oracle, rejected |`,
).join('\n')}\n`

test('the real death map Stages 1–6 table renders 2.9% (8/280) and the full funnel, blind to app names', (t: TestContext) => {
  const f = fixture(t)
  put(f.deathMap, `# Per-bug death map\n\n${REAL_FUNNEL}${PER_APP}`)
  const md = f.sync()
  assertBlind(md)
  assert.match(md, /^<pino-facts>Real-world recall 2\.9% \(8\/280 · 10x goal ≥29%\) · Advisory/)
  assert.ok(
    md.includes('| 8 / 280 = 2.9% | ≥ 82 / 280 = 29.3% | 0.0% (strict) | `per-bug-death-map.md` |'),
  )
  const rows = [
    '| 1. Unreachable in lab | 1 | 0.4% |',
    '| 2. Never requested | 81 | 28.9% |',
    '| 3. Requested, never attempted | 58 | 20.7% |',
    '| 4. Wrong oracle | 4 | 1.4% |',
    '| 5. Right oracle, rejected | 128 | 45.7% |',
    '| 6. Confirmed | 8 | 2.9% |',
  ]
  assert.ok(md.includes(`| --- | ---: | ---: |\n${rows.join('\n')}\n`), md)
  assert.ok(!md.includes('**Total**') && !md.includes('Sealed Apps'))
})

test('a Stage 0 row is parsed too; a mismatched Total or a label-bearing row fails closed', (t: TestContext) => {
  const f = fixture(t)
  const stage0 = REAL_FUNNEL.replace(
    '| 1. Unreachable',
    '| 0. Not in lab corpus | 20 | 6.7% | 0 | 20 |\n| 1. Unreachable',
  ).replace('**280**', '**300**')
  put(f.deathMap, stage0 + PER_APP)
  const md = f.sync()
  assertBlind(md)
  assert.match(md, /^<pino-facts>Real-world recall 2\.7% \(8\/300 · 10x goal ≥29%\) · /)
  assert.ok(
    md.includes('| --- | ---: | ---: |\n| 0. Not in lab corpus | 20 | 6.7% |\n| 1. Unreachable'),
  )

  const unavailable = (body: string, reason: string) => {
    put(f.deathMap, body + PER_APP)
    const out = f.sync()
    assertBlind(out)
    assert.match(out, /^<pino-facts>Real-world recall unavailable · /)
    assert.ok(
      out.includes(`_Real-world recall unavailable (\`per-bug-death-map.md\`: ${reason})._`),
    )
  }
  unavailable(REAL_FUNNEL.replace('**280**', '**281**'), 'funnel rows disagree with its total')
  unavailable(REAL_FUNNEL.replace('| **Total** |', '| Total |'), 'malformed funnel row')
  unavailable(REAL_FUNNEL.replace(/\| \*\*Total.*\n/, ''), 'funnel has no Total row')
  unavailable(
    REAL_FUNNEL.replace('4. Wrong oracle', `4. Wrong ${LABELS[0]}`),
    'malformed funnel row',
  )
  unavailable(REAL_FUNNEL.replace('4. Wrong oracle', '2. Wrong oracle'), 'malformed funnel row')
  unavailable(`${REAL_FUNNEL}\n${REAL_FUNNEL}`, '2 Stage 0–6 funnel tables (expected 1)')
})
