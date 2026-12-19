/**
 * recall-death-map discovery truncation and default ground-truth ceilings:
 * - a deep (> MAX_WALK_DEPTH) unrelated subtree beside real `data/kovo.sqlite` cells is counted telemetry
 *   (`depthCappedDirs`), never `truncated`; exceeding `MAX_DBS` still fails closed with `truncated: true`;
 * - without `--ground-truth`, `$KOVO_BENCH_SOLUTIONS_DIR` org-bench `solution.json` counts join by exact label
 *   into ceilings, and `recall-cliff-detector.mts` scores those cells (`inputTruncated: false`, `scoredCells > 0`).
 * Real `recall-death-map.mjs` / `recall-cliff-detector.mts` processes over real temp SQLite DBs.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'recall-death-map.mjs')
const DETECTOR = join(REPO_ROOT, 'scripts', 'recall-cliff-detector.mts')
interface DeathMapModule {
  MAX_DBS: number
  MAX_WALK_DEPTH: number
  discoverSqlite(root: string): { found: unknown[]; truncated: boolean }
  discoverSolutionCeilings(dirs: string[]): { ceilings: Map<string, number> | null }
}
const { MAX_DBS, MAX_WALK_DEPTH, discoverSqlite, discoverSolutionCeilings } = (await import(
  pathToFileURL(SCRIPT).href
)) as DeathMapModule
const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'rdm-depth-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))

const RUNS = join(ROOT, 'runs')
const SOLUTIONS = join(ROOT, 'solutions')
const FAKE_HOME = join(ROOT, 'home')
mkdirSync(FAKE_HOME, { recursive: true })

function makeCellDb(label: string): void {
  const dir = join(RUNS, 'wave-1', label, 'data')
  mkdirSync(dir, { recursive: true })
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  db.exec(
    'CREATE TABLE findings (id TEXT, status TEXT); CREATE TABLE events (kind TEXT, message TEXT, detail TEXT);',
  )
  db.close()
}

function writeSolution(app: string, repo: string, expected: number, realExtras: number): void {
  mkdirSync(join(SOLUTIONS, 'apps', app), { recursive: true })
  const sol = {
    schema: 'kovo.org-solution/v1',
    repo,
    isCleanTwin: false,
    expectedFindings: Array.from({ length: expected }, (_, i) => ({ id: `e${i}` })),
    decoys: [],
    adjudicatedExtra: [
      ...Array.from({ length: realExtras }, (_, i) => ({ id: `x${i}`, verdict: 'real_unlisted' })),
      { id: 'fp0', verdict: 'false_positive' },
    ],
  }
  writeFileSync(join(SOLUTIONS, 'apps', app, 'solution.json'), JSON.stringify(sol))
}

const at = new Date(0).toISOString()
const manifestPath = join(ROOT, 'manifest.json')
writeFileSync(
  manifestPath,
  JSON.stringify({
    schema: 'kovo.oss-corpus-manifest/v1',
    heldOutPct: 20,
    repos: {
      'bench/yamapp': { cohort: 'train', assignedAt: at },
      'bench/kitapp': { cohort: 'train', assignedAt: at },
    },
  }),
)
makeCellDb('yamapp')
makeCellDb('kitapp')
// Unrelated deep app source tree (deeper than the walk cap) plus a non-run dependency tree.
mkdirSync(
  join(
    RUNS,
    'wave-1',
    'yamapp',
    'src',
    ...Array.from({ length: MAX_WALK_DEPTH + 2 }, (_, i) => `d${i}`),
  ),
  {
    recursive: true,
  },
)
mkdirSync(join(RUNS, 'wave-1', 'kitapp', 'node_modules', 'pkg', 'data'), { recursive: true })
writeFileSync(join(RUNS, 'wave-1', 'kitapp', 'node_modules', 'pkg', 'data', 'kovo.sqlite'), '')
writeSolution('yamapp', 'kovo-bench/yamapp', 2, 1)
writeSolution('kitapp', 'kovo-bench/kitapp', 4, 0)

const env = { ...process.env, HOME: FAKE_HOME, KOVO_BENCH_SOLUTIONS_DIR: SOLUTIONS }
const deathMap = () =>
  spawnSync(
    process.execPath,
    [SCRIPT, '--runs-dir', RUNS, '--json', '--corpus-manifest', manifestPath],
    {
      encoding: 'utf8',
      env,
    },
  )

describe('recall-death-map depth telemetry and default solution ceilings', () => {
  const r = deathMap()
  const report = JSON.parse(r.stdout || '{}')

  it('a deep unrelated subtree is depth-capped telemetry, never truncation', () => {
    assert.equal(r.status, 0, r.stderr)
    assert.equal(report.truncated, false)
    assert.ok(report.depthCappedDirs > 0)
    assert.deepEqual(report.targets.map((t: { target: string }) => t.target).sort(), [
      'kitapp',
      'yamapp',
    ])
  })

  it('joins org-bench solution counts as ground-truth ceilings by exact label', () => {
    assert.deepEqual(report.groundTruthSource, { kind: 'solutions_dir', solutions: 2, invalid: 0 })
    const by = (t: string) => report.targets.find((x: { target: string }) => x.target === t)
    assert.equal(by('yamapp').groundTruthCeiling, 3)
    assert.equal(by('kitapp').groundTruthCeiling, 4)
    assert.ok(by('kitapp').triggers.includes('LOW_CONVERSION'))
  })

  it('recall-cliff-detector scores every matched cell with inputTruncated false', () => {
    const out = join(ROOT, 'death-map.json')
    writeFileSync(out, r.stdout)
    const d = spawnSync(
      process.execPath,
      [
        DETECTOR,
        '--death-map',
        out,
        '--corpus-manifest',
        manifestPath,
        '--json',
        '--write-snapshot',
        join(ROOT, 'snap.json'),
      ],
      { encoding: 'utf8', env },
    )
    const funnel = JSON.parse(d.stdout || '{}')
    assert.equal(funnel.inputTruncated, false, d.stderr)
    assert.equal(funnel.scoredCells, 2)
    assert.equal(funnel.unscoredCells, 0)
  })

  it('exceeding MAX_DBS still fails closed with truncated', () => {
    const big = join(ROOT, 'big')
    for (let i = 0; i <= MAX_DBS; i++) {
      const dir = join(big, `c${String(i).padStart(5, '0')}`)
      mkdirSync(dir, { recursive: true })
      writeFileSync(join(dir, 'kovo.sqlite'), '')
    }
    const d = discoverSqlite(big)
    assert.equal(d.truncated, true)
    assert.equal(d.found.length, MAX_DBS)
  })

  it('absent solution roots and ambiguous keys yield no ceiling, never a failure', () => {
    assert.equal(discoverSolutionCeilings([join(ROOT, 'missing')]).ceilings, null)
    writeSolution('dup-a', 'one/shared', 1, 0)
    writeSolution('dup-b', 'two/shared', 5, 0)
    const { ceilings } = discoverSolutionCeilings([join(SOLUTIONS, 'apps')])
    assert.equal(ceilings?.get('shared'), undefined)
    assert.equal(ceilings?.get('dup-a'), 1)
  })
})
