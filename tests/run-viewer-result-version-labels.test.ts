/** The result, version and case labels of the runs list: only what a run recorded, never what its folder is called. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import ts from 'typescript-v6'
import { Store } from '../src/server/store.ts'
import { reindexRuns } from '../tools/run-viewer/collect/collect-run.ts'
import { checkDiskReserve } from '../tools/run-viewer/collect/destination.ts'
import {
  type ManifestEntry,
  readManifest,
  recordRun,
} from '../tools/run-viewer/collect/manifest.ts'
import { sweepRoots } from '../tools/run-viewer/collect/sweep-runs.ts'
import { readRecordedFacts, RunIndex, withFacts } from '../tools/run-viewer/server/run-index.ts'
import {
  filterRuns,
  resultText,
  type RunRow,
  splitCaseVariant,
} from '../tools/run-viewer/shared.ts'

// Node strips types but does not compile JSX.
registerHooks({
  load(url, context, nextLoad) {
    if (!url.endsWith('.tsx')) return nextLoad(url, context)
    const { outputText } = ts.transpileModule(readFileSync(fileURLToPath(url), 'utf8'), {
      compilerOptions: {
        jsx: ts.JsxEmit.ReactJSX,
        module: ts.ModuleKind.ESNext,
        target: ts.ScriptTarget.ES2022,
      },
    })
    return { format: 'module', source: outputText, shortCircuit: true }
  },
})
const { AppName, PlantedFlaw, RunsTable } = await import('../tools/run-viewer/ui/runs-page.tsx')

const CLI = join(import.meta.dirname, '../tools/run-viewer/collect/cli.mts')
const ORIGIN = 'https://app-a.example.test'
const HEX_FOLDER = 'flash-gauntlet-split-af670676fb'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-labels-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function edit(dataDir: string, change: (db: DatabaseSync) => void): void {
  using db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec('PRAGMA foreign_keys = OFF')
  change(db)
  db.exec('PRAGMA journal_mode = DELETE')
}

const addFindings = (dataDir: string, runId: string, count: number, status = 'confirmed') =>
  edit(dataDir, db => {
    const insert = db.prepare(
      `INSERT INTO findings (id, run_id, asset_id, goal_revision, source_origins, status, finding)
       VALUES (?, ?, ?, 1, '[]', ?, ?)`,
    )
    for (let i = 0; i < count; i += 1)
      insert.run(randomUUID(), runId, randomUUID(), status, JSON.stringify({ status }))
  })

/** A data folder with one run; returns the run's ID. */
function makeRun(dataDir: string, status = 'complete', confirmed = 0): string {
  const store = new Store(dataDir)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN], environment: 'public' },
  })
  const { id } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check app-a', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  store.close()
  edit(dataDir, db => db.prepare('UPDATE runs SET status = ?').run(status))
  addFindings(dataDir, id, confirmed)
  return id
}

const writeSummary = (dir: string, summary: unknown) =>
  writeFileSync(join(dir, 'summary.json'), JSON.stringify(summary))

const listed = (runId: string, labels: Partial<ManifestEntry> = {}): ManifestEntry => ({
  ...{ runId, from: 'worker-1', benchmark: HEX_FOLDER, app: 'case-a-clean_twin' },
  ...{ kovoVersion: null, result: null, costUsd: null, startedAt: 1, ...labels },
  ...{ status: 'collected', collectedAt: '2026-01-01T00:00:00.000Z', omittedFiles: [] },
})

/** A copy the way earlier sweeps left it: listed without a result or version. */
function addCopy(dest: string, status = 'complete', confirmed = 0) {
  const staged = join(dest, '.made')
  const runId = makeRun(staged, status, confirmed)
  const dir = join(dest, 'runs', runId)
  mkdirSync(join(dest, 'runs'), { recursive: true })
  mkdirSync(dir)
  writeFileSync(join(dir, 'kovo.sqlite'), readFileSync(join(staged, 'kovo.sqlite')))
  rmSync(staged, { recursive: true })
  recordRun(dest, listed(runId))
  return { runId, dir }
}

function openIndex(t: TestContext, dest: string) {
  const index = new RunIndex([dest], tempDir(t))
  return (runId: string) => {
    const row = index.list().runs.find(run => run.runId === runId)
    assert.ok(row)
    return row
  }
}

/** A copy's line with its gaps filled from the copy itself, as `--reindex` and the run's own page read it. */
function openCopies(t: TestContext, dest: string) {
  const workRoot = tempDir(t)
  return (runId: string) => {
    const entry = readManifest(dest).runs[runId]
    assert.ok(entry)
    return withFacts(entry, readRecordedFacts(join(dest, 'runs', runId), runId, workRoot))
  }
}

function cli(t: TestContext, args: readonly string[], env: NodeJS.ProcessEnv = {}) {
  const home = tempDir(t)
  const own = { HOME: home, KOVO_TMPDIR: join(home, 'work'), KOVO_DATA_DIR: join(home, 'kovo') }
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    env: { ...process.env, KOVO_VERSION: '', ...own, ...env },
  })
}

test('a copy listed without a result gets what its database and summary recorded', t => {
  const dest = tempDir(t)
  const cases = [
    ['complete', 0, 'complete · 0 confirmed'],
    ['complete', 2, 'complete · 2 confirmed'],
    ['stopped', 0, 'stopped · 0 confirmed'],
    ['budget_paused', 1, 'budget_paused · 1 confirmed'],
  ] as const
  const made = cases.map(([status, confirmed]) => addCopy(dest, status, confirmed))
  const before = readFileSync(join(dest, 'manifest.json'), 'utf8')
  const rowOf = openCopies(t, dest)
  made.forEach(({ runId }, i) => assert.equal(rowOf(runId).result, cases[i]![2]))

  const { runId, dir } = made[1]!
  const tiers = (tier1Proved: number, tier2LiveVerified: number, tier3SourceEvidenced?: number) => {
    const tierCounts = { tier1Proved, tier2LiveVerified, tier3SourceEvidenced }
    writeSummary(dir, { runId, tierCounts })
    return rowOf(runId).result
  }
  assert.equal(tiers(2, 0), 'complete · 2 confirmed')
  assert.equal(tiers(2, 0, 0), 'complete · 2 confirmed')
  assert.equal(tiers(2, 1), 'complete · 2 confirmed · 1 flaw seen live (advisory)')
  assert.equal(tiers(2, 2), 'complete · 2 confirmed · 2 flaws seen live (advisory)')
  assert.equal(tiers(2, 0, 1), 'complete · 2 confirmed · 1 flaw, source only (advisory)')
  assert.equal(
    tiers(2, 13, 2),
    'complete · 2 confirmed · 13 flaws seen live (advisory) · 2 flaws, source only (advisory)',
  )
  assert.equal(tiers(1, 0), 'complete · 2 confirmed · 1 in Tier 1')
  // Another run's summary, and a damaged one, say nothing about this run.
  writeSummary(dir, { runId: randomUUID(), tierCounts: { tier1Proved: 7, tier2LiveVerified: 7 } })
  assert.equal(rowOf(runId).result, 'complete · 2 confirmed')
  writeFileSync(join(dir, 'summary.json'), '{"tierCounts": ')
  assert.equal(rowOf(runId).result, 'complete · 2 confirmed')
  // Findings that are not confirmed do not count.
  addFindings(dir, runId, 3, 'pending')
  assert.equal(rowOf(runId).result, 'complete · 2 confirmed')
  assert.equal(readFileSync(join(dest, 'manifest.json'), 'utf8'), before)
})

test('the runs list shows what the list of copies says, and reads no copy to fill its gaps', t => {
  const dest = tempDir(t)
  const { runId, dir } = addCopy(dest)
  const rowOf = openIndex(t, dest)
  const prepare = t.mock.method(DatabaseSync.prototype, 'prepare')
  assert.deepEqual([rowOf(runId).result, rowOf(runId).kovoVersion], [null, null])
  assert.equal(prepare.mock.callCount(), 0)

  addFindings(dir, runId, 1)
  reindexRuns(dest, tempDir(t))
  const reads = prepare.mock.callCount()
  assert.ok(reads > 0)
  assert.equal(rowOf(runId).result, 'complete · 1 confirmed')

  recordRun(dest, listed(runId, { result: '2 of 3', kovoVersion: 'f226b2e' }))
  assert.deepEqual([rowOf(runId).result, rowOf(runId).kovoVersion], ['2 of 3', 'f226b2e'])
  assert.equal(prepare.mock.callCount(), reads)
})

test('a version is shown only when recorded, never read from a folder name', t => {
  const dest = tempDir(t)
  const { runId, dir } = addCopy(dest)
  const rowOf = openCopies(t, dest)
  assert.equal(rowOf(runId).benchmark, HEX_FOLDER)
  assert.equal(rowOf(runId).kovoVersion, null)
  writeSummary(dir, { runId, kovoVersion: '0123abc' })
  assert.equal(rowOf(runId).kovoVersion, '0123abc')
  writeSummary(dir, { runId, gitSha: 'unknown' })
  assert.equal(rowOf(runId).kovoVersion, null)

  const addCommit = (sha: string) =>
    edit(dir, db =>
      db
        .prepare(
          `INSERT INTO benchmark_runs (id, suite, git_sha, targets_total, confirmed_count, false_positive_count,
             funnel_counts, failure_taxonomy, created_at) VALUES (?, 's', ?, 1, 0, 0, '{}', '{}', 0)`,
        )
        .run(randomUUID(), sha),
    )
  addCommit('fedcba9')
  assert.equal(rowOf(runId).kovoVersion, 'fedcba9')
  addCommit('1111111') // which of the two is this run's is not recorded
  assert.equal(rowOf(runId).kovoVersion, null)
})

test('the version Kovo recorded for the run comes before other records and after a given label', t => {
  const dest = tempDir(t)
  const { runId, dir } = addCopy(dest)
  const rowOf = openCopies(t, dest)
  const record = (detail: string, ofRun = runId) =>
    edit(dir, db => {
      db.prepare("DELETE FROM events WHERE kind = 'run.effective_config'").run()
      db.prepare(
        `INSERT INTO events (run_id, workspace_id, kind, message, detail, created_at)
         SELECT ?, workspace_id, 'run.effective_config', '', ?, 0 FROM runs`,
      ).run(ofRun, detail)
    })
  record(JSON.stringify({ kovoVersion: '4eb7f75f01-dirty' }))
  assert.equal(rowOf(runId).kovoVersion, '4eb7f75f01-dirty')
  writeSummary(dir, { runId, kovoVersion: '0123abc' })
  assert.equal(rowOf(runId).kovoVersion, '4eb7f75f01-dirty')
  for (const detail of ['{"kovoVersion":null}', '{"kovoVersion":""}', '{}', '{"kovoVersion": ']) {
    record(detail)
    assert.equal(rowOf(runId).kovoVersion, '0123abc', detail)
  }
  rmSync(join(dir, 'summary.json'))
  assert.equal(rowOf(runId).kovoVersion, null)
  record(JSON.stringify({ kovoVersion: '4eb7f75f01' }), randomUUID())
  assert.equal(rowOf(runId).kovoVersion, null, "another run's version is not this run's")

  record(JSON.stringify({ kovoVersion: '4eb7f75f01' }))
  const collected = (...label: string[]) => {
    const copies = tempDir(t)
    const args = ['--source', dir, '--from', 'worker-1', '--dest', copies, ...label]
    const { status, stderr } = cli(t, args)
    assert.equal(status, 0, stderr)
    return readManifest(copies).runs[runId]?.kovoVersion
  }
  assert.equal(collected(), '4eb7f75f01')
  assert.equal(collected('--kovo-version', 'f226b2e'), 'f226b2e')
  assert.equal(cli(t, ['--reindex', '--dest', dest]).status, 0)
  assert.equal(readManifest(dest).runs[runId]?.kovoVersion, '4eb7f75f01')
})

test('a sweep lists the result, and a version only when it was told one', t => {
  const before = process.env.KOVO_VERSION
  t.after(() => {
    if (before === undefined) delete process.env.KOVO_VERSION
    else process.env.KOVO_VERSION = before
  })
  const sweepOne = (env: string, kovoVersion?: string) => {
    process.env.KOVO_VERSION = env
    const dir = tempDir(t)
    const root = join(dir, HEX_FOLDER)
    const runId = makeRun(join(root, 'cells/case-a-clean_twin/data'), 'budget_paused', 1)
    const tierCounts = { tier1Proved: 1, tier2LiveVerified: 3, tier3SourceEvidenced: 0 }
    writeSummary(join(root, 'cells/case-a-clean_twin'), { runId, tierCounts })
    const dest = join(dir, 'dest')
    const outcomes = [
      ...sweepRoots({
        ...{ roots: [root], dest, from: 'worker-1', workRoot: join(dir, 'work') },
        ...(kovoVersion === undefined ? {} : { kovoVersion }),
        checkReserve: () => checkDiskReserve(dir, 0, 0, () => ({ bavail: 1, bsize: 1 })),
      }),
    ]
    assert.deepEqual(outcomes, [{ status: 'collected', runId }])
    const entry = readManifest(dest).runs[runId]!
    assert.equal(entry.result, 'budget_paused · 1 confirmed · 3 flaws seen live (advisory)')
    assert.equal('plantedFlawFound' in entry, false)
    return entry.kovoVersion
  }
  assert.equal(sweepOne(''), null)
  assert.equal(sweepOne(' f226b2e '), 'f226b2e')
  assert.equal(sweepOne('f226b2e', '0123abc'), '0123abc')
})

test('--reindex fills in the list from the copies, leaves them alone, and changes nothing twice', t => {
  const dest = tempDir(t)
  const [plain, labelled, damaged] = [addCopy(dest, 'stopped'), addCopy(dest), addCopy(dest)]
  recordRun(dest, listed(labelled.runId, { result: '2 of 3' }))
  writeSummary(plain.dir, { runId: plain.runId, kovoVersion: '0123abc' })
  const copies = () =>
    readdirSync(join(dest, 'runs'), { recursive: true, encoding: 'utf8' }).sort().join('\n')
  const before = copies()

  const first = cli(t, ['--reindex', '--dest', dest, '--json'])
  assert.equal(first.status, 0, first.stderr)
  assert.deepEqual(JSON.parse(first.stdout), { updated: 2, unchanged: 1, unreadable: [] })
  const { runs, machines } = readManifest(dest)
  const labels = ({ runId }: { runId: string }) => [runs[runId]?.result, runs[runId]?.kovoVersion]
  assert.deepEqual(labels(plain), ['stopped · 0 confirmed', '0123abc'])
  assert.deepEqual(labels(labelled), ['2 of 3', null])
  assert.deepEqual(machines, { 'worker-1': { lastDeliveryAt: '2026-01-01T00:00:00.000Z' } })
  assert.equal(copies(), before)

  const list = readFileSync(join(dest, 'manifest.json'), 'utf8')
  writeFileSync(join(damaged.dir, 'kovo.sqlite'), 'half-written')
  const second = cli(t, ['--reindex', '--dest', dest])
  assert.equal(second.status, 1)
  assert.equal(second.stdout, 'updated: 0, unchanged: 2, unreadable: 1\n')
  assert.match(second.stderr, new RegExp(damaged.runId))
  assert.equal(readFileSync(join(dest, 'manifest.json'), 'utf8'), list)

  assert.equal(cli(t, ['--reindex', '--dest', dest, '--app', 'x']).status, 2)
  assert.equal(cli(t, ['--reindex', '--dest', join(dest, 'runs')]).status, 1)
})

test('--reindex words an outdated result anew and keeps what only the list knows', t => {
  const dest = tempDir(t)
  const { runId, dir } = addCopy(dest)
  writeSummary(dir, { runId, tierCounts: { tier1Proved: 0, tier2LiveVerified: 1 } })
  const kept = { kovoVersion: 'f226b2e', costUsd: 0.08, plantedFlawFound: true }
  const outdated = listed(runId, { ...kept, result: 'complete · 1 in Tier 2' })
  recordRun(dest, outdated)

  const reindex = () => {
    const { status, stdout, stderr } = cli(t, ['--reindex', '--dest', dest, '--json'])
    assert.equal(status, 0, stderr)
    return JSON.parse(stdout)
  }
  assert.deepEqual(reindex(), { updated: 1, unchanged: 0, unreadable: [] })
  const result = 'complete · 0 confirmed · 1 flaw seen live (advisory)'
  assert.deepEqual(readManifest(dest).runs[runId], { ...outdated, result })
  assert.deepEqual(reindex(), { updated: 0, unchanged: 1, unreadable: [] })
})

test("a benchmark's verdict is kept in the viewer's list only, out of every scan's reach", t => {
  const dir = tempDir(t)
  const source = join(dir, 'cell')
  const runId = makeRun(join(source, 'data'))
  const args = ['--source', source, '--from', 'worker-1', '--planted-flaw-found', 'no']
  const kovo = join(dir, 'kovo')
  const refused = cli(t, [...args, '--dest', join(kovo, 'copies')], { KOVO_DATA_DIR: kovo })
  assert.equal(refused.status, 2, refused.stderr)
  assert.match(refused.stderr, /which scans or sandboxes use/)
  assert.throws(() => readdirSync(kovo), /ENOENT/)

  const dest = join(dir, 'dest')
  const { status, stderr } = cli(t, [...args, '--dest', dest], { KOVO_VERSION: 'f226b2e' })
  assert.equal(status, 0, stderr)
  const row = openIndex(t, dest)(runId)
  assert.deepEqual([row.plantedFlawFound, row.kovoVersion], [false, 'f226b2e'])
  for (const place of [source, join(dest, 'runs')])
    for (const entry of readdirSync(place, { recursive: true, withFileTypes: true }))
      if (entry.isFile())
        assert.equal(
          readFileSync(join(entry.parentPath, entry.name)).includes('plantedFlaw'),
          false,
        )

  const badge = (found: boolean | null) =>
    renderToStaticMarkup(createElement(PlantedFlaw, { found }))
  assert.match(badge(true), /planted flaw found/)
  assert.match(badge(false), /planted flaw missed/)
  assert.equal(badge(null), '')
})

test('a benchmark name is split into its case and variant', () => {
  const cases = [
    ['negctrl-split-export-clean_twin', 'negctrl-split-export', 'clean'],
    ['negctrl-split-export-vulnerable', 'negctrl-split-export', 'vulnerable'],
    ['fg-export-clean_twin-burn_sized', 'fg-export-burn_sized', 'clean'],
    ['fg-export-vulnerable-multi_worker', 'fg-export-multi_worker', 'vulnerable'],
    ['fg-export-vuln-burn_sized', 'fg-export-burn_sized', 'vulnerable'],
    ['fg-vuln-export-clean_twin', 'fg-vuln-export', 'clean'],
    ['loop-run', 'loop-run', null],
    ['invulnerable-clean', 'invulnerable-clean', null],
    ['vulnerable', 'vulnerable', null],
    [null, null, null],
  ] as const
  for (const [app, name, variant] of cases)
    assert.deepEqual(splitCaseVariant(app), { name, variant }, String(app))

  const html = (app: string | null) => renderToStaticMarkup(createElement(AppName, { app }))
  assert.match(html('fg-export-clean_twin'), />fg-export .*data-slot="badge".*clean</)
  assert.match(html('loop-run'), /title="loop-run".*truncate[^>]*>loop-run</)
  assert.doesNotMatch(html('loop-run'), /badge/)
  assert.match(html(null), /not recorded/)
})

test('short columns stay on one line; long names are cut with the full name on hover', () => {
  const benchmark = `nightly-${'long-'.repeat(20)}name`
  const app = `case-${'long-'.repeat(20)}export-clean_twin`
  const row: RunRow = {
    ...{ key: 'k', runId: null, folder: 'f', startedAt: 1, benchmark, app, costUsd: 0.08 },
    ...{ kovoVersion: '4eb7f75f01-dirty', result: null, from: 'kovo-worker-4' },
    state: { kind: 'not_copied', reason: 'too big' },
  }
  const html = renderToStaticMarkup(createElement(RunsTable, { runs: [row] }))
  const cells = (tag: 'th' | 'td') =>
    [...html.matchAll(new RegExp(`<${tag}[ >].*?</${tag}>`, 'g'))].map(([cell]) => cell)
  const [headers, values] = [cells('th'), cells('td')]
  const names = ['Started', 'Benchmark', 'App', 'Version', 'Result', 'Cost', 'From']
  assert.deepEqual([headers.length, values.length], [names.length, names.length])
  names.forEach((name, i) => {
    assert.ok(headers[i]!.includes(`>${name}<`))
    if (!['Started', 'Version', 'Cost', 'From'].includes(name)) return
    for (const cell of [headers[i]!, values[i]!]) {
      assert.match(cell, /^<t[hd][^>]*class="[^"]*whitespace-nowrap shrink-0/, name)
      assert.doesNotMatch(cell, /overflow-wrap/, name)
    }
  })
  for (const [cell, name] of [
    [values[1]!, benchmark],
    [values[2]!, app],
  ] as const) {
    assert.ok(cell.includes(`title="${name}"`))
    assert.match(cell, /max-w-\[/)
    assert.match(cell, /class="[^"]*truncate/)
  }
})

test('the result and app filters pick runs by the values the list shows', t => {
  const dest = tempDir(t)
  const [none, two] = [addCopy(dest), addCopy(dest, 'complete', 2)]
  reindexRuns(dest, tempDir(t))
  const { runs } = new RunIndex([dest], tempDir(t)).list()
  assert.deepEqual(runs.map(resultText).sort(), [
    'complete · 0 confirmed',
    'complete · 2 confirmed',
  ])
  const ids = (filters: Parameters<typeof filterRuns>[1]) =>
    filterRuns(runs, filters).map(({ runId }) => runId)
  assert.deepEqual(ids({ result: 'complete · 0 confirmed' }), [none.runId])
  assert.deepEqual(ids({ result: 'complete · 2 confirmed' }), [two.runId])
  assert.deepEqual(ids({ result: 'not recorded' }), [])
  assert.equal(ids({ app: 'case-a-clean_twin' }).length, 2)
})
