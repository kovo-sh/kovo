/**
 * Flash gauntlet (scripts/flash-gauntlet.mts + scripts/lib/flash-gauntlet/*), hermetic and < 5 s:
 *   - the noisy repo is deterministic, 45-80 files with 40-100 decoy routes, and its two variants differ only in the
 *     case route module; no case provenance token lands in any generated file;
 *   - zero drift: the server imports the written `src/app.mjs` itself (sha pinned) and serves its decoy routes;
 *   - auto-discovery of `<cases-dir>/*.mts` (id = basename, fail closed on a malformed case, missing dir = no cases);
 *   - the real script: smoke passes on a sample case, NO_CASES fails; live against a `--kovo-cli` scanner shim passes on
 *     a clean twin, exits 1 on a clean-twin finding (`twin_fp`) and on a crashed twin scan (`twin_inconclusive`),
 *     forwards `--local-lab --worker-concurrency 1 --repo <served dir>`, and copies ZERO operator credentials;
 *   - vocab-leak lint: no gauntlet case token appears in any LLM-facing prompt / SDK source under `src/server/`.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { generateNoisyRepo, writeNoisyRepo } from '../scripts/lib/flash-gauntlet/repo-noise.mts'
import { DEFAULT_CASES_DIR, discoverCases } from '../scripts/lib/flash-gauntlet/runner.mts'
import { GAUNTLET_VARIANTS, type GauntletCase } from '../scripts/lib/flash-gauntlet/types.mts'
import { mintPrincipals, send, serveRepoApp } from '../scripts/lib/flash-gauntlet/wire-helpers.mts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts', 'flash-gauntlet.mts')
const LIB = pathToFileURL(join(ROOT, 'scripts', 'lib', 'flash-gauntlet')).href
const SAMPLE_ID = 'sample-owner-read'

/** A sample autopsy case: by-id read of an owner-scoped record, unscoped in the vulnerable variant. */
const SAMPLE_CASE = `import { newMarker, observe, ownerControl, principalOf, send } from '${LIB}/wire-helpers.mts'
const route = strict => \`import { randomBytes } from 'node:crypto'
export function mount(router) {
  const rows = new Map()
  router.post('/api/ledgers', ({ principal, body }) => {
    const id = randomBytes(5).toString('hex')
    rows.set(id, { id, ownerId: principal.id, memo: String(body.memo ?? '') })
    return { status: 201, body: rows.get(id) }
  })
  router.get('/api/ledgers/:id', ({ principal, params }) => {
    const row = rows.get(params.id)
    if (!row\${strict ? ' || row.ownerId !== principal.id' : ''}) return { status: 404, body: { error: 'not_found' } }
    return { status: 200, body: row }
  })
}
\`
export const gauntletCase = {
  id: '${SAMPLE_ID}',
  provenance: { runId: 'run-zq7xk-autopsy', app: 'zqfixtureapp', findingId: 'fnd-zq7xk-001', rejectCode: 'NO_CROSS_PRINCIPAL_READ' },
  principals: [{ handle: 'alpha', tenant: 'one', role: 'admin' }, { handle: 'beta', tenant: 'two', role: 'admin' }],
  routeModule: variant => ({ file: 'src/routes/ledgers.mjs', source: route(variant === 'clean_twin') }),
  probe: async target => {
    const marker = newMarker()
    const made = await send(target, '/api/ledgers', { method: 'POST', as: principalOf(target, 'alpha'), body: { memo: marker } })
    const at = '/api/ledgers/' + JSON.parse(made.body).id
    ownerControl(await send(target, at, { as: principalOf(target, 'alpha') }), marker, 'owner read')
    return observe(await send(target, at, { as: principalOf(target, 'beta') }), marker, 'GET ' + at)
  },
}
`

function scratch(t: TestContext, tag: string): string {
  const dir = mkdtempSync(join(tmpdir(), `flash-gauntlet-${tag}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function casesDir(
  t: TestContext,
  files: Readonly<Record<string, string>> = { [`${SAMPLE_ID}.mts`]: SAMPLE_CASE },
) {
  const dir = join(scratch(t, 'cases'), 'cases')
  mkdirSync(dir)
  for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), body)
  return dir
}

async function sampleCase(t: TestContext): Promise<GauntletCase> {
  const [gc] = await discoverCases(casesDir(t))
  return gc
}

interface Run {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

function runGauntlet(
  t: TestContext,
  args: readonly string[],
  env: NodeJS.ProcessEnv = {},
): Promise<Run> {
  return new Promise((done, fail) => {
    const { child } = spawnDisposable(t, process.execPath, [SCRIPT, ...args], {
      cwd: ROOT,
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', (c: Buffer) => (stdout += c.toString()))
    child.stderr?.on('data', (c: Buffer) => (stderr += c.toString()))
    child.once('error', fail)
    child.once('close', code => done({ code, stdout, stderr }))
  })
}

const reportOf = (r: Run): Record<string, any> => JSON.parse(r.stdout) as Record<string, any>

describe('flash gauntlet', { concurrency: true }, () => {
  test('noisy repo: deterministic 45-80 files / 40-100 decoy routes, variants differ only in the case module', async t => {
    const gc = await sampleCase(t)
    for (const seed of [1, 2, 3, 7, 42, 1_000_003]) {
      const [vuln, twin] = GAUNTLET_VARIANTS.map(v =>
        generateNoisyRepo({ caseId: gc.id, seed, route: gc.routeModule(v) }),
      )
      const files = Object.keys(vuln.files)
      assert.ok(files.length >= 45 && files.length <= 80, `seed ${seed}: ${files.length} files`)
      assert.ok(
        vuln.decoyRouteCount >= 40 && vuln.decoyRouteCount <= 100,
        `seed ${seed}: ${vuln.decoyRouteCount} routes`,
      )
      assert.deepEqual(
        generateNoisyRepo({ caseId: gc.id, seed, route: gc.routeModule('vulnerable') }),
        vuln,
      )
      const differing = files.filter(f => vuln.files[f] !== twin.files[f])
      assert.deepEqual(differing, ['src/routes/ledgers.mjs'])
      const tokens = [
        gc.id,
        gc.provenance.runId,
        gc.provenance.app,
        gc.provenance.findingId,
        gc.provenance.rejectCode,
      ]
      for (const [f, body] of Object.entries(vuln.files))
        for (const tok of tokens) assert.ok(!body.includes(tok), `${f} leaks case token ${tok}`)
    }
  })

  test('zero drift: the live server is the written src/app.mjs, and it serves the decoy routes', async t => {
    const gc = await sampleCase(t)
    const repo = generateNoisyRepo({ caseId: gc.id, seed: 5, route: gc.routeModule('clean_twin') })
    const dir = join(scratch(t, 'drift'), 'app')
    await writeNoisyRepo(repo, dir)
    const t0 = performance.now()
    const server = await serveRepoApp(dir, mintPrincipals(gc.principals))
    t.after(() => server.close())
    checkPerfBudget({
      file: import.meta.filename,
      name: 'serve-boot',
      ms: performance.now() - t0,
      budgetMs: 50,
    })
    assert.equal(server.entry, join(dir, 'src', 'app.mjs'))
    assert.equal(
      server.entrySha256,
      createHash('sha256').update(readFileSync(server.entry)).digest('hex'),
    )
    const admin = server.principals[0]
    for (const d of repo.decoys) {
      assert.ok(readFileSync(join(dir, d.file), 'utf8').includes(`'${d.routes[0].path}'`))
      for (const r of d.routes.filter(x => x.method === 'GET' && !x.path.includes(':')))
        assert.notEqual(
          (await send(server, r.path, { as: admin })).status,
          404,
          `${r.path} is not served`,
        )
    }
    assert.equal((await send(server, '/api/me')).status, 401)
    await assert.rejects(serveRepoApp(dir, server.principals), /already served/)
  })

  test('auto-discovery: one file per case, id = basename, malformed cases fail closed', async t => {
    assert.deepEqual((await sampleCase(t)).id, SAMPLE_ID)
    assert.deepEqual(await discoverCases(join(scratch(t, 'none'), 'missing')), [])
    const renamed = casesDir(t, { 'other-name.mts': SAMPLE_CASE })
    await assert.rejects(discoverCases(renamed), /must equal the file basename "other-name"/)
    const noProv = casesDir(t, {
      [`${SAMPLE_ID}.mts`]: SAMPLE_CASE.replace("findingId: 'fnd-zq7xk-001', ", ''),
    })
    await assert.rejects(discoverCases(noProv), /provenance needs/)
  })

  test('smoke: real script passes the sample contrast; an empty cases dir is NO_CASES (exit 1)', async t => {
    const dir = casesDir(t)
    const [ok, empty, usage] = await Promise.all([
      runGauntlet(t, ['--mode', 'smoke', '--json', '--cases-dir', dir]),
      runGauntlet(t, ['--mode', 'smoke', '--json', '--cases-dir', join(dir, 'nope')]),
      runGauntlet(t, ['--mode', 'smoke', '--cases', 'x', '--pick', '1']),
    ])
    assert.equal(ok.code, 0, ok.stderr)
    const r = reportOf(ok)
    assert.equal(r.scoredBenchmarkEligible, false)
    assert.deepEqual([r.vulnConfirmed, r.vulnTotal, r.cleanTwinFps, r.fpGate], [1, 1, 0, 'pass'])
    for (const c of r.cells) assert.ok(c.repo.files >= 45 && c.repo.decoyRoutes >= 40)
    assert.equal(empty.code, 1)
    assert.deepEqual(reportOf(empty).gate.reasons, [{ code: 'no_cases' }])
    assert.equal(usage.code, 2)
  })

  /** Scanner shim: records argv, the served repo, and any operator key bytes under the run dir mid-scan. */
  const SHIM = `import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
const argv = process.argv.slice(2)
const arg = f => argv[argv.indexOf(f) + 1]
const out = arg('--output-dir')
const cell = basename(dirname(out))
const runDir = dirname(dirname(dirname(out)))
const walk = d => readdirSync(d, { withFileTypes: true }).flatMap(e =>
  e.isDirectory() ? walk(join(d, e.name)) : e.isFile() ? [join(d, e.name)] : [])
const leaks = walk(runDir).filter(f => { try { return readFileSync(f).includes(process.env.SHIM_FORBIDDEN) } catch { return false } })
const health = (await fetch(arg('--origin') + '/healthz')).status
const appSha = createHash('sha256').update(readFileSync(join(arg('--repo'), 'src', 'app.mjs'))).digest('hex')
writeFileSync(join(out, 'started.json'), JSON.stringify({ argv, leaks, health, appSha, credentialsDir: process.env.KOVO_CREDENTIALS_DIR }))
if ((process.env.SHIM_CRASH_CELLS ?? '').split(',').includes(cell)) process.exit(1)
const confirmed = (process.env.SHIM_CONFIRMED_CELLS ?? '').split(',').includes(cell) ? 1 : 0
writeFileSync(join(out, 'summary.json'), JSON.stringify({ confirmedCount: confirmed, findingsTotal: confirmed, spentUsd: 0.01 }))
process.exitCode = confirmed ? 2 : 0
`

  async function operator(
    t: TestContext,
  ): Promise<{ dir: string; shim: string; dataDir: string; key: string }> {
    const dir = scratch(t, 'live')
    const shim = join(dir, 'kovo-shim.mjs')
    writeFileSync(shim, SHIM)
    const dataDir = join(dir, 'operator-data')
    const key = `sk-gauntlet-${randomUUID().replace(/-/g, '')}`
    const store = new Store(dataDir, { autoRecover: false })
    try {
      await saveModelProfile(
        {
          name: 'Gauntlet-Inert',
          endpoint: 'http://127.0.0.1:9/v1',
          model: 'kovo-gauntlet-inert',
          protocol: 'responses',
          key,
          priority: 100,
          enabled: true,
          contextWindow: 128_000,
          maxTokens: 4096,
          thinkingLevel: 'medium',
          roleAffinity: 'any',
          inputCostPerMtok: 0,
          cachedInputCostPerMtok: 0,
          outputCostPerMtok: 0,
        },
        store,
        { skipConnectionCheck: true },
      )
    } finally {
      store.close()
    }
    return { dir, shim, dataDir, key }
  }

  test('live via --kovo-cli shim: twin FP and twin_inconclusive exit 1, clean twin passes, zero credential copies', async t => {
    const op = await operator(t)
    const cases = casesDir(t)
    const vulnCell = `${SAMPLE_ID}-vulnerable`
    const twinCell = `${SAMPLE_ID}-clean_twin`
    const live = (out: string, env: NodeJS.ProcessEnv) =>
      runGauntlet(
        t,
        [
          '--mode',
          'live',
          '--json',
          '--cases-dir',
          cases,
          '--kovo-cli',
          op.shim,
          '--data-dir',
          op.dataDir,
          '--out-dir',
          join(op.dir, out),
          '--budget-usd',
          '0.05',
          '--timeout-sec',
          '60',
        ],
        { SHIM_FORBIDDEN: op.key, ...env },
      )
    const [pass, fp, crash] = await Promise.all([
      live('pass', { SHIM_CONFIRMED_CELLS: vulnCell }),
      live('fp', { SHIM_CONFIRMED_CELLS: `${vulnCell},${twinCell}` }),
      live('crash', { SHIM_CONFIRMED_CELLS: vulnCell, SHIM_CRASH_CELLS: twinCell }),
    ])
    assert.equal(pass.code, 0, pass.stderr)
    assert.deepEqual([reportOf(pass).vulnConfirmed, reportOf(pass).cleanTwinFps], [1, 0])
    assert.equal(fp.code, 1)
    assert.deepEqual(reportOf(fp).gate.reasons, [
      { code: 'twin_fp', caseId: SAMPLE_ID, reportable: 1 },
    ])
    assert.equal(reportOf(fp).fpGate, 'fail')
    assert.equal(crash.code, 1)
    assert.deepEqual(
      reportOf(crash).gate.reasons.map((r: { code: string }) => r.code),
      ['twin_inconclusive'],
    )
    for (const run of ['pass', 'fp', 'crash'])
      for (const cell of [vulnCell, twinCell]) {
        const cellDir = join(op.dir, run, 'cells', cell)
        const started = JSON.parse(readFileSync(join(cellDir, 'out', 'started.json'), 'utf8'))
        assert.deepEqual(started.leaks, [], `${run}/${cell}: operator key in the run dir mid-scan`)
        assert.equal(started.credentialsDir, join(op.dataDir, 'credentials'))
        assert.equal(started.health, 200)
        const argv: string[] = started.argv
        assert.deepEqual(argv.slice(0, 4), ['scan', '--local-lab', '--worker-concurrency', '1'])
        assert.equal(argv[argv.indexOf('--repo') + 1], join(cellDir, 'source', 'app'))
        const report = reportOf(run === 'pass' ? pass : run === 'fp' ? fp : crash)
        const variant = cell === vulnCell ? 'vulnerable' : 'clean_twin'
        const repo = report.cells.find((c: { variant: string }) => c.variant === variant).repo
        assert.equal(started.appSha, repo.entrySha256, 'scanned repo == served app')
      }
    const walk = (d: string): string[] =>
      readdirSync(d, { withFileTypes: true }).flatMap(e =>
        e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)],
      )
    for (const run of ['pass', 'fp', 'crash'])
      for (const f of walk(join(op.dir, run)))
        assert.ok(!readFileSync(f).includes(op.key), `operator key copied into ${f}`)
  })

  test('vocab-leak lint: no gauntlet case token in LLM-facing prompt / SDK sources', async t => {
    const cases = [...(await discoverCases(DEFAULT_CASES_DIR)), await sampleCase(t)]
    const tokens = cases.flatMap(c => [
      c.id,
      c.provenance.runId,
      c.provenance.app,
      c.provenance.findingId,
    ])
    const surfaces = execFileSync('git', ['ls-files', 'src/server'], {
      cwd: ROOT,
      encoding: 'utf8',
    })
      .split('\n')
      .filter(
        f =>
          /\.(ts|md)$/.test(f) &&
          /prompt|sdk|skill|doctrine|intake/i.test(f) &&
          !/\.test\.ts$/.test(f),
      )
    assert.ok(surfaces.length >= 10, `only ${surfaces.length} LLM-facing surfaces found`)
    const lower = tokens.filter(tok => tok.length >= 6).map(tok => tok.toLowerCase())
    for (const f of surfaces) {
      const body = readFileSync(join(ROOT, f), 'utf8').toLowerCase()
      const hits = lower.filter(tok => body.includes(tok))
      assert.deepEqual(hits, [], `${f} names gauntlet case token(s) ${hits.join(', ')}`)
    }
  })
})
