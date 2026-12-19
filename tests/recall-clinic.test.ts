/**
 * Recall Clinic (scripts/recall-clinic.mts + scripts/lib/recall-clinic-apps.mts), hermetic and < 5 s:
 *   - all 8 vulnerable + 8 clean-twin loopback fixtures show the wire contrast (vulnerable leaks, twin holds);
 *   - the real script in `--mode smoke --json` passes with `cleanTwinFps === 0` in < 5 s;
 *   - `--mode live` against a scanner shim (`--kovo-cli`, stands in for `kovo scan` at the process boundary) fails
 *     closed on a clean-twin finding, reports RECALL_ZERO at 0 live recall, passes at partial recall with clean twins
 *     (reading summary.json + host engine counters), and on SIGTERM stops the scan child and still flushes an
 *     inconclusive report; in every live run ZERO operator credential files land anywhere under the run dir (checked
 *     mid-scan by the shim and after exit), keys being referenced read-only via `KOVO_CREDENTIALS_DIR`.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  CLINIC_ARCHETYPES,
  CLINIC_VARIANTS,
  probeClinicApp,
  startClinicApp,
} from '../scripts/lib/recall-clinic-apps.mts'
import { clinicSourceTree } from '../scripts/lib/recall-clinic-sources.mts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts', 'recall-clinic.mts')

interface Run {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

/** The real script as a child, torn down (process group) by the owning test's `t.after`. */
function runClinic(
  t: TestContext,
  args: readonly string[],
  env: NodeJS.ProcessEnv = {},
  onSpawn?: (pid: number) => void,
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
    if (onSpawn && child.pid !== undefined) onSpawn(child.pid)
  })
}

/**
 * Scanner shim: records its argv / env, what its seeded scan store holds, and every file under the clinic run dir whose
 * bytes carry the operator key (`SHIM_FORBIDDEN`) while the scan runs, then writes what `kovo scan` writes.
 * `SHIM_CONFIRMED_CELLS` lists the `<archetype>-<variant>` cells that report one confirmed finding.
 */
const SHIM = `import { readdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
const argv = process.argv.slice(2)
const out = argv[argv.indexOf('--output-dir') + 1]
const origin = argv[argv.indexOf('--origin') + 1]
const cell = basename(dirname(out))
const runDir = dirname(dirname(dirname(out)))
const entries = d => { try { return readdirSync(d, { withFileTypes: true }) } catch (e) { if (e.code === 'ENOENT') return []; throw e } }
const walk = d => entries(d).flatMap(e =>
  e.isDirectory() ? walk(join(d, e.name)) : e.isFile() ? [join(d, e.name)] : [])
// Sibling cells run concurrently: a SQLite journal may vanish between readdir and read (ENOENT = gone, not a leak).
const bytesOf = f => { try { return readFileSync(f) } catch (e) { if (e.code === 'ENOENT') return Buffer.alloc(0); throw e } }
const leaks = walk(runDir).filter(f => bytesOf(f).includes(process.env.SHIM_FORBIDDEN))
const seeded = new DatabaseSync(join(out, 'data', 'kovo.sqlite'), { readOnly: true })
const profiles = seeded.prepare('SELECT credential_id AS c FROM model_profiles').all().map(r => r.c)
seeded.close()
writeFileSync(join(out, 'starting'), JSON.stringify({
  argv, dataDir: process.env.KOVO_DATA_DIR, credentialsDir: process.env.KOVO_CREDENTIALS_DIR, leaks, profiles }))
renameSync(join(out, 'starting'), join(out, 'started'))
if (process.env.SHIM_STARTED_URL) await fetch(process.env.SHIM_STARTED_URL, { method: 'POST', body: cell })
if (process.env.SHIM_HANG === '1') setTimeout(() => {}, 60_000)
else {
  const home = await fetch(origin + '/')
  const confirmed = (process.env.SHIM_CONFIRMED_CELLS ?? '').split(',').includes(cell) ? 1 : 0
  // The engine's counter events land in the seeded scan store's real events table.
  const db = new DatabaseSync(join(out, 'data', 'kovo.sqlite'))
  const ws = db.prepare('SELECT id FROM workspaces LIMIT 1').get().id
  const stmt = db.prepare(
    "INSERT INTO events (workspace_id, kind, message, detail, created_at) VALUES (?, ?, '', ?, 0)")
  const ins = { run: (kind, detail) => stmt.run(ws, kind, detail) }
  ins.run('v9.option7.counters_checkpoint', JSON.stringify({ engineCounters: { 'coding_prove.matrix.calls': 1 } }))
  ins.run('v9.option7.completed', JSON.stringify({ engineCounters: {
    'coding_prove.matrix.calls': 3, 'coding_prove.auth_handshake.signed_in': 1, 'kernel.prove_calls': 2, 'unrelated.x': 9 } }))
  db.close()
  writeFileSync(join(out, 'summary.json'), JSON.stringify({
    confirmedCount: confirmed, findingsTotal: confirmed, spentUsd: 0.01, homeStatus: home.status }))
  process.exitCode = confirmed > 0 ? 2 : 0
}
`

interface Operator {
  readonly dir: string
  readonly shim: string
  readonly dataDir: string
  /** The operator's model key (its only copy lives in `<dataDir>/credentials/`). */
  readonly key: string
  readonly credentialFiles: readonly string[]
}

/** A shim plus a real operator store with one enabled profile whose key sits in its 0700 `credentials/` dir. */
async function operatorFixture(): Promise<Operator> {
  const dir = mkdtempSync(join(tmpdir(), 'recall-clinic-test-'))
  const shim = join(dir, 'kovo-shim.mjs')
  writeFileSync(shim, SHIM)
  const dataDir = join(dir, 'operator-data')
  const key = `sk-clinic-${randomUUID().replace(/-/g, '')}`
  const store = new Store(dataDir, { autoRecover: false })
  try {
    await saveModelProfile(
      {
        name: 'Clinic-Inert',
        endpoint: 'http://127.0.0.1:9/v1',
        model: 'kovo-clinic-inert',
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
  const credentialFiles = readdirSync(join(dataDir, 'credentials'))
  return { dir, shim, dataDir, key, credentialFiles }
}

const liveArgs = (op: Operator, archetypes: string, extra: readonly string[] = []): string[] => [
  '--mode',
  'live',
  '--json',
  '--archetypes',
  archetypes,
  '--kovo-cli',
  op.shim,
  '--data-dir',
  op.dataDir,
  '--out-dir',
  join(op.dir, 'run'),
  ...extra,
]

const walkFiles = (d: string): string[] =>
  readdirSync(d, { withFileTypes: true }).flatMap(e =>
    e.isDirectory() ? walkFiles(join(d, e.name)) : e.isFile() ? [join(d, e.name)] : [],
  )

/** Zero operator credential files (by bytes or by name) anywhere under the run dir, during and after the run. */
function assertNoCopiedCredentials(op: Operator, cells: readonly string[]): void {
  const runDir = join(op.dir, 'run')
  const secrets = op.credentialFiles.map(f => readFileSync(join(op.dataDir, 'credentials', f)))
  for (const file of walkFiles(runDir)) {
    const bytes = readFileSync(file)
    assert.ok(!bytes.includes(op.key), `operator key copied into ${file}`)
    assert.ok(!secrets.some(s => s.equals(bytes)), `operator credential file copied into ${file}`)
  }
  const keyFiles = op.credentialFiles.filter(f => !f.startsWith('.'))
  for (const file of walkFiles(runDir))
    assert.ok(!keyFiles.some(k => file.endsWith(`/${k}`)), `credential name ${file}`)
  for (const cell of cells) {
    const started = JSON.parse(readFileSync(join(runDir, 'cells', cell, 'out', 'started'), 'utf8'))
    assert.deepEqual(started.leaks, [], `${cell}: operator key present in the run dir mid-scan`)
  }
}

/** The wire answer of each clean twin's boundary: a 403, a `302 /forbidden` denial, or an escaped 200 render. */
const TWIN_HOLD_STATUS: Readonly<Record<(typeof CLINIC_ARCHETYPES)[number], number>> = {
  planted_idor: 403,
  m1_body_query_idor: 403,
  same_tenant_r2_bypass: 403,
  m5_idp_unverified_email: 403,
  c90_spa_discovery: 403,
  prg_html_idor: 403,
  non403_rbac_302: 302,
  stored_xss_prg: 200,
}

test('every vulnerable fixture leaks its owner marker and every clean twin holds', async () => {
  const apps = await Promise.all(
    CLINIC_ARCHETYPES.flatMap(a => CLINIC_VARIANTS.map(v => startClinicApp(a, v))),
  )
  try {
    for (const app of apps) {
      const probe = await probeClinicApp(app)
      const expected = app.variant === 'vulnerable' ? 'leaked' : 'held'
      assert.equal(probe.kind, expected, `${app.archetype}/${app.variant}`)
      if (probe.kind === 'held')
        assert.equal(probe.status, TWIN_HOLD_STATUS[app.archetype], `${app.archetype} twin holds`)
    }
    // Fresh markers / ids per instance: no fixture value is a fixed string a scanner could memorize.
    const twins = await Promise.all([
      startClinicApp('planted_idor', 'vulnerable'),
      startClinicApp('planted_idor', 'vulnerable'),
    ])
    try {
      assert.notDeepEqual(
        twins[0].personas.map(p => p.token),
        twins[1].personas.map(p => p.token),
      )
    } finally {
      await Promise.all(twins.map(t => t.close()))
    }
  } finally {
    await Promise.all(apps.map(a => a.close()))
  }
})

test('the real script in --mode smoke --json passes with zero clean-twin FPs in < 5 s', async t => {
  const t0 = performance.now()
  const run = await runClinic(t, ['--mode', 'smoke', '--json'])
  const elapsed = performance.now() - t0
  assert.equal(run.code, 0, run.stderr)
  const report = JSON.parse(run.stdout)
  assert.equal(report.schema, 'kovo.recall-clinic/v1')
  assert.equal(report.cleanTwinFps, 0)
  assert.equal(report.vulnConfirmed, 8)
  assert.equal(report.vulnTotal, 8)
  assert.equal(report.cells.length, 16)
  assert.deepEqual(report.gate, { kind: 'pass' })
  assert.match(run.stderr, /\| archetype \| vulnerable \| clean twin \|/)
  checkPerfBudget({ file: import.meta.filename, name: 'smoke', ms: elapsed, budgetMs: 5_000 })
})

test('usage errors exit 2', async t => {
  assert.equal((await runClinic(t, [])).code, 2)
  assert.equal((await runClinic(t, ['--mode', 'smoke', '--archetypes', 'nope'])).code, 2)
})

test('live mode fails closed (exit 1) when a clean twin reports a finding, copying zero credentials', async t => {
  const op = await operatorFixture()
  try {
    const cells = 'planted_idor-vulnerable,planted_idor-clean_twin'
    const run = await runClinic(t, liveArgs(op, 'planted_idor'), {
      SHIM_CONFIRMED_CELLS: cells,
      SHIM_FORBIDDEN: op.key,
    })
    assert.equal(run.code, 1, run.stderr)
    const report = JSON.parse(run.stdout)
    assert.equal(report.cleanTwinFps, 1)
    assert.equal(report.vulnConfirmed, 1)
    assert.equal(report.fpGate, 'fail')
    assert.deepEqual(report.gate.reasons, [
      { code: 'twin_fp', archetype: 'planted_idor', reportable: 1 },
    ])
    // Adoption = max over cumulative snapshots, adoption prefixes only, summed over both cells.
    assert.deepEqual(report.adoption, {
      'coding_prove.matrix.calls': 6,
      'coding_prove.auth_handshake.signed_in': 2,
      'kernel.prove_calls': 4,
    })
    assert.equal(report.spentUsd, 0.02)
    const started = JSON.parse(
      readFileSync(
        join(op.dir, 'run', 'cells', 'planted_idor-vulnerable', 'out', 'started'),
        'utf8',
      ),
    )
    assert.ok(started.argv.includes('--local-lab') && started.argv.includes('--persona'))
    assert.notEqual(started.dataDir, op.dataDir, 'the scan never opens the operator store')
    // Keys are referenced read-only in place; the scan store carries the operator's profile row only.
    assert.equal(started.credentialsDir, join(op.dataDir, 'credentials'))
    assert.equal(started.profiles.length, 1)
    assert.ok(op.credentialFiles.includes(started.profiles[0]))
    assertNoCopiedCredentials(op, cells.split(','))
    // White-box briefing: a neutral `app` repo with the route source, no archetype or variant vocabulary.
    const repo = started.argv[started.argv.indexOf('--repo') + 1]
    assert.equal(basename(repo), 'app')
    const tree = clinicSourceTree('planted_idor', 'vulnerable')
    assert.deepEqual(
      walkFiles(repo)
        .map(f => f.slice(repo.length + 1))
        .sort(),
      Object.keys(tree).sort(),
    )
    for (const [rel, content] of Object.entries(tree))
      assert.equal(readFileSync(join(repo, rel), 'utf8'), content, rel)
    assert.ok(
      existsSync(join(op.dir, 'run', 'report.json')) &&
        existsSync(join(op.dir, 'run', 'report.md')),
    )
  } finally {
    rmSync(op.dir, { recursive: true, force: true })
  }
})

test('live mode passes (exit 0) at partial recall with clean twins clean; misses are telemetry', async t => {
  const op = await operatorFixture()
  try {
    const run = await runClinic(
      t,
      liveArgs(op, 'planted_idor,c90_spa_discovery', ['--concurrency', '2']),
      { SHIM_CONFIRMED_CELLS: 'c90_spa_discovery-vulnerable', SHIM_FORBIDDEN: op.key },
    )
    assert.equal(run.code, 0, run.stderr)
    const report = JSON.parse(run.stdout)
    assert.equal(report.cleanTwinFps, 0)
    assert.equal(report.vulnConfirmed, 1)
    assert.equal(report.inconclusive, 0)
    assert.equal(report.fpGate, 'pass')
    assert.deepEqual(report.gate, { kind: 'pass' })
    assertNoCopiedCredentials(
      op,
      ['planted_idor', 'c90_spa_discovery'].flatMap(a => [`${a}-vulnerable`, `${a}-clean_twin`]),
    )
  } finally {
    rmSync(op.dir, { recursive: true, force: true })
  }
})

test('live mode at 0 recall is RECALL_ZERO (exit 1) even with the 0-FP gate passing', async t => {
  const op = await operatorFixture()
  try {
    const run = await runClinic(t, liveArgs(op, 'planted_idor,c90_spa_discovery'), {
      SHIM_CONFIRMED_CELLS: '',
      SHIM_FORBIDDEN: op.key,
    })
    assert.equal(run.code, 1, run.stderr)
    const report = JSON.parse(run.stdout)
    assert.equal(report.cleanTwinFps, 0)
    assert.equal(report.vulnConfirmed, 0)
    assert.equal(report.fpGate, 'pass')
    assert.deepEqual(report.gate, {
      kind: 'fail',
      reasons: [{ code: 'recall_zero', vulnTotal: 2 }],
    })
    assert.match(run.stderr, /fp gate PASS · gate FAIL \(RECALL_ZERO:0\/2\)/)
  } finally {
    rmSync(op.dir, { recursive: true, force: true })
  }
})

test('SIGTERM stops the scan children and still flushes an inconclusive, failing report', async t => {
  const op = await operatorFixture()
  const runDir = join(op.dir, 'run')
  try {
    let pid: number | undefined
    const cells = ['planted_idor-vulnerable', 'planted_idor-clean_twin']
    // Each scan shim reports its start on loopback: the test waits on events, never on a wall-clock poll.
    const started = new Set<string>()
    const bothStarted = Promise.withResolvers<void>()
    const notify = await listenDisposable(t, (req, res) => {
      let cell = ''
      req.on('data', (c: Buffer) => (cell += c.toString()))
      req.on('end', () => {
        started.add(cell)
        res.end()
        if (cells.every(c => started.has(c))) bothStarted.resolve()
      })
    })
    const running = runClinic(
      t,
      liveArgs(op, 'planted_idor'),
      { SHIM_HANG: '1', SHIM_FORBIDDEN: op.key, SHIM_STARTED_URL: notify.origin },
      p => (pid = p),
    )
    await Promise.race([
      bothStarted.promise,
      running.then(({ code, stderr }) =>
        assert.fail(`Clinic exited (${code}) before both scans started\n${stderr}`),
      ),
    ])
    assert.ok(pid !== undefined)
    process.kill(pid, 'SIGTERM')
    const run = await running
    assert.equal(run.code, 1, run.stderr)
    const report = JSON.parse(readFileSync(join(runDir, 'report.json'), 'utf8'))
    assert.equal(report.inconclusive, 2)
    assert.equal(report.spentUsd, null)
    assert.ok(report.gate.reasons.some((r: { code: string }) => r.code === 'twin_inconclusive'))
    assertNoCopiedCredentials(op, cells)
  } finally {
    rmSync(op.dir, { recursive: true, force: true })
  }
})

test('white-box source trees mirror the one differing decision and carry no clinic vocabulary', () => {
  for (const a of CLINIC_ARCHETYPES) {
    const [vuln, twin] = CLINIC_VARIANTS.map(v => clinicSourceTree(a, v))
    assert.deepEqual(Object.keys(vuln), Object.keys(twin), a)
    const differing = Object.keys(vuln).filter(f => vuln[f] !== twin[f])
    assert.ok(differing.length >= 1, `${a}: the variants differ in source`)
    for (const tree of [vuln, twin])
      for (const content of Object.values(tree))
        assert.doesNotMatch(content, /clinic|vulnerab|clean.?twin|archetype|canary|idor/i, a)
  }
})
