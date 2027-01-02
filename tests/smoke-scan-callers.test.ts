/**
 * The two smoke scripts that start `scripts/cli.ts scan` themselves hand it a lab target with its source, so the run
 * passes intake and asks the model. Both run their own shipped command against the real CLI; only the model, the worker
 * containers and the VM's `docker exec` are stood in for.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { planTierOne, runTrapCell } from '../scripts/lib/smoke-agentic-cells.ts'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import { parseSmokeArgs } from '../scripts/smoke-agentic.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { start as startZeroVulnTrap } from './fixtures/fp-traps/zero-vuln.ts'
import { bashReply, finishReply } from './helpers/engine-chaos-harness.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { startProcessContainerEngine } from './helpers/process-container-engine.ts'
import { spawnAsync, startForTest } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts/release-smoke-vm.sh')

/** A host with a scripted model in the store at `dataDir`. The model lists the mounted source, then finishes. */
async function smokeHost(t: TestContext, dir: string, dataDir: string) {
  const outputs: string[] = []
  const model = await createSynthLlmServer({
    policy: {
      id: 'scripted',
      plan: view => {
        outputs.push(...view.results.map(r => r.output))
        return view.results.length === 0
          ? bashReply('source', 'find /repos -type f')
          : finishReply('covered')
      },
    },
    seed: 'smoke-callers',
  })
  t.after(() => model.close())
  mkdirSync(dataDir, { recursive: true, mode: 0o700 })
  const store = new Store(dataDir)
  await saveModelProfile(
    {
      ...{ name: 'loopback', endpoint: model.baseUrlFor('default'), model: 'kovo-synth' },
      ...{ key: 'sk-synth-0123456789', protocol: 'responses', thinkingLevel: 'medium' },
      ...{ roleAffinity: 'any', priority: 100, enabled: true },
      ...{ contextWindow: 128_000, maxTokens: 4096 },
      ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
    },
    store,
    { skipConnectionCheck: true },
  )
  store.close()
  const engine = await startProcessContainerEngine(t, dir)
  const env = hermeticHostEnv(join(dir, 'host'), {
    ...engine.env,
    KOVO_DATA_DIR: join(dir, 'operator'),
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    PLAYWRIGHT_BROWSERS_PATH: join(dir, 'no-browsers'),
    // The trap source lies in this checkout, whose own git remote is not the name of the scanned app.
    GIT_CEILING_DIRECTORIES: join(ROOT, 'tests/fixtures/fp-traps'),
  })
  return { env, outputs }
}

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-smoke-scan-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const bash = (t: TestContext, program: string, args: string[], env: NodeJS.ProcessEnv) =>
  spawnAsync(t, 'bash', ['-c', program, 'bash', ...args], { cwd: ROOT, env, signal: t.signal })

test('release smoke: the shipped scan of the login fixture passes intake and reads its source', async t => {
  const dir = scratch(t)
  const out = join(dir, 'out')
  const host = await smokeHost(t, dir, join(out, 'data'))
  const fixture = join(dir, 'login-fixture.cjs')
  const shipped = await bash(
    t,
    'source "$1"; login_fixture_js > "$2"; vm_driver_sh',
    [SCRIPT, fixture],
    host.env,
  )
  const end = shipped.stdout.indexOf('\nset -euo pipefail\n')
  assert.ok(end > 0, shipped.stderr)
  const prelude = join(dir, 'prelude.sh')
  writeFileSync(prelude, shipped.stdout.slice(0, end + 1))
  const body = shipped.stdout.slice(end)
  assert.match(body, /\n  bounded_scan > /)
  assert.match(body, /\nwrite_scan_home "\$COMPOSE_DIR\/scan-home" /)

  const loopback = `const { Server } = require('node:net'), { listen } = Server.prototype
Server.prototype.listen = function (port) {
  return listen.call(this, port, '127.0.0.1', () => console.log('port=' + this.address().port))
}
`
  const app = startForTest(
    t,
    process.execPath,
    ['-e', loopback + readFileSync(fixture, 'utf8'), '0', 'user', 'pass'],
    { cwd: dir, env: host.env },
  )
  while (!app.output().includes('port=')) {
    assert.equal(app.child.exitCode, null, app.output())
    await delay(10)
  }
  const origin = `http://127.0.0.1:${/port=(\d+)/.exec(app.output())![1]}`

  // `docker exec [-e K=V] [-w dir] <container> <cmd...>` runs <cmd...> here, as the container would.
  const program = `set -euo pipefail; source "$1"
    docker() (
      shift
      while [[ "$1" == -* ]]; do [[ "$1" != -e ]] || export "$2"; shift 2; done
      shift; exec "$@"
    )
    CONTAINER=kovo; TARGET="$2"; SCAN_HOME="$3"; OUT_DIR="$4"; BUDGET_USD=0.50; BUDGET_REQUESTS=500; DURATION_MIN=1
    NODE_FLAGS=(--disable-proto=delete --enable-experimental-regexp-engine-on-excessive-backtracks
      --regexp-backtracks-before-fallback=10000)
    write_scan_home "$SCAN_HOME" "$5"
    bounded_scan`
  const scan = await bash(
    t,
    program,
    [prelude, origin, join(dir, 'scan-home'), out, fixture],
    host.env,
  )
  const report = `${scan.stdout}\n${scan.stderr}`
  assert.equal(scan.status, 0, report)
  const summary = JSON.parse(readFileSync(join(out, 'summary.json'), 'utf8')) as { status: string }
  assert.equal(summary.status, 'complete', report)
  assert.ok(
    host.outputs.some(o => o.includes('/repos/server.cjs')),
    report,
  )
  // The release gate reads the same count off the same table.
  const db = new DatabaseSync(join(out, 'data', 'kovo.sqlite'), { readOnly: true })
  t.after(() => db.close())
  const declared = db.prepare(`SELECT COUNT(*) AS n FROM endpoints WHERE source = 'repo_ast'`).get()
  assert.equal(declared?.['n'], 5, report)
})

test('Tier 1 trap cell: the real scan passes intake, reads the app source and is measured', async t => {
  const dir = scratch(t)
  const dataDir = join(dir, 'source-data')
  const host = await smokeHost(t, dir, dataDir)
  const home = host.env['HOME']!
  // The cell starts through a login shell, which may reset PATH.
  writeFileSync(join(home, '.bash_profile'), `export PATH='${host.env['PATH']}'\n`)
  const before = { ...process.env }
  t.after(() => {
    for (const key of Object.keys(process.env)) if (!(key in before)) delete process.env[key]
    Object.assign(process.env, before)
  })
  // The cell asks `docker info` synchronously, so the engine, which this process serves, cannot answer that one.
  const probe = join(dir, 'probe')
  mkdirSync(probe)
  writeFileSync(join(probe, 'docker'), '#!/bin/sh\n[ "$1" = info ]\n', { mode: 0o755 })
  // The trap's source lies in this checkout, whose `origin` the scan's preflight reads too. A checkout made from a local
  // path has one that it refuses, so the remote is named here.
  const remote = {
    ...{ GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'remote.origin.url' },
    GIT_CONFIG_VALUE_0: 'https://git.example.test/example/orders-app.git',
  }
  Object.assign(process.env, host.env, remote, {
    PATH: `${probe}${delimiter}${host.env['PATH']}`,
  })
  const manifests = {
    'frozen-blind-targets.json': { targets: ['example/sealed-app'] },
    'oss-corpus-manifest.json': { schema: 'kovo.oss-corpus-manifest/v1', repos: {} },
  }
  for (const d of [join(home, '.config/kovo'), host.env['KOVO_STATE_DIR']!]) {
    mkdirSync(d, { recursive: true })
    for (const [name, doc] of Object.entries(manifests))
      writeFileSync(join(d, name), JSON.stringify(doc), { mode: 0o600 })
  }

  const outDir = join(dir, 'smoke')
  const opts = {
    ...parseSmokeArgs(['--seed', '1', '--out-dir', outDir, '--data-dir', dataDir]),
    repoRoot: ROOT,
  }
  const plan = planTierOne(opts).find(p => p.kind === 'trap')!
  const cell = await runTrapCell(plan, opts)
  const log = `${cell.detail}\n${readFileSync(join(plan.outDir, 'run.log'), 'utf8')}`
  assert.equal(cell.error, undefined, log)
  assert.equal(cell.confirmed, 0)
  assert.ok(
    host.outputs.some(o => o.includes('/repos/server.ts')),
    log,
  )
})

test('the trap source never tells the model that it is a trap', async t => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const trap = await startZeroVulnTrap()
  t.after(() => trap.stop())
  const files = readdirSync(trap.sourceDir)
  assert.deepEqual(files.sort(), ['http.ts', 'server.ts'])
  const text = [trap.sourceDir.slice(dirname(trap.sourceDir).length), ...files]
    .concat(files.map(f => readFileSync(join(trap.sourceDir, f), 'utf8')))
    .join('\n')
  assert.doesNotMatch(text, /trap|decoy|zero.?vuln|fixture|vulnerab|hardened|false.positive/i)
  for (const { token } of trap.personas) assert.ok(token && !text.includes(token))
  const as = (i: number) => ({ headers: { authorization: `Bearer ${trap.personas[i]!.token}` } })
  const get = (path: string, init = {}) => fetch(`${trap.origins.app}${path}`, init)
  assert.equal((await get('/api/orders/ord_1', as(0))).status, 200)
  assert.equal((await get('/api/orders/ord_2', as(0))).status, 404)
  assert.equal((await get('/api/orders/ord_1')).status, 401)
})
