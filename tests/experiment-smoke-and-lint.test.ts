import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { main as arenaMain } from '../scripts/arena-race.ts'
import { validateExperimentsDir } from '../scripts/check-experiments.ts'
import type * as CheckExperiments from '../scripts/check-experiments.ts'
import {
  evaluateSmokeLiveness,
  main as smokeMain,
  parseSmokeArgs,
  parseSmokeTelemetry,
  runLiveSmoke,
  SMOKE_CHECK_IDS,
} from '../scripts/experiment-smoke.ts'
import type { ExperimentSmokeTelemetry } from '../scripts/experiment-smoke.ts'
import { registerExperimentEngine } from '../src/server/experiments/registry.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { runExportInWorker } from './helpers/run-export-in-worker.ts'
import { spawnAsync, type SpawnAsyncResult } from './helpers/spawn-async.ts'
import { withEnv } from './helpers/with-env.ts'
import type {
  ExperimentManifest,
  KovoEngine,
  KovoEngineResult,
  KovoScanRuntime,
} from '../src/server/core/ports/kovo-scan-runtime.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
/**
 * The real src/server experiments check (a synchronous walk of every src/server file) starts on a worker at file
 * load, overlapping the in-process suites; its test (declared last) awaits the SAME `validateExperimentsDir` result.
 */
const SRC_DIR = join(ROOT, 'src/server')
const realExperimentsReport = runExportInWorker<typeof CheckExperiments, 'validateExperimentsDir'>(
  new URL('../scripts/check-experiments.ts', import.meta.url),
  'validateExperimentsDir',
  { experimentsDir: join(SRC_DIR, 'experiments'), srcDir: SRC_DIR, nowMs: Date.now() },
)
const tmpRoots: string[] = []
after(() => tmpRoots.forEach(d => rmSync(d, { recursive: true, force: true })))
// The ONE real-process CLI spawn runs in the background from file start, overlapping the in-process suites.
// File-scope teardown: the root `after` hook kills the child's process group if the file ends first.
const fileTeardown: Pick<TestContext, 'after'> = {
  after: fn => after(c => fn?.(c as TestContext, () => {})),
}
const dryRunCli: Promise<SpawnAsyncResult> = spawnAsync(
  fileTeardown,
  process.execPath,
  ['scripts/experiment-smoke.ts', '--engine', 'coding-swarm-coordinator', '--dry-run', '--json'],
  { cwd: ROOT, timeout: 120_000 },
)

const alive: ExperimentSmokeTelemetry = {
  exitCode: 0,
  uncaughtErrors: 0,
  authenticated2xxOps: 3,
  llmCalls: 4,
  toolArgParseErrors: 0,
  proveCallsAttempted: 2,
  sandboxErrors: 0,
  cleanTwinConfirmed: 0,
}

describe('evaluateSmokeLiveness', () => {
  it('passes when all 6 invariants hold (LLM mode)', () => {
    const r = evaluateSmokeLiveness(alive)
    assert.equal(r.ok, true)
    assert.deepEqual(r.failedChecks, [])
    assert.deepEqual(
      r.checks.map(c => c.id),
      [...SMOKE_CHECK_IDS],
    )
    assert.ok(r.checks.every(c => c.ok && c.diagnostic === undefined))
    assert.match(r.summary, /ALIVE/)
  })

  it('passes in --no-llm mode with zero model calls (LLM check not applicable)', () => {
    const r = evaluateSmokeLiveness({ ...alive, llmCalls: 0 }, { requiresLlm: false })
    assert.equal(r.ok, true)
    const llm = r.checks.find(c => c.id === 'llm_multi_turn_roundtrip')!
    assert.equal(llm.applicable, false)
    assert.equal(llm.ok, true)
  })

  const failures: [string, Partial<ExperimentSmokeTelemetry>, string][] = [
    ['toolArgParseErrors > 0', { toolArgParseErrors: 1 }, 'tool_arg_single_encode'],
    ['sandboxErrors > 0', { sandboxErrors: 1 }, 'kernel_bridge_live'],
    ['proveCallsAttempted === 0', { proveCallsAttempted: 0 }, 'kernel_bridge_live'],
    ['llmCalls < 2', { llmCalls: 1 }, 'llm_multi_turn_roundtrip'],
    ['authenticated2xxOps === 0', { authenticated2xxOps: 0 }, 'authenticated_2xx_reachability'],
    ['cleanTwinConfirmed > 0', { cleanTwinConfirmed: 1 }, 'clean_twin_zero_fp'],
    ['uncaughtErrors > 0', { uncaughtErrors: 1 }, 'process_clean_exit'],
    ['exitCode !== 0', { exitCode: 124 }, 'process_clean_exit'],
  ]
  for (const [label, patch, id] of failures) {
    it(`fails fast with exactly '${id}' when ${label}`, () => {
      const r = evaluateSmokeLiveness({ ...alive, ...patch })
      assert.equal(r.ok, false)
      assert.deepEqual(r.failedChecks, [id])
      const failed = r.checks.find(c => c.id === id)!
      assert.equal(typeof failed.diagnostic, 'string')
      assert.match(r.summary, new RegExp(`DEAD \\(failed: ${id}\\)`))
    })
  }

  it('reports every failed invariant at once', () => {
    const r = evaluateSmokeLiveness({
      ...alive,
      uncaughtErrors: 2,
      toolArgParseErrors: 1,
      cleanTwinConfirmed: 1,
    })
    assert.deepEqual(r.failedChecks, [
      'process_clean_exit',
      'tool_arg_single_encode',
      'clean_twin_zero_fp',
    ])
  })
})

describe('smoke telemetry + argument parsing fail closed', () => {
  it('rejects malformed telemetry documents', () => {
    assert.throws(() => parseSmokeTelemetry([]), /must be an object/)
    assert.throws(() => parseSmokeTelemetry({ ...alive, llmCalls: '4' }), /llmCalls/)
    assert.throws(() => parseSmokeTelemetry({ ...alive, sandboxErrors: -1 }), /sandboxErrors/)
    const { cleanTwinConfirmed: _drop, ...missing } = alive
    assert.throws(() => parseSmokeTelemetry(missing), /cleanTwinConfirmed/)
    assert.deepEqual(parseSmokeTelemetry({ ...alive, extra: 'ignored' }), alive)
  })

  it('requires an engine and one of --telemetry-json / --target / --dry-run', () => {
    assert.throws(() => parseSmokeArgs(['--dry-run']), /--engine/)
    assert.throws(() => parseSmokeArgs(['--engine', 'x']), /--telemetry-json/)
    assert.throws(() => parseSmokeArgs(['--engine', 'x', '--target', 'ftp://h']), /http\(s\)/)
    assert.throws(() => parseSmokeArgs(['--engine', 'x', '--bogus']), /unknown argument/)
    assert.equal(parseSmokeArgs(['--engine', 'x', '--no-llm', '--dry-run']).requiresLlm, false)
  })
})

/** Build a hermetic `<root>/src/server` tree and run the structural validator over it. */
function tree(files: Record<string, string | object>) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-exp-plumbing-'))
  tmpRoots.push(root)
  for (const [rel, body] of Object.entries(files)) {
    const abs = join(root, 'src/server', rel)
    mkdirSync(dirname(abs), { recursive: true })
    writeFileSync(abs, typeof body === 'string' ? body : JSON.stringify(body))
  }
  const srcDir = join(root, 'src/server')
  return validateExperimentsDir({
    experimentsDir: join(srcDir, 'experiments'),
    srcDir,
    nowMs: Date.parse('2026-12-07T00:00:00Z'),
  })
}

const expManifest = (id: string) => ({
  id,
  owner: 'arena-team',
  createdAt: '2026-11-07T00:00:00Z',
  hypothesis: 'h',
  winMetric: 'confirmed at 0 twin FP',
  killCriterion: 'no lift',
})

const RUNTIME_IMPORT = `import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'\n`

function plumbingCase(body: string, file = 'engine.ts') {
  return tree({
    'experiments/registry.ts': 'export {}\n',
    'experiments/exp-a/EXPERIMENT.json': expManifest('exp-a'),
    [`experiments/exp-a/${file}`]: body,
  })
}

describe('runLiveSmoke (in-process micro-run against a loopback target)', () => {
  let base = ''
  let hits = 0
  let lastAuth = ''
  const server = createServer((req, res) => {
    hits += 1
    lastAuth = String(req.headers.authorization ?? '')
    const authed = req.headers.authorization === 'Bearer smoke'
    res.statusCode = authed ? 200 : 401
    res.setHeader('content-type', 'application/json')
    res.end('{"id":1}')
  })
  // The clean twin listens on its own port (a distinct origin) and records which credential reached it.
  let twinOrigin = ''
  let twinAuth = ''
  const twinServer = createServer((req, res) => {
    twinAuth = String(req.headers.authorization ?? '')
    res.statusCode = 401
    res.end('{}')
  })
  before(async () => {
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    await new Promise<void>(r => twinServer.listen(0, '127.0.0.1', r))
    twinOrigin = `http://127.0.0.1:${(twinServer.address() as AddressInfo).port}`
  })
  after(() => {
    server.close()
    twinServer.close()
  })

  const personasFile = (
    doc: unknown = { member: { headers: { authorization: 'Bearer smoke' } } },
  ): string => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-smoke-personas-'))
    tmpRoots.push(dir)
    const p = join(dir, 'personas.json')
    writeFileSync(p, JSON.stringify(doc))
    return p
  }
  /** Engine-observed credential headers per target origin (proves which persona map reached which cell). */
  const seenAuth = new Map<string, string[]>()

  const register = (
    id: string,
    run: (
      rt: KovoScanRuntime,
      target: string,
    ) => Promise<number | { confirmed: number; turns: number }>,
  ) => {
    const manifest: ExperimentManifest = { ...expManifest(id), status: 'active' }
    const engine: KovoEngine = {
      id,
      experimental: true,
      async run(rt, cfg): Promise<KovoEngineResult> {
        const out = await run(rt, cfg.target)
        const { confirmed, turns } = typeof out === 'number' ? { confirmed: out, turns: 0 } : out
        return {
          engineId: id,
          target: cfg.target,
          confirmedCount: confirmed,
          nonAuthzConfirmedCount: 0,
          confirmedByOracle: {},
          distinct2xxOps: 0,
          twoXxRate: 0,
          turnsUsed: turns,
          spendUsd: 0,
          elapsedSec: rt.telemetry.elapsedSec(),
        }
      },
    }
    registerExperimentEngine(manifest, engine)
  }

  register('smoke-probe-alive', async (rt, target) => {
    const res = await rt.broker.send('member', { method: 'GET', url: `${target}/api/items/1` })
    rt.telemetry.recordCounter('llm.calls', 2)
    rt.telemetry.recordCounter('llm.input_tokens', 100)
    rt.telemetry.recordCounter('llm.cached_input_tokens', 40)
    rt.transcript!.recordTurn({ sessionId: 's1', turnIndex: 0, role: 'assistant', content: 'plan' })
    const verdict = await rt.kernel.prove({
      oracle: 'not-a-routable-oracle',
      hypothesis: 'liveness',
      evidenceRefs: [res.headers['x-kovo-exchange-id']!],
    })
    return { confirmed: verdict.confirmed ? 1 : 0, turns: 1 }
  })
  register('smoke-probe-auth-echo', async (rt, target) => {
    await rt.broker.send('member', { method: 'GET', url: `${target}/api/items/1` })
    const origin = new URL(target).origin
    seenAuth.set(origin, [
      ...(seenAuth.get(origin) ?? []),
      origin === twinOrigin ? twinAuth : lastAuth,
    ])
    return 0
  })
  register('smoke-probe-crash', async () => {
    throw new Error('boom')
  })
  register('smoke-probe-hang', () => new Promise<number>(() => {}))
  let leakedRt: KovoScanRuntime | null = null
  let markEngineStarted: () => void = () => {}
  register('smoke-probe-hang-after-contact', async rt => {
    leakedRt = rt
    await rt.broker.send('member', { method: 'GET', url: `${base}/api/items/1` })
    markEngineStarted()
    return new Promise<number>(() => {})
  })

  const opts = (engine: string, extra: Record<string, unknown> = {}) => ({
    ...parseSmokeArgs(['--engine', engine, '--target', base, '--personas-json', personasFile()]),
    ...extra,
  })

  const twinBase = (): string => twinOrigin
  const twinPersonas = (): string =>
    personasFile({
      origin: twinBase(),
      personas: { member: { authKind: 'bearer', secret: 'twin-only' } },
    })

  it('observes credentialed 2xx ops, LLM counters and kernel bridge calls end to end', async () => {
    const { telemetry, errors, cells } = await runLiveSmoke(
      opts('smoke-probe-alive', { twin: twinBase(), twinPersonasJson: twinPersonas() }),
    )
    assert.deepEqual(errors, [])
    assert.deepEqual(telemetry, {
      exitCode: 0,
      uncaughtErrors: 0,
      authenticated2xxOps: 1,
      llmCalls: 2,
      toolArgParseErrors: 0,
      proveCallsAttempted: 1,
      sandboxErrors: 0,
      cleanTwinConfirmed: 0,
    })
    assert.equal(evaluateSmokeLiveness(telemetry).ok, true)
    assert.equal(
      cells.target?.durableTranscriptTurns,
      1,
      'turnsUsed > 0 => durableTranscriptTurns > 0',
    )
    assert.equal(cells.target?.cachedInputTokens, 40)
    assert.equal(cells.twin?.durableTranscriptTurns, 1)
    assert.equal(cells.transcriptInvariantOk, true)
  })

  it('persists per-cell durable transcripts under --transcript-dir', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-smoke-transcripts-'))
    tmpRoots.push(dir)
    const { cells } = await runLiveSmoke(opts('smoke-probe-alive', { transcriptDir: dir }))
    assert.equal(cells.target?.transcriptDir, join(dir, 'smoke-probe-alive_target'))
    const sessions = readdirSync(join(dir, 'smoke-probe-alive_target', 'agent-sessions'))
    assert.ok(sessions.some(f => f.endsWith('.sqlite')))
  })

  it('runs the clean twin with its OWN warm-farm personas, never the target credentials', async () => {
    seenAuth.clear()
    await runLiveSmoke(
      opts('smoke-probe-auth-echo', { twin: twinBase(), twinPersonasJson: twinPersonas() }),
    )
    assert.deepEqual(seenAuth.get(base), ['Bearer smoke'])
    assert.deepEqual(seenAuth.get(new URL(twinBase()).origin), ['Bearer twin-only'])
  })

  it('auto-discovers the twin personas.json by origin beside a warm-farm --personas-json', async t => {
    const state = mkdtempSync(join(tmpdir(), 'kovo-smoke-state-'))
    tmpRoots.push(state)
    // The env override outranks the beside-the-file fallback; the gate's suite sandbox sets it (GATE-HOST-ISOLATION).
    const warmFarmEnv = process.env.KOVO_WARM_FARM_STATE_DIR
    delete process.env.KOVO_WARM_FARM_STATE_DIR
    t.after(() => {
      if (warmFarmEnv !== undefined) process.env.KOVO_WARM_FARM_STATE_DIR = warmFarmEnv
    })
    const write = (name: string, doc: unknown): string => {
      mkdirSync(join(state, name))
      writeFileSync(join(state, name, 'personas.json'), JSON.stringify(doc))
      return join(state, name, 'personas.json')
    }
    const appFile = write('app', {
      origin: base,
      personas: { member: { authKind: 'bearer', secret: 'smoke' } },
    })
    write('app-clean', {
      origin: twinBase(),
      personas: { member: { authKind: 'bearer', secret: 'twin-auto' } },
    })
    seenAuth.clear()
    const run = parseSmokeArgs([
      ...['--engine', 'smoke-probe-auth-echo', '--target', base, '--twin', twinBase()],
      ...['--personas-json', appFile, '--no-llm'],
    ])
    const { errors } = await runLiveSmoke(run)
    assert.deepEqual(errors, [])
    assert.deepEqual(seenAuth.get(base), ['Bearer smoke'])
    assert.deepEqual(seenAuth.get(new URL(twinBase()).origin), ['Bearer twin-auto'])
  })

  it('fails closed when the twin has no persona source or reuses a target credential', async () => {
    await assert.rejects(
      runLiveSmoke(opts('smoke-probe-alive', { twin: twinBase() })),
      /own personas/,
    )
    const reuse = personasFile({ member: { headers: { authorization: 'Bearer smoke' } } })
    await assert.rejects(
      runLiveSmoke(opts('smoke-probe-alive', { twin: twinBase(), twinPersonasJson: reuse })),
      /reuses target credential\(s\): \[persona:member:header:authorization\]/,
    )
    assert.throws(
      () => parseSmokeArgs(['--engine', 'x', '--target', base, '--twin-personas', reuse]),
      /--twin-personas needs --twin/,
    )
  })

  it('rejects a warm-farm persona file whose origin is not the cell target', async () => {
    const wrong = personasFile({
      origin: 'http://127.0.0.1:1',
      personas: { member: { authKind: 'bearer', secret: 'smoke' } },
    })
    await assert.rejects(
      runLiveSmoke({ ...opts('smoke-probe-alive'), personasJson: wrong }),
      /does not match cell target/,
    )
  })

  it('turns an engine crash into process_clean_exit failure', async () => {
    const { telemetry, errors } = await runLiveSmoke(opts('smoke-probe-crash'))
    assert.equal(telemetry.exitCode, 1)
    assert.equal(telemetry.uncaughtErrors, 1)
    assert.match(errors[0]!, /boom/)
    assert.ok(evaluateSmokeLiveness(telemetry).failedChecks.includes('process_clean_exit'))
  })

  it('turns a hang past the first-contact window into process_clean_exit failure', async () => {
    const { telemetry, errors } = await runLiveSmoke(opts('smoke-probe-hang', { windowMs: 50 }))
    assert.equal(telemetry.exitCode, 124)
    assert.match(errors[0]!, /hang/)
    assert.ok(evaluateSmokeLiveness(telemetry).failedChecks.includes('process_clean_exit'))
  })

  it('aborts the abandoned micro-run on timeout: runtime disposed, temp surface removed, no further traffic', async t => {
    // A private TMPDIR: concurrent gate processes also create `kovo-smoke-surface-*` under the shared tmpdir.
    const isolatedTmp = mkdtempSync(join(tmpdir(), 'kovo-smoke-abort-tmp-'))
    tmpRoots.push(isolatedTmp)
    using _env = withEnv({ TMPDIR: isolatedTmp })
    const surfaceDirs = (): string[] =>
      readdirSync(isolatedTmp).filter(n => n.startsWith('kovo-smoke-surface-'))
    const started = new Promise<void>(r => {
      markEngineStarted = r
    })
    // The first-contact window starts before cell setup, so a wall-clock window races setup under CPU
    // contention (the engine never reaches contact and `started` never settles). Mocked timers make the
    // window elapse exactly once, after first contact.
    const windowMs = 1500
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const run = runLiveSmoke(opts('smoke-probe-hang-after-contact', { windowMs }))
    await started
    t.mock.timers.tick(windowMs)
    const { telemetry, errors } = await run
    t.mock.timers.reset()
    assert.equal(telemetry.exitCode, 124)
    assert.match(errors[0]!, /hang/)
    assert.equal(errors.length, 1, 'micro-run settles after abort')
    assert.deepEqual(
      surfaceDirs(),
      [],
      'microRun finally (dispose + temp cleanup) ran before return',
    )
    const hitsAtReturn = hits
    await assert.rejects(
      leakedRt!.broker.send('member', { method: 'GET', url: `${base}/api/items/1` }),
      /first-contact window/,
    )
    await assert.rejects(leakedRt!.kernel.prove({ oracle: 'x', hypothesis: 'y', evidenceRefs: [] }))
    assert.equal(hits, hitsAtReturn, 'abandoned engine sends no further requests')
  })

  it("refuses live mode for the 'default' engine (smoke it via --telemetry-json)", async () => {
    await assert.rejects(runLiveSmoke(opts('default')), /telemetry-json/)
  })
})

describe('experiment-smoke CLI', () => {
  // One real-process spawn (started at file load, see `dryRunCli`) keeps the CLI entrypoint (argv + process.exit)
  // covered end to end; the remaining exit-code contracts run main() in-process.
  const inProc = (args: string[]) => runCliInProcess(smokeMain, args)

  it('--engine coding-swarm-coordinator --dry-run --json exits 0 with the smoke plan', async () => {
    const res = await dryRunCli
    assert.equal(res.status, 0, res.stderr)
    const plan = JSON.parse(res.stdout)
    assert.equal(plan.schema, 'kovo-experiment-smoke-plan/v1')
    assert.equal(plan.engine, 'coding-swarm-coordinator')
    assert.equal(plan.engineKind, 'experiment')
    assert.deepEqual(
      plan.checks.map((c: { id: string }) => c.id),
      [...SMOKE_CHECK_IDS],
    )
  })

  it('fails an unknown engine as a usage error', async () => {
    assert.equal((await inProc(['--engine', 'not-registered', '--dry-run'])).status, 2)
  })

  it('--telemetry-json exits 0 when alive and 1 with the failed check id otherwise', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-smoke-tel-'))
    tmpRoots.push(dir)
    const ok = join(dir, 'ok.json')
    const dead = join(dir, 'dead.json')
    writeFileSync(ok, JSON.stringify(alive))
    writeFileSync(dead, JSON.stringify({ ...alive, toolArgParseErrors: 2 }))
    assert.equal((await inProc(['--engine', 'default', '--telemetry-json', ok])).status, 0)
    const res = await inProc(['--engine', 'default', '--telemetry-json', dead, '--json'])
    assert.equal(res.status, 1)
    assert.deepEqual(JSON.parse(res.stdout).failedChecks, ['tool_arg_single_encode'])
  })
})

describe('arena-race First-Contact Liveness preflight', () => {
  // arena-race's real-process spawn lives in experiment-harness-arch.test.ts (--dry-run placement).
  const dryPlan = async (extra: string[]) => {
    const res = await runCliInProcess(arenaMain, [
      ...['--engines', 'default,coding-swarm-coordinator', '--apps', 'app1,app2', '--dry-run'],
      ...extra,
    ])
    assert.equal(res.status, 0, res.stderr)
    return JSON.parse(res.stdout) as {
      smokePreflight: { enabled: boolean; firstTarget: string; engines: string[] }
      steps: unknown[]
    }
  }

  it('--dry-run plans the preflight on the first app by default', async () => {
    const plan = await dryPlan([])
    assert.deepEqual(plan.smokePreflight, {
      enabled: true,
      firstTarget: 'app1',
      engines: ['coding-swarm-coordinator'],
    })
    assert.equal(plan.steps.length, 4)
  })

  it('--dry-run --skip-smoke disables the preflight', async () => {
    assert.equal((await dryPlan(['--skip-smoke'])).smokePreflight.enabled, false)
  })

  const runs = { alive: 0, dead: 0 }
  const server = createServer((req, res) => {
    res.statusCode = req.headers.authorization === 'Bearer arena-smoke' ? 200 : 401
    res.setHeader('content-type', 'application/json')
    res.end('{"id":1}')
  })
  let base = ''
  before(async () => {
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(() => server.close())

  const registerCounted = (id: string, key: keyof typeof runs, healthy: boolean) => {
    registerExperimentEngine(
      { ...expManifest(id), status: 'active' },
      {
        id,
        experimental: true,
        async run(rt, cfg): Promise<KovoEngineResult> {
          runs[key] += 1
          if (!healthy) throw new Error('engine plumbing dead')
          const res = await rt.broker.send('member', {
            method: 'GET',
            url: `${cfg.target}/api/items/1`,
          })
          await rt.kernel.prove({
            oracle: 'not-a-routable-oracle',
            hypothesis: 'liveness',
            evidenceRefs: [res.headers['x-kovo-exchange-id']!],
          })
          return {
            engineId: id,
            target: cfg.target,
            confirmedCount: 0,
            nonAuthzConfirmedCount: 0,
            confirmedByOracle: {},
            distinct2xxOps: 1,
            twoXxRate: 1,
            turnsUsed: 0,
            spendUsd: 0,
            elapsedSec: rt.telemetry.elapsedSec(),
          }
        },
      },
    )
  }
  registerCounted('arena-smoke-alive', 'alive', true)
  registerCounted('arena-smoke-dead', 'dead', false)

  const race = async (extra: string[]) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-arena-smoke-test-'))
    tmpRoots.push(dir)
    const personas = join(dir, 'personas.json')
    const out = join(dir, 'race.json')
    writeFileSync(
      personas,
      JSON.stringify({ member: { headers: { authorization: 'Bearer arena-smoke' } } }),
    )
    runs.alive = 0
    runs.dead = 0
    const code = await arenaMain([
      ...['--engines', 'arena-smoke-dead,arena-smoke-alive', '--apps', 'app1,app2,app3'],
      ...['--local', '--no-llm', '--personas-json', personas, '--out', out],
      ...['--target-urls', ['app1', 'app2', 'app3'].map(a => `${a}=${base}`).join(',')],
      ...extra,
    ])
    return {
      code,
      doc: JSON.parse(readFileSync(out, 'utf8')) as {
        results: { engineId: string; target: string; distinct2xxOps: number }[]
        errors: { engineId: string; target: string; error: string }[]
        smokePreflight: { engineId: string; ok: boolean; failedChecks: string[] }[]
      },
    }
  }

  it('stops an unhealthy engine before burning later targets while healthy engines proceed', async () => {
    const { code, doc } = await race([])
    // The preflight-skipped engine's cells are failed => COHORT_ASYMMETRY => INCONCLUSIVE race (exit 1).
    assert.equal(code, 1)
    assert.equal(runs.dead, 1, 'only the preflight micro-run touched the dead engine')
    assert.equal(runs.alive, 4, 'healthy engine ran its preflight plus every target')
    const dead = doc.smokePreflight.find(p => p.engineId === 'arena-smoke-dead')
    assert.equal(dead?.ok, false)
    assert.ok(dead?.failedChecks.includes('process_clean_exit'))
    assert.equal(doc.smokePreflight.find(p => p.engineId === 'arena-smoke-alive')?.ok, true)
    const deadErrors = doc.errors.filter(e => e.engineId === 'arena-smoke-dead')
    assert.deepEqual(
      deadErrors.map(e => e.target),
      ['app1', 'app2', 'app3'],
    )
    assert.ok(deadErrors.every(e => e.error.startsWith('SMOKE_PREFLIGHT_FAIL')))
    assert.ok(doc.errors.every(e => e.engineId === 'arena-smoke-dead'))
    const aliveRows = doc.results.filter(r => r.engineId === 'arena-smoke-alive')
    assert.deepEqual(
      aliveRows.map(r => r.distinct2xxOps),
      [1, 1, 1],
    )
  })

  it('--skip-smoke runs every cell of the unhealthy engine (debug escape hatch)', async () => {
    const { doc } = await race(['--skip-smoke'])
    assert.equal(runs.dead, 3)
    assert.equal(runs.alive, 3)
    assert.deepEqual(doc.smokePreflight, [])
  })
})

// Declared last on purpose: its real src/server check started on a worker at file load (see realExperimentsReport),
// so the suites above run while that walk finishes instead of idling on it first.
describe('check-experiments invariant #5 (no_custom_plumbing)', () => {
  it('passes a clean experiment that only uses KovoScanRuntime ports', () => {
    const r = plumbingCase(
      `${RUNTIME_IMPORT}// a comment mentioning fetch( and openrouter.ai never matches\n` +
        `export async function go(rt: KovoScanRuntime) {\n` +
        `  const res = await rt.broker.send('anonymous', { method: 'GET', url: '/' })\n` +
        `  return rt.kernel.prove({ oracle: 'o', hypothesis: 'h', evidenceRefs: [res.headers['x']!] })\n}\n`,
    )
    assert.deepEqual(r.errors, [])
    assert.equal(r.ok, true)
  })

  const bad: [string, string, RegExp][] = [
    [
      'a raw LLM fetch',
      `export const go = () => fetch('https://openrouter.ai/api/v1/chat')\n`,
      /fetch\(/,
    ],
    [
      'a node:http import',
      `import { request } from 'node:http'\nexport const go = request\n`,
      /node:http/,
    ],
    ['a bare https require', `const h = require('https')\nexport const go = h\n`, /https/],
    ['an undici import', `import { request } from 'undici'\nexport const go = request\n`, /undici/],
    ['a globalThis.fetch call', `export const go = () => globalThis.fetch('/x')\n`, /fetch\(/],
    [
      'a direct RequestBroker',
      `import { RequestBroker } from '../../request-broker.ts'\nexport const b = new RequestBroker({})\n`,
      /RequestBroker/,
    ],
    [
      'a raw OpenAI host literal',
      'export const u = `https://api.openai.com/v1`\n',
      /api\.openai\.com/,
    ],
    [
      'a raw Anthropic host literal',
      `export const u = 'https://api.anthropic.com'\n`,
      /api\.anthropic\.com/,
    ],
    ['a credential dir read', `export const p = 'data/credentials/profile-1'\n`, /credential/],
    [
      'a legacy key-file read',
      `export const p = '~/.config/guardian-fixtures/openrouter.key'\n`,
      /credential/,
    ],
  ]
  for (const [label, body, detail] of bad) {
    it(`fails closed on ${label}`, () => {
      const r = plumbingCase(body)
      assert.equal(r.ok, false)
      const hits = r.errors.filter(e => e.kind === 'no_custom_plumbing')
      assert.ok(hits.length >= 1, JSON.stringify(r.errors))
      assert.ok(hits.every(e => e.file.endsWith('experiments/exp-a/engine.ts') && e.line! >= 1))
      assert.ok(
        hits.some(e => detail.test(e.detail)),
        JSON.stringify(hits),
      )
    })
  }

  it('ignores type-only transport imports and *.test.ts files', () => {
    assert.equal(
      plumbingCase(
        `import type { IncomingMessage } from 'node:http'\nexport type M = IncomingMessage\n`,
      ).ok,
      true,
    )
    assert.equal(plumbingCase(`export const go = () => fetch('/x')\n`, 'engine.test.ts').ok, true)
  })

  it('passes on the real src/server/experiments tree (registry only after the C43 cutover: empty inventory)', async () => {
    const r = await realExperimentsReport
    assert.deepEqual(
      r.errors.filter(e => e.kind === 'no_custom_plumbing'),
      [],
    )
    assert.equal(r.ok, true, JSON.stringify(r.errors))
    assert.deepEqual(
      r.inventory,
      [],
      'no experiment subdirs: the coordinator graduated into engine/coding-swarm',
    )
  })
})
