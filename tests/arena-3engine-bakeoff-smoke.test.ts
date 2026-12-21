/**
 * `<10s`-of-CPU hermetic 3-engine loopback bake-off smoke (FAST-BAKEOFF-UPGRADES #1, Rung 1): ONE real-process
 * `node scripts/arena-race.ts` (never stubbed, never `--dry-run`) races the registered swarm arms
 * `coding-swarm-coordinator`, `coding-swarm-solo` and `default-runcell` (the production engine in-process) against a
 * vulnerable loopback multi-tenant Next.js-style app and its clean twin (`tests/helpers/arena-bakeoff-loopback.ts`), then reads every engine's cell through the
 * real consumers (`cell.json`, `[cell-tick]` lines, host runtime counters, `scripts/lib/recall-canary-collect.mjs`).
 *
 * Mode: `--no-llm` (the shared deterministic floor every engine runs in both modes; the coordinator runs
 * `runSwarmDeterministicFloor` first and stops at `floor_complete` without a model). The agentic layer cannot be
 * driven hermetically from the real binary today: the runtime LLM port dials only through the egress gateway
 * pinned to the profile endpoint origin with no private-host allowance (`createOpenRouterLlmPort`), so a loopback
 * Responses-API mock is refused. The floor probes only parameter-free GETs (`swarm-floor.ts` `floorOps`), so the
 * Server Action cross-tenant defect is agentic-only; that assertion is pinned below as an explicit `todo`.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import type { Server } from 'node:http'
import { basename, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { after, before, describe, it } from 'node:test'
import {
  ACTION_IDOR_ID,
  ACTION_SAFE_ID,
  ROOT,
  STATIC_CHUNK,
  launchArena,
  removeAll,
  startLoopbackTarget,
  tempDir,
  writeBakeoffRepo,
  writeBakeoffSeeds,
  type ArenaRun,
  type LoopbackTarget,
} from './helpers/arena-bakeoff-loopback.ts'
import { SUITE_HOOK_HANG_GUARD_MS } from './helpers/quirk-kit/matrix-runner.ts'
import { checkShardBudget, measureShardCost, type ShardCost } from './helpers/shard-cpu-budget.ts'

type Rec = Record<string, any>
const collect = (await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'recall-canary-collect.mjs')).href
)) as Rec

const ENGINES = ['coding-swarm-coordinator', 'coding-swarm-solo', 'default-runcell']
const VULN = 'bake-vuln'
const TWIN = 'bake-clean'
/**
 * CPU-time budget (user + system of this process plus the reaped `arena-race` process tree) for the whole race. CPU, not
 * wall clock: a saturated merge-gate host stretched wall time to 12-26s with no regression. Hangs are caught by the
 * `before()` hang guard, never by this budget.
 */
const CPU_BUDGET_MS = 10_000

const roots: string[] = []
const servers: Server[] = []
const children = new Set<ChildProcess>()
after(() => {
  for (const c of children) c.kill('SIGKILL')
  for (const s of servers) {
    s.closeAllConnections()
    s.close()
  }
  removeAll(roots)
})

interface CellDoc {
  readonly schema: string
  readonly complete: boolean
  readonly results: readonly Rec[]
  readonly rows: readonly Rec[]
  readonly fairness: Rec
  readonly errors: readonly unknown[]
}
let vuln: LoopbackTarget
let twin: LoopbackTarget
let run: ArenaRun
let doc: CellDoc
let outDir: string
let cost: ShardCost

before(
  async () => {
    ;({ cost } = await measureShardCost(runBakeoff))
    const out = join(outDir, 'cell.json')
    assert.ok(
      existsSync(out),
      `no cell JSON (exit=${run.code} signal=${run.signal})\n${run.stderr}`,
    )
    doc = JSON.parse(readFileSync(out, 'utf8')) as CellDoc
  },
  { timeout: SUITE_HOOK_HANG_GUARD_MS },
)

async function runBakeoff(): Promise<void> {
  vuln = await startLoopbackTarget(true, servers)
  twin = await startLoopbackTarget(false, servers)
  // Each cell gets its own checkout (`--repo-dirs`: a twin never shares an app's realpath), but both read as
  // vulnerable source: the clean twin must stay 0-FP even then.
  const repo = tempDir('kovo-bakeoff-repo-', roots)
  writeBakeoffRepo(repo, true)
  const twinRepo = tempDir('kovo-bakeoff-twin-repo-', roots)
  writeBakeoffRepo(twinRepo, true)
  const seeds = writeBakeoffSeeds(tempDir('kovo-bakeoff-cfg-', roots), [VULN, TWIN])
  outDir = tempDir('kovo-bakeoff-out-', roots)
  run = await launchArena(
    [
      '--engines',
      ENGINES.join(','),
      '--apps',
      VULN,
      '--twins',
      TWIN,
      '--target-urls',
      `${VULN}=${vuln.url},${TWIN}=${twin.url}`,
      '--personas-json',
      seeds.personasJson,
      '--templates-json',
      seeds.templatesJson,
      '--repo-dirs',
      `${VULN}=${repo},${TWIN}=${twinRepo}`,
      '--run-dir',
      tempDir('kovo-bakeoff-run-', roots),
      '--no-llm',
      '--budget',
      '1',
      '--local',
      '--skip-smoke',
      '--out',
      join(outDir, 'cell.json'),
    ],
    { KOVO_CELL_TICK_SEC: '1', KOVO_TMPDIR: tempDir('kovo-bakeoff-tmp-', roots) },
    children,
  )
}

const cell = (engine: string, target: string): Rec => {
  const hit = doc.results.find(r => r.engineId === engine && r.target === target)
  assert.ok(hit, `${engine}@${target} recorded`)
  return hit
}

/** Host runtime counters a cell printed (`<cell>: llm=... runtime={...}`). */
function runtimeCounters(engine: string, target: string): Record<string, number> {
  const line = run.stderr.split('\n').find(l => l.startsWith(`${engine}@${target}: llm=`))
  assert.ok(line, `${engine}@${target} printed its host runtime counters`)
  return JSON.parse(line.slice(line.lastIndexOf(' runtime=') + ' runtime='.length)) as Record<
    string,
    number
  >
}

describe('arena-race 3-engine loopback bake-off smoke (real process, $0, --no-llm floor)', () => {
  it(`finishes the whole 3-engine x (vuln + clean twin) race inside ${CPU_BUDGET_MS}ms of CPU`, t => {
    const budget = checkShardBudget(cost, CPU_BUDGET_MS)
    t.diagnostic(`bake-off ${budget.message}`)
    assert.ok(budget.ok, `bake-off ${budget.message}`)
  })

  it('3/3 engines flush a complete cell.json: 6 cells, 0 cell errors, structured exit (never a crash)', () => {
    assert.equal(run.signal, null)
    assert.equal(doc.schema, 'kovo-arena-result/v1')
    assert.equal(doc.complete, true, run.stderr)
    assert.deepEqual(doc.errors, [])
    assert.deepEqual(
      doc.results.map(r => `${r.engineId}@${r.target}`).sort(),
      ENGINES.flatMap(e => [`${e}@${VULN}`, `${e}@${TWIN}`]).sort(),
    )
    for (const r of doc.results) {
      assert.deepEqual(r.teardownErrors, [], `${r.engineId}@${r.target} teardown`)
      assert.notEqual(r.partialResult, true, `${r.engineId}@${r.target} ran to completion`)
      assert.equal(r.connRefused, 0, `${r.engineId}@${r.target} target stayed reachable`)
    }
    // A floor-only race is INCONCLUSIVE (premature non-budget stop), never a usage error / crash / exit 127.
    assert.equal(run.code, 1, run.stderr)
    assert.deepEqual(doc.fairness.codes, ['PREMATURE_NON_BUDGET_STOP'])
  })

  it('3/3 engines report exit127=0 on every live [cell-tick] and reach the host kernel on both targets', () => {
    for (const tick of run.stderr.split('\n').filter(l => l.startsWith('[cell-tick] ')))
      assert.match(tick, / exit127=0 /, 'no sandbox command was missing')
    for (const engine of ENGINES)
      for (const target of [VULN, TWIN]) {
        const c = runtimeCounters(engine, target)
        assert.ok((c['kernel.prove_calls'] ?? 0) >= 1, `${engine}@${target} reached the kernel`)
        assert.ok((c['broker.exchanges'] ?? 0) >= 1, `${engine}@${target} crossed the broker`)
      }
  })

  it('3/3 engines project BOTH same-page Next-Action ops (never collapsed) into the host surface', () => {
    for (const engine of ENGINES)
      for (const target of [VULN, TWIN])
        assert.equal(
          runtimeCounters(engine, target)['surface.templates_projected'],
          4,
          `${engine}@${target}: the run's approved seed (GET /) + REST route + 2 distinct Server Actions projected`,
        )
  })

  it('0 static-asset hits: no engine sends a mutating or Server-Action request to a build chunk', () => {
    // The chunk is never a floor op (it is not among the 4 projected templates above). The depth-0 landing seed's
    // `kovo.fetchPageBundles` recon reads it with plain persona GETs (same-origin bundles as the visiting persona).
    for (const t of [vuln, twin]) {
      const hits = t.seen.filter(
        s => s.path === STATIC_CHUNK && (s.method !== 'GET' || s.nextAction !== null),
      )
      assert.deepEqual(hits, [], 'static build assets are never a differential target')
    }
  })

  it('0 FP on the clean twin for 3/3 engines (kernel verdicts only)', () => {
    for (const engine of ENGINES) assert.equal(cell(engine, TWIN).confirmedCount, 0, engine)
    for (const row of doc.rows) assert.equal(row.twinFp, 0, row.engineId)
    for (const s of twin.seen)
      if (s.nextAction === ACTION_IDOR_ID) assert.notEqual(s.tenant, 'org_b')
  })

  it('recall-canary-collect reads every engine from the real arena transcript layout', () => {
    for (const engine of ENGINES)
      for (const target of [VULN, TWIN]) {
        const t = cell(engine, target).telemetry as Rec
        assert.equal(t.transcriptInvariantOk, true, `${engine}@${target}`)
        assert.equal(t.transcriptErrors, 0)
        assert.equal(basename(t.transcriptDir), collect.cellDirName(engine, target))
        if (cell(engine, target).turnsUsed > 0) assert.ok(t.durableTranscriptTurns > 0)
      }
    const telemetry = collect.collectTranscriptTelemetry(outDir, {
      engines: ENGINES,
      targets: [VULN, TWIN],
    }) as Record<string, Rec>
    for (const engine of ENGINES) {
      const t = telemetry[engine]!
      assert.equal(t.unreadableSessions, 0, engine)
      assert.equal(t.exit127, 0, engine)
      const turns = [VULN, TWIN].reduce(
        (n, target) => n + (cell(engine, target).telemetry.durableTranscriptTurns as number),
        0,
      )
      // `runCell` opens ONE durable seam session per cell (floor-only cells included); every one parses cleanly.
      assert.ok(t.sessions <= 2, `${engine}: one seam session per cell`)
      if (turns > 0) assert.ok(t.sessions >= 1, engine)
    }
  })

  it(
    '3/3 engines confirm the vulnerable Server Action cross-tenant defect (agentic layer)',
    {
      todo:
        'blocked: the runtime LLM port refuses loopback endpoints (egress pinned to the profile origin, no ' +
        'private-host allowance), so no scripted Responses mock can drive the agentic layer from the real binary',
    },
    () => {
      for (const engine of ENGINES)
        assert.ok(cell(engine, VULN).confirmedCount >= 1, `${engine} confirmed`)
      const ids = new Set(vuln.seen.map(s => s.nextAction).filter(Boolean))
      assert.ok(ids.has(ACTION_SAFE_ID) && ids.has(ACTION_IDOR_ID), 'both actions exercised')
    },
  )
})
