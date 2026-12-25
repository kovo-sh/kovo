/**
 * `scripts/arena-race.ts --no-llm` fails closed on every registered swarm arm (`coding-swarm-coordinator`,
 * `coding-swarm-solo`, `default-runcell`): ONE real process races a vulnerable loopback app and its clean twin. No arm has
 * a path without a model, so each cell is a named engine error, nothing is scored or confirmed, and no arm sends either
 * target a request the run did not already own (Phase-0 discovery).
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import type { Server } from 'node:http'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import {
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
  readonly errors: readonly Rec[]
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

describe('arena-race --no-llm fails closed on every arm (real process, $0)', () => {
  it(`finishes the whole 3-engine x (vuln + clean twin) race inside ${CPU_BUDGET_MS}ms of CPU`, t => {
    const budget = checkShardBudget(cost, CPU_BUDGET_MS)
    t.diagnostic(`race ${budget.message}`)
    assert.ok(budget.ok, `race ${budget.message}`)
  })

  it('flushes a complete cell.json naming NO_LLM_RETIRED for all 6 cells and exits non-zero', () => {
    assert.equal(run.signal, null)
    assert.equal(run.code, 1, run.stderr)
    assert.equal(doc.schema, 'kovo-arena-result/v1')
    assert.equal(doc.complete, true, run.stderr)
    assert.deepEqual(
      doc.errors.map(e => `${e.engineId}@${e.target}`).sort(),
      ENGINES.flatMap(e => [`${e}@${VULN}`, `${e}@${TWIN}`]).sort(),
    )
    for (const e of doc.errors) assert.match(String(e.error), /NO_LLM_RETIRED/)
  })

  it('scores no confirmation and sends no state-changing request to either target', () => {
    for (const r of doc.results) assert.ok(!r.confirmedCount, `${r.engineId}@${r.target}`)
    for (const t of [vuln, twin])
      assert.deepEqual(
        t.seen.filter(s => s.method !== 'GET' || s.nextAction !== null),
        [],
      )
  })
})
