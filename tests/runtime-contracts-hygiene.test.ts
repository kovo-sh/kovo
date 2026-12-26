/**
 * Runtime contracts, hygiene and telemetry: every rule of `runtime-contracts-hygiene`, the `[cell-tick]` trip / lead /
 * Prover tokens on the live heartbeat, the engine counter pair behind `leads_open`, and the `kovo-why` trip table.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { createArenaCellTick } from '../scripts/lib/arena-cell-tick.ts'
import { classifyCellTick } from '../scripts/lib/run-babysitter-classify.mts'
import { invariant as hygiene } from '../scripts/static-invariants/runtime-contracts-hygiene.mts'
import {
  createContractScope,
  defineContract,
  invariant,
  withContractScope,
} from '../src/server/core/contracts/index.ts'
import { FINISHED, boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const LAYER_MAP = readFileSync(new URL('../scripts/layer-map.json', import.meta.url), 'utf8')
const KOVO_WHY = fileURLToPath(new URL('../scripts/kovo-why.ts', import.meta.url))

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-contracts-hygiene-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

describe('runtime-contracts-hygiene', () => {
  const violations = (t: TestContext, over: FixtureFiles): readonly string[] => {
    const root = tempDir(t)
    const files = { 'scripts/layer-map.json': LAYER_MAP, ...hygiene.fixtures.clean, ...over }
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return hygiene.check(createRepoContext(root))
  }
  const only = (found: readonly string[], expected: RegExp): void => {
    assert.equal(found.length, 1, found.join('\n'))
    assert.match(found[0] ?? '', expected)
  }
  const declaring = (body: string): FixtureFiles => ({
    'src/server/engine/sample-contracts.ts': `import { defineContract } from '../core/contracts/index.ts'\n${body}\n`,
  })

  it('accepts the clean tree', t => assert.deepEqual(violations(t, {}), []))

  it('fences kernel-manifest and protocol files from every kind of contracts import', t => {
    only(
      violations(t, {
        'src/server/kernel/sample.ts': "import { pre } from '../core/contracts/index.ts'\npre()\n",
      }),
      /^src\/server\/kernel\/sample\.ts:1 is in scripts\/kernel-manifest\.json; move contract/,
    )
    for (const text of [
      "import type { Contract } from '../core/contracts/index.ts'\nexport type C = Contract\n",
      "export * from '../core/contracts/index.ts'\n",
      "export const load = () => import('../core/contracts/index.ts')\n",
    ])
      only(
        violations(t, { 'src/server/protocol/sample-codec.ts': text }),
        /^src\/server\/protocol\/sample-codec\.ts:1 is under src\/server\/protocol\/; move contract/,
      )
    const files = ['src/server/core/contracts/index.ts']
    only(
      violations(t, { 'scripts/kernel-manifest.json': JSON.stringify({ files }) }),
      /the kernel must not reach core\/contracts/,
    )
  })

  it('an empty kernel manifest fails closed', t => {
    const over = { 'scripts/kernel-manifest.json': '{"files":[]}' }
    assert.throws(() => violations(t, over), /lists no files/)
  })

  it('bans createHook however it is reached, and ignores prose', t => {
    for (const text of [
      "import { createHook } from 'node:async_hooks'\n",
      "import * as h from 'node:async_hooks'\nh['createHook']({})\n",
      "const { createHook: arm } = await import('async_hooks')\narm({})\n",
    ])
      only(violations(t, { 'src/lib/hooks.ts': text }), /^src\/lib\/hooks\.ts:\d uses async_hooks/)
  })

  it('requires a literal id carrying the layer of its file', t => {
    only(
      violations(t, {
        ...declaring("export const C = defineContract('verify.sample.rule', 'diagnostic')"),
        'tests/sim/sample.ts': "export const id = 'verify.sample.rule'\n",
      }),
      /sample-contracts\.ts:2 verify\.sample\.rule is declared in layer 'engine'/,
    )
    only(
      violations(t, declaring("export const C = defineContract(ID, 'diagnostic')")),
      /sample-contracts\.ts:2 defineContract needs a string-literal contract id/,
    )
    const aliased = `import { defineContract as dc } from '../core/contracts/index.ts'\nexport const C = dc(ID, 'soundness')\n`
    only(violations(t, { 'src/server/engine/aliased.ts': aliased }), /aliased\.ts:2 defineContract/)
  })

  it('requires a test literal naming each id: a comment or a longer id does not count', t => {
    const missing = /^engine\.sample\.rule missing tripping fixture under tests\/$/
    for (const text of [
      '// engine.sample.rule\n',
      "export const id = 'engine.sample.rule_two'\n",
      "export const id = 'other.engine.sample.rule'\n",
    ])
      only(violations(t, { 'tests/sim/sample.ts': text }), missing)
    const line = 'export const line = `run=${run} id=engine.sample.rule live=${n}`\n'
    assert.deepEqual(violations(t, { 'tests/sim/sample.ts': line }), [])
  })
})

describe('[cell-tick] ctrip / leads_open / provers', () => {
  const HARD = defineContract('engine.tick_test.hard', 'hard_abort')
  const DIAG = defineContract('engine.tick_test.diag', 'diagnostic')

  type Runtime = Parameters<ReturnType<typeof createArenaCellTick>['start']>[0]
  /** The first line the live heartbeat writes for a cell started in the caller's context. */
  const firstTick = async (t: TestContext, counters: Record<string, number>): Promise<string> => {
    const { promise, resolve } = Promise.withResolvers<string>()
    const tick = createArenaCellTick(
      { engineId: 'swarm', target: 'app-a', role: 'app' },
      { env: { KOVO_CELL_TICK_SEC: '0.01' }, write: resolve, writeLive: () => {} },
    )
    t.after(() => tick.stop())
    tick.start({ counters: () => counters, telemetry: { spendUsd: () => 0 } } as unknown as Runtime)
    // The heartbeat is unref'd: hold the loop open until it fires.
    const hold = setInterval(() => {}, 1000)
    try {
      return await promise
    } finally {
      clearInterval(hold)
    }
  }

  it('reads the run scope: soundness and hard aborts, then diagnostics', async t => {
    const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [DIAG.id] })
    const line = await withContractScope(scope, () => {
      invariant(DIAG, false, {})
      invariant(DIAG, false, {})
      assert.throws(() => invariant(HARD, false, {}))
      return firstTick(t, {
        'coding_swarm.board.lead_opened': 9,
        'coding_swarm.board.lead_left_open': 4,
        'coding_swarm.worker.prover_started': 3,
        'coding_swarm.worker.prover_settled': 1,
        'kernel.rejected.no_effect': 2,
      })
    })
    assert.match(line, / topRej=no_effect:2 ctrip=1:2 leads_open=5 provers=2 spend=\$0\.0000$/)
    assert.equal(classifyCellTick(line), null)
  })

  it('a cell outside any scope reads unbound, never a clean 0:0', async t => {
    assert.match(await firstTick(t, {}), / ctrip=unbound leads_open=0 provers=0 /)
  })

  it('the board counter pair tracks the open leads through every transition', () => {
    const { board, counters } = factBoundBoard()
    const { leads } = board
    const n = (name: string): number => counters.get(`board.${name}`) ?? 0
    const openNow = (expected: number): void => {
      assert.equal(leads.openRows().length, expected)
      assert.equal(n('lead_opened') - n('lead_left_open'), expected)
    }
    const host = boardLeadHost()
    const first = board.postLead('w1', 'src', 'first', { kind: 'model_authored' }).event.seq
    const second = board.postLead('w1', 'src', 'second', { kind: 'model_authored' }).event.seq
    openNow(2)
    leads.claim(first, 'w2', host)
    leads.claim(first, 'w2', host)
    openNow(1)
    board.recordWorkerLifecycle('w2', { phase: 'stopped', cause: FINISHED })
    openNow(2)
    // The routed form takes the place of an open lead, then of a claimed one.
    const attach = (seq: number, text: string) =>
      leads.attachRoute(
        seq,
        'w3',
        () => board.postLead('w3', 'src', text, { kind: 'model_authored' }).event,
      )
    attach(first, 'first, routed')
    openNow(2)
    leads.claim(second, 'w3', host)
    attach(second, 'second, routed')
    openNow(1)
    board.dispose()
  })
})

describe('kovo-why runtime contract trips', () => {
  const violation = (id: string, severity: string, facts: object = {}): string =>
    JSON.stringify({ id, severity, kind: 'invariant', facts })

  function database(t: TestContext, rows: readonly (readonly [run: string, detail: string])[]) {
    const path = join(tempDir(t), 'kovo.sqlite')
    const db = new DatabaseSync(path)
    db.exec(
      'CREATE TABLE events (id INTEGER PRIMARY KEY, run_id TEXT, kind TEXT, message TEXT, detail TEXT)',
    )
    const insert = db.prepare(
      "INSERT INTO events (run_id, kind, message, detail) VALUES (?, ?, '', ?)",
    )
    insert.run('run-1', 'v9.option7.completed', '{}')
    for (const [run, detail] of rows) insert.run(run, 'contract.violation', detail)
    db.close()
    return path
  }
  const kovoWhy = (...args: string[]): string => {
    const res = spawnSync(process.execPath, [KOVO_WHY, ...args], { encoding: 'utf8' })
    assert.equal(res.status, 0, res.stderr)
    return res.stdout
  }

  it('groups a run by contract, most severe first, and masks and counts what does not parse', t => {
    const secret = 'opaque-value-from-a-target'
    const db = database(t, [
      ['run-1', violation('runtime.sample.slow', 'diagnostic', { waits: 3 })],
      ['run-1', violation('runtime.sample.slow', 'diagnostic', { waits: 9 })],
      ['run-1', violation('engine.sample.kept', 'hard_abort', { live: 2, name: secret })],
      ['run-1', violation('verify.sample.sound', 'soundness')],
      ['run-1', `not json ${secret}`],
      ['run-1', violation('engine.sample.kept', 'made_up')],
      ['run-2', violation('engine.sample.other', 'hard_abort')],
    ])
    const text = kovoWhy('--db', db, '--run', 'run-1')
    const start = text.indexOf('RUNTIME CONTRACT TRIPS')
    assert.deepEqual(text.slice(start).trimEnd().split('\n').slice(0, 4), [
      'RUNTIME CONTRACT TRIPS (6, MALFORMED 2; count severity contract, facts of the first trip):',
      '       1  soundness   verify.sample.sound',
      `       1  hard_abort  engine.sample.kept (live=2, name=[masked:${secret.length}])`,
      '       2  diagnostic  runtime.sample.slow (waits=3)',
    ])
    const json = kovoWhy('--db', db, '--json')
    const { contractTrips } = JSON.parse(json) as {
      contractTrips: { trips: number; malformed: number; rows: { id: string }[] }
    }
    assert.equal(contractTrips.trips, 7)
    assert.equal(contractTrips.malformed, 2)
    assert.equal(contractTrips.rows.length, 4)
    assert.ok(!(text + json).includes(secret))
  })

  it('a run without trips says so', t => {
    const text = kovoWhy('--db', database(t, []))
    assert.match(text, /RUNTIME CONTRACT TRIPS \(0; [^\n]*\n {2}\(none recorded\)/)
  })
})
