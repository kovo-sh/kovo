/**
 * Arena engine arms + role cost (C43 W0): the `default` arm races the TRUE `--no-llm` baseline with its USD cap
 * forwarded (unit + real-process `kovo-bench` PATH shim), every in-process cell meters coordinator vs worker LLM cost,
 * and the single-lane `solo` arm races beside the production `coordinator` (real-process loopback race).
 */
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import { chmodSync, existsSync, readFileSync, writeFileSync } from 'node:fs'
import type { Server } from 'node:http'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { buildArenaPlan, parseArenaArgs } from '../scripts/arena-race.ts'
import {
  buildRoleCostRows,
  formatRoleCostLines,
  resolveArenaEngine,
  SOLO_ENGINE_ID,
  soloSwarmConfig,
  soloSwarmEngine,
} from '../scripts/lib/arena-engine-arms.ts'
import {
  createSwarmRoleMeter,
  EMPTY_SWARM_ROLE_BREAKDOWN,
  SWARM_COORDINATOR_CONVERSATION_ID,
  swarmRoleCostOf,
} from '../src/server/engine/coding-swarm/types.ts'
import { resolveExperimentEngine } from '../src/server/experiments/registry.ts'
import {
  ARENA,
  ROOT,
  removeAll,
  startLoopbackTarget,
  tempDir,
  writeBakeoffSeeds,
} from './helpers/arena-bakeoff-loopback.ts'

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

const topo = {
  loadWarmFarmTopology: () => ({ source: 'fallback' as const }),
  homeNodeFor: () => null,
}
const planFor = (argv: string[]) => buildArenaPlan(parseArenaArgs(argv), topo, {})

describe('default arm: true --no-llm baseline with the USD cap forwarded', () => {
  it('--no-llm passes --mode no-llm (never agentic) and --budget-usd; agentic keeps its profile filter', () => {
    const base = ['--engines', 'default', '--apps', 'app1', '--budget', '3', '--local']
    const [noLlm] = planFor([...base, '--no-llm', '--profile-filter', 'flash'])
    const cmd = noLlm!.benchCmd!
    assert.deepEqual(cmd.slice(cmd.indexOf('--mode'), cmd.indexOf('--mode') + 2), [
      '--mode',
      'no-llm',
    ])
    assert.ok(!cmd.includes('agentic'), cmd.join(' '))
    assert.ok(!cmd.includes('--profile-filter'), 'profile filter applies to agentic cells only')
    assert.deepEqual(cmd.slice(cmd.indexOf('--budget-usd'), cmd.indexOf('--budget-usd') + 2), [
      '--budget-usd',
      '3',
    ])
    const agentic = planFor([...base, '--profile-filter', 'flash'])[0]!.benchCmd!
    assert.ok(agentic.join(' ').includes('--mode agentic --budget-usd 3 --profile-filter flash'))
  })
})

describe('per-role LLM cost attribution', () => {
  const usage = (inputTokens: number, cachedInputTokens: number, costUsd: number) => ({
    text: '',
    toolCalls: [],
    finishReason: 'stop',
    model: 'm',
    usage: { inputTokens, cachedInputTokens, outputTokens: 1, costUsd },
  })

  it('attributes coordinator / worker / untagged turns by the conversation they extend', async () => {
    const meter = createSwarmRoleMeter()
    let served = 0
    const answers = [
      usage(100, 90, 0.1),
      usage(200, 50, 0.4),
      usage(100, 50, 0.2),
      usage(10, 0, 0.05),
    ]
    const llm = meter.wrap({
      model: 'm',
      complete: async (_req: object) => answers[served++]!,
      calls: () => served,
      spendUsd: () => 0.75,
    })
    assert.deepEqual(meter.snapshot(), swarmRoleCostOf(EMPTY_SWARM_ROLE_BREAKDOWN))
    await llm.complete({ messages: [], conversation: { id: 'coordinator', turn: 3 } })
    await llm.complete({ messages: [], conversation: { id: 'w2', turn: 0 } })
    await llm.complete({ messages: [], conversation: { id: 'w2.r1', turn: 0 } })
    await llm.complete({ messages: [] })
    assert.equal(llm.calls(), 4)
    assert.equal(llm.spendUsd(), 0.75)
    const cost = meter.snapshot()
    assert.equal(cost.coordinatorSpendUsd, 0.1)
    assert.ok(Math.abs(cost.workerSpendUsd - 0.6) < 1e-9)
    assert.equal(cost.coordinatorCachedInputShare, 0.9)
    assert.equal(cost.workerCachedInputShare, 100 / 300)
    assert.equal(cost.roleBreakdown.untaggedUsd, 0.05)
    assert.equal(cost.roleBreakdown.untaggedCalls, 1)
    assert.equal(cost.roleBreakdown.workerCalls, 2)
  })

  it('pins the coordinator conversation id the production coordinator engine extends (metered above)', () => {
    assert.equal(SWARM_COORDINATOR_CONVERSATION_ID, 'coordinator')
  })

  it('folds per-engine rows and renders the coordinator tax; unmetered cells are counted, never zero-filled', () => {
    const metered = (coordinatorUsd: number, workerUsd: number) => ({
      roleCost: swarmRoleCostOf({ ...EMPTY_SWARM_ROLE_BREAKDOWN, coordinatorUsd, workerUsd }),
    })
    const rows = buildRoleCostRows([
      { engineId: 'coding-swarm-coordinator', ...metered(0.25, 0.75) },
      { engineId: 'coding-swarm-coordinator', ...metered(0.25, 0.75) },
      { engineId: 'default' },
    ])
    assert.equal(rows[0]!.coordinatorSpendUsd, 0.5)
    assert.equal(rows[0]!.workerSpendUsd, 1.5)
    assert.deepEqual([rows[1]!.meteredCells, rows[1]!.unmeteredCells], [0, 1])
    const text = formatRoleCostLines(rows).join('\n')
    assert.match(
      text,
      /coding-swarm-coordinator: COORD_USD=0\.5000 WORKER_USD=1\.5000 .*COORD_TAX=25\.0% /,
    )
    assert.match(text, /default: .*COORD_TAX=— .*metered=0\/1/)
  })
})

describe('solo baseline arm', () => {
  it('resolves `solo` beside the coordinator as an in-process arm; cells keep the selector as their id', () => {
    const opts = parseArenaArgs(['--engines', 'coordinator,solo', '--apps', 'a', '--local'])
    assert.deepEqual(opts.engines, ['coordinator', 'solo'], 'never rewritten: callers join on it')
    const plan = buildArenaPlan(opts, topo, {})
    assert.ok(plan.every(s => s.benchCmd === null))
    assert.deepEqual(
      plan.map(s => s.engineId),
      ['coordinator', 'solo'],
    )
    assert.equal(resolveArenaEngine('solo').engine, soloSwarmEngine)
    assert.equal(resolveArenaEngine('coordinator').engine.id, 'coding-swarm-coordinator')
    assert.equal(resolveExperimentEngine(SOLO_ENGINE_ID).engine, soloSwarmEngine)
    assert.throws(
      () => parseArenaArgs(['--engines', `solo,${SOLO_ENGINE_ID}`, '--apps', 'a', '--local']),
      /duplicate --engines entry/,
    )
  })

  it('pins the solo cell to ONE agent through concurrencyTopology, never process.env', () => {
    const target = 'http://127.0.0.1:1'
    const topology = { explicitOverride: 6, maxAgents: 9 }
    const cfg = { target, budgetUsd: 2, deadlineMs: 1_000, concurrencyTopology: topology }
    const before = process.env.KOVO_WORKER_CONCURRENCY
    assert.deepEqual(soloSwarmConfig(cfg), {
      target,
      budgetUsd: 2,
      deadlineMs: 1_000,
      concurrencyTopology: { explicitOverride: 1 },
    })
    assert.deepEqual(
      cfg.concurrencyTopology,
      { explicitOverride: 6, maxAgents: 9 },
      'caller config untouched',
    )
    assert.equal(
      process.env.KOVO_WORKER_CONCURRENCY,
      before,
      'the solo arm never pins the env lane count',
    )
  })
})

interface Proc {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

function runArena(argv: readonly string[], env: NodeJS.ProcessEnv): Promise<Proc> {
  const childEnv: NodeJS.ProcessEnv = { ...process.env, ...env }
  delete childEnv.NODE_TEST_CONTEXT
  const child = spawn(process.execPath, [ARENA, ...argv], { cwd: ROOT, env: childEnv })
  children.add(child)
  let stdout = ''
  let stderr = ''
  child.stdout.on('data', (c: Buffer) => (stdout += c.toString('utf8')))
  child.stderr.on('data', (c: Buffer) => (stderr += c.toString('utf8')))
  return new Promise(done =>
    child.on('close', code => {
      children.delete(child)
      done({ code, stdout, stderr })
    }),
  )
}

describe('arena-race real process', { concurrency: true }, () => {
  it('default --no-llm spawns kovo-bench with --mode no-llm + --budget-usd (PATH shim)', async () => {
    const bin = tempDir('kovo-arms-bin-', roots)
    const argvLog = join(bin, 'argv.txt')
    const shim = join(bin, 'kovo-bench')
    writeFileSync(
      shim,
      [
        '#!/bin/sh',
        'printf "%s\\n" "$@" > "$KOVO_TEST_BENCH_ARGV"',
        'out=""',
        'while [ $# -gt 0 ]; do [ "$1" = "--out" ] && out="$2"; shift; done',
        'printf \'{"confirmedCount":1,"nonAuthzConfirmedCount":0,"distinct2xxOps":2,"twoXxRate":0.5,' +
          '"turnsUsed":0,"spendUsd":0,"elapsedSec":1,"stopReason":"usd_budget"}\' > "$out"',
      ].join('\n'),
    )
    chmodSync(shim, 0o755)
    const out = join(tempDir('kovo-arms-out-', roots), 'race.json')
    const run = await runArena(
      [
        '--engines',
        'default',
        '--apps',
        'app1',
        '--no-llm',
        '--budget',
        '3',
        '--local',
        '--out',
        out,
      ],
      { PATH: `${bin}:${process.env.PATH ?? ''}`, KOVO_TEST_BENCH_ARGV: argvLog },
    )
    assert.ok(existsSync(argvLog), `kovo-bench never ran (exit=${run.code})\n${run.stderr}`)
    const argv = readFileSync(argvLog, 'utf8').trim().split('\n')
    assert.deepEqual(argv.slice(argv.indexOf('--mode'), argv.indexOf('--mode') + 2), [
      '--mode',
      'no-llm',
    ])
    assert.deepEqual(argv.slice(argv.indexOf('--budget-usd'), argv.indexOf('--budget-usd') + 2), [
      '--budget-usd',
      '3',
    ])
    assert.ok(!argv.includes('agentic'))
    assert.match(run.stdout, /default: .*metered=0\/1/)
    assert.equal(run.code, 0, run.stdout + run.stderr)
  })

  it('races the solo arm in-process; every cell records an explicit role cost', async () => {
    const vuln = await startLoopbackTarget(true, servers)
    const seeds = writeBakeoffSeeds(tempDir('kovo-arms-cfg-', roots), ['solo-app'])
    const out = join(tempDir('kovo-arms-out-', roots), 'race.json')
    const run = await runArena(
      [
        '--engines',
        'solo,coordinator',
        '--apps',
        'solo-app',
        '--target-urls',
        `solo-app=${vuln.url}`,
        '--personas-json',
        seeds.personasJson,
        '--templates-json',
        seeds.templatesJson,
        '--no-llm',
        '--budget',
        '1',
        '--local',
        '--skip-smoke',
        '--out',
        out,
      ],
      { KOVO_TMPDIR: tempDir('kovo-arms-tmp-', roots) },
    )
    assert.ok(existsSync(out), `no race JSON (exit=${run.code})\n${run.stderr}`)
    const doc = JSON.parse(readFileSync(out, 'utf8')) as {
      results: { engineId: string; roleCost?: unknown; cellFailed?: boolean }[]
    }
    const ids = doc.results.map(r => r.engineId)
    assert.deepEqual(ids, ['solo', 'coordinator'], run.stderr)
    for (const r of doc.results) {
      assert.notEqual(r.cellFailed, true, run.stderr)
      assert.deepEqual(r.roleCost, swarmRoleCostOf(EMPTY_SWARM_ROLE_BREAKDOWN))
    }
    assert.match(run.stdout, /^ {2}solo: COORD_USD=0\.0000 .*metered=1\/1/m)
    assert.match(run.stdout, /^ {2}coordinator: COORD_USD=0\.0000 .*metered=1\/1/m)
  })
})
