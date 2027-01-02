/**
 * Pre-enqueue plan overlap (`scripts/lib/pre-enqueue-plan-overlap.mts`): the fanout's test-impact plan runs on the
 * primary beside shard 1's tsc + static checks, so the checks start before the plan resolves and the plan's wall is
 * charged only beyond them (critical path = max, not sum). The exact cover of the plan is pinned in
 * `pre-enqueue-sharded-fanout-cli.test.ts`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import type { ChildExit } from '../scripts/lib/merge-infra-verdict.mts'
import {
  awaitPlanLine,
  formatPlanLine,
  type OverlapSpawn,
  overlapPhases,
  runPlanOverlap,
} from '../scripts/lib/pre-enqueue-plan-overlap.mts'

const SHA = (c: string) => c.repeat(40)
const TESTS = ['tests/a.test.ts', 'tests/b.test.ts']
const RECEIPT = 'PRE_ENQUEUE_RESULT {"ok":true,"tsc":"ok","ran":[]}'

/** A fake child: `finish` prints its lines and ends it; `killed` records a SIGTERM. */
function fakeChild() {
  let end!: (exit: ChildExit) => void
  const done = new Promise<ChildExit>(r => (end = r))
  const state = { settled: false, killed: false, onLine: (_l: string) => {} }
  return {
    state,
    child: {
      done,
      kill: () => {
        state.killed = true
        state.settled = true
        end({ kind: 'signaled', signal: 'SIGTERM' })
      },
    },
    finish(lines: readonly string[], code: number) {
      for (const l of lines) state.onLine(l)
      state.settled = true
      end({ kind: 'exited', code })
    },
  }
}

function overlap() {
  const checks = fakeChild()
  const plan = fakeChild()
  const spawned: string[][] = []
  const spawn: OverlapSpawn = (argv, onLine) => {
    spawned.push([...argv])
    const f = argv.includes('--checks-only') ? checks : plan
    f.state.onLine = onLine
    return f.child
  }
  const out: string[] = []
  const exit = runPlanOverlap({
    main: SHA('a'),
    tip: SHA('b'),
    gateFailures: { kind: 'own-state' },
    out: l => void out.push(l),
    spawn,
  })
  return { checks, plan, spawned, out, exit }
}

test('node side: tsc + static start before the plan resolves; the exit is the checks verdict', async () => {
  const o = overlap()
  assert.ok(o.spawned[0].includes('--checks-only'), 'the checks child is spawned first')
  assert.ok(!o.spawned[1].includes('--checks-only'), 'the plan child runs beside it')
  const line = formatPlanLine({ plan: { tests: TESTS, selection: 'graph' }, planMs: 14_000 })
  o.plan.finish([line], 0)
  await new Promise(r => setImmediate(r))
  assert.equal(o.checks.state.settled, false, 'the plan resolved while the checks still run')
  assert.deepEqual(o.out, [line], 'the plan line is relayed as soon as it prints')
  o.checks.finish(['PRE_ENQUEUE_CHECKS_PASSED ok', RECEIPT], 0)
  assert.equal(await o.exit, 0)
  assert.deepEqual(o.out, [line, 'PRE_ENQUEUE_CHECKS_PASSED ok', RECEIPT])
  assert.equal(o.checks.state.killed, false)
})

test('node side: a null plan or a plan child without a plan line stops the checks', async () => {
  const none = overlap()
  none.plan.finish([formatPlanLine({ plan: null, planMs: 3 })], 0)
  assert.equal(await none.exit, 0)
  assert.equal(none.checks.state.killed, true)
  const lost = overlap()
  lost.plan.finish(['boom'], 1)
  assert.equal(await lost.exit, 75)
  assert.equal(lost.checks.state.killed, true)
  assert.match(lost.out.at(-1) ?? '', /^PRE_ENQUEUE_PLAN_FAULT exit=1/)
})

test('coordinator side: the plan line is read from the live log; no line or off-contract is no fanout', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-plan-overlap-'))
  try {
    const log = join(dir, 'shard-1-checks.log')
    writeFileSync(log, 'remote-gate: checkout\n')
    const signal = new AbortController().signal
    let exited = false
    const arrival = awaitPlanLine({ logPath: log, exited: () => exited, signal, pollMs: 5 })
    // A long plan line reaches the log in pieces.
    const line = `${formatPlanLine({ plan: { tests: TESTS, selection: 'graph' }, planMs: 9 })}\n`
    setTimeout(() => appendFileSync(log, line.slice(0, 40)), 20)
    setTimeout(() => appendFileSync(log, line.slice(40)), 60)
    assert.deepEqual(await arrival, {
      kind: 'planned',
      plan: { tests: TESTS, selection: 'graph' },
      planMs: 9,
    })
    writeFileSync(log, `${RECEIPT}\n`)
    exited = true
    const lost = await awaitPlanLine({ logPath: log, exited: () => exited, signal, pollMs: 5 })
    assert.equal(lost.kind, 'no-fanout')
    writeFileSync(log, 'PRE_ENQUEUE_PLAN {"plan":{"tests":["../x"],"selection":"g"},"planMs":1}\n')
    const bad = await awaitPlanLine({ logPath: log, exited: () => exited, signal, pollMs: 5 })
    assert.deepEqual(bad, { kind: 'no-fanout', detail: 'plan line is off-contract' })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('critical path = max(plan, tsc, static) + tests, never their sum', () => {
  const hidden = overlapPhases({ tsc: 20_000, static: 15_000 }, 14_000, 50_000)
  assert.deepEqual(hidden, { plan: 0, tests: 30_000 })
  const exposed = overlapPhases({ tsc: 20_000, static: 15_000 }, 30_000, 50_000)
  assert.deepEqual(exposed, { plan: 10_000, tests: 20_000 })
  assert.equal(exposed.plan + 20_000 + exposed.tests, 50_000, 'the phases sum to the fanout wall')
})

test('real plan CLI: an off-contract invocation exits 2 with its usage', () => {
  const cli = fileURLToPath(new URL('../scripts/lib/pre-enqueue-remote-plan.mts', import.meta.url))
  const r = spawnSync(process.execPath, [cli, '--main', 'nope', '--tip', SHA('b'), '--checks'], {
    encoding: 'utf8',
  })
  assert.equal(r.status, 2, r.stderr)
  assert.match(
    r.stdout,
    /usage: scripts\/lib\/pre-enqueue-remote-plan\.mts --main <sha> --tip <sha> \[--checks\]/,
  )
})
