/**
 * scripts/lib/merge-train-orphan-sweep.mts reconcileDispatches: a repair dispatch that exited with a pre-run rejection
 * is refunded, but each refund is a `setup` head fault charged through the fault-kind table (settleRow), so a dispatch
 * that keeps being rejected ends ORPHAN_REPAIR_EXHAUSTED after RETRY_BUDGET rejections instead of being re-dispatched
 * every sweep forever. Clean twin: a dispatch that ran (no rejection) is never charged. Real queue file. < 1s.
 * The GATE_FAILED ticket carries a gate log naming one failing test (a bounded-repair round, not an escalation).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { appendFileSync, existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const LIB = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'scripts', 'lib')
const q = await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)
const sweep = await import(pathToFileURL(join(LIB, 'merge-train-orphan-sweep.mts')).href)
const { RETRY_BUDGET } = await import(pathToFileURL(join(LIB, 'merge-infra-verdict.mts')).href)
// Every state location (incl. the gate ledgers: dispatch-rejections.jsonl) under the temp dir, never the host's.
const { suiteStateEnv } = await import(pathToFileURL(join(LIB, 'pool-registry.mts')).href)

const BRANCH = 'agents/rejected-repair'
const SHA = 'c'.repeat(40)
const DEAD_PID = 2 ** 22 + 7 // never in the injected (empty) process table: the dispatch has exited

function fixture(t: TestContext, logLine: (stream: string) => string) {
  const state = mkdtempSync(join(tmpdir(), 'kovo-orphan-reject-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const file = join(state, 'merge-train-queue.json')
  q.enqueueBranch({ branch: BRANCH, sha: SHA, lease: ['docs/**'] }, { file })
  q.markFailed(BRANCH, SHA, {
    file,
    status: 'GATE_FAILED',
    reason: 'fixture',
    mainSha: 'd'.repeat(40),
  })
  const logPath = join(state, 'gate.log')
  writeFileSync(logPath, 'FAIL tests/rejected-fixture.test.ts\n')
  q.withQueue(file, ({ entries }: { entries: { logPath: string }[] }) => {
    entries[0]!.logPath = logPath
  })
  const says: string[] = []
  let dispatches = 0
  const run = () =>
    sweep.sweepOrphanRepairs({
      file,
      env: suiteStateEnv(state),
      repo: state,
      intervalMs: 60_000,
      now: () => Date.now() + 120_000,
      say: (l: string) => says.push(l),
      processTable: () => [],
      acquireClaim: () => ({ release() {} }),
      kernelDiff: () => [],
      spawnDispatch: (launch: { logFile: string }) => {
        dispatches += 1
        const logOffset = existsSync(launch.logFile) ? statSync(launch.logFile).size : 0
        appendFileSync(launch.logFile, logLine('rejected-repair'))
        return { pid: DEAD_PID, logOffset }
      },
    })
  const ticket = () => q.readQueue(file).entries[0] as Record<string, unknown>
  return { run, says, ticket, dispatches: () => dispatches }
}

test('a repair dispatch that keeps being rejected ends ORPHAN_REPAIR_EXHAUSTED after RETRY_BUDGET', t => {
  const f = fixture(t, s => `[kovo-dispatch] DISPATCH_REJECTED stream=${s} reason=pool_config\n`)
  for (let i = 0; i < 4 * RETRY_BUDGET; i += 1) f.run()
  assert.equal(f.dispatches(), RETRY_BUDGET, 'one dispatch per charged rejection, then none')
  const it = f.ticket()
  assert.equal(it.orphanRepairInfraFaults, RETRY_BUDGET)
  assert.equal(it.orphanRepairSha, SHA, 'the repair budget stays spent')
  assert.equal(it.orphanRepairExhaustedSha, SHA)
  const exhausted = f.says.filter(l => l.includes('ORPHAN_REPAIR_EXHAUSTED'))
  assert.equal(exhausted.length, 1, f.says.join('\n'))
  assert.match(exhausted[0]!, /reason=dispatch_rejected:pool_config/)
})

test('the first rejections are refunded (re-dispatched) but charged', t => {
  const f = fixture(t, s => `[kovo-dispatch] DISPATCH_REJECTED stream=${s} reason=pool_config\n`)
  f.run() // dispatch
  f.run() // reconcile: rejected -> refunded, charged once
  const it = f.ticket()
  assert.equal(it.orphanRepairInfraFaults, 1)
  assert.equal(it.orphanRepairSha, undefined, 'refunded: the next sweep may dispatch again')
  assert.equal(
    it.orphanRepairRounds,
    undefined,
    'a rejected dispatch never ran: its round is refunded',
  )
  f.run()
  assert.equal(f.dispatches(), 2)
})

test('clean twin: a dispatch that ran (no rejection) is never charged', t => {
  const f = fixture(t, () => '[kovo-dispatch] DAG_START repair\n')
  for (let i = 0; i < 4; i += 1) f.run()
  assert.equal(f.dispatches(), 1)
  assert.equal(f.ticket().orphanRepairInfraFaults, undefined)
  assert.ok(!f.says.some(l => l.includes('ORPHAN_REPAIR_EXHAUSTED')), f.says.join('\n'))
})
