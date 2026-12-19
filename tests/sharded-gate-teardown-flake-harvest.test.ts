/**
 * A sharded gate's teardown (lease release, heartbeat stop) runs whatever the flake-row harvest does: a coordinator
 * whose `KOVO_GATE_SHARD_CHILD` is not a legal flag ('0', 'true') makes the harvest's sink parse throw, and that
 * fault is one WARN line, never a rejected gate or a leaked lease. Hermetic, < 5s: real shard child processes print a
 * `FLAKE_LEDGER_ROW` line and pass; the real `runShardedRemoteGate` harvests the log.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import {
  defaultShardedGateDeps,
  runShardedRemoteGate,
  type Shard,
  type ShardNode,
  type ShardedGateDeps,
} from '../scripts/lib/remote-sharded-gate.mts'

const SHARD_JS = `
const [spec, files] = process.argv.slice(2)
const list = files.split(',')
const n = list.length
console.log('FLAKE_LEDGER_ROW ' + JSON.stringify({
    file: list[0],
    reason: 'timed out under load',
    host: { name: 'w1', cores: 8, load1: 1.5, slotWaitMs: 0, slotsHeld: 1, slotsTotal: 8 },
  }))
console.log('worker-gate shard: ' + spec)
console.log('GATE_FILE_MS ' + JSON.stringify(Object.fromEntries(list.map(f => [f, 5]))))
console.log(\`Fast-test summary: \${n}/\${n} files passed, 0 failed (\${n}/\${n} cases passed, 0 unlisted fail, 0 quarantined fail)\`)
console.log('worker-gate: PASS (1s)')
`

const nodeOf = (i: number): ShardNode => ({
  name: `kovo-worker-${i}`,
  host: `w${i}`,
  leaseId: `L${i}`,
  capacity: 8,
})

function setEnv(t: TestContext, set: Record<string, string | undefined>) {
  const prior = Object.fromEntries(Object.keys(set).map(k => [k, process.env[k]]))
  for (const [k, v] of Object.entries(set))
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  t.after(() => {
    for (const [k, v] of Object.entries(prior))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  })
}

for (const flag of ['0', 'true']) {
  test(`teardown releases every lease when KOVO_GATE_SHARD_CHILD=${flag} breaks the flake harvest`, async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-shard-teardown-harvest-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const ledger = join(dir, 'ledger.jsonl')
    setEnv(t, {
      KOVO_STATE_DIR: join(dir, 'state'),
      KOVO_GATE_STATE_DIR: undefined,
      KOVO_FLAKE_LEDGER: ledger,
      KOVO_GATE_SHARD_CHILD: flag,
    })
    const shardJs = join(dir, 'shard.mjs')
    writeFileSync(shardJs, SHARD_JS)
    const lists = { '1/2': ['tests/a.test.ts'], '2/2': ['tests/b.test.ts', 'tests/c.test.ts'] }
    const released: string[] = []
    const stopped: string[] = []
    const lines: string[] = []
    const r = await runShardedRemoteGate(
      {
        repo: dir,
        baseSha: 'a'.repeat(40),
        tipSha: 'c'.repeat(40),
        baseRef: 'main',
        label: 'batch',
        logPath: join(dir, 'gate.log'),
        gateCmd: 'bash scripts/worker-gate.sh',
        timingsPath: join(dir, 'gate-test-timings.json'),
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
        placeFirst: async () => assert.fail('shard 1 is leased at start'),
      },
      {
        ...defaultShardedGateDeps(),
        placeNodes: async () => ({ nodes: [nodeOf(1), nodeOf(2)], unplaced: [], demand: false }),
        attachNode: async () => ({ node: null, demand: false }),
        attachPollMs: async () => 20,
        clearDemand: () => {},
        release: n => released.push(n.name),
        heartbeat: n => () => stopped.push(n.name),
        selectFiles: async () => ({
          kind: 'selected',
          lane: 'graph',
          reason: 'graph',
          files: Object.values(lists).flat(),
          total: 3,
        }),
        planShards: async () => ({
          kind: 'planned',
          lane: 'graph',
          reason: 'graph',
          files: 3,
          total: 3,
          lists,
          batches: [],
        }),
        shardArgv: (_req, shard: Shard) => [
          'env',
          'KOVO_GATE_SHARD_CHILD=1',
          process.execPath,
          shardJs,
          shard.spec,
          shard.files.join(','),
        ],
        log: (l: string) => lines.push(l),
      } satisfies ShardedGateDeps,
    )
    assert.deepEqual([r?.ok, r?.unavailable], [true, false], lines.join('\n'))
    assert.deepEqual(released.sort(), ['kovo-worker-1', 'kovo-worker-2'])
    assert.deepEqual(stopped.sort(), ['kovo-worker-1', 'kovo-worker-2'])
    const warns = lines.filter(l => /shard flake rows not harvested/.test(l))
    assert.equal(warns.length, 1, lines.join('\n'))
    assert.match(warns[0]!, /illegal KOVO_GATE_SHARD_CHILD/)
    assert.equal(existsSync(ledger), false, 'an illegal flag writes no ledger row (fail closed)')
  })
}
