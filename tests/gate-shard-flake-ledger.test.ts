/**
 * A sharded-gate shard's flake rows land in the CONSUMER's flake ledger, not on the shard node (scripts/lib/
 * flake-ledger-sink.mts). Hermetic, < 5s: real shard child processes run the REAL run-fast-tests.mjs FLAKY_PASS writer
 * as `KOVO_GATE_SHARD_CHILD=1` (its node-local `KOVO_FLAKE_LEDGER` must stay unwritten), the real
 * `runShardedRemoteGate` harvests their `FLAKE_LEDGER_ROW` lines into the coordinator's queue-dir ledger, and the real
 * merge-batch recurrence sweep + `collectFlakyStatus` then see the remote node's flake.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { flakeLedgerPath, flakeLedgerSink } from '../scripts/lib/flake-ledger-sink.mts'
import { sweepFlakeRecurrence } from '../scripts/lib/flaky-flake-recurrence.mts'
import { collectFlakyStatus } from '../scripts/lib/flaky-test-ledger.mts'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import {
  defaultShardedGateDeps,
  runShardedRemoteGate,
  type Shard,
  type ShardNode,
  type ShardedGateDeps,
} from '../scripts/lib/remote-sharded-gate.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const WRITER = pathToFileURL(join(ROOT, 'scripts', 'run-fast-tests.mjs')).href
const FLAKY = 'tests/remote-flaky.test.ts'

/** A shard child: on `flakyNode` FLAKY passes its isolated retry and the real writer records it. argv: node,
 *  files,
 *  spec, flakyNode, sha. */
const SHARD_JS = `
const [node, spec, files, flakyNode, sha] = process.argv.slice(2)
const list = files.split(',')
if (node === flakyNode && list.includes(${JSON.stringify(FLAKY)})) {
  const w = await import(${JSON.stringify(WRITER)})
  const host = { name: 'shard-' + node, cores: 8, load1: 9.5, slotWaitMs: 7000, slotsHeld: 6, slotsTotal: 6 }
  const first = { host }
  const rows = w.flakeLedgerEntries([{ file: ${JSON.stringify(FLAKY)}, reason: 'timed out under load', first }], { sha })
  const out = w.appendFlakeLedger(rows, { sink: w.flakeLedgerSink(process.env) })
  console.error(w.formatFlakeRetrySummary({ concurrency: 2, skipped: null, flaky: [], failedAgain: [] }, out).join('\\n'))
}
const n = list.length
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

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-shard-flake-ledger-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const stateDir = join(dir, 'state')
  // The coordinator: unsharded, its ledger in its own queue dir.
  setEnv(t, {
    KOVO_STATE_DIR: stateDir,
    KOVO_GATE_STATE_DIR: undefined,
    KOVO_FLAKE_LEDGER: undefined,
    KOVO_GATE_SHARD_CHILD: '',
  })
  const nodeLedger = join(dir, 'node-local', 'flake-ledger.jsonl')
  const shardJs = join(dir, 'shard.mjs')
  writeFileSync(shardJs, SHARD_JS)
  const lines: string[] = []
  const lists = { '1/2': ['tests/a.test.ts'], '2/2': ['tests/b.test.ts', FLAKY] }
  const gate = (tipSha: string, logPath: string) =>
    runShardedRemoteGate(
      {
        repo: dir,
        baseSha: 'a'.repeat(40),
        tipSha,
        baseRef: 'main',
        label: 'batch',
        logPath,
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
        release: () => {},
        heartbeat: () => () => {},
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
          `KOVO_FLAKE_LEDGER=${nodeLedger}`,
          process.execPath,
          shardJs,
          shard.node.name,
          shard.spec,
          shard.files.join(','),
          'kovo-worker-2',
          tipSha,
        ],
        log: (l: string) => lines.push(l),
      } satisfies ShardedGateDeps,
    )
  return { dir, stateDir, nodeLedger, lines, gate }
}

test('shard child sink: rows ride the gate log, never the node-local ledger', () => {
  assert.deepEqual(flakeLedgerSink({ KOVO_GATE_SHARD_CHILD: '1', KOVO_FLAKE_LEDGER: '/n/l' }), {
    kind: 'shard_log',
  })
  assert.deepEqual(flakeLedgerSink({ KOVO_FLAKE_LEDGER: '/n/l' }), { kind: 'file', path: '/n/l' })
  assert.throws(() => flakeLedgerSink({ KOVO_GATE_SHARD_CHILD: 'yes' }), /illegal/)
})

test('a remote shard flake lands in the consumer ledger and collectFlakyStatus sees it', async t => {
  const h = harness(t)
  const consumerLedger = flakeLedgerPath(process.env)
  const shas = ['c'.repeat(40), 'd'.repeat(40)]
  for (const [i, sha] of shas.entries()) {
    const logPath = join(h.dir, `gate-${i}.log`)
    // Bytes from before this gate (an earlier gate of the same log) are never harvested again.
    writeFileSync(logPath, `FLAKE_LEDGER_ROW ${JSON.stringify({ file: 'tests/old.test.ts' })}\n`)
    const r = await h.gate(sha, logPath)
    assert.deepEqual([r?.ok, r?.unavailable], [true, false], readFileSync(logPath, 'utf8'))
  }
  assert.equal(existsSync(h.nodeLedger), false, 'a shard node owns no flake ledger')
  const rows = readFileSync(consumerLedger, 'utf8')
    .trim()
    .split('\n')
    .map(
      l => JSON.parse(l) as { file: string; sha: string; reason: string; host: { name: string } },
    )
  assert.deepEqual(
    rows.map(r => [r.file, r.sha]),
    shas.map(sha => [FLAKY, sha]),
  )
  for (const r of rows)
    assert.match(r.host.name, /^shard-/, 'the shard host block is kept, never the coordinator')
  assert.match(rows[0].reason, /^contention_fail_isolated_pass: timed out under load$/)
  assert.ok(
    h.lines.some(l => /SHARD_FLAKE_ROWS appended=1 ledger=/.test(l)),
    h.lines.join('\n'),
  )

  const said: string[] = []
  const recurring = sweepFlakeRecurrence(h.stateDir, {
    queueDir: dirname(consumerLedger),
    now: new Date('2026-12-17T21:00:00.000Z'),
    say: l => said.push(l),
  })
  assert.equal(recurring.length, 2, said.join('\n'))
  const status = collectFlakyStatus(h.stateDir)
  assert.deepEqual(
    status.map(s => [s.test, s.occurrences]),
    [[FLAKY, 2]],
  )
})
