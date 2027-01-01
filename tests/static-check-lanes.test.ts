/**
 * One static-check lane partitioner for both parallel callers (`scripts/lib/static-check-lanes.mts`), in-process:
 *   - coverage invariant on the REAL registry (every `static_check` script `worker-gate.sh` + `scripts/lib/gate-*.sh`
 *     can declare, `registryCheckScripts`): for n = 1, 2, 4 the lanes `--shard 1/n .. n/n` are pairwise disjoint and
 *     their union is every check, exactly once;
 *   - the merge gate (`scripts/lib/gate-static.sh`) and pre-enqueue (`pre-enqueue-static-ratchets.mts`) both run
 *     `run-static-checks.ts --shard`, and the gate keeps no partitioner of its own.
 * Real-process coverage: tests/static-check-lanes-cli.test.ts, tests/pre-enqueue-static-lanes.test.ts.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  STATIC_LANE_CONCURRENCY,
  STATIC_LANE_HEAP_ARG,
  parseStaticCheckShard,
  staticCheckLanes,
  staticCheckShardIndices,
} from '../scripts/lib/static-check-lanes.mts'
import { registryCheckScripts } from '../scripts/lib/static-check-specs.mts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const read = (rel: string) => readFileSync(join(REPO, rel), 'utf8')
const spec = (script: string) => ({ label: script, script, args: [] })

test('real registry: --shard 1/n .. n/n cover every check exactly once (n = 1, 2, 4)', () => {
  const gateLibs = readdirSync(join(REPO, 'scripts/lib')).filter(
    f => f.startsWith('gate-') && f.endsWith('.sh'),
  )
  const sources = ['scripts/worker-gate.sh', ...gateLibs.map(f => `scripts/lib/${f}`)]
  const scan = registryCheckScripts(sources.map(file => ({ file, text: read(file) })))
  assert.equal(scan.kind, 'resolved', JSON.stringify(scan))
  const registry = (scan.kind === 'resolved' ? scan.scripts : []).map(spec)
  assert.ok(registry.length > 4, 'the registry declares the static checks')
  for (const n of [1, 2, 4]) {
    const owned = Array.from({ length: n }, (_, k) =>
      staticCheckShardIndices(registry, { k: k + 1, n }),
    )
    const union = owned.flat().sort((a, b) => a - b)
    assert.deepEqual(
      union,
      registry.map((_, i) => i),
      `n=${n}: union == registry, zero duplicates / omissions`,
    )
    assert.ok(
      owned.every(lane => lane.length > 0),
      `n=${n}: no empty lane on the real registry`,
    )
  }
})

test('longest-first: the heaviest checks open separate lanes; deterministic ties by check id', () => {
  const ids = [
    'check-a',
    'check-lossless-binding-firewall',
    'check-b',
    'check-test-signal',
    'check-c',
  ]
  const specs = ids.map(id => spec(`scripts/${id}.ts`))
  assert.deepEqual(
    staticCheckLanes(specs, 2),
    [2, 1, 2, 2, 2],
    'heaviest -> 1, the rest fill the least-loaded lane',
  )
  assert.deepEqual(staticCheckLanes(specs, 4), [3, 1, 4, 2, 3])
  assert.deepEqual(
    staticCheckShardIndices(specs, { k: 2, n: 2 }),
    [0, 2, 3, 4],
    'a lane runs in registry order',
  )
  assert.deepEqual(staticCheckLanes(specs, 1), [1, 1, 1, 1, 1])
  assert.deepEqual(
    staticCheckLanes(specs.slice(0, 1), 3),
    [1],
    'n > checks leaves empty lanes, never a lost check',
  )
  assert.deepEqual(parseStaticCheckShard(' 2/4 '), { k: 2, n: 4 })
  assert.throws(() => parseStaticCheckShard('3/2'), /1 <= k <= n/)
  assert.throws(() => parseStaticCheckShard('0/2'), /1 <= k <= n/)
  assert.throws(() => staticCheckLanes(specs, 0), /positive integer/)
})

test('both callers run run-static-checks.ts --shard; the gate keeps no lane partitioner of its own', () => {
  const gate = read('scripts/lib/gate-static.sh')
  // Both start a lane with the same heap (STATIC_LANE_HEAP_ARG).
  const lane = `node ${STATIC_LANE_HEAP_ARG} scripts/run-static-checks.ts --specs "$tsv" --shard "$k/$n"`
  assert.ok(gate.includes(lane), lane)
  assert.match(gate, /node scripts\/run-static-checks\.ts --specs "\$tsv" --print-lanes "\$n"/)
  assert.doesNotMatch(gate, /static_lanes_pack|static_lane_range|weight_ms/)
  const lanes = /KOVO_GATE_STATIC_LANES:-(\d+)/.exec(gate)
  assert.equal(
    Number(lanes?.[1]),
    STATIC_LANE_CONCURRENCY,
    'gate and pre-enqueue run the same lane count',
  )
  const pre = read('scripts/lib/pre-enqueue-static-ratchets.mts')
  assert.match(pre, /RUNNER, \.\.\.runnerArgs, '--shard', `\$\{k\}\/\$\{n\}`/)
  assert.match(pre, /staticCheckLanes\(specs, n\)/)
})
