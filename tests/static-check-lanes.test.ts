/**
 * One static-check lane partitioner for both parallel callers (`scripts/lib/static-check-lanes.mts`):
 *   - coverage invariant on the REAL registry (`worker-gate.sh --print-static-checks --with-unwired`): for n = 1, 2, 4
 *     the lanes `--shard 1/n .. n/n` are pairwise disjoint and their union is every declared check, exactly once;
 *   - the merge gate (`scripts/lib/gate-static.sh`) and pre-enqueue (`pre-enqueue-static-ratchets.mts`) both run
 *     `run-static-checks.ts --shard`, and the gate keeps no partitioner of its own;
 *   - real process: `gate-static.sh` sourced under stub launch helpers runs real `--shard k/n` runner lanes over a
 *     fixture registry, and every check's watcher follows the lane the runner's `--print-lanes` plan gives it.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  DEFAULT_STATIC_LANES,
  parseStaticCheckShard,
  staticCheckLanes,
  staticCheckShardIndices,
} from '../scripts/lib/static-check-lanes.mts'
import { parseStaticCheckSpecs, specId } from '../scripts/lib/static-check-specs.mts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUNNER = join(REPO, 'scripts/run-static-checks.ts')
const GATE_STATIC = join(REPO, 'scripts/lib/gate-static.sh')
const PRE_ENQUEUE = join(REPO, 'scripts/lib/pre-enqueue-static-ratchets.mts')
const scratch = mkdtempSync(join(tmpdir(), 'kovo-static-check-lanes-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const registryTsv = (() => {
  const r = spawnSync('bash', ['scripts/worker-gate.sh', '--print-static-checks', '--with-unwired'], {
    cwd: REPO,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout
})()
const registry = parseStaticCheckSpecs(registryTsv)

test('real registry: --shard 1/n .. n/n cover every check exactly once (n = 1, 2, 4)', () => {
  assert.ok(registry.length > 4, 'the registry declares the static checks')
  for (const n of [1, 2, 4]) {
    const owned = Array.from({ length: n }, (_, k) => staticCheckShardIndices(registry, { k: k + 1, n }))
    const union = owned.flat().sort((a, b) => a - b)
    assert.deepEqual(union, registry.map((_, i) => i), `n=${n}: union == registry, zero duplicates / omissions`)
    if (n > 1) assert.ok(owned.every(lane => lane.length > 0), `n=${n}: no empty lane on the real registry`)
  }
})

test('real process: --print-lanes is the partitioner the lanes run (one lane per registry row)', () => {
  const tsv = join(scratch, 'registry.tsv')
  writeFileSync(tsv, registryTsv)
  const r = spawnSync(process.execPath, [RUNNER, '--specs', tsv, '--print-lanes', String(DEFAULT_STATIC_LANES)], {
    cwd: REPO,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(r.stdout.trim().split('\n').map(Number), staticCheckLanes(registry, DEFAULT_STATIC_LANES))
  const bad = spawnSync(process.execPath, [RUNNER, '--specs', tsv, '--print-lanes', '2', '--shard', '1/2'], {
    cwd: REPO,
    encoding: 'utf8',
  })
  assert.equal(bad.status, 2)
  assert.match(bad.stderr, /--print-lanes plans the whole registry/)
})

test('longest-first: the heaviest checks open separate lanes; order-independent ties by check id', () => {
  const spec = (id: string) => ({ label: id, script: `scripts/${id}.ts`, args: [] })
  const specs = ['check-a', 'check-lossless-binding-firewall', 'check-b', 'check-test-signal', 'check-c'].map(spec)
  const lanes = staticCheckLanes(specs, 2)
  assert.notEqual(lanes[1], lanes[3], 'the two heaviest checks never share a lane')
  assert.deepEqual(staticCheckLanes(specs, 2), lanes, 'deterministic')
  assert.deepEqual(staticCheckLanes(specs, 1), [1, 1, 1, 1, 1])
  assert.deepEqual(staticCheckLanes(specs.slice(0, 1), 3), [1], 'n > checks leaves empty lanes, never a lost check')
  assert.throws(() => parseStaticCheckShard('3/2'), /1 <= k <= n/)
  assert.throws(() => staticCheckLanes(specs, 0), /positive integer/)
})

test('both callers run run-static-checks.ts --shard; the gate keeps no lane partitioner of its own', () => {
  const gate = readFileSync(GATE_STATIC, 'utf8')
  assert.match(gate, /node scripts\/run-static-checks\.ts --specs "\$tsv" --shard "\$k\/\$n"/)
  assert.match(gate, /node scripts\/run-static-checks\.ts --specs "\$tsv" --print-lanes "\$n"/)
  assert.doesNotMatch(gate, /static_lanes_pack|static_lane_range|weight_ms/)
  assert.match(gate, /KOVO_GATE_STATIC_LANES:-(\d+)/)
  assert.equal(Number(/KOVO_GATE_STATIC_LANES:-(\d+)/.exec(gate)![1]), DEFAULT_STATIC_LANES)
  const pre = readFileSync(PRE_ENQUEUE, 'utf8')
  assert.match(pre, /RUNNER, \.\.\.runnerArgs, '--shard', `\$\{k\}\/\$\{n\}`/)
  assert.match(pre, /staticCheckLanes\(specs, n\)/)
})

test('real process: gate-static.sh runs real --shard lanes; each watcher follows its lane', () => {
  const root = join(scratch, 'gate')
  const ids = ['check-a', 'check-lossless-binding-firewall', 'check-b', 'check-test-signal', 'check-c', 'check-d']
  mkdirSync(join(root, 'scripts'), { recursive: true })
  symlinkSync(RUNNER, join(root, 'scripts/run-static-checks.ts'))
  for (const id of ids) {
    writeFileSync(
      join(root, `scripts/${id}.mts`),
      "import { appendFileSync } from 'node:fs'\n" +
        `export function main(): number {\n  appendFileSync('ran.txt', '${id} ' + process.pid + '\\n')\n` +
        `  return ${id === 'check-b' ? 1 : 0}\n}\n`,
    )
  }
  const specs = ids.map(id => ({ label: `label ${id}`, script: `scripts/${id}.mts`, args: [] }))
  const logs = join(root, 'logs')
  mkdirSync(logs)
  const declare = [
    // A non-node entry sits first: the gate moves node entries ahead of it (TSV index == STATIC_SPECS index).
    `STATIC_LABELS=('fmt' ${specs.map(s => `'${s.label}'`).join(' ')})`,
    `STATIC_SPECS=($'fmt\\ttrue' ${specs.map(s => `$'${s.label}\\tnode\\t${s.script}'`).join(' ')})`,
  ].join('\n')
  const script = [
    'set -euo pipefail',
    `GATE_LOG_DIR='${logs}'`,
    'GATE_CPUS=8',
    'KOVO_GATE_STATIC_LANES=3',
    declare,
    'PIDS=()',
    'bg_launch() { local log=$1 rc=$2; shift 2; { set +e; "$@" >"$log" 2>&1; echo $? >"$rc"; } & BG_LAST_PID=$!; PIDS+=("$!"); }',
    'watch_check() { echo "$1|$2|$3" >>"$GATE_LOG_DIR/watch"; }',
    'static_check_fork() { echo "fork|$1|${STATIC_LABELS[$1]}" >>"$GATE_LOG_DIR/watch"; }',
    `source '${GATE_STATIC}'`,
    'static_lanes_launch',
    'wait "${PIDS[@]}"',
    'for p in "${PIDS[@]}"; do echo "$p"; done >"$GATE_LOG_DIR/pids"',
  ].join('\n')
  const r = spawnSync('bash', ['-c', script], { cwd: root, encoding: 'utf8' })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stdout, /static checks: 6 in 3 shared-parse lane\(s\), 1 forked/)

  const lanes = staticCheckLanes(specs, 3)
  const lanePid = readFileSync(join(logs, 'pids'), 'utf8').trim().split('\n')
  const watch = readFileSync(join(logs, 'watch'), 'utf8').trim().split('\n')
  assert.deepEqual(watch.filter(l => l.startsWith('fork|')), ['fork|6|fmt'], 'the non-node entry keeps its fork')
  const watched = watch.filter(l => !l.startsWith('fork|')).map(l => l.split('|'))
  assert.deepEqual(watched.map(([key]) => key).sort(), specs.map((_, i) => `static-${i}`).sort(), 'one watcher each')
  for (const [key, label, pid] of watched) {
    const i = Number(key!.slice('static-'.length))
    assert.equal(label, specs[i]!.label)
    assert.equal(pid, lanePid[lanes[i]! - 1], `${label} is watched on the lane that runs it`)
    assert.equal(readFileSync(join(logs, `static-${i}.rc`), 'utf8').trim(), specId(specs[i]!) === 'check-b' ? '1' : '0')
  }
  const ran = readFileSync(join(root, 'ran.txt'), 'utf8').trim().split('\n').map(l => l.split(' '))
  assert.deepEqual(ran.map(([id]) => id).sort(), [...ids].sort(), 'every check ran exactly once')
  const pidOf = new Map(ran.map(([id, pid]) => [id!, pid!]))
  for (const [i, a] of ids.entries())
    for (const [j, b] of ids.entries())
      assert.equal(pidOf.get(a) === pidOf.get(b), lanes[i] === lanes[j], `${a} / ${b} share a runner iff they share a lane`)
  assert.equal(readFileSync(join(logs, 'static-firstfail'), 'utf8'), 'label check-b')
})
