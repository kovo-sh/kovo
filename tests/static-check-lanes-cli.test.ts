/**
 * Real-process E2E for the static-check lanes of the merge gate:
 *   - `run-static-checks.ts --print-lanes n` over the REAL registry (`worker-gate.sh --print-static-checks
 *     --with-unwired`) plans every check into exactly one lane 1..n (n = 1, 2, 4) and rejects a partial plan;
 *   - `scripts/lib/gate-static.sh`, sourced under stub launch helpers, runs real `--shard k/n` runner lanes over a
 *     fixture registry: every check runs exactly once, checks share a runner iff the plan puts them in one lane, and
 *     each check's watcher follows the lane that writes its rc.
 * In-process partitioner invariants: tests/static-check-lanes.test.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUNNER = join(REPO, 'scripts/run-static-checks.ts')
const GATE_STATIC = join(REPO, 'scripts/lib/gate-static.sh')
const scratch = mkdtempSync(join(tmpdir(), 'kovo-static-check-lanes-cli-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const printLanes = (cwd: string, tsv: string, ...args: string[]) =>
  spawnSync(process.execPath, [RUNNER, '--specs', tsv, ...args], { cwd, encoding: 'utf8' })

test('real registry: --print-lanes n puts every declared check in exactly one lane 1..n', () => {
  const r = spawnSync(
    'bash',
    ['scripts/worker-gate.sh', '--print-static-checks', '--with-unwired'],
    {
      cwd: REPO,
      encoding: 'utf8',
    },
  )
  assert.equal(r.status, 0, r.stderr)
  const tsv = join(scratch, 'registry.tsv')
  writeFileSync(tsv, r.stdout)
  const declared = r.stdout.split('\n').filter(l => l.trim())
  const rows = declared.length
  for (const n of [1, 2, 4]) {
    const plan = printLanes(REPO, tsv, '--print-lanes', String(n))
    assert.equal(plan.status, 0, plan.stderr)
    const lanes = plan.stdout.trim().split('\n').map(Number)
    assert.equal(lanes.length, rows, `n=${n}: one lane per registry row`)
    assert.deepEqual(
      [...new Set(lanes)].sort(),
      Array.from({ length: n }, (_, k) => k + 1),
      `n=${n}: lanes 1..n`,
    )
    if (n < 4) continue
    const parts = lanes.filter((_, i) =>
      declared[i]!.includes('check-repo-invariants.mts\t--shard'),
    )
    assert.ok(parts.length > 1, 'the repo invariants are declared in parts')
    assert.equal(new Set(parts).size, parts.length, 'every part has a lane of its own')
  }
  const bad = printLanes(REPO, tsv, '--print-lanes', '2', '--shard', '1/2')
  assert.equal(bad.status, 2)
  assert.match(bad.stderr, /--print-lanes plans the whole registry/)
})

test('gate-static.sh runs real --shard lanes; each watcher follows the lane that runs its check', () => {
  const root = join(scratch, 'gate')
  const ids = [
    'check-a',
    'check-lossless-binding-firewall',
    'check-b',
    'check-test-signal',
    'check-c',
    'check-d',
  ]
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
  const labels = ids.map(id => `label ${id}`)
  const tsvRows = ids.map((id, i) => `${labels[i]}\tnode\tscripts/${id}.mts`)
  writeFileSync(join(root, 'plan.tsv'), `${tsvRows.join('\n')}\n`)
  const plan = printLanes(root, 'plan.tsv', '--print-lanes', '3')
  assert.equal(plan.status, 0, plan.stderr)
  const lanes = plan.stdout.trim().split('\n').map(Number)
  const logs = join(root, 'logs')
  mkdirSync(logs)
  const script = [
    'set -euo pipefail',
    `GATE_LOG_DIR='${logs}'`,
    'GATE_CPUS=8',
    'KOVO_GATE_STATIC_LANES=3',
    // A non-node entry sits first: the gate moves node entries ahead of it (TSV index == STATIC_SPECS index).
    `STATIC_LABELS=('fmt' ${labels.map(l => `'${l}'`).join(' ')})`,
    `STATIC_SPECS=($'fmt\\ttrue' ${tsvRows.map(row => `$'${row.replaceAll('\t', '\\t')}'`).join(' ')})`,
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

  const lanePid = readFileSync(join(logs, 'pids'), 'utf8').trim().split('\n')
  const watch = readFileSync(join(logs, 'watch'), 'utf8').trim().split('\n')
  assert.deepEqual(
    watch.filter(l => l.startsWith('fork|')),
    ['fork|6|fmt'],
    'the non-node entry keeps its fork',
  )
  const watched = watch.filter(l => !l.startsWith('fork|')).map(l => l.split('|'))
  assert.deepEqual(
    watched.map(([key]) => key).sort(),
    ids.map((_, i) => `static-${i}`).sort(),
    'one watcher each',
  )
  for (const [key, label, pid] of watched) {
    const i = Number(key!.slice('static-'.length))
    assert.equal(label, labels[i])
    assert.equal(pid, lanePid[lanes[i]! - 1], `${label} is watched on the lane that runs it`)
    assert.equal(
      readFileSync(join(logs, `static-${i}.rc`), 'utf8').trim(),
      ids[i] === 'check-b' ? '1' : '0',
    )
  }
  const ran = readFileSync(join(root, 'ran.txt'), 'utf8')
    .trim()
    .split('\n')
    .map(l => l.split(' '))
  assert.deepEqual(ran.map(([id]) => id).sort(), [...ids].sort(), 'every check ran exactly once')
  const pidOf = new Map(ran.map(([id, pid]) => [id!, pid!]))
  for (const [i, a] of ids.entries())
    for (const [j, b] of ids.entries())
      assert.equal(
        pidOf.get(a) === pidOf.get(b),
        lanes[i] === lanes[j],
        `${a} / ${b} share a runner iff one lane`,
      )
  assert.equal(new Set(pidOf.values()).size, 3, 'three parallel lane processes')
  assert.equal(readFileSync(join(logs, 'static-firstfail'), 'utf8'), 'label check-b')
})

test('shadow unit cache: a --shard lane runs as an isolated bedrock unit + the rest; every check still runs once', () => {
  const root = join(scratch, 'shadow')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  symlinkSync(RUNNER, join(root, 'scripts/run-static-checks.ts'))
  const ids = ['check-a', 'check-range', 'check-kernel-reader', 'check-b']
  for (const id of ids) {
    writeFileSync(
      join(root, `scripts/${id}.mts`),
      "import { appendFileSync } from 'node:fs'\n" +
        // A check whose source names the kernel manifest runs isolated: a kernel read pins its unit fresh.
        (id === 'check-kernel-reader'
          ? "export const MANIFEST = 'scripts/kernel-manifest.json'\n"
          : '') +
        `export function main(): number {\n  appendFileSync('ran.txt', '${id} ' + process.pid + '\\n')\n` +
        `  return ${id === 'check-b' ? 1 : 0}\n}\n`,
    )
  }
  const rows = ids.map(
    id => `label ${id}\tnode\tscripts/${id}.mts${id === 'check-range' ? '\t--base\tmain' : ''}`,
  )
  writeFileSync(join(root, 'plan.tsv'), `${rows.join('\n')}\n`)
  const logs = join(root, 'logs')
  mkdirSync(logs)
  const r = spawnSync(
    process.execPath,
    [RUNNER, '--specs', 'plan.tsv', '--shard', '1/1', '--log-dir', logs],
    {
      cwd: root,
      encoding: 'utf8',
      env: { ...process.env, KOVO_GATE_UNIT_CACHE: 'shadow', KOVO_CACHE_DIR: join(root, 'cache') },
    },
  )
  assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
  const units = r.stderr.split('\n').filter(l => l.startsWith('GATE_UNIT_SHADOW unit='))
  assert.equal(units.length, 2, r.stderr)
  assert.match(units[0]!, /--unit-indices 1,2 would=fresh reason=bedrock:commit_range:--base /)
  assert.match(units[1]!, /--unit-indices 0,3 would=/)
  assert.match(r.stderr, /^GATE_UNIT_SHADOW_SUMMARY lane=static role=local units=2 /m)
  for (const [i, id] of ids.entries())
    assert.equal(
      readFileSync(join(logs, `static-${i}.rc`), 'utf8').trim(),
      id === 'check-b' ? '1' : '0',
    )
  const ran = readFileSync(join(root, 'ran.txt'), 'utf8').trim().split('\n')
  assert.deepEqual(
    ran.map(l => l.split(' ')[0]).sort(),
    [...ids].sort(),
    'every check ran exactly once',
  )
  const bad = printLanes(root, 'plan.tsv', '--unit-indices', '0')
  assert.equal(bad.status, 2)
  assert.match(bad.stderr, /--unit-indices narrows a --shard lane/)
})
