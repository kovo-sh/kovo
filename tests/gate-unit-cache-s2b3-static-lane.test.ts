/**
 * GATE-CACHE S2b-3 guard: the merge gate's static lanes (`scripts/lib/gate-static.sh`, sourced under the gate's own
 * `bg_launch` shape: lane stdout + stderr go to `static-lane-<k>.log`) surface their `GATE_UNIT_SHADOW*` lines on the
 * gate's stderr under `KOVO_GATE_UNIT_CACHE=shadow`, beside the test lane's; with the cache off they print none.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const scratch = mkdtempSync(join(tmpdir(), 'kovo-s2b3-static-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

function gate(name: string, cache: 'shadow' | 'off') {
  const root = join(scratch, name)
  mkdirSync(join(root, 'scripts'), { recursive: true })
  symlinkSync(
    join(REPO, 'scripts/run-static-checks.ts'),
    join(root, 'scripts/run-static-checks.ts'),
  )
  writeFileSync(
    join(root, 'scripts/check-a.mts'),
    'export function main(): number {\n  return 0\n}\n',
  )
  const logs = join(root, 'logs')
  mkdirSync(logs)
  const script = [
    'set -euo pipefail',
    `GATE_LOG_DIR='${logs}'`,
    'GATE_CPUS=2',
    'KOVO_GATE_STATIC_LANES=1',
    "STATIC_LABELS=('label check-a')",
    "STATIC_SPECS=($'label check-a\\tnode\\tscripts/check-a.mts')",
    'PIDS=()',
    // worker-gate.sh's bg_launch shape: the lane's whole output goes to its log, never to the gate's terminal.
    'bg_launch() { local log=$1 rc=$2; shift 2; { set +e; "$@" >"$log" 2>&1; echo $? >"$rc"; } & BG_LAST_PID=$!; PIDS+=("$!"); }',
    'watch_check() { :; }',
    'static_check_fork() { :; }',
    `source '${join(REPO, 'scripts/lib/gate-static.sh')}'`,
    'static_lanes_launch',
    'wait "${PIDS[@]}"',
  ].join('\n')
  const r = spawnSync('bash', ['-c', script], {
    cwd: root,
    encoding: 'utf8',
    env: { ...process.env, KOVO_GATE_UNIT_CACHE: cache, KOVO_CACHE_DIR: join(root, 'cache') },
  })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  assert.equal(readFileSync(join(logs, 'static-lane-1.rc'), 'utf8').trim(), '0')
  assert.equal(readFileSync(join(logs, 'static-0.rc'), 'utf8').trim(), '0')
  return { stderr: r.stderr, laneLog: readFileSync(join(logs, 'static-lane-1.log'), 'utf8') }
}

test('static lane: shadow GATE_UNIT_SHADOW_SUMMARY lane=static reaches the gate stderr; none with the cache off', () => {
  const shadow = gate('shadow', 'shadow')
  assert.match(shadow.laneLog, /^GATE_UNIT_SHADOW_SUMMARY lane=static /m)
  assert.match(shadow.stderr, /^GATE_UNIT_SHADOW unit=static:.* would=\w+ reason=\S+ cpu_ms=\d+/m)
  assert.match(shadow.stderr, /^GATE_UNIT_SHADOW_SUMMARY lane=static role=local units=1 /m)
  const off = gate('off', 'off')
  assert.doesNotMatch(off.stderr, /GATE_UNIT_SHADOW/)
  assert.doesNotMatch(off.stderr, /cannot read/)
})
