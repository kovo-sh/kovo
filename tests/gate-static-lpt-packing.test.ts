import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'

const ROOT = join(import.meta.dirname, '..')
const HEAVIEST = [
  'scripts/check-lossless-binding-firewall.ts',
  'scripts/check-test-signal.ts',
  'scripts/check-no-arbitrary-caps.ts',
  'scripts/check-kernel-evidence-firewall.ts',
]

// Exercise the production launch helper and runner with the gate's registry and fast fixture check bodies.
const LAUNCH = `
source "$1"
while IFS= read -r spec; do
  STATIC_SPECS+=("$spec")
  STATIC_LABELS+=("\${spec%%$'\\t'*}")
done
bg_launch() {
  local log="$1" rc="$2"; shift 2
  ( if "$@" >"$log" 2>&1; then echo 0; else echo "$?"; fi >"$rc" ) &
  BG_LAST_PID=$!
}
watch_check() {
  local i="\${1#static-}"
  printf 'watch\\t%s\\t%s\\t%s\\n' "$i" "$2" "\${STATIC_LANE_OF[i]:-fork}"
}
static_check_fork() {
  local -a spec
  IFS=$'\\t' read -r -a spec <<<"\${STATIC_SPECS[$1]}"
  bg_launch "$GATE_LOG_DIR/static-$1.log" "$GATE_LOG_DIR/static-$1.rc" "\${spec[@]:1}"
  watch_check "static-$1" "\${STATIC_LABELS[$1]}"
}
static_lanes_launch
wait
`

const FIXTURE_CHECK = `
import { appendFileSync } from 'node:fs'
export function main(args) {
  const invocation = JSON.stringify([process.argv[1], ...args])
  appendFileSync('invocations.jsonl', invocation + '\\n')
  console.log(invocation)
}
`

test('static lanes execute the full registry once and spread the four heaviest checks', t => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-static-lpt-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const logDir = join(dir, 'logs')
  mkdirSync(logDir)
  const env = {
    ...process.env,
    PATH: `${dirname(process.execPath)}:${process.env.PATH ?? ''}`,
    KOVO_TMPDIR: join(dir, 'scratch'),
    KOVO_GATE_FIXTURE_REPO: '0',
    KOVO_GATE_STATIC_LANES: '4',
    GATE_CPUS: '4',
    GATE_LOG_DIR: logDir,
  }
  const registry = execFileSync('bash', ['scripts/worker-gate.sh', '--print-static-checks'], {
    cwd: ROOT,
    encoding: 'utf8',
    env,
  })
    .trimEnd()
    .split('\n')
  const scriptsDir = join(dir, 'scripts')
  mkdirSync(scriptsDir)
  symlinkSync(join(ROOT, 'scripts/run-static-checks.ts'), join(scriptsDir, 'run-static-checks.ts'))
  const expectedInvocations = registry.map(row => {
    const [, cmd, script, ...args] = row.split('\t')
    assert.equal(cmd, 'node')
    assert.ok(script)
    const fixture = join(dir, script)
    mkdirSync(dirname(fixture), { recursive: true })
    writeFileSync(fixture, FIXTURE_CHECK)
    return JSON.stringify([fixture, ...args])
  })
  // Full-registry output contains only Node checks. Add a forked row to exercise the mixed registry path.
  const fork = 'fixture fork\tprintf\t%s\\n\tforked check'
  const output = execFileSync(
    'bash',
    ['-euc', LAUNCH, 'lanes', join(ROOT, 'scripts/lib/gate-static.sh')],
    {
      cwd: dir,
      encoding: 'utf8',
      env,
      input: `${[fork, ...registry].join('\n')}\n`,
    },
  )
  const packed = readFileSync(join(logDir, 'static-lanes.tsv'), 'utf8').trimEnd().split('\n')
  assert.deepEqual([...packed].sort(), [...registry].sort())
  const invocations = readFileSync(join(dir, 'invocations.jsonl'), 'utf8').trimEnd().split('\n')
  assert.deepEqual(invocations.sort(), expectedInvocations.sort())

  const watches = output.split('\n').filter(line => line.startsWith('watch\t'))
  assert.equal(watches.length, packed.length + 1)
  const heavyLanes = new Set<string>()
  for (const [i, row] of [...packed, fork].entries()) {
    const [label, , script, ...args] = row.split('\t')
    const [watch, index, watchedLabel, lane] = watches[i]!.split('\t')
    assert.deepEqual([watch, index, watchedLabel], ['watch', String(i), label])
    assert.equal(readFileSync(join(logDir, `static-${i}.rc`), 'utf8'), '0\n')
    const log = readFileSync(join(logDir, `static-${i}.log`), 'utf8')
    if (i === packed.length) {
      assert.equal(lane, 'fork')
      assert.equal(log, 'forked check\n')
    } else {
      assert.ok(lane && script)
      assert.equal(log, JSON.stringify([join(dir, script), ...args]) + '\n')
      if (HEAVIEST.includes(script)) heavyLanes.add(lane)
    }
  }
  assert.deepEqual([...heavyLanes].sort(), ['1', '2', '3', '4'])
})
