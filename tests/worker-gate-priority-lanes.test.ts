/**
 * GATE-CPU-PRIORITY lanes (scripts/lib/gate-priority-lane.sh): landing = nice 0, speculative = nice 5,
 * advisory = nice 10 + idle I/O. Real processes only: the real worker-gate.sh (`--print-priority` applies the lane to
 * its own exiting shell) and the helper's exec mode, with `renice` / `ionice` PATH shims that log their argv.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  isGatePriorityLane,
  laneExecCmd,
  mergeGateLaneCmd,
} from '../scripts/lib/gate-priority-lane.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GATE = realpathSync(join(REPO_ROOT, 'scripts', 'worker-gate.sh'))
const HELPER = join(REPO_ROOT, 'scripts', 'lib', 'gate-priority-lane.sh')

/** `renice` / `ionice` shims: log `<tool> <argv>` and exit 0 (`log`) or refuse with exit 1 (`refuse`). */
function shims(t: TestContext, mode: 'log' | 'refuse' = 'log') {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gate-lane-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const log = join(dir, 'argv.log')
  writeFileSync(log, '')
  for (const tool of ['renice', 'ionice']) {
    const body = mode === 'log' ? `printf '%s\\n' "${tool} $*" >> "${log}"; exit 0` : 'exit 1'
    writeFileSync(join(dir, tool), `#!/bin/sh\n${body}\n`)
    chmodSync(join(dir, tool), 0o755)
  }
  // Never a real systemd scope: the lane-scope probe (tests/gate-priority-lane-cgroup.test.ts) finds no user bus.
  writeFileSync(join(dir, 'systemd-run'), '#!/bin/sh\nexit 1\n')
  chmodSync(join(dir, 'systemd-run'), 0o755)
  const calls = () =>
    readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .filter(Boolean)
      .map(l => l.replace(/ -p \d+$/, ' -p PID'))
  return { dir, calls }
}

function run(cmd: string, args: string[], dir: string, extra: Record<string, string> = {}) {
  const env: Record<string, string | undefined> = {
    ...process.env,
    PATH: `${dir}:${process.env.PATH}`,
  }
  delete env.KOVO_GATE_PRIORITY_SET
  delete env.KOVO_GATE_PRIORITY_LANE
  delete env.NODE_TEST_CONTEXT
  Object.assign(env, extra)
  return spawnSync(cmd, args, { cwd: REPO_ROOT, env, encoding: 'utf8', timeout: 20_000 })
}

describe('worker-gate.sh priority lanes (real process)', () => {
  const cases = [
    {
      lane: 'landing',
      args: [],
      env: {},
      calls: ['renice -n 0 -p PID', 'ionice -c 2 -n 4 -p PID'],
      line: 'GATE_PRIORITY lane=landing nice=0 ionice=best-effort source=merge-gate',
    },
    {
      lane: 'speculative',
      args: [],
      env: { KOVO_GATE_PRIORITY_LANE: 'speculative' },
      calls: ['renice -n 5 -p PID', 'ionice -c 2 -n 4 -p PID'],
      line: 'GATE_PRIORITY lane=speculative nice=5 ionice=best-effort source=env',
    },
    {
      lane: 'advisory',
      args: ['--preflight'],
      env: {},
      calls: ['renice -n 10 -p PID', 'ionice -c 3 -p PID'],
      line: 'GATE_PRIORITY lane=advisory nice=10 ionice=idle source=preflight',
    },
  ] as const
  for (const c of cases) {
    test(`${c.lane}: absolute nice + ionice on the gate shell, lane printed`, t => {
      const s = shims(t)
      const r = run('bash', [GATE, ...c.args, '--print-priority'], s.dir, c.env)
      assert.equal(r.status, 0, r.stderr)
      assert.equal(r.stdout.trim(), c.line)
      assert.deepEqual(s.calls(), c.calls)
    })
  }

  test('a refusing renice / ionice is named, never silently ignored', t => {
    const r = run('bash', [GATE, '--print-priority'], shims(t, 'refuse').dir)
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stdout.trim(),
      /^GATE_PRIORITY lane=landing nice=\d+\(renice to 0 refused\) ionice=unchanged\(ionice best-effort refused\) source=merge-gate$/,
    )
  })

  test('a gate nested in a gate tree inherits; an unknown lane fails closed', t => {
    const s = shims(t)
    const nested = run('bash', [GATE, '--preflight', '--print-priority'], s.dir, {
      KOVO_GATE_PRIORITY_SET: '1',
    })
    assert.equal(nested.status, 0, nested.stderr)
    assert.equal(nested.stdout.trim(), 'GATE_PRIORITY lane=inherited source=inherited')
    assert.deepEqual(s.calls(), [], 'renice / ionice never invoked')
    const bad = run('bash', [GATE, '--print-priority'], s.dir, { KOVO_GATE_PRIORITY_LANE: 'fast' })
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /GATE_PRIORITY lane=fast error=unknown_lane/)
  })

  test('other print modes never touch priority', t => {
    const s = shims(t)
    const r = run('bash', [GATE, '--print-static-checks'], s.dir)
    assert.equal(r.status, 0, r.stderr)
    assert.doesNotMatch(r.stderr, /GATE_PRIORITY/)
    assert.deepEqual(s.calls(), [])
  })
})

describe('gate-priority-lane.sh exec mode (pre-enqueue tree checks)', () => {
  test('applies the lane to itself, marks the tree, then execs the command', t => {
    const s = shims(t)
    const r = run(
      'bash',
      [HELPER, 'advisory', 'bash', '-c', 'echo "set=$KOVO_GATE_PRIORITY_SET"'],
      s.dir,
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), 'set=1')
    assert.match(r.stderr, /^GATE_PRIORITY lane=advisory nice=10 ionice=idle$/m)
    assert.deepEqual(s.calls(), ['renice -n 10 -p PID', 'ionice -c 3 -p PID'])
  })

  test('the exec-mode command string the pre-enqueue fan-out ships runs as one shell command', t => {
    const s = shims(t)
    const r = run('bash', ['-c', `X=1 ${laneExecCmd('advisory', 'printenv X')}`], s.dir)
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), '1')
  })
})

describe('typed lane encodings', () => {
  test('merge gate commands: landing stays bare, other lanes prefix the env worker-gate.sh reads', () => {
    const cmd = 'bash scripts/worker-gate.sh'
    assert.equal(mergeGateLaneCmd('landing', cmd), cmd)
    assert.equal(
      mergeGateLaneCmd('speculative', cmd),
      `export KOVO_GATE_PRIORITY_LANE=speculative; ${cmd}`,
    )
    const compound = mergeGateLaneCmd(
      'speculative',
      'if true; then printenv KOVO_GATE_PRIORITY_LANE; fi',
    )
    assert.equal(
      spawnSync('bash', ['-c', compound], { encoding: 'utf8' }).stdout.trim(),
      'speculative',
    )
    assert.equal(isGatePriorityLane('advisory'), true)
    assert.equal(isGatePriorityLane(undefined), false)
    assert.equal(isGatePriorityLane('toString'), false)
  })
})
