/**
 * GATE-CAPACITY (a): gate-priority-lane.sh places each lane's tree in a transient `systemd-run --user --scope` unit
 * with a lane CPUWeight / IOWeight (landing 1000 > speculative 250 in kovo-gates.slice; advisory in its own
 * kovo-advisory.slice at 50 (ADVISORY_CPU_WEIGHT) beside kovo-workers.slice's 100). Real processes only: the real helper (plan / exec mode)
 * and the real worker-gate.sh slice re-exec, with `systemd-run` / `systemctl` / `renice` / `ionice` PATH shims and a
 * fake cgroup v2 root (KOVO_CGROUP_ROOT) mirroring this process's own cgroup path. Never spawns systemd.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  ADVISORY_CPU_WEIGHT,
  WORKERS_CPU_WEIGHT,
} from '../scripts/lib/worker-memcap-proportional.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HELPER = join(REPO_ROOT, 'scripts', 'lib', 'gate-priority-lane.sh')
const GATE = realpathSync(join(REPO_ROOT, 'scripts', 'worker-gate.sh'))
/** This process's cgroup v2 path (children inherit it: the shims never move a process). */
const OWN_CG = existsSync('/proc/self/cgroup')
  ? /^0::(.*)$/m.exec(readFileSync('/proc/self/cgroup', 'utf8'))?.[1]
  : undefined

type SystemdRun = 'exec' | 'bus-down'
type Weights = { slice: number; cpu: number; io: number }

/**
 * PATH shims + fake cgroup root. `systemd-run` answers `--help` (it has --expand-environment), logs its argv and either
 * execs the command after `--` (`exec`; a worker-gate re-exec `env KOVO_GATE_SLICED=1 ...` is logged and stops
 * there) or fails like a missing user bus. `weights` = the slice / own cpu.weight and io.weight files of the fake
 * own cgroup (null: cpu controller not delegated).
 */
function rig(t: TestContext, mode: SystemdRun, weights: Weights | null) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gate-cg-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const log = join(dir, 'calls.log')
  writeFileSync(log, '')
  const sh = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/usr/bin/env bash\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  sh('renice', 'exit 0')
  sh('ionice', 'exit 0')
  sh('systemctl', `echo "systemctl $*" >> "${log}"; exit 0`)
  sh(
    'systemd-run',
    [
      `[[ "$1" == --help ]] && { echo '  --expand-environment=BOOL'; exit 0; }`,
      `echo "systemd-run $*" >> "${log}"`,
      ...(mode === 'bus-down'
        ? [`echo 'Failed to connect to bus: No medium found' >&2; exit 1`]
        : [
            'while (( $# )) && [[ "$1" != -- ]]; do shift; done; shift',
            '[[ "$1" == env && "$2" == KOVO_GATE_SLICED=1 ]] && { echo REEXEC; exit 0; }',
            'exec "$@"',
          ]),
    ].join('\n'),
  )
  const cg = join(dir, 'cg')
  const own = join(cg, OWN_CG ?? '/none')
  mkdirSync(own, { recursive: true })
  if (weights) {
    writeFileSync(join(dirname(own), 'cpu.weight'), `${weights.slice}\n`)
    writeFileSync(join(own, 'cpu.weight'), `${weights.cpu}\n`)
    writeFileSync(join(own, 'io.weight'), `default ${weights.io}\n`)
  }
  // worker-memcap's delegation check (gate-slice-argv) reads the user manager's subtree_control.
  const uid = process.getuid?.() ?? 0
  const manager = join(cg, 'user.slice', `user-${uid}.slice`, `user@${uid}.service`)
  mkdirSync(manager, { recursive: true })
  writeFileSync(join(manager, 'cgroup.subtree_control'), 'cpu memory pids\n')
  const lines = (prefix: string) =>
    readFileSync(log, 'utf8')
      .split('\n')
      .filter(l => l.startsWith(prefix))
      .map(l => l.replaceAll(REPO_ROOT, '<repo>'))
  return {
    dir,
    bin,
    cg,
    calls: () => lines('systemd-run '),
    setProps: () => lines('systemctl ').filter(l => l.includes('set-property')),
  }
}
type Rig = ReturnType<typeof rig>

function run(args: string[], r: Rig, extra: Record<string, string> = {}) {
  const env: Record<string, string | undefined> = {
    ...process.env,
    PATH: `${r.bin}:${process.env.PATH}`,
    KOVO_CGROUP_ROOT: r.cg,
  }
  for (const k of [
    'NODE_TEST_CONTEXT',
    'KOVO_GATE_PRIORITY_SET',
    'KOVO_GATE_PRIORITY_LANE',
    'KOVO_GATE_SLICED',
    'KOVO_POOL_NODE',
    'CI',
  ])
    delete env[k]
  Object.assign(env, extra)
  return spawnSync('bash', args, { cwd: REPO_ROOT, env, encoding: 'utf8', timeout: 20_000 })
}

const SCOPE = 'systemd-run --user --scope --quiet --collect --expand-environment=no'
const PLAN = 'nice=0 ionice=best-effort scope=systemd-run-user-scope'

describe('lane plan (helper --plan): scope + CPUWeight per lane', () => {
  test('landing > speculative in kovo-gates.slice; the advisory slice below the workers slice (100)', () => {
    const plan = (lane: string) => {
      const r = spawnSync('bash', [HELPER, '--plan', lane], { encoding: 'utf8' })
      assert.equal(r.status, 0, r.stderr)
      return r.stdout.trim()
    }
    assert.equal(
      plan('landing'),
      `GATE_PRIORITY_PLAN lane=landing ${PLAN} slice=kovo-gates.slice sliceCPUWeight=worker-memcap CPUWeight=1000 IOWeight=1000`,
    )
    assert.equal(
      plan('speculative'),
      `GATE_PRIORITY_PLAN lane=speculative ${PLAN.replace('nice=0', 'nice=5')} slice=kovo-gates.slice sliceCPUWeight=worker-memcap CPUWeight=250 IOWeight=250`,
    )
    assert.equal(
      plan('advisory'),
      'GATE_PRIORITY_PLAN lane=advisory nice=10 ionice=idle scope=systemd-run-user-scope slice=kovo-advisory.slice sliceCPUWeight=50 CPUWeight=50 IOWeight=50',
    )
    const advisory = /sliceCPUWeight=(\d+) CPUWeight=(\d+) IOWeight=(\d+)$/.exec(plan('advisory'))
    assert.deepEqual(
      advisory?.slice(1).map(Number),
      [ADVISORY_CPU_WEIGHT, ADVISORY_CPU_WEIGHT, ADVISORY_CPU_WEIGHT],
      'the shell lane and the persisted kovo.slice child table share ONE advisory weight',
    )
    assert.ok(ADVISORY_CPU_WEIGHT < WORKERS_CPU_WEIGHT, 'advisory checks yield to workers')
    assert.equal(
      spawnSync('bash', [HELPER, '--plan', 'urgent']).status,
      2,
      'unknown lane fails closed',
    )
  })
})

describe('exec mode (pre-enqueue tree checks) in the lane scope', { skip: !OWN_CG }, () => {
  const cmd = ['bash', '-c', 'echo "ran set=$KOVO_GATE_PRIORITY_SET"']

  test('slice weight set, probe scope attests it, then the command execs in the same lane scope', t => {
    const r = rig(t, 'exec', { slice: 50, cpu: 50, io: 50 })
    const p = run([HELPER, 'advisory', ...cmd], r)
    assert.equal(p.status, 0, p.stderr)
    assert.equal(p.stdout.trim(), 'ran set=1')
    assert.deepEqual(r.setProps(), [
      'systemctl --user set-property --runtime kovo-advisory.slice CPUWeight=50 IOWeight=50',
    ])
    const props = '--slice=kovo-advisory.slice -p CPUWeight=50 -p IOWeight=50'
    assert.deepEqual(r.calls(), [
      `${SCOPE} ${props} -- bash <repo>/scripts/lib/gate-priority-lane.sh --attest advisory`,
      `${SCOPE} ${props} -- ${cmd.join(' ')}`,
    ])
    const slice = dirname(OWN_CG ?? '')
    assert.ok(
      p.stderr
        .split('\n')
        .includes(
          `GATE_PRIORITY_CGROUP lane=advisory slice=${slice} slice.cpu.weight=50 cpu.weight=50 io.weight=50`,
        ),
      p.stderr,
    )
    assert.doesNotMatch(p.stderr, /UNAVAILABLE/)
  })

  test('no user bus: one UNAVAILABLE line, the command runs in place (exit code intact)', t => {
    const r = rig(t, 'bus-down', { slice: 50, cpu: 50, io: 50 })
    const p = run([HELPER, 'advisory', 'bash', '-c', 'echo ran; exit 7'], r)
    assert.equal(p.status, 7, p.stderr)
    assert.equal(p.stdout.trim(), 'ran')
    assert.match(
      p.stderr,
      /^GATE_PRIORITY_CGROUP_UNAVAILABLE lane=advisory reason=systemd-run-user-rc1:Failed_to_connect_to_bus:_No_medium_found$/m,
    )
    assert.equal(r.calls().length, 1, 'probe only, never an exec into a broken scope')
  })

  test('cpu controller not delegated: named, never a silent unweighted scope', t => {
    const r = rig(t, 'exec', null)
    const p = run([HELPER, 'advisory', ...cmd], r)
    assert.equal(p.status, 0, p.stderr)
    assert.equal(p.stdout.trim(), 'ran set=1')
    assert.match(
      p.stderr,
      /^GATE_PRIORITY_CGROUP_UNAVAILABLE lane=advisory reason=cpu-controller-not-delegated\(.*\)$/m,
    )
    assert.equal(r.calls().length, 1)
  })

  test('a slice weight that did not take is named (advisory never runs silently unweighted)', t => {
    const r = rig(t, 'exec', { slice: 100, cpu: 50, io: 50 })
    const p = run([HELPER, 'advisory', ...cmd], r)
    assert.equal(p.status, 0, p.stderr)
    assert.match(
      p.stderr,
      /^GATE_PRIORITY_CGROUP_UNAVAILABLE lane=advisory reason=slice\.cpu\.weight=100!=50$/m,
    )
    assert.equal(r.calls().length, 1)
  })

  test('under node --test no real scope or slice property is ever created (hermetic)', t => {
    const r = rig(t, 'exec', { slice: 50, cpu: 50, io: 50 })
    const p = run([HELPER, 'advisory', ...cmd], r, { NODE_TEST_CONTEXT: 'child' })
    assert.equal(p.status, 0, p.stderr)
    assert.match(p.stderr, /^GATE_PRIORITY_CGROUP_UNAVAILABLE lane=advisory reason=hermetic-test$/m)
    assert.deepEqual(r.calls(), [])
    assert.deepEqual(r.setProps(), [])
  })
})

describe('worker-gate.sh slice re-exec carries the lane weight', { skip: !OWN_CG }, () => {
  /** gate-slice-argv runs for real (KOVO_WORKER_MEM_CAP=1 lifts its hermetic rule under the shims). */
  const gateEnv = (r: Rig) => ({
    HOME: r.dir,
    KOVO_STATE_DIR: r.dir,
    KOVO_POOL_OFF: '1',
    KOVO_WORKER_MEM_CAP: '1',
  })
  /** A host below the slice-memory reserve gets no gate slice at all (gate-slice-argv refuses; pinned elsewhere). */
  const noBudget = (t: TestContext, stderr: string) =>
    /reason=gate-slice:no-slice-budget/.test(stderr) &&
    (t.skip('host below the slice reserve'), true)
  const reexecs = (r: Rig) => r.calls().filter(c => c.includes(' -- env KOVO_GATE_SLICED=1 bash '))

  for (const [lane, extra, weight] of [
    ['landing', {}, 1000],
    ['speculative', { KOVO_GATE_PRIORITY_LANE: 'speculative' }, 250],
  ] as const) {
    test(`${lane}: CPUWeight=${weight} IOWeight=${weight} on the kovo-gates.slice scope`, t => {
      const r = rig(t, 'exec', { slice: 400, cpu: weight, io: weight })
      const p = run([GATE], r, { ...gateEnv(r), ...extra })
      if (noBudget(t, p.stderr)) return
      assert.equal(p.status, 0, p.stderr)
      assert.equal(p.stdout.trim().split('\n').at(-1), 'REEXEC')
      const [reexec, ...more] = reexecs(r)
      assert.equal(more.length, 0)
      assert.match(
        reexec ?? '',
        new RegExp(
          `^${SCOPE} --slice=kovo-gates.slice .*-p CPUWeight=${weight} -p IOWeight=${weight} -- env`,
        ),
      )
      assert.match(
        p.stderr,
        new RegExp(
          `^worker-gate: GATE_PRIORITY_CGROUP lane=${lane} .* slice.cpu.weight=400 cpu.weight=${weight} `,
          'm',
        ),
      )
      assert.equal(
        r.setProps().filter(l => l.includes('kovo-advisory')).length,
        0,
        'gate lanes never touch the advisory slice',
      )
    })
  }

  test('a failed weight probe keeps the unweighted slice scope, named on stderr', t => {
    const r = rig(t, 'exec', null)
    const p = run([GATE], r, gateEnv(r))
    if (noBudget(t, p.stderr)) return
    assert.equal(p.status, 0, p.stderr)
    const [reexec] = reexecs(r)
    assert.match(reexec ?? '', /--slice=kovo-gates.slice /)
    assert.doesNotMatch(reexec ?? '', /CPUWeight/)
    assert.match(
      p.stderr,
      /^worker-gate: GATE_PRIORITY_CGROUP_UNAVAILABLE lane=landing reason=cpu-controller-not-delegated/m,
    )
  })
})
