/**
 * Every browser a pool job starts stays in the job's systemd scope: the job runs without a session bus, over which
 * Chromium would ask systemd for a scope of its own. The calls below a job that need the bus (systemd-run --user,
 * systemctl --user, podman) get the real address. `systemd-run`, `systemctl` and `podman` are PATH shims that write down the bus
 * they were given; tests/ui/browsers-stay-in-job.test.ts starts the real browser in a real scope.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  buildClaudeInvocation,
  buildOpencodeInvocation,
} from '../scripts/lib/dispatch-worker-invocation.mts'
import { runAgyWorker } from '../scripts/lib/dispatch-agy.mts'
import { codexLocalEnv } from '../scripts/lib/dispatch-codex.mjs'
import { remotePrelude } from '../scripts/lib/kovo-paths.mts'
import { RUN_SUITE } from '../scripts/lib/merge-docker-suite.mts'
import { localPodmanRunner } from '../scripts/lib/pool-podman-probe.mts'
import { spawnScopedChild } from '../scripts/lib/post-merge-review-spawn.mts'
import {
  jobRunsWithoutBus,
  withoutBusOverrides,
  withSessionBus,
} from '../scripts/lib/session-bus-env.mts'
import { makeSystemRunner, wrapInvocation } from '../scripts/lib/worker-memcap.mjs'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'

const ROOT = resolve(import.meta.dirname, '..')
const LANE = join(ROOT, 'scripts/lib/gate-priority-lane.sh')
const REAL = 'unix:path=/run/user/4242/bus'
const OFF = 'disabled:'
const IN_JOB = { DBUS_SESSION_BUS_ADDRESS: OFF, KOVO_SESSION_BUS_ADDRESS: REAL }
const LINUX = { skip: process.platform === 'linux' ? false : 'only Linux has a session bus' }

/** A PATH whose `systemd-run`, `systemctl` and `podman` log their bus; `systemd-run` then runs what it was given. */
function host(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'browsers-in-job-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [bin, log] = [join(dir, 'bin'), join(dir, 'log')]
  mkdirSync(bin)
  writeFileSync(log, '')
  const shim = (name: string, then = '') => {
    const say = `echo "${name} \${DBUS_SESSION_BUS_ADDRESS-unset}" >> '${log}'`
    writeFileSync(join(bin, name), `#!/bin/bash\n${say}\n${then}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  shim('systemctl')
  shim('podman')
  shim(
    'systemd-run',
    `while [ $# -gt 0 ] && [ "$1" != -- ]; do case "$1" in --setenv=*) export "\${1#--setenv=}";; --help) exit 0;; esac; shift; done
shift; case "$*" in *--attest*) echo "GATE_PRIORITY_CGROUP lane=\${!#} scripted"; exit 0;; esac
exec "$@"`,
  )
  const { NODE_TEST_CONTEXT: _runner, ...inherited } = process.env
  const env = { ...inherited, PATH: `${bin}:${process.env.PATH ?? ''}` }
  const calls = () => readFileSync(log, 'utf8').trim().split('\n').filter(Boolean)
  return { dir, env, calls }
}

/** A command's own view of the bus. */
const SAY_BUS = 'echo "$DBUS_SESSION_BUS_ADDRESS $KOVO_SESSION_BUS_ADDRESS"'
const IN_JOB_SAID = `${OFF} ${REAL}`

/** The bus of the job's shell: its own real one, or none as in a job inside a job. */
const STARTS = [
  ['a login shell', { DBUS_SESSION_BUS_ADDRESS: REAL, KOVO_SESSION_BUS_ADDRESS: undefined }],
  ['a job', IN_JOB],
] as const

test('the two steps undo each other, and macOS is left alone', () => {
  const real = { A: '1', DBUS_SESSION_BUS_ADDRESS: REAL }
  assert.deepEqual(withoutBusOverrides(real, 'darwin'), {})
  assert.deepEqual(withoutBusOverrides(real, 'linux'), IN_JOB)
  assert.deepEqual(withoutBusOverrides(IN_JOB, 'linux'), IN_JOB)
  assert.equal(withSessionBus(IN_JOB).DBUS_SESSION_BUS_ADDRESS, REAL)
  assert.deepEqual(withSessionBus(real), real)
  const none = withSessionBus({ ...withoutBusOverrides({ A: '1' }, 'linux') })
  assert.equal('DBUS_SESSION_BUS_ADDRESS' in none, false)
})

for (const [from, bus] of STARTS) {
  test(
    `a coding worker started from ${from}: the worker has no bus, its systemd-run has`,
    LINUX,
    async t => {
      const { dir, env, calls } = host(t)
      const baseEnv = { ...env, ...bus }
      const gateEnv = {} as ReturnType<typeof buildClaudeInvocation>['gateEnv']
      const shared = { worktree: dir, prompt: 'p', baseEnv, gateEnv }
      const config = { slice: 's.slice', memMaxBytes: 1 }
      for (const inv of [buildClaudeInvocation(shared), buildOpencodeInvocation(shared)]) {
        assert.equal(inv.env.DBUS_SESSION_BUS_ADDRESS, OFF)
        assert.equal(inv.env.KOVO_SESSION_BUS_ADDRESS, REAL)
        const say = { ...inv, command: 'bash', args: ['-c', SAY_BUS] }
        const scoped = wrapInvocation(say, { unit: 'u', config })
        const r = spawnSync(scoped.command, scoped.args, { env: scoped.env, encoding: 'utf8' })
        assert.equal(r.stdout.trim(), IN_JOB_SAID, r.stderr)
      }
      const codex = codexLocalEnv(baseEnv)
      assert.deepEqual(
        [codex.DBUS_SESSION_BUS_ADDRESS, codex.KOVO_SESSION_BUS_ADDRESS],
        [OFF, REAL],
      )
      // The whole path of an agy session: its scope calls have the bus, the agy they start has not.
      const [agyBin, agySaid] = [join(dir, 'agy'), join(dir, 'agy-said')]
      writeFileSync(agyBin, `#!/bin/bash\n${SAY_BUS} > '${agySaid}'\necho '{"result":"ok"}'\n`)
      chmodSync(agyBin, 0o755)
      const before = calls().length
      const agyRun = await runAgyWorker({
        ...{ mode: 'research', model: 'neon', worktree: dir, prompt: 'p', localLease: null },
        env: {
          ...baseEnv,
          ...{ KOVO_STATE_DIR: dir, KOVO_CACHE_DIR: dir, KOVO_TMPDIR: dir },
          ...{ KOVO_DISPATCH_AGY_BIN: agyBin, KOVO_WORKER_MEM_CAP: '1' },
        },
      })
      assert.equal(agyRun.exitCode, 0, agyRun.reason ?? '')
      assert.equal(readFileSync(agySaid, 'utf8').trim(), IN_JOB_SAID)
      const agyCalls = calls().slice(before)
      assert.deepEqual([...new Set(agyCalls)].sort(), [`systemctl ${REAL}`, `systemd-run ${REAL}`])
      makeSystemRunner(baseEnv)('systemctl', ['--user', 'show'])
      assert.deepEqual(
        [...calls().slice(0, before), ...calls().slice(before + agyCalls.length)],
        [`systemd-run ${REAL}`, `systemd-run ${REAL}`, `systemctl ${REAL}`],
      )
    },
  )

  test(
    `a pre-queue shard started from ${from}: the check has no bus, its scope calls have`,
    LINUX,
    t => {
      const { env, calls } = host(t)
      const run = (extra: Record<string, string>) =>
        spawnSync('bash', [LANE, 'advisory', 'bash', '-c', SAY_BUS], {
          env: { ...env, ...bus, ...extra },
          encoding: 'utf8',
        })
      const scoped = run({})
      assert.equal(scoped.stdout.trim(), IN_JOB_SAID, scoped.stderr)
      const [probe, ...rest] = calls()
      assert.equal(probe, `systemctl ${REAL}`)
      assert.ok(rest.length >= 2, 'the probe scope and the scope of the check')
      assert.deepEqual([...new Set(rest)], [`systemd-run ${REAL}`])
      // Without a usable scope the check runs in place.
      const inPlace = run({ NODE_TEST_CONTEXT: 'child', KOVO_WORKER_MEM_CAP: '' })
      assert.match(inPlace.stderr, /reason=hermetic-test/)
      assert.equal(inPlace.stdout.trim(), IN_JOB_SAID)
    },
  )

  test(
    `a merge gate started from ${from}: its body has no bus, its re-exec into the slice has`,
    LINUX,
    t => {
      const { dir, env, calls } = host(t)
      // The real slice block of worker-gate.sh, between the bus steps around it.
      const gate = readFileSync(join(ROOT, 'scripts/worker-gate.sh'), 'utf8')
      const [begin, end] = ['SESSION_BUS_LIB=', '\nsession_bus_off\n'].map(s => gate.indexOf(s))
      assert.ok(begin! > 0 && end! > begin!)
      const script = join(dir, 'gate.sh')
      const head = `GATE_SELF="$0"; ORIG_ARGS=(); PRINT_PLAN=0; PREFLIGHT=0; PRINT_STATIC_CHECKS=0; GATE_PRIORITY_LANE=\n`
      writeFileSync(script, `${head}${gate.slice(begin, end)}\nsession_bus_off\n${SAY_BUS}\n`)
      mkdirSync(join(dir, 'lib'))
      const lib = readFileSync(join(ROOT, 'scripts/lib/session-bus-env.sh'), 'utf8')
      writeFileSync(join(dir, 'lib/session-bus-env.sh'), lib)
      const r = spawnSync('bash', [script], {
        cwd: ROOT,
        env: { ...env, ...bus, CI: '', KOVO_GATE_SLICED: '0', KOVO_POOL_NODE: '' },
        encoding: 'utf8',
      })
      assert.equal(r.stdout.trim(), IN_JOB_SAID, r.stderr)
      assert.deepEqual([...new Set(calls())], [`systemd-run ${REAL}`])
    },
  )
}

test(
  'a remote job without containers starts without the bus; one with containers of its own keeps it',
  LINUX,
  t => {
    const { dir, env } = host(t)
    const start = (jobKind: string) => {
      const lines = remotePrelude({ nodeName: 'n', jobKind, layout: { tmp: dir } })
      const r = spawnSync('sh', ['-c', ['set -eu', ...lines, SAY_BUS].join('\n')], {
        env: { ...env, DBUS_SESSION_BUS_ADDRESS: REAL, KOVO_SESSION_BUS_ADDRESS: '' },
        encoding: 'utf8',
      })
      assert.equal(r.status, 0, r.stderr)
      return r.stdout.trim()
    }
    const without = ['coding-worker', 'merge-gate', 'worker-gate', 'pre-enqueue-check']
    for (const kind of [...without, 'preflight-review', 'merge-train-check', 'kernel-review'])
      assert.equal(start(kind), IN_JOB_SAID, kind)
    for (const kind of ['bench-scan', 'warm-farm', 'flash-scan', 'kvm-cert', 'generic'])
      assert.equal(start(kind), REAL, kind)
    assert.equal(jobRunsWithoutBus(null), false)
  },
)

test('podman and the train children started inside a job get the real bus', LINUX, async t => {
  const { dir, env, calls } = host(t)
  const jobEnv = { ...env, ...IN_JOB }
  assert.equal(localPodmanRunner(jobEnv)(['info']).kind, 'output')
  const probe = { env: { ...jobEnv, KOVO_WORKER_MEM_CAP: '1' }, run: makeSystemRunner(jobEnv) }
  const { spawn } = await import('node:child_process')
  const name = { unitPrefix: 'u', id: 'i', unscopedTag: 'UNSCOPED' }
  const started = spawnScopedChild(name, ['-e', ''], {
    cwd: dir,
    env: jobEnv,
    detached: false,
    spawnChild: spawn,
    scopeProbe: { ...probe, platform: 'linux' },
    say: line => assert.fail(line),
    onSpawnError: failure => assert.fail(failure.reason),
    output: { kind: 'discard' },
  })
  assert.equal(started.kind, 'started')
  if (started.kind === 'started') await new Promise(done => started.child.on('close', done))
  assert.deepEqual(
    [...new Set(calls())].sort(),
    ['podman', 'systemctl', 'systemd-run'].map(cmd => `${cmd} ${REAL}`),
  )
})

test('the Docker suite step: podman has the bus, the suite has not', LINUX, () => {
  const at = (what: string) => {
    const i = RUN_SUITE.indexOf(what)
    assert.ok(i >= 0, what)
    return i
  }
  assert.ok(at('\nsession_bus_on\n') < at('podman info'))
  assert.match(
    RUN_SUITE,
    /\nsession_bus_off\nenv -u NODE_TEST_CONTEXT [^\n]*\\\n {2}node --test[^\n]*&\npid=\$!; began=\$SECONDS; session_bus_on\n/,
  )
  const syntax = spawnSync('bash', ['-n', '-c', RUN_SUITE], { encoding: 'utf8' })
  assert.equal(syntax.status, 0, syntax.stderr)
})

test('a scan launches its browser without the bus, whatever its job has', LINUX, async t => {
  const was = process.env.DBUS_SESSION_BUS_ADDRESS
  t.after(() => {
    if (was === undefined) delete process.env.DBUS_SESSION_BUS_ADDRESS
    else process.env.DBUS_SESSION_BUS_ADDRESS = was
  })
  process.env.DBUS_SESSION_BUS_ADDRESS = REAL
  const env = await launchPlaywrightChromium(
    buildPlaywrightChromiumLaunchOptions(),
    async o => o.env,
  )
  assert.deepEqual(env, { ...process.env, DBUS_SESSION_BUS_ADDRESS: OFF })
})
