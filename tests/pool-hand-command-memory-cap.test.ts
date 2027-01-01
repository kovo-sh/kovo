/**
 * A command started on a worker by hand (pool-exec, `pool-scheduler remote-exec`) runs in a scope with the memory limit
 * of a coding job. On 2027-01-01 one such `node --test` child held 45 GB of a 92 GB worker.
 *
 * The real generated scripts run under /bin/sh in a real checkout. Only `systemd-run` and `systemctl` are fakes: the
 * fake scope execs its command like the real one and marks it with FAKE_SCOPE=<unit>.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { resolveDispatchMemCapConfig } from '../scripts/lib/dispatch-worker-options.mts'
import { buildRemoteExecScript } from '../scripts/lib/pool-exec-remote.mts'
import { buildRemoteGateScript, buildRemoteJobScript } from '../scripts/lib/pool-remote-script.mts'
import { machineId } from '../scripts/lib/remote-job-result.mts'
import { spawnAsync, startForTest } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const LINUX = { skip: process.platform !== 'linux' && 'systemd scopes are Linux only' }
const UNCAPPED = /^remote command: running without a memory limit \((.+)\)$/gm
const TOOLS =
  'sh bash true git node env setsid flock grep sed awk ps cat rm rmdir mkdir ln sleep dirname basename head tr id date mv cp find sort uname wc touch ls stat df timeout nohup readlink mktemp tail cut'

type Scope = 'works' | 'missing' | 'no-bus' | 'scope-refused'
type Path = 'pool-exec' | 'remote-exec'

const FAKE_SYSTEMD_RUN = `#!/bin/sh
[ "$1" = --version ] && { echo 'systemd 262'; exit 0; }
printf '%s\\n' "bus=\${DBUS_SESSION_BUS_ADDRESS-none} $*" >>"$FAKE_LOG"
[ "$FAKE_MODE" = scope-refused ] && { echo 'Failed to connect to bus' >&2; exit 1; }
while [ "$1" != -- ]; do
  case "$1" in
    --unit=*) export FAKE_SCOPE="\${1#--unit=}" ;;
    --setenv=*) export "\${1#--setenv=}" ;;
  esac
  shift
done
shift
exec "$@"
`
const FAKE_SYSTEMCTL = `#!/bin/sh
[ "$FAKE_MODE" = no-bus ] && { echo 'Failed to connect to bus: No medium found' >&2; exit 1; }
case "$*" in
  *' show '*.scope*) printf '%s\\n' "Result=$FAKE_RESULT" MemoryPeak=3221225472 ActiveState=failed ;;
  *' show '*) printf '%s\\n' MemoryMax=68719476736 CPUQuotaPerSecUSec=20s ;;
esac
`

function rig(t: TestContext, mode: Scope, result = 'success') {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-hand-cap-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const at = (name: string) => join(root, name)
  for (const d of ['repo', 'home', 'bin', 'run', 'cgroup']) mkdirSync(at(d))
  const git = (...a: string[]) =>
    execFileSync(
      'git',
      ['-C', at('repo'), '-c', 'user.name=t', '-c', 'user.email=t@example.test', ...a],
      { encoding: 'utf8' },
    ).trim()
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'init')
  // A closed PATH: the host's own systemd-run must not stand in for a missing one.
  for (const tool of TOOLS.split(' ')) {
    const found =
      tool === 'node'
        ? process.execPath
        : (process.env.PATH ?? '')
            .split(delimiter)
            .map(d => join(d, tool))
            .find(existsSync)
    if (found) symlinkSync(found, join(at('bin'), tool))
  }
  const fakes: [string, string][] =
    mode === 'missing'
      ? []
      : [
          ['systemd-run', FAKE_SYSTEMD_RUN],
          ['systemctl', FAKE_SYSTEMCTL],
        ]
  for (const [name, body] of fakes) {
    writeFileSync(join(at('bin'), name), body)
    chmodSync(join(at('bin'), name), 0o755)
  }
  const env: NodeJS.ProcessEnv = {
    HOME: at('home'),
    PATH: at('bin'),
    KOVO_TMPDIR: at('tmp'),
    KOVO_CGROUP_ROOT: at('cgroup'),
    KOVO_POOL_GUARDIAN_ROOT: REPO_ROOT,
    KOVO_WORKER_MEM_CAP: '1',
    DBUS_SESSION_BUS_ADDRESS: 'unix:path=/fake/bus',
    FAKE_LOG: at('systemd-run.log'),
    FAKE_MODE: mode,
    FAKE_RESULT: result,
  }
  const common = {
    remoteRepoDir: at('repo'),
    remoteTmp: at('run'),
    runId: 'hand1',
  }
  const script = (path: Path, cmd: string, kind = 'generic') => {
    const poolEnv = { KOVO_POOL_NODE: 'kovo-worker-1', KOVO_POOL_JOB_KIND: kind }
    const sha = git('rev-parse', 'HEAD')
    const note = {
      pid: process.pid,
      owner: bootIdentity(process.pid),
      machine: machineId(),
      branch: 'agents/hand',
      repoDir: at('repo'),
    }
    return path === 'pool-exec'
      ? buildRemoteExecScript({ ...common, sha, commandShell: cmd, poolEnv })
      : buildRemoteJobScript({
          ...common,
          baseSha: sha,
          cmd,
          result: note,
          hasBundle: false,
          poolEnv,
        })
  }
  const run = async (text: string) => {
    const opts = { cwd: root, env, signal: t.signal }
    const { status, stdout, stderr } = await spawnAsync(t, '/bin/sh', ['-c', text], opts)
    return { code: status, stdout, stderr }
  }
  const start = (text: string) => startForTest(t, '/bin/sh', ['-c', text], { cwd: root, env })
  const scopes = () =>
    existsSync(at('systemd-run.log'))
      ? readFileSync(at('systemd-run.log'), 'utf8').trim().split('\n')
      : []
  return { at, env, git, script, scopes, run, start }
}

const SHOW = `printf '%s|' "$FAKE_SCOPE" "$PWD" "$DBUS_SESSION_BUS_ADDRESS" '\${HOME} $$ %h'`

for (const path of ['pool-exec', 'remote-exec'] as const) {
  test(`${path}: the command runs in a worker scope with a coding job's limit`, LINUX, async t => {
    const r = rig(t, 'works')
    const res = await r.run(r.script(path, SHOW))
    assert.equal(res.code, 0, res.stderr)
    const [unit, cwd, bus, text] = res.stdout.split('|')
    assert.match(unit ?? '', /^kovo-worker-hand-command-/)
    assert.equal(cwd, r.at('run/wt'))
    assert.equal(bus, 'unix:path=/fake/bus', 'the environment of a generic command is unchanged')
    assert.equal(text, '${HOME} $$ %h')
    const { memMaxBytes, slice } = resolveDispatchMemCapConfig({}, r.env)
    const [probe, real, ...more] = r.scopes()
    assert.deepEqual(more, [])
    for (const line of [probe, real]) {
      assert.ok(line?.includes(`--slice=${slice} -p MemoryMax=${memMaxBytes} -p MemorySwapMax=0`))
      assert.ok(line.includes('--expand-environment=no'))
    }
    assert.match(probe ?? '', / -- true$/)
    assert.ok(real?.includes(`--unit=${unit} `))
    assert.doesNotMatch(res.stderr, /memory limit/)
    assert.equal(existsSync(r.at('run')), false)
  })

  test(`${path}: exit codes come back unchanged, and only an oom-kill is named`, LINUX, async t => {
    for (const [result, code] of [
      ['success', 3],
      ['success', 137],
      ['oom-kill', 137],
      ['oom-kill', 143],
    ] as const) {
      const r = rig(t, 'works', result)
      const res = await r.run(r.script(path, `exit ${code}`))
      assert.equal(res.code, code, res.stderr)
      const { memMax } = resolveDispatchMemCapConfig({}, r.env)
      const named = res.stderr.split('\n').filter(l => l.includes('the memory limit ended'))
      const line = `worker-memcap: the memory limit ended the command: MemoryMax=${memMax} peak=3.0G (result:oom-kill, exit ${code})`
      assert.deepEqual(named, result === 'oom-kill' ? [line] : [])
    }
  })

  test(
    `${path}: without a usable scope the command runs once, with one warning`,
    LINUX,
    async t => {
      for (const [mode, why] of [
        ['missing', /systemd-run:ENOENT/],
        ['no-bus', /systemctl-user-bus:exit-1/],
        ['scope-refused', /systemd-run-scope:exit-1/],
      ] as const) {
        const r = rig(t, mode)
        const res = await r.run(r.script(path, `echo "ran:$FAKE_SCOPE"; exit 3`))
        assert.equal(res.code, 3, res.stderr)
        assert.equal(res.stdout, 'ran:\n')
        const warnings = [...res.stderr.matchAll(UNCAPPED)]
        assert.equal(warnings.length, 1, res.stderr)
        assert.match(warnings[0]?.[1] ?? '', why)
      }
    },
  )

  test(`${path}: SIGTERM ends the whole command group and removes the checkout`, LINUX, async t => {
    const r = rig(t, 'works')
    const pids = r.at('pids')
    const cmd = `sleep 300 & echo "$$ $! $(ps -o pgid= -p $!) $FAKE_SCOPE" > ${pids}.new; mv ${pids}.new ${pids}; wait`
    const { child, output } = r.start(r.script(path, cmd))
    const closed = once(child, 'close')
    const ended = closed.then(() => true)
    while (!existsSync(pids) && !(await Promise.race([ended, delay(20, false)])));
    assert.ok(existsSync(pids), 'the command started')
    const [leader, sleeper, group, scope] = readFileSync(pids, 'utf8').trim().split(/\s+/)
    t.after(() => {
      try {
        process.kill(-Number(group), 'SIGKILL')
      } catch (err) {
        assert.equal((err as NodeJS.ErrnoException).code, 'ESRCH')
      }
    })
    assert.match(scope ?? '', /^kovo-worker-hand-command-/)
    // The rescue kit kills `-$CMD_PID` over ssh: the recorded pid leads the group of everything in the scope.
    const recorded = readFileSync(r.at('run/cmd.pid'), 'utf8').trim()
    assert.deepEqual([leader, group], [recorded, recorded])
    child.kill('SIGTERM')
    const [code] = await closed
    assert.equal(code, 143, output())
    for (const pid of [leader, sleeper])
      assert.throws(() => process.kill(Number(pid), 0), { code: 'ESRCH' })
    assert.equal(existsSync(r.at('run')), false)
    assert.equal(r.git('worktree', 'list').split('\n').length, 1)
  })
}

test(
  'a job that runs without the session bus: only systemd-run gets the address',
  LINUX,
  async t => {
    const r = rig(t, 'works')
    const res = await r.run(r.script('pool-exec', SHOW, 'tsc'))
    assert.equal(res.code, 0, res.stderr)
    assert.equal(res.stdout.split('|')[2], 'disabled:')
    assert.equal(r.scopes().length, 2)
    for (const line of r.scopes()) assert.match(line, /^bus=unix:path=\/fake\/bus /)
  },
)

test(
  'a gate job kind is left to place itself, on both paths and in remote-gate',
  LINUX,
  async t => {
    for (const path of ['pool-exec', 'remote-exec'] as const) {
      const r = rig(t, 'works')
      const res = await r.run(r.script(path, 'echo "scope=$FAKE_SCOPE"; exit 3', 'worker-gate'))
      assert.equal(res.code, 3, res.stderr)
      assert.equal(res.stdout, 'scope=\n')
      assert.deepEqual(r.scopes(), [])
      assert.doesNotMatch(res.stderr, /memory limit/)
    }
    const gate = buildRemoteGateScript({
      remoteTmp: '/tmp/x',
      runId: 'g1',
      sha: 'a'.repeat(40),
      nodeName: 'kovo-worker-1',
    })
    assert.doesNotMatch(gate, /hand-scope/)
  },
)
