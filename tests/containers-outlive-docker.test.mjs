// Kovo's rootless Docker on Linux is killed (out of memory). Its containers are no processes of its service, and run on with their
// volumes open. Before the next engine starts, each of them gets the stop that `docker stop` gives it, and what runc still has of it
// goes. A container of a running engine, or of another Docker of this user, is never touched.
// The script is the real one, with a fake runc in a temp home: no Docker, systemd or real home.
// @linux-only: the script under test reads the real /proc of the processes it ends
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { startEngine, updateUnit } from '../packages/cli/src/runtime/linux-engine.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { leftContainersScript } from '../packages/cli/src/runtime/linux-left-containers.mjs'
import { composeUpFailure } from '../packages/cli/src/stack-engine.mjs'
import { startForTest } from './helpers/spawn-async.ts'

const IDENT = { user: 'ana', uid: '1000' }
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = (stderr = '') => ({ code: 1, stdout: '', stderr })

/**
 * runc as the script uses it. What a container does with a signal is in the file `fake` beside its state: its status, the signal that
 * ends it, how many of the next lists it is silent in, and its process (`-`: nothing). In `sh`, as it runs for each look of the script.
 */
const FAKE_RUNC = `#!/bin/sh
# Its own programs, also where a case leaves the script under test almost none.
PATH=/usr/bin:/bin
root=$2 command=$3 id=$4 signal=$5
state() { { read -r status ends silent process <"$root/$1/fake"; } 2>/dev/null; }
save() { echo "$status $ends $silent $process" >"$root/$1/fake.new" && mv "$root/$1/fake.new" "$root/$1/fake"; }
did() { echo "$*" >>"$DID"; }
case $command in
  list)
    echo 'ID   PID   STATUS   BUNDLE   CREATED   OWNER'
    for folder in "$root"/*/; do
      name=\${folder%/}
      name=\${name##*/}
      # The containers end side by side: another one can be deleted since the folder was read.
      state "$name" || continue
      was=$silent
      [ "$was" -eq 0 ] || { silent=$((was - 1)); save "$name"; }
      [ "$was" -eq 0 ] || [ "$was" -ge 3 ] || continue
      echo "$name   $process   $status   /b   2026-01-01T00:00:00Z   root"
    done
    ;;
  kill)
    state "$id" || exit
    did "$id $signal"
    [ "$signal" != SIGKILL ] && [ "$signal" != "$ends" ] || status=stopped
    save "$id"
    ;;
  resume)
    state "$id" || exit
    did "$id resume"
    status=stopped
    save "$id"
    ;;
  delete)
    state "$id" || exit
    [ "$status" = stopped ] || { did "$id is deleted alive"; exit 1; }
    did "$id deleted"
    rm -r "$root/$id"
    ;;
  *) echo "unexpected $command" >&2; exit 1 ;;
esac
`

/**
 * The script looks at every process of this computer, twice in each run, and starts some programs for each: on a computer with many
 * that is most of what a run costs. `the test's`: it looks in a folder with only the processes that the case names to it (`sees`),
 * the real ones, by a link to each; the folder has the same place in a path. `all`: the script as it is.
 * @param {{ systemd?: boolean, processes?: "the test's" | 'all' }} [options]
 */
function computer(t, { systemd = true, processes = "the test's" } = {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-outlive-')))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const p = linuxPaths(home, {})
  const [xdg, bin, log] = [join(home, 'xdg'), join(home, 'bin'), join(home, 'did')]
  const [states, builds] = [join(xdg, 'docker', 'runtime-runc', 'moby'), join(xdg, 'runc')]
  for (const dir of [xdg, bin, p.bin]) mkdirSync(dir, { recursive: true })
  writeFileSync(join(p.bin, 'runc'), FAKE_RUNC, { mode: 0o755 })
  writeFileSync(p.leftScript, leftContainersScript(p), { mode: 0o755 })
  mkdirSync(join(home, 'proc'))
  const sees = pid => symlinkSync(`/proc/${pid}`, join(home, 'proc', String(pid)))
  sees(process.pid)
  const runScript = env => {
    let file = p.leftScript
    if (processes !== 'all') {
      file = join(home, 'left-script')
      const text = readFileSync(p.leftScript, 'utf8').replaceAll('/proc/', './proc/')
      writeFileSync(file, text, { mode: statSync(p.leftScript).mode })
    }
    return spawnSync(file, [], { cwd: home, env, encoding: 'utf8' })
  }
  writeFileSync(log, '')
  // A second of a stop time takes no second here.
  writeFileSync(join(bin, 'sleep'), '#!/bin/sh\necho second >>"$DID"\n', { mode: 0o755 })
  const env = { PATH: `${bin}:/usr/bin:/bin`, XDG_RUNTIME_DIR: xdg, DID: log }
  const did = () => readFileSync(log, 'utf8').split('\n').filter(Boolean)
  return {
    ...{ home, p, xdg, states, builds, env, did, sees },
    /** @param {string} id @param {object} fake @param {{ config?: object | null, state?: object, root?: string }} [more] */
    container(id, fake, { config = {}, state, root = states } = {}) {
      const written = state ?? {
        cgroup_paths: { '': `/sys/fs/cgroup/user.slice/kovodocker.slice/docker-${id}.scope` },
      }
      mkdirSync(join(root, id), { recursive: true })
      writeFileSync(join(root, id, 'state.json'), JSON.stringify(written))
      const { status, endsWith = '-', silent = 0, pid = 7 } = fake
      writeFileSync(join(root, id, 'fake'), `${status} ${endsWith} ${silent} ${pid}\n`)
      if (config === null) return
      const folder = join(p.dataRoot, 'containers', id)
      mkdirSync(folder, { recursive: true })
      const text = JSON.stringify({ Config: config })
      writeFileSync(join(folder, 'config.v2.json'), text)
    },
    left: () => (existsSync(states) ? readdirSync(states).sort() : []),
    run() {
      const { status, stderr } = runScript(env)
      assert.equal(status, 0, stderr)
      return { stderr, of: id => did().filter(line => line.startsWith(`${id} `)) }
    },
    ctx: {
      ...{ homedir: home, env, interactive: false, log: () => {}, notice: () => {} },
      sleep: async () => {},
      fs: fsp,
      exec: async (cmd, args, options) => {
        if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
        if (cmd === 'loginctl') return systemd ? ok('yes\n') : no('no loginctl')
        if (cmd === 'systemctl') return systemd ? ok() : no()
        if (cmd === p.leftScript) {
          const run = runScript(options.env)
          return { code: run.status ?? 1, stdout: run.stdout, stderr: run.stderr }
        }
        if (cmd === 'sh' && args[1]?.startsWith('nohup')) {
          writeFileSync(log, `${did().join('\n')}\ndockerd starts\n`)
          return ok('77\n')
        }
        return no()
      },
    },
  }
}

test('each container that outlived its engine stops as `docker stop` does it, and nothing of it is left', t => {
  const pc = computer(t)
  const running = { status: 'running' }
  pc.container(
    'db',
    { ...running, endsWith: 'SIGINT' },
    { config: { Labels: { StopSignal: 'SIGHUP' }, StopSignal: 'SIGINT', StopTimeout: 40 } },
  )
  pc.container('server', { ...running, endsWith: 'SIGTERM' }, { config: { StopTimeout: null } })
  pc.container('deaf', running, { config: { StopTimeout: 3 } })
  pc.container('at-once', running, { config: { StopTimeout: 0 } })
  pc.container('paused', { status: 'paused' })
  pc.container('gone', { status: 'stopped' })
  // `docker rm` took it off Docker's list while it ran.
  pc.container('forgotten', { ...running, endsWith: 'SIGTERM' }, { config: null })
  const { of, stderr } = pc.run()
  assert.deepEqual(of('db'), ['db SIGINT', 'db deleted'], 'its own signal, not one of a label')
  assert.deepEqual(of('server'), ['server SIGTERM', 'server deleted'])
  assert.deepEqual(of('deaf'), ['deaf SIGTERM', 'deaf SIGKILL', 'deaf deleted'])
  assert.deepEqual(of('at-once'), ['at-once SIGTERM', 'at-once SIGKILL', 'at-once deleted'])
  assert.deepEqual(of('paused'), ['paused SIGTERM', 'paused resume', 'paused deleted'])
  assert.deepEqual(of('gone'), ['gone deleted'])
  assert.deepEqual(of('forgotten'), ['forgotten SIGTERM', 'forgotten deleted'])
  assert.deepEqual(pc.left(), [])
  assert.equal(stderr, '')
})

test('a container without a stop time gets the ten seconds of Docker before it is killed', t => {
  const pc = computer(t)
  pc.container('deaf', { status: 'running' })
  pc.run()
  const did = pc.did()
  assert.equal(
    did.slice(0, did.indexOf('deaf SIGKILL')).filter(line => line === 'second').length,
    10,
  )
})

test('no container of an engine that runs is touched', t => {
  const pc = computer(t)
  pc.container('db', { status: 'running', endsWith: 'SIGTERM' })
  pc.container('done', { status: 'stopped' })
  // As dockerd writes it: without a line end.
  writeFileSync(join(pc.xdg, 'docker.pid'), String(process.pid))
  pc.run()
  assert.deepEqual([pc.did(), pc.left()], [[], ['db', 'done']])

  const ended = spawnSync('true')
  pc.sees(ended.pid)
  writeFileSync(join(pc.xdg, 'docker.pid'), String(ended.pid))
  pc.run()
  assert.deepEqual(pc.left(), [])
})

/** A live process that waits, with `args` in its command line. */
async function waits(t, program, args = []) {
  // It ends with the pipe that the test holds, so also with a test that is killed.
  const options = { cwd: tmpdir(), env: process.env, stdin: 'pipe' }
  const { child } = startForTest(t, program, ['-c', 'echo up; read -r _', ...args], options)
  const ended = once(child, 'exit')
  await once(child.stdout, 'data')
  return { child, ended }
}

/** A live shim: the script knows it by its program. */
function shim(t, pc) {
  const program = join(pc.p.bin, 'containerd-shim-runc-v2')
  copyFileSync('/bin/sh', program)
  return waits(t, program)
}

const alive = ({ child }) => child.exitCode === null && child.signalCode === null

test("no shim or container is touched while Kovo's engine runs in another runtime dir, and then each ends, also without a `kill` program", async t => {
  const pc = computer(t, { processes: 'all' })
  pc.container('db', { status: 'running', endsWith: 'SIGTERM' })
  const own = await shim(t, pc)
  const engine = await waits(t, '/bin/sh', [pc.p.dockerd, '--data-root', pc.p.dataRoot])
  // No docker.pid here: the engine has its own in the runtime dir it started with.
  pc.run()
  await new Promise(resolve => setTimeout(resolve, 100))
  assert.equal(alive(own), true, 'the shim of the live engine')
  assert.deepEqual([pc.did(), pc.left()], [[], ['db']])

  engine.child.kill('SIGKILL')
  await engine.ended
  // A small Linux has only the `kill` of its shell.
  const small = join(pc.home, 'small')
  mkdirSync(small)
  for (const name of ['cut', 'grep', 'tail', 'tr'])
    symlinkSync(
      spawnSync('sh', ['-c', `command -v ${name}`], { encoding: 'utf8' }).stdout.trim(),
      join(small, name),
    )
  pc.env.PATH = `${join(pc.home, 'bin')}:${small}`
  pc.run()
  assert.deepEqual(await own.ended, [null, 'SIGKILL'], 'the shim outlived its engine')
  assert.deepEqual(pc.left(), [])
})

test('an engine that starts while the script waits for a container keeps its shims', async t => {
  const pc = computer(t)
  pc.container('deaf', { status: 'running' }, { config: { StopTimeout: 1 } })
  const own = await shim(t, pc)
  pc.sees(own.child.pid)
  const starts = `#!/bin/sh\nprintf ${process.pid} >"$XDG_RUNTIME_DIR/docker.pid"\n`
  writeFileSync(join(pc.home, 'bin', 'sleep'), starts, { mode: 0o755 })
  pc.run()
  await new Promise(resolve => setTimeout(resolve, 100))
  assert.equal(alive(own), true)
  assert.deepEqual(pc.left(), [])
})

test('containers of another Docker of this user stay, also in the same run folder', t => {
  const pc = computer(t)
  const mount = data => ({
    config: { mounts: [{ source: join(data, 'containers', 'x', 'hosts') }] },
  })
  const running = { status: 'running', endsWith: 'SIGTERM' }
  pc.container('theirs', running, {
    state: {
      ...mount(join(pc.home, '.local/share/docker')),
      cgroup_paths: { '': '/sys/fs/cgroup/user.slice/docker-theirs.scope' },
    },
  })
  // Without systemd Kovo's engine has no slice: its data folder says whose container it is.
  pc.container('ours', running, { state: mount(pc.p.dataRoot) })
  pc.run()
  assert.deepEqual(
    pc.did().filter(line => line !== 'second'),
    ['ours SIGTERM', 'ours deleted'],
  )
  assert.deepEqual(pc.left(), ['theirs'])
})

test('a step of an image build ends too, and what other programs of this user run with runc stays', t => {
  const pc = computer(t)
  const step = folder => ({ config: { rootfs: join(folder, 'rootfs') } })
  const running = { status: 'running', endsWith: 'SIGTERM' }
  const root = pc.builds
  const state = step(join(pc.p.dataRoot, 'buildkit', 'executor', 'step'))
  pc.container('step', running, { root, config: null, state })
  pc.container('theirs', running, { root, config: null, state: step(join(pc.home, 'other')) })
  pc.run()
  assert.deepEqual(
    pc.did().filter(line => line !== 'second'),
    ['step SIGTERM', 'step deleted'],
  )
  assert.deepEqual(readdirSync(root), ['theirs'])
})

test('a container of which runc says nothing for a moment counts as running', t => {
  const pc = computer(t)
  pc.container(
    'db',
    { status: 'running', pid: process.pid, silent: 5 },
    { config: { StopTimeout: 4 } },
  )
  pc.run()
  assert.deepEqual(
    pc.did().filter(line => line !== 'second'),
    ['db SIGTERM', 'db SIGKILL', 'db deleted'],
  )
})

test('nothing is left after an orderly stop, and the script says nothing', t => {
  const pc = computer(t)
  assert.equal(pc.run().stderr, '')
  mkdirSync(pc.states, { recursive: true })
  assert.equal(pc.run().stderr, '')
  assert.deepEqual(pc.did(), [])
})

test('the service runs it when it ends and before it starts, and the unit of an older Kovo gets it', async t => {
  const pc = computer(t)
  assert.equal((await startEngine(pc.ctx, IDENT)).mode, 'systemd')
  const unit = readFileSync(pc.p.unit, 'utf8')
  const lines = ['ExecStartPre', 'ExecStopPost'].map(when => `${when}=-"${pc.p.leftScript}"\n`)
  for (const line of lines) assert.equal(unit.split(line).length, 2, line)

  // As an older Kovo left it, with an engine that runs.
  writeFileSync(
    pc.p.unit,
    lines.reduce((text, line) => text.replace(line, ''), unit),
  )
  rmSync(pc.p.leftScript)
  await updateUnit(pc.ctx)
  const updated = readFileSync(pc.p.unit, 'utf8')
  for (const line of lines) assert.equal(updated.split(line).length, 2, line)
  assert.equal(readFileSync(pc.p.leftScript, 'utf8'), leftContainersScript(pc.p))
  await updateUnit(pc.ctx)
  assert.equal(readFileSync(pc.p.unit, 'utf8'), updated, 'once')
})

test('without systemd Kovo runs it before it starts dockerd', async t => {
  const pc = computer(t, { systemd: false })
  mkdirSync(dirname(pc.p.dockerdLog), { recursive: true })
  pc.container('db', { status: 'running', endsWith: 'SIGTERM' })
  assert.equal((await startEngine(pc.ctx, IDENT)).mode, 'background')
  assert.deepEqual(
    pc.did().filter(line => line !== 'second'),
    ['db SIGTERM', 'db deleted', 'dockerd starts'],
  )
})

test('a start that fails for this reason names what helps, not only setup again', async t => {
  const stderr =
    'Error response from daemon: failed to create task for container: failed to create shim task: OCI runtime create ' +
    'failed: runc create failed: container with given ID already exists'
  const pc = computer(t)
  writeFileSync(pc.p.manifest, '{}\n')
  const failure = engine =>
    composeUpFailure(
      {
        ...{ env: {}, homedir: pc.home, stackRuntime: { engine } },
        runner: async (_command, args) => (args.includes('is-active') ? ok('active\n') : no()),
      },
      { code: 1, stdout: '', stderr },
    )
  const own = await failure('kovo-rootless-docker')
  assert.match(
    own.message,
    /Kovo's Docker ended without an orderly stop.*Setup alone does not change that/,
  )
  assert.match(
    own.hint,
    /`systemctl --user stop kovo-docker\.service`, then run `kovo setup --json`/,
  )
  assert.deepEqual(
    own.remediation.map(({ command }) => command),
    [null, 'kovo setup --json'],
  )
  const theirs = await failure('docker')
  assert.match(theirs.message, /the Docker on this computer ended/)
  assert.match(theirs.hint, /^Restart this computer, then run `kovo setup --json`/)
  assert.doesNotMatch(theirs.hint, /systemctl/)
})
