// @linux-only: some cases start Kovo's rootless Docker, which is for Linux
// What a review found about data that is in use: two starts of Kovo's Docker never set healthy data aside, only the engine Kovo
// started proves that data is damaged, the disk check measures a data folder behind a link and asks every Docker setup reuses on a
// Mac, and `kovo status` names the command that setup named after a failure.
// Hermetic: temp homes, and shell scripts as Kovo's Docker programs. The two starts are real processes.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { markKeptByUninstall } from '../packages/cli/src/lab-folders.mjs'
import { runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { engineProcess, ensureRunning, linuxPaths } from '../packages/cli/src/runtime/linux.mjs'
import * as macos from '../packages/cli/src/runtime/macos.mjs'
import { sandboxOnDisk } from '../packages/cli/src/sandbox-disk.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { createContext, defaultRunner } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { spawnTetheredAsync, startForTest, THE_TEST_RUNS } from './helpers/spawn-async.ts'
import { recordStartedLab } from './helpers/started-lab.mjs'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const SETUP = 'kovo setup --json'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = (stderr = '') => ({ code: 1, stdout: '', stderr })

/** `stop`: ends what runs in the home, before it goes. */
function tempHome(t, stop = _home => {}) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-data-in-use-')))
  t.after(() => {
    stop(home)
    rmSync(home, { recursive: true, force: true })
  })
  return home
}

function put(file, text = '', mode = 0o644) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
  chmodSync(file, mode)
}

// ---- Two starts of Kovo's Docker ----

/** The programs the scripts and Kovo need. No systemd, and no Docker of the user's. */
const TOOLS = [
  ...['sh', 'env', 'id', 'uname', 'kill', 'nohup', 'setsid', 'mkdir', 'rm', 'cat', 'sleep', 'grep'],
]
const toolPath = name =>
  process.env.PATH.split(delimiter)
    .map(dir => join(dir, name))
    .find(existsSync)

/**
 * An engine as a script. Like the real one it runs once per runtime folder: a second one ends. The first is slow with much data:
 * it answers after two seconds, or once Kovo's engine on an empty folder has started, the worst moment. It ends at once on a
 * damaged folder. `WAITS_FOR_EVENT`: no time makes it answer, only that start or the file `answer`, however long Kovo needs.
 * A second one on the empty folder ends when the first, which the test started, has answered, or with `TRIAL_ENDS_LATE` not by
 * itself. Once it has said that it started, it starts no process: a child of it would look like an engine that still runs.
 */
const ENGINE = `#!/bin/sh
${THE_TEST_RUNS} || exit 1
root=$ENGINE_ROOT
while [ $# -gt 0 ]; do
  [ "$1" = --data-root ] && root=$2
  shift
done
echo "$root" >>"$XDG_RUNTIME_DIR/starts"
[ -e "$root/damaged" ] && exit 1
sock=$XDG_RUNTIME_DIR/docker.sock
second=
mkdir "$XDG_RUNTIME_DIR/engine" || second=1
case $root in */trial-data*)
  : >"$XDG_RUNTIME_DIR/trial-started"
  [ -n "$second" ] && read -r _ <"$XDG_RUNTIME_DIR/answered" ;;
esac
[ -n "$second" ] && exit 1
trap 'rm -rf "$sock" "$XDG_RUNTIME_DIR/engine"; exit 0' TERM
i=0
until [ -e "$XDG_RUNTIME_DIR/trial-started" ] || [ -e "$XDG_RUNTIME_DIR/answer" ]; do
  ${THE_TEST_RUNS} || exit 1
  [ -z "$WAITS_FOR_EVENT" ] && [ $i -ge 40 ] && break
  sleep 0.05
  i=$((i + 1))
done
printf %s "$root" >"$sock"
if [ -n "$ENGINE_ROOT" ] && [ -z "$TRIAL_ENDS_LATE" ]; then echo >"$XDG_RUNTIME_DIR/answered"; fi
while [ -d "$XDG_RUNTIME_DIR" ] && ${THE_TEST_RUNS}; do sleep 0.05; done
`

/** Kovo's docker client: a "socket" is a file with the data folder of the engine that answers there. */
const CLIENT = `#!/bin/sh
case "$*" in
  *version*) echo v1 ;;
  *info*)
    sock=\${DOCKER_HOST#unix://}
    [ -f "$sock" ] || exit 1
    case "$*" in *DockerRootDir*) cat "$sock"; echo ;; *) echo 29.0.0 ;; esac ;;
  *) exit 1 ;;
esac
`

/** Kovo starts its engine detached, so nothing else ends it. */
function killEngine(homedir) {
  const { pidfile } = linuxPaths(homedir, {})
  if (!existsSync(pidfile)) return
  try {
    process.kill(Number(readFileSync(pidfile, 'utf8')), 'SIGKILL')
  } catch (error) {
    assert.equal(error.code, 'ESRCH')
  }
}

/** A computer that was restarted: Kovo's Docker is installed with data, and nothing runs. */
function restarted(t, engineEnv = {}) {
  const homedir = tempHome(t, killEngine)
  const p = linuxPaths(homedir, {})
  const xdg = join(homedir, 'xdg')
  const tools = join(homedir, 'tools')
  for (const dir of [xdg, tools]) mkdirSync(dir)
  for (const name of TOOLS) symlinkSync(toolPath(name), join(tools, name))
  // A pipe: who reads it waits, without a process, for a line, or for the end of this test, which holds the other end.
  const answered = join(xdg, 'answered')
  execFileSync('mkfifo', [answered])
  const held = openSync(answered, 'r+')
  t.after(() => closeSync(held))
  put(p.dockerdRootless, ENGINE, 0o755)
  put(p.docker, CLIENT, 0o755)
  put(p.rootlesskit, '#!/bin/sh\nexec "$@"\n', 0o755)
  for (const file of [p.dockerd, p.compose, p.buildx]) put(file, '', 0o755)
  put(p.manifest, '{}\n')
  const database = join(p.dataRoot, 'volumes', 'kovo.sqlite')
  put(database, 'the database')
  const env = { PATH: tools, XDG_RUNTIME_DIR: xdg, ...engineEnv }
  const runtime = { setting: 'native', engine: 'native' }
  saveSetupState(join(homedir, '.kovo'), { ...initialSetupState(0), runtime })
  const log = []
  return {
    ...{ homedir, p, env, database, log },
    starts: () => readFileSync(join(xdg, 'starts'), 'utf8').trim().split('\n'),
    kept: () => readdirSync(p.root).filter(name => name.startsWith('data.kept-')),
    letAnswer: () => put(join(xdg, 'answer')),
    engineRuns: () => existsSync(join(xdg, 'docker.sock')),
    /** An engine Kovo has no pidfile of. Its command line does not name the data. It answers once the trial has started. */
    async foreignEngine() {
      const own = { cwd: homedir, env: { ...env, ENGINE_ROOT: p.dataRoot, WAITS_FOR_EVENT: '1' } }
      startForTest(t, p.dockerdRootless, [], own)
      while (!existsSync(join(xdg, 'engine'))) await sleep(10)
    },
    /** What the runtime gets from the CLI, with these file functions in place of the real ones. */
    host: (fs = {}) => ({
      ...{ homedir, env, sleep, interactive: false, fs: { ...fsp, ...fs } },
      exec: (command, args, options) =>
        defaultRunner(command, args, { ...options, env: { ...env, ...options?.env } }),
      log: line => log.push(line),
    }),
    ensureRunning: (runner = defaultRunner) => {
      const wait = ms => sleep(Math.min(ms, 20))
      const ctx = createContext({
        ...{ homedir, env: { ...env, KOVO_DEBUG: '1' }, platform: 'linux', sleep: wait, runner },
        stderr: text => log.push(text),
      })
      return runtimeFor(ctx, false).ensureRunning()
    },
  }
}

const url = file => JSON.stringify(pathToFileURL(join(SRC, file)).href)
const COMMAND = `
import { runtimeFor } from ${url('runtime/index.mjs')}
import { createContext } from ${url('util.mjs')}
const ctx = createContext({ homedir: process.argv[1], env: process.env, platform: 'linux' })
console.log(JSON.stringify(await runtimeFor(ctx, false).ensureRunning()))
`

/** A `kovo` command that needs the engine, as a process of its own, which ends with the test: it would start engines again. */
async function kovoCommand(t, { homedir, env }) {
  const args = ['--input-type=module', '-e', COMMAND, homedir]
  const options = { cwd: homedir, env, signal: t.signal }
  const { status, stdout, stderr } = await spawnTetheredAsync(t, process.execPath, args, options)
  assert.equal(status, 0, stderr)
  return JSON.parse(stdout)
}

const onLinux = { skip: process.platform === 'linux' ? false : 'Kovo starts this engine on Linux' }

test(
  'two commands at once start one slow engine, and its data stays in place',
  onLinux,
  async t => {
    const pc = restarted(t)
    const both = await Promise.all([kovoCommand(t, pc), kovoCommand(t, pc)])
    assert.deepEqual(
      both.map(({ kind, reason }) => reason ?? kind),
      ['ready', 'ready'],
    )
    assert.deepEqual(pc.starts(), [pc.p.dataRoot])
    assert.deepEqual(pc.kept(), [])
    assert.equal(readFileSync(pc.database, 'utf8'), 'the database')
    assert.ok(pc.engineRuns())
  },
)

test(
  'a check on an empty folder that another engine answers proves nothing: the data stays',
  onLinux,
  async t => {
    const pc = restarted(t)
    await pc.foreignEngine()
    const told = await pc.ensureRunning()
    assert.equal(told.kind, 'blocked')
    assert.match(told.reason, /rootless Docker did not start/)
    assert.ok(
      pc.starts().some(root => root.startsWith(pc.p.trialData)),
      'the empty folder was tried',
    )
    assert.deepEqual(pc.kept(), [])
    assert.equal(readFileSync(pc.database, 'utf8'), 'the database')
    assert.ok(pc.engineRuns(), 'the other engine still runs')
  },
)

test(
  "another engine's answer is not taken for the trial's when the next question to it fails",
  onLinux,
  async t => {
    const pc = restarted(t, { TRIAL_ENDS_LATE: '1' })
    await pc.foreignEngine()
    const said = []
    // A busy computer: the engine says once which folder it serves, and every later question runs into its time limit.
    const told = await pc.ensureRunning(async (command, args, options) => {
      const asksFolder = args.includes('{{.DockerRootDir}}')
      if (asksFolder && said.length > 0) return no('timeout')
      const answer = await defaultRunner(command, args, options)
      if (asksFolder && answer.code === 0) said.push(answer.stdout.trim())
      return answer
    })
    assert.deepEqual(said, [pc.p.dataRoot], 'the other engine answered during the trial')
    assert.deepEqual(pc.kept(), [], told.reason)
    assert.equal(readFileSync(pc.database, 'utf8'), 'the database')
    assert.match(told.reason, /rootless Docker did not start/)
    assert.ok(pc.engineRuns(), 'the other engine still runs')
  },
)

test('an engine that is just starting its next program has not ended', onLinux, async t => {
  const pc = restarted(t, { WAITS_FOR_EVENT: '1' })
  // The kernel shows an empty command line while a process starts a program: here at the first look at each engine, which
  // answers only after that.
  const inExec = new Set()
  const readFile = async (path, ...rest) => {
    const text = await fsp.readFile(path, ...rest)
    if (!/^\/proc\/\d+\/cmdline$/.test(path) || !text.includes(pc.p.root) || inExec.has(path))
      return text
    inExec.add(path)
    pc.letAnswer()
    return ''
  }
  const told = await ensureRunning(pc.host({ readFile }))
  assert.ok(inExec.size > 0, 'Kovo looked at its engine')
  assert.equal(told.kind, 'ready', told.reason)
  assert.deepEqual(pc.starts(), [pc.p.dataRoot])
  assert.deepEqual(pc.kept(), [])
})

test(
  'the real kernel: a process that starts one program after another is alive at every look',
  onLinux,
  async t => {
    const pc = restarted(t)
    put(pc.p.dockerdRootless, `#!/bin/sh\n${THE_TEST_RUNS} || exit\nexec "$0"\n`, 0o755)
    const own = { cwd: pc.homedir, env: pc.env }
    const { child } = startForTest(t, pc.p.dockerdRootless, [], own)
    put(pc.p.pidfile, `${child.pid}\n`)
    const looks = []
    for (let i = 0; i < 1000; i++) looks.push((await engineProcess(pc.host())).kind)
    assert.deepEqual([...new Set(looks)], ['background'])

    const ended = new Promise(done => child.on('close', done))
    child.kill('SIGKILL')
    await ended
    assert.equal((await engineProcess(pc.host())).kind, 'not_running')
  },
)

test('damaged data is moved only when no live process has it open', onLinux, async t => {
  const pc = restarted(t)
  put(join(pc.p.dataRoot, 'damaged'))
  // Its command line does not name the data.
  const open = ['-c', 'exec 3<"$DATABASE"; echo open; exec sleep 60']
  const own = { cwd: pc.homedir, env: { ...pc.env, DATABASE: pc.database } }
  const { child: reader, output } = startForTest(t, toolPath('sh'), open, own)
  while (!output().includes('open')) await sleep(10)
  assert.match((await pc.ensureRunning()).reason, /rootless Docker did not start/)
  assert.ok(pc.log.join('').includes(`process ${reader.pid} still uses`), pc.log.join(''))
  assert.deepEqual(pc.kept(), [])
  assert.equal(readFileSync(pc.database, 'utf8'), 'the database')

  const ended = new Promise(done => reader.on('close', done))
  reader.kill('SIGKILL')
  await ended
  const told = await pc.ensureRunning()
  assert.equal(pc.kept().length, 1, told.reason)
  assert.ok(told.reason.includes(join(pc.p.root, pc.kept()[0])), told.reason)
  assert.ok(!existsSync(pc.p.trialData))
})

// ---- The disk check ----

test('a data folder that is a link counts by what is behind the link', async t => {
  const homedir = tempHome(t)
  const { dataRoot } = linuxPaths(homedir, {})
  const drive = join(homedir, 'other-drive')
  put(join(drive, 'layer'), Buffer.alloc(3 * 1024 ** 2, 1))
  mkdirSync(dirname(dataRoot), { recursive: true })
  symlinkSync(drive, dataRoot)
  // The real `du`, and no Docker that answers.
  const runner = async (cmd, ...rest) => (cmd === 'du' ? defaultRunner(cmd, ...rest) : no())
  const env = { PATH: process.env.PATH }
  const ctx = createContext({ homedir, env, platform: 'linux', runner })
  const found = await sandboxOnDisk(ctx, join(homedir, '.kovo'))
  assert.equal(found.kind, 'new', JSON.stringify(found))
  assert.ok(found.bytes >= 3 * 1024 ** 2, `${found.bytes} bytes`)
})

test('on a Mac the disk check finds the images in every Docker setup reuses, the default Colima profile too', async t => {
  const homedir = tempHome(t)
  const sockets = [
    ...['.colima/kovo', '.docker/run', '.orbstack/run', '.colima/default'].map(dir =>
      join(homedir, dir, 'docker.sock'),
    ),
    '/var/run/docker.sock',
  ]
  for (const socket of sockets) {
    const answers = host => host === `unix://${socket}`
    const env = { PATH: '/usr/bin' }
    const runner = async (_cmd, args, options) => {
      if (!answers(options.env.DOCKER_HOST)) return no()
      return ok(args[0] === 'info' ? '/var/lib/docker\n' : 'sha256:1\n')
    }
    const ctx = createContext({ homedir, env, platform: 'darwin', runner })
    const found = await sandboxOnDisk(ctx, join(homedir, '.kovo'))
    assert.deepEqual([found.kind, found.missingImageBytes], ['kept', 0], socket)

    const host = {
      ...{ homedir: () => homedir, env, log: () => {}, interactive: false },
      fs: { access: async () => {} },
      exec: async (_cmd, args) =>
        args.includes('--version') || answers(args[args.indexOf('--host') + 1])
          ? ok('29.0.0\n')
          : no(),
    }
    assert.equal((await macos.detect(host)).dockerHost, `unix://${socket}`)
  }
})

// ---- The next command after a failure ----

const commands = list => list.map(({ command }) => command)

/** What setup said, and what status says after it, name the same step, commands and reason. */
async function statusAgrees(h, told) {
  const status = await h.cli(['status', '--json'])
  assert.deepEqual(status.data.next, told.data.next, status.stdout)
  assert.deepEqual(commands(status.envelope.remediation), commands(told.envelope.remediation))
  assert.equal(status.data.message, told.data.message)
  assert.equal(status.data.complete, false)
}

/** A new install beside a lab that a plain uninstall kept. */
function keptLab(t, listing) {
  const h = harness(t)
  const project = labProjectName(h.repo)
  const restore = {
    ...{ args: ['-p', project], override: '{}', service: 'web', network: `${project}_default` },
    ...{ alias: 'web', root: h.repo, composeFile: '.kovo/lab.compose.yml' },
  }
  const record = { projectId: 'project-1', origin: 'http://web:3000', restore, hostPorts: [] }
  recordStartedLab(h.home, project, h.repo, record)
  markKeptByUninstall(h.home, project)
  h.setup.labEngine = () => ({ docker: async () => listing })
  const setup = () => h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  return { ...h, run: setup }
}

test('after a container listing that failed, status sends the agent to setup, never to a new boot', async t => {
  const h = keptLab(t, no('Cannot connect to the Docker daemon'))
  const told = await h.run()
  assert.match(told.data.message, /did not list its containers/)
  assert.equal(told.data.next.command, SETUP)
  assert.deepEqual(commands(told.envelope.remediation), [SETUP])
  await statusAgrees(h, told)
  assert.ok(!h.calls.includes('lab_boot'))
})

test('after a restore of a kept lab that failed, setup and status restore it again first', async t => {
  const h = keptLab(t, ok('c0ffee\n'))
  h.setup.labRestore = async () => {
    throw new Error('the engine went away')
  }
  const told = await h.run()
  assert.equal(told.envelope.status, 'lab_boot_failed')
  assert.equal(told.data.next.command, SETUP)
  assert.deepEqual(commands(told.envelope.remediation), [SETUP, 'kovo lab boot --json'])
  await statusAgrees(h, told)
})

test('an app that runs already has no lab to boot: a failed registration goes on with setup', async t => {
  const h = harness(t)
  h.setup.registerRunningApp = async () => ({ kind: 'failed', reason: 'The server is busy.' })
  const told = await h.cli(
    ['setup', '--json', '--skip-model-key', '--app-url', 'https://app.example.com'],
    { request: async () => ({ status: 200, headers: {}, text: '' }) },
  )
  assert.equal(told.data.message, 'The server is busy.', told.stdout)
  assert.equal(told.data.next.command, SETUP)
  await statusAgrees(h, told)
})

test('a lab boot that failed is still booted again', async t => {
  const h = harness(t)
  h.setup.labBoot = async () => {
    throw new Error('the engine went away')
  }
  const told = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(told.data.next.command, 'kovo lab boot --json', told.stdout)
  await statusAgrees(h, told)
})
