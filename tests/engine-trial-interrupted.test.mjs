// @linux-only: Kovo finds its real engine processes in /proc
// A command that is killed while it tries Kovo's rootless Docker on an empty folder leaves that engine running. What the user then
// makes in the sandbox must outlive the next check of the damaged data. Real processes and files in a temp home; the engine's
// programs are small scripts, and no command reaches this computer's own Docker or systemd.
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { ensureRunning, linuxPaths } from '../packages/cli/src/runtime/linux.mjs'
import { defaultRunner } from '../packages/cli/src/util.mjs'
import { startForTest, THE_TEST_RUNS } from './helpers/spawn-async.ts'

const LINUX = { skip: process.platform === 'linux' ? false : 'reads /proc' }
const DAMAGE = 'damaged'

/** Runs until it is stopped, or its home or the test is gone. It ends on damaged data, and answers once `$HOME/hold` is not there. */
const ENGINE = `#!/bin/sh
while [ "$1" != --data-root ]; do shift; done
echo "$2" >>"$HOME/tried"
[ -e "$2/${DAMAGE}" ] && { echo 'the data is damaged'; exit 1; }
trap 'rm -f "$XDG_RUNTIME_DIR/serves"; exit 0' TERM
while [ -e "$HOME/hold" ] && ${THE_TEST_RUNS}; do sleep 0.02; done
echo "$2" >"$XDG_RUNTIME_DIR/serves"
while [ -d "$HOME" ] && ${THE_TEST_RUNS}; do sleep 0.02; done
`
const DOCKER = `#!/bin/sh
case "$*" in *compose*|*buildx*|*--version*) echo v1; exit 0 ;; esac
socket=\${DOCKER_HOST#unix://}
[ -f "\${socket%/docker.sock}/serves" ] && echo 29.0.0
`

/** One `kovo` command that needs the engine, on the computer whose home is `homedir`. */
function command(homedir) {
  const p = linuxPaths(homedir, {})
  const real = new Set(['sh', 'env', 'kill', p.rootlesskit])
  const answers = { 'id -u': '1000\n', 'id -un': 'ana\n', 'uname -m': 'x86_64\n' }
  return ensureRunning({
    homedir,
    env: { HOME: homedir, PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: join(homedir, 'xdg') },
    fs: fsp,
    interactive: false,
    log: () => {},
    sleep: () => sleep(50),
    exec: async (cmd, args, options) => {
      if (real.has(cmd)) return defaultRunner(cmd, args, options)
      const stdout = answers[[cmd, ...args].join(' ')]
      return stdout === undefined
        ? { code: 1, stdout: '', stderr: '' }
        : { code: 0, stdout, stderr: '' }
    },
  })
}

// The command that gets killed is this file in a process of its own.
if (process.env.KOVO_TEST_COMMAND_HOME) {
  await command(process.env.KOVO_TEST_COMMAND_HOME)
  process.exit(0)
}

/** Kovo's Docker is installed and stopped, and its data is damaged. */
function damagedSandbox(t) {
  const homedir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-engine-trial-')))
  const p = linuxPaths(homedir, {})
  const pid = () => (existsSync(p.pidfile) ? Number(readFileSync(p.pidfile, 'utf8')) : null)
  const alive = () => {
    const cmdline = `/proc/${pid()}/cmdline`
    return pid() !== null && existsSync(cmdline) && readFileSync(cmdline, 'utf8').includes(p.root)
  }
  const powerOff = () => {
    if (alive()) process.kill(pid(), 'SIGKILL')
    rmSync(join(homedir, 'xdg', 'serves'), { force: true })
  }
  t.after(() => {
    powerOff()
    rmSync(homedir, { recursive: true, force: true, maxRetries: 5 })
  })
  for (const dir of [p.bin, p.pluginDir, p.dataRoot]) mkdirSync(dir, { recursive: true })
  const programs = [
    [p.docker, DOCKER],
    [p.dockerdRootless, ENGINE],
    [p.rootlesskit, '#!/bin/sh\nexec "$@"\n'],
    [p.dockerd, ''],
    [p.compose, ''],
    [p.buildx, ''],
  ]
  for (const [path, text] of programs) writeFileSync(path, text, { mode: 0o755 })
  writeFileSync(join(p.dataRoot, DAMAGE), '')
  const setup = () => writeFileSync(p.manifest, '{}\n')
  setup()
  const tried = () =>
    existsSync(join(homedir, 'tried'))
      ? readFileSync(join(homedir, 'tried'), 'utf8').trim().split('\n')
      : []
  return {
    homedir,
    p,
    alive,
    powerOff,
    setup,
    tried,
    serves: () => readFileSync(join(homedir, 'xdg', 'serves'), 'utf8').trim(),
  }
}

/** The first command is killed, with its process group, while the engine starts on the empty folder. */
async function killedDuringTrial(t, pc) {
  const hold = join(pc.homedir, 'hold')
  writeFileSync(hold, '')
  const env = { PATH: process.env.PATH, KOVO_TEST_COMMAND_HOME: pc.homedir }
  const cwd = pc.homedir
  const { child } = startForTest(t, process.execPath, [import.meta.filename], { cwd, env })
  const ended = new Promise(resolve => child.once('exit', (_code, signal) => resolve(signal)))
  for (let i = 0; i < 400 && !(pc.tried().at(-1) === pc.p.trialData && pc.alive()); i++)
    await sleep(10)
  process.kill(-child.pid, 'SIGKILL')
  assert.equal(await ended, 'SIGKILL', 'the command was killed, it did not end by itself')
  assert.deepEqual(pc.tried(), [pc.p.dataRoot, pc.p.dataRoot, pc.p.trialData])
  assert.ok(pc.alive(), 'the engine on the empty folder outlives the command')
  rmSync(hold)
  for (let i = 0; i < 200 && !existsSync(join(pc.homedir, 'xdg', 'serves')); i++) await sleep(10)
}

/** The user runs commands until the sandbox is ready, as each refusal tells them to. */
async function sandboxReady(pc) {
  for (let i = 0; i < 3; i++) {
    const result = await command(pc.homedir)
    if (result.kind === 'ready') return
    pc.setup()
  }
  assert.fail('the sandbox never got ready')
}

const filesNamed = (root, name) =>
  readdirSync(root, { recursive: true }).filter(path => path.endsWith(name))

async function newDataOutlivesRestart(pc) {
  await sandboxReady(pc)
  const made = join(pc.serves(), 'volumes', 'kovo.sqlite')
  mkdirSync(dirname(made), { recursive: true })
  writeFileSync(made, 'made after the damage')
  pc.powerOff()
  await command(pc.homedir)
  assert.equal(
    filesNamed(pc.p.root, 'kovo.sqlite').length,
    1,
    `what the user made in ${dirname(dirname(made))} was deleted`,
  )
}

test(
  'control: after a check that ran to its end, new sandbox data outlives a restart',
  LINUX,
  async t => {
    const pc = damagedSandbox(t)
    assert.equal((await command(pc.homedir)).kind, 'blocked')
    assert.ok(!existsSync(pc.p.trialData))
    await newDataOutlivesRestart(pc)
  },
)

test('after a check that was killed, new sandbox data outlives a restart', LINUX, async t => {
  const pc = damagedSandbox(t)
  await killedDuringTrial(t, pc)
  await newDataOutlivesRestart(pc)
})

test(
  'the engine a killed check left on its empty folder is not used as the sandbox',
  LINUX,
  async t => {
    const pc = damagedSandbox(t)
    await killedDuringTrial(t, pc)
    await sandboxReady(pc)
    assert.notEqual(pc.serves(), pc.p.trialData)
  },
)
