// @linux-only: most cases are about Kovo's Linux sandbox
// A Docker that is installed on this Linux computer and stopped. The docker clients of some versions, Debian 13's among them, then
// answer `docker info` for the version alone with exit code 0 and an empty line, which must never count as a Docker that runs.
// The answers of the two clients are recorded from the real ones with no engine (26.1.5 of Debian 13, and 29.9.2).
// Commands are fakes over temp homes, and the pinned downloads come from memory: no Docker, systemd, network or real home.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { askEngineLimits, LIMITS_TEMPLATE } from '../packages/cli/src/container-limits.mjs'
import { askWhere } from '../packages/cli/src/kovo-elsewhere.mjs'
import { ENGINE_VERSION_ARGS, engineAnswer } from '../packages/cli/src/runtime/docker-answer.mjs'
import { waitForEngine } from '../packages/cli/src/runtime/linux-engine.mjs'
import { createLinuxRuntime, linuxPaths, PINS, stayIn } from '../packages/cli/src/runtime/linux.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { defaultRunner } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const onLinux = { skip: process.platform === 'linux' ? false : "Kovo's Linux sandbox" }
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
const NO_ENGINE =
  'Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n'

/** What a client prints for a template without an engine: each value is empty. The exit code differs by version. */
const emptyAnswer = args =>
  args
    .at(-1)
    .replaceAll(/\{\{json \.(CPUCfsQuota|MemoryLimit|PidsLimit)\}\}/g, 'false')
    .replaceAll('{{json .SecurityOptions}}', 'null')
    .replaceAll(/\{\{json \.\w+\}\}/g, '""')
    .replaceAll(/\{\{\.\w+\}\}/g, '') + '\n'
const CLIENTS = {
  'a client that ends with 0 and an empty line (26.1.5)': 0,
  'a client that ends with an error (29.9.2)': 1,
}
const silent = (args, code) =>
  args[0] === 'info' && args[1] === '--format'
    ? { code, stdout: emptyAnswer(args), stderr: NO_ENGINE }
    : failed(NO_ENGINE)

/** An engine that runs, with its data in `folder`. */
function running(args, folder, security) {
  const asked = args.join(' ')
  if (asked.includes('.CgroupDriver')) {
    const limits = { version: '29.0.0', cpu: true, memory: true, pids: true }
    return ok(JSON.stringify({ driver: 'systemd', security, limits }))
  }
  if (asked.includes('.DockerRootDir')) return ok(`${folder}\n`)
  if (asked.includes('json')) return ok('{"Server":{"Version":"29.0.0","ApiVersion":"1.47"}}\n')
  return args[0] === 'info' ? ok('29.0.0\n') : ok()
}

const HOST_FILES = {
  '/run/systemd/system': '',
  '/dev/net/tun': '',
  '/etc/subuid': 'ana:100000:65536\n',
  '/etc/subgid': 'ana:100000:65536\n',
  '/sys/fs/cgroup/cgroup.controllers': 'cpu memory pids\n',
  '/sys/fs/cgroup/user.slice/user-1000.slice': '',
  '/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/cgroup.controllers':
    'cpu memory pids\n',
}
const LISTENING =
  'Num RefCount Protocol Flags Type St Inode Path\n0: 2 0 10000 1 1 7 /run/docker.sock\n'

/**
 * A computer with systemd and an installed Docker, which `users.on` says is running. Kovo's own can be installed and started.
 * @param {number} code how the docker client ends without an engine
 */
function computer(t, code, { files = {}, groups = 'ana docker' } = {}) {
  const homedir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-installed-docker-')))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const p = linuxPaths(homedir, {})
  const users = { on: false, installed: true }
  const own = { on: false }
  const tarball = names => {
    const dir = mkdtempSync(join(homedir, 'tarball-'))
    mkdirSync(join(dir, 'docker'))
    for (const name of names) writeFileSync(join(dir, 'docker', name), name)
    return execFileSync('tar', ['-czf', '-', '-C', dir, 'docker'])
  }
  const downloads = {
    docker: tarball(['docker', 'dockerd', 'containerd']),
    extras: tarball(['dockerd-rootless.sh', 'rootlesskit']),
    compose: Buffer.from('compose'),
    buildx: Buffer.from('buildx'),
  }
  const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
  const pins = Object.fromEntries(Object.entries(downloads).map(([n, b]) => [n, sha256(b)]))
  const runtime = createLinuxRuntime({
    ...PINS,
    x86_64: { ...pins, dockerProgram: sha256('docker') },
  })
  const xdg = join(homedir, 'xdg')
  mkdirSync(xdg)
  const system = { ...HOST_FILES, ...files }
  const mine = path => path.startsWith(homedir)
  const read = async (path, ...rest) => {
    if (mine(path)) return fsp.readFile(path, ...rest)
    const text = path === '/proc/net/unix' ? (users.on ? LISTENING : '') : system[path]
    if (typeof text === 'string') return text
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const calls = []
  const exec = async (cmd, argv, options) => {
    if (cmd === 'tar') return defaultRunner(cmd, argv, options)
    if (cmd === 'id')
      return ok(argv[0] === '-u' ? '1000\n' : argv[0] === '-nG' ? `${groups}\n` : 'ana\n')
    if (cmd === 'uname') return ok(argv[0] === '-r' ? '6.12.0\n' : 'x86_64\n')
    if (cmd === 'loginctl') return ok('yes\n')
    if (cmd === 'busctl') return ok('s "0123abcd"\n')
    if (cmd === 'sh') {
      const docker = argv.at(-1).startsWith('docker')
      return docker && !users.installed ? failed() : ok(`/usr/bin/${argv.at(-1)}\n`)
    }
    if (cmd === 'systemctl') {
      if (argv.includes('is-active')) return own.on ? ok('active\n') : failed()
      if (argv.includes('kovo-docker.service') && /start|enable/.test(argv.join())) own.on = true
      return ok()
    }
    const args = cmd === 'env' ? argv.slice(argv.indexOf(p.docker)) : [cmd, ...argv]
    const client = args.shift()
    if (client !== 'docker' && client !== p.docker) return failed('not here')
    if (client === 'docker' && !users.installed) return failed('not here')
    calls.push([client === 'docker' ? 'docker' : "Kovo's docker", ...args].join(' '))
    if (args[0] === '--version') return ok('Docker version 26.1.5\n')
    if (['compose', 'buildx'].includes(args[0]) && args[1] === 'version') return ok('v2.40.0\n')
    const atOwn = String(options?.env?.DOCKER_HOST ?? '').includes(xdg)
    if (atOwn && own.on) return running(args, p.dataRoot, ['name=rootless'])
    if (!atOwn && users.on) return running(args, '/var/lib/docker', [])
    return silent(args, client === 'docker' ? code : 1)
  }
  const ctx = {
    homedir,
    env: { PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: xdg },
    interactive: false,
    log: () => {},
    notice: () => {},
    sleep: async () => {},
    now: () => 0,
    sandboxUse: async () => ({ project: '', scans: { kind: 'none' } }),
    beforeRestart: async () => () => {},
    fetch: async url =>
      new Response(
        downloads[['extras', 'compose', 'buildx'].find(part => url.includes(part)) ?? 'docker'],
      ),
    fs: {
      ...fsp,
      readFile: read,
      access: async path => (mine(path) ? fsp.access(path) : void (await read(path))),
      readdir: async path => (mine(path) ? fsp.readdir(path) : []),
    },
    exec,
  }
  return { ctx, p, runtime, users, own, calls }
}

test('only a client that ends with 0 and names a version found an engine', () => {
  assert.deepEqual(engineAnswer(ok('26.1.5+dfsg1\n')), { kind: 'answers', version: '26.1.5+dfsg1' })
  for (const res of [ok(''), ok('\n'), failed(NO_ENGINE), { code: 1, stdout: '26.1.5\n' }])
    assert.deepEqual(engineAnswer(res), { kind: 'silent' }, JSON.stringify(res))
})

for (const [client, code] of Object.entries(CLIENTS)) {
  test(
    `first setup, the Docker is stopped, ${client}: Kovo uses its own and says how to use the other`,
    onLinux,
    async t => {
      const pc = computer(t, code)
      const { kind, plan } = await pc.runtime.detect(pc.ctx)
      assert.equal(kind, 'missing')
      assert.match(plan, /^Kovo will install rootless Docker/)
      const result = await pc.runtime.install(pc.ctx)
      assert.equal(result.kind, 'ready', JSON.stringify(result))
      assert.equal(result.engine, 'kovo-rootless-docker')
      assert.deepEqual(result.reuse, {
        kind: 'beside_stopped',
        notice:
          'The Docker of this computer is not running, so Kovo uses its own; to use that one instead, run `kovo down`, start it ' +
          '(with systemd: `sudo systemctl start docker`), then run `kovo setup --reset --runtime native`.',
      })
      // The sentence tells the truth: what the user starts is what the next look takes.
      pc.users.on = true
      assert.equal((await pc.runtime.install(pc.ctx)).engine, 'docker')
    },
  )

  test(
    `first setup that needs an administrator, ${client}: the sentence comes before the script is run`,
    onLinux,
    async t => {
      const pc = computer(t, code, { files: { '/etc/subuid': undefined }, groups: 'ana' })
      const result = await pc.runtime.install(pc.ctx)
      assert.equal(result.kind, 'needs_human', JSON.stringify(result))
      assert.match(
        result.reason,
        /is not running, so Kovo uses its own; to use that one instead, start it .*add the user ana to the group docker .*log in again, then run `kovo setup --json`\.$/,
      )
    },
  )

  test(
    `Kovo lives in the user's Docker, which is stopped, ${client}: the user starts it, and nothing is set up`,
    onLinux,
    async t => {
      const pc = computer(t, code)
      const there = stayIn({ kind: 'users', engine: 'docker', host: null })
      const down = await there.ensureRunning(pc.ctx)
      assert.equal(down.kind, 'missing', JSON.stringify(down))
      assert.match(down.plan, /The Docker that Kovo runs in does not answer\. Start it\./)
      const install = await there.install(pc.ctx)
      assert.equal(install.kind, 'blocked', JSON.stringify(install))
      assert.match(install.reason, /does not answer\. Start it, then run setup again/)
      assert.equal(pc.own.on, false)
    },
  )
}

test(
  'a running Docker is used, and a computer without one hears nothing about it',
  onLinux,
  async t => {
    const runs = computer(t, 0)
    runs.users.on = true
    const used = await runs.runtime.install(runs.ctx)
    assert.deepEqual([used.kind, used.engine, used.reuse.kind], ['ready', 'docker', 'reused'])
    const none = computer(t, 0)
    none.users.installed = false
    const own = await none.runtime.install(none.ctx)
    assert.deepEqual([own.engine, own.reuse], ['kovo-rootless-docker', { kind: 'fresh' }])
  },
)

/** The output of a command that asks nothing of this computer. */
async function help() {
  let said = ''
  await runCli(['setup', '--help'], { env: {}, stdout: text => (said += text), stderr: () => {} })
  return said
}

/** The commands between backticks after `start`, up to the next setup command. */
const commandsAfter = (text, start) => {
  const from = text.indexOf(start)
  assert.ok(from >= 0, `${start} is not in: ${text}`)
  const commands = [...text.slice(from + start.length).matchAll(/`([^`]+)`/g)].map(([, c]) => c)
  return commands.slice(0, commands.findIndex(c => c.startsWith('kovo setup')) + 1)
}

for (const [client, code] of Object.entries(CLIENTS)) {
  test(
    `the way of moving that --help and doctor name works word for word in both directions, ${client}`,
    onLinux,
    async t => {
      const pc = computer(t, code)
      const h = harness(t)
      const local = { ...h.setup }
      const found = []
      local.runtime = () => ({
        detect: () => pc.runtime.detect(pc.ctx),
        ensureRunning: () => pc.runtime.ensureRunning(pc.ctx),
        install: async () => {
          const result = await pc.runtime.install(pc.ctx)
          found.push(result.engine ?? result.kind)
          return result
        },
      })
      const typed = async commands => {
        assert.equal(commands[0], 'kovo down')
        for (const command of commands.slice(1)) {
          const [program, ...args] = command.split(' ')
          if (command === 'sudo systemctl start docker') pc.users.on = true
          // Stopped alone, the service is started again by its socket at the next docker command.
          else if (command === 'sudo systemctl stop docker.socket docker.service')
            pc.users.on = false
          else {
            assert.equal(program, 'kovo', command)
            const { envelope } = await h.cli([...args, '--json', '--skip-model-key'], {
              setup: local,
            })
            assert.doesNotMatch(envelope.data.message, /preflight failed/, envelope.data.message)
          }
        }
      }
      const text = await help()
      await typed(commandsAfter(text, "to Kovo's own Docker:"))
      assert.equal(found.at(-1), 'kovo-rootless-docker')
      await typed(commandsAfter(text, 'to the Docker of this computer:'))
      assert.equal(found.at(-1), 'docker')
      // `kovo doctor` of a Kovo that is in the user's Docker names the way out of it.
      const steps = initialSetupState(0).steps
      const done = { status: 'done', at: '2026-12-29T10:00:00.000Z', details: { engine: 'docker' } }
      saveSetupState(h.home, {
        ...initialSetupState(0),
        runtime: { setting: 'native', engine: 'native' },
        steps: { ...steps, preflight: done, runtime: done, start: done },
      })
      const cli = { platform: 'linux', homedir: dirname(h.home), env: {}, now: () => 0 }
      const [row] = await askWhere(cli, h.home).rows
      await typed(commandsAfter(row.detail, 'To move it,'))
      assert.equal(found.at(-1), 'kovo-rootless-docker', row.detail)
    },
  )
}

test(
  'doctor: a stopped Docker fails its check, whatever its client ends with',
  onLinux,
  async t => {
    for (const code of Object.values(CLIENTS)) {
      const pc = computer(t, code)
      let stdout = ''
      await runCli(['doctor', '--json'], {
        ...{ env: { PATH: '/usr/bin' }, homedir: pc.ctx.homedir, cwd: pc.ctx.homedir },
        ...{ platform: 'linux', runner: pc.ctx.exec, sleep: async () => {} },
        request: async () => {
          throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
        },
        stdout: text => (stdout += text),
        stderr: () => {},
      })
      const { checks } = JSON.parse(stdout).data
      const row = id => checks.find(check => check.id === id)
      assert.equal(row('docker').status, 'FAIL', JSON.stringify(row('docker')))
      assert.match(row('docker').detail, /Cannot connect to the Docker daemon/)
      assert.match(row('docker-api').detail, /skipped/)
    }
  },
)

test('the wait for an engine, and the question about its limits, take no empty answer for one', async t => {
  const pc = computer(t, 0)
  const empty = { ...pc.ctx, exec: async () => ok('\n') }
  assert.equal(await waitForEngine(empty, 'unix:///x.sock', 'background'), false)

  const off = async args => silent(args, 0)
  assert.match((await off(['info', '--format', LIMITS_TEMPLATE])).stdout, /"cpu":false/)
  assert.deepEqual(await askEngineLimits(off), { kind: 'unreported' })
  assert.equal(engineAnswer(await off([...ENGINE_VERSION_ARGS])).kind, 'silent')
})
