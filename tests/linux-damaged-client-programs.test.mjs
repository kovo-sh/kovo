// @linux-only: every case is about Kovo's Linux sandbox
// Kovo's docker, compose and buildx on Linux: a file that is there and cannot run counts as missing, for Kovo's own Docker and for
// its VM. Setup compares it with its pinned hash and fetches only that program again, and says that it installed something only when
// it did.
// Hermetic: temp homes, shell scripts as the three programs, run for real; downloads are served from memory.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  accessSync,
  chmodSync,
  constants,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { describe } from 'node:test'
import {
  BUILDX_VERSION,
  clientsInstalled,
  COMPOSE_VERSION,
  createLinuxRuntime,
  DOCKER_VERSION,
  installClients,
  linuxPaths,
  PINS,
  systemdUnit,
} from '../packages/cli/src/runtime/linux.mjs'
import { defaultRunner } from '../packages/cli/src/util.mjs'

const onLinux = { skip: process.platform === 'linux' ? false : "Kovo's Linux sandbox" }
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })

const LIMITS =
  '{"driver":"systemd","security":["name=rootless"],"limits":{"cpu":true,"memory":true,"pids":true}}'
/** Like the real client, it does not know a plugin that does not run. The engine answers while `$HOME/engine-runs` is there. */
const DOCKER = `#!/bin/sh
plugin() {
  said=$("$DOCKER_CONFIG/cli-plugins/docker-$1" version 2>/dev/null) && [ -n "$said" ] && { echo "$said"; exit 0; }
  echo "docker: unknown command: docker $1" >&2
  exit 1
}
case "$*" in
  --version) echo 'Docker version ${DOCKER_VERSION}' ;;
  'compose version') plugin compose ;;
  'buildx version') plugin buildx ;;
  info*) [ -e "$HOME/engine-runs" ] || exit 1
    case "$*" in *CgroupDriver*) echo '${LIMITS}' ;; *DockerRootDir*) echo "$DOCKER_CONFIG/data" ;; *) echo 29.0.0 ;; esac ;;
  ps*) ;;
  *) exit 1 ;;
esac
`
const HEALTHY = {
  docker: DOCKER,
  compose: `#!/bin/sh\necho 'Docker Compose version v${COMPOSE_VERSION}'\n`,
  buildx: `#!/bin/sh\necho 'github.com/docker/buildx v${BUILDX_VERSION}'\n`,
}
const PROGRAMS = Object.keys(HEALTHY)
const NAMES = {
  docker: `docker ${DOCKER_VERSION}`,
  compose: `docker compose v${COMPOSE_VERSION}`,
  buildx: `docker buildx v${BUILDX_VERSION}`,
}

function tempDir(t) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-damaged-client-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function put(file, bytes = '', mode = 0o755) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, bytes)
  chmodSync(file, mode)
}

/** A tarball as download.docker.com has it: everything is in the folder `docker/`. @param {Record<string, string>} members */
function tarball(t, members) {
  const dir = tempDir(t)
  for (const [name, text] of Object.entries(members)) put(join(dir, 'docker', name), text)
  return execFileSync('tar', ['-czf', '-', '-C', dir, 'docker'])
}

/** The start of a real program: the copy or the download was cut off. */
const CUT_OFF = readFileSync('/bin/sh').subarray(0, 4096)
const STATES = {
  damaged: file => put(file, CUT_OFF),
  empty: file => put(file, ''),
  missing: file => rmSync(file, { force: true }),
  healthy: () => {},
}

/** Files of a computer on which Kovo's own Docker needs no change by root. */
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

/**
 * A computer with Kovo's three programs, healthy. `served`: what the downloads hold in place of a healthy program. `docker`: the
 * user's own docker client, which finds an engine and has no compose.
 */
function computer(t, { served = {}, docker = false } = {}) {
  const homedir = tempDir(t)
  const p = linuxPaths(homedir, {})
  for (const name of PROGRAMS) put(p[name], HEALTHY[name])
  const programs = { ...HEALTHY, ...served }
  const engine = { dockerd: '', containerd: '' }
  const files = {
    docker: tarball(t, { docker: programs.docker, ...engine }),
    extras: tarball(t, { 'dockerd-rootless.sh': '', rootlesskit: '' }),
    compose: Buffer.from(programs.compose),
    buildx: Buffer.from(programs.buildx),
  }
  const pins = Object.fromEntries(
    Object.entries(files).map(([name, bytes]) => [name, sha256(bytes)]),
  )
  const table = { ...PINS, x86_64: { ...pins, dockerProgram: sha256(programs.docker) } }
  const fetched = []
  const log = []
  const engineRuns = join(homedir, 'engine-runs')
  const xdg = join(homedir, 'xdg')
  mkdirSync(xdg)
  const own = path => path.startsWith(homedir)
  const read = async (path, ...rest) => {
    if (own(path)) return fsp.readFile(path, ...rest)
    if (path in HOST_FILES) return HOST_FILES[path]
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const systemctl = args => {
    if (args.includes('is-active')) return existsSync(engineRuns) ? ok('active\n') : failed()
    if (args.includes('start') || args.includes('enable')) writeFileSync(engineRuns, '')
    return ok()
  }
  const env = { HOME: homedir, PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: xdg }
  const ctx = {
    ...{ homedir, env, interactive: false, notice: () => {}, sleep: async () => {} },
    log: line => log.push(line),
    sandboxUse: async () => ({ project: '', scans: { kind: 'none' } }),
    beforeRestart: async () => () => {},
    fetch: async url => {
      const name = ['extras', 'compose', 'buildx'].find(part => url.includes(part)) ?? 'docker'
      fetched.push(name)
      return new Response(files[name])
    },
    fs: {
      ...fsp,
      readFile: read,
      access: async path => (own(path) ? fsp.access(path) : void (await read(path))),
      readdir: async path => (own(path) ? fsp.readdir(path) : []),
    },
    exec: async (cmd, args, options) => {
      if (cmd === 'env' || cmd === 'tar' || own(cmd)) return defaultRunner(cmd, args, options)
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok(args[0] === '-r' ? '6.12.0\n' : 'x86_64\n')
      if (cmd === 'loginctl') return ok('yes\n')
      if (cmd === 'systemctl') return systemctl(args)
      if (cmd === 'busctl') return ok('s "0123abcd"\n')
      if (cmd === 'sh') return ok('/usr/bin/x\n')
      if (cmd !== 'docker' || !docker || args[0] === 'compose') return failed('not found')
      return args.some(arg => arg.includes('.CgroupDriver'))
        ? ok(LIMITS.replace('name=rootless', 'name=seccomp'))
        : ok('29.0.0\n')
    },
  }
  const runtime = createLinuxRuntime(table)
  return {
    ...{ p, ctx, runtime, fetched },
    /** Kovo's own Docker is installed, with data. */
    installEngine({ running }) {
      for (const program of [p.dockerd, p.dockerdRootless, p.rootlesskit]) put(program)
      put(p.manifest, '{}\n', 0o644)
      put(join(p.dataRoot, 'volumes', 'kovo.sqlite'), 'the database', 0o644)
      put(p.unit, systemdUnit(p, [], {}, []), 0o644)
      if (running) writeFileSync(engineRuns, '')
    },
    installClients: () => installClients(ctx, table),
    /** What Kovo says that it installed, in its log. */
    saidInstalled: () =>
      log.filter(line => line.includes(' installed ')).map(line => line.split(' installed ')[1]),
    allHealthy() {
      for (const name of PROGRAMS) {
        assert.equal(readFileSync(p[name], 'utf8'), HEALTHY[name], name)
        accessSync(p[name], constants.X_OK)
      }
      assert.equal(existsSync(p.downloads), false, 'no download is left')
    },
  }
}

for (const program of PROGRAMS)
  for (const [state, make] of Object.entries(STATES)) {
    const broken = state !== 'healthy'

    describe(`${program}: ${state}`, onLinux, () => {
      test("the programs of Kovo's VM", async t => {
        const pc = computer(t)
        make(pc.p[program])
        assert.equal(await clientsInstalled(pc.ctx), !broken)
        await pc.installClients()
        assert.deepEqual(pc.fetched, broken ? [program] : [])
        assert.deepEqual(pc.saidInstalled(), broken ? [NAMES[program]] : [])
        assert.equal(await clientsInstalled(pc.ctx), true)
        if (broken) pc.allHealthy()
      })

      for (const running of [true, false])
        test(`Kovo's own Docker, its engine ${running ? 'runs' : 'is stopped'}`, async t => {
          const pc = computer(t)
          pc.installEngine({ running })
          make(pc.p[program])
          const before = await pc.runtime.ensureRunning(pc.ctx)
          assert.equal(before.kind, broken ? 'missing' : 'ready', JSON.stringify(before))

          const installed = await pc.runtime.install(pc.ctx)
          assert.equal(installed.kind, 'ready', JSON.stringify(installed))
          // Without a docker that runs, Kovo cannot ask whether an engine is there: it puts back all of it, on the same data.
          const all = ['docker', 'extras', 'compose', 'buildx']
          assert.deepEqual(pc.fetched, !broken ? [] : program === 'docker' ? all : [program])
          if (program !== 'docker')
            assert.deepEqual(pc.saidInstalled(), broken ? [NAMES[program]] : [])
          pc.allHealthy()
          assert.equal((await pc.runtime.detect(pc.ctx)).kind, 'ready')
          const database = join(pc.p.dataRoot, 'volumes', 'kovo.sqlite')
          assert.equal(readFileSync(database, 'utf8'), 'the database')
        })
    })
  }

for (const [state, make] of Object.entries(STATES))
  test(`compose that Kovo runs beside the user's own docker: ${state}`, onLinux, async t => {
    const pc = computer(t, { docker: true })
    make(pc.p.compose)
    // The user's client needs neither of these.
    for (const other of [pc.p.docker, pc.p.buildx]) rmSync(other)
    const broken = state !== 'healthy'
    assert.equal((await pc.runtime.detect(pc.ctx)).kind, broken ? 'missing' : 'ready')
    const installed = await pc.runtime.install(pc.ctx)
    assert.equal(installed.kind, 'ready', JSON.stringify(installed))
    assert.deepEqual(installed.composeArgv(['up']), [pc.p.compose, 'up'])
    assert.deepEqual(pc.fetched, broken ? ['compose'] : [])
    assert.equal(readFileSync(pc.p.compose, 'utf8'), HEALTHY.compose)
  })

const REFUSES = "#!/bin/sh\necho 'cannot allocate memory' >&2\nexit 1\n"

test(
  'the right program that does not run: nothing is fetched, and Kovo does not say that it installed it',
  onLinux,
  async t => {
    for (const program of PROGRAMS) {
      const pc = computer(t, { served: { [program]: REFUSES } })
      put(pc.p[program], REFUSES)
      const command = {
        docker: 'docker --version',
        compose: 'docker compose version',
        buildx: 'docker buildx version',
      }[program]
      await assert.rejects(pc.installClients(), ({ message }) => {
        assert.match(
          message,
          /^Kovo installed nothing, because its Docker programs in .* are the right ones, and /,
        )
        assert.ok(message.includes(`\`${command}\` still fails: `), message)
        return true
      })
      assert.deepEqual([pc.fetched, pc.saidInstalled()], [[], []])
    }
  },
)

test(
  'a program that does not run after it was fetched blocks setup, which names what it installed',
  onLinux,
  async t => {
    const pc = computer(t, { served: { compose: REFUSES } })
    pc.installEngine({ running: true })
    STATES.damaged(pc.p.compose)
    const told = await pc.runtime.install(pc.ctx)
    assert.equal(told.kind, 'blocked', JSON.stringify(told))
    assert.equal(
      told.reason,
      `Kovo installed ${NAMES.compose} into ${pc.p.root}, but \`docker compose version\` still fails: docker: unknown command: docker compose`,
    )
    assert.deepEqual(
      told.remediation.map(({ command }) => command),
      ['kovo setup --json'],
    )
  },
)

test(
  'a healthy program that lost its right to run gets it back without a download',
  onLinux,
  async t => {
    for (const program of PROGRAMS) {
      const pc = computer(t)
      chmodSync(pc.p[program], 0o644)
      assert.equal(await clientsInstalled(pc.ctx), false)
      await pc.installClients()
      assert.deepEqual([pc.fetched, pc.saidInstalled()], [[], []])
      assert.equal(statSync(pc.p[program]).mode & 0o777, 0o755)
      assert.equal(await clientsInstalled(pc.ctx), true)
    }
  },
)
