/**
 * `@kovo-sh/cli` Linux sandbox runtime (hermetic): every exec / fs / fetch effect is faked, so no real Docker,
 * network, `/proc` or home directory is touched. Covers a working Docker, a Fedora-like rootless install, the
 * Ubuntu 24.04 AppArmor + uidmap block (needs_human script), Podman-only hosts, and cleanup.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const linux: any = await import(pathToFileURL(join(PKG_DIR, 'src/runtime/linux.mjs')).href)

const HOME = '/fakehome/alice'
const P = linux.linuxPaths(HOME)
const XDG = '/run/user/1000'
const SOCK = `unix://${XDG}/docker.sock`

type Exec = { code: number; stdout: string; stderr: string }
type Call = { cmd: string; args: string[]; env: Record<string, string | undefined> }
const ok = (stdout = ''): Exec => ({ code: 0, stdout, stderr: '' })
const fail = (stderr = 'not found', code = 1): Exec => ({ code, stdout: '', stderr })

const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex')
const ARTIFACTS: Record<string, Uint8Array> = {
  docker: new TextEncoder().encode('fake docker tarball'),
  extras: new TextEncoder().encode('fake rootless extras'),
  compose: new TextEncoder().encode('fake compose binary'),
  buildx: new TextEncoder().encode('fake buildx plugin'),
}
const TEST_PINS = {
  x86_64: {
    docker: sha(ARTIFACTS.docker),
    extras: sha(ARTIFACTS.extras),
    compose: sha(ARTIFACTS.compose),
    buildx: sha(ARTIFACTS.buildx),
  },
  aarch64: {
    docker: sha(ARTIFACTS.docker),
    extras: sha(ARTIFACTS.extras),
    compose: sha(ARTIFACTS.compose),
    buildx: sha(ARTIFACTS.buildx),
  },
}

type Host = {
  commands: Set<string>
  files: Map<string, string | Uint8Array>
  env: Record<string, string | undefined>
  /** Answers for commands the generic world does not model; return undefined to fall through. */
  exec?: (c: Call) => Exec | undefined
  systemdUser: boolean
  linger: 'yes' | 'no' | 'denied'
  /** Whether a started dockerd ever answers `docker info` on the rootless socket. */
  dockerdComesUp: boolean
  dockerdLog?: string
  rootfulEngine: boolean
  /** /dev/kvm as this user sees it. */
  kvm: 'usable' | 'EACCES' | 'ENOENT'
  /** The socket a dockerd already serves before the test starts (e.g. one started at an older runtime dir). */
  runningEngine: string | null
  /** `loginctl enable-linger` brings up the user manager: user slice, /run/user/1000 and its bus. */
  lingerStartsManager: boolean
}

function host(overrides: Partial<Host> = {}): Host {
  return {
    commands: new Set(['newuidmap', 'newgidmap', 'iptables', 'tar']),
    files: new Map<string, string | Uint8Array>([
      ['/etc/subuid', 'alice:100000:65536\n'],
      ['/etc/subgid', 'alice:100000:65536\n'],
      [XDG, ''],
    ]),
    env: { XDG_RUNTIME_DIR: XDG, PATH: '/usr/bin:/bin' },
    systemdUser: true,
    linger: 'yes',
    dockerdComesUp: true,
    rootfulEngine: false,
    kvm: 'ENOENT',
    runningEngine: null,
    lingerStartsManager: false,
    ...overrides,
  }
}

function world(h: Host) {
  const calls: Call[] = []
  const fetched: string[] = []
  const logs: string[] = []
  let engineSock = h.runningEngine
  const enoent = (p: string) => Object.assign(new Error(`ENOENT: ${p}`), { code: 'ENOENT' })
  const has = (p: string) => [...h.files.keys()].some(k => k === p || k.startsWith(`${p}/`))
  const fs = {
    async readFile(p: string) {
      const v = h.files.get(p)
      if (v === undefined) throw enoent(p)
      return typeof v === 'string' ? v : new TextDecoder().decode(v)
    },
    async writeFile(p: string, data: string | Uint8Array) {
      h.files.set(p, data)
    },
    async mkdir(p: string) {
      if (!has(p)) h.files.set(p, '')
    },
    async rm(p: string) {
      for (const k of [...h.files.keys()]) if (k === p || k.startsWith(`${p}/`)) h.files.delete(k)
    },
    async access(p: string) {
      if (!has(p)) throw enoent(p)
    },
    async chmod() {},
    async open(p: string) {
      if (p !== '/dev/kvm' || h.kvm !== 'usable')
        throw Object.assign(new Error(`${h.kvm}: ${p}`), {
          code: p === '/dev/kvm' ? h.kvm : 'ENOENT',
        })
      return { close: async () => {} }
    },
  }
  async function exec(
    cmd: string,
    args: string[],
    opts: { env?: Record<string, string | undefined> } = {},
  ) {
    const c: Call = { cmd, args, env: opts.env ?? {} }
    calls.push(c)
    const custom = h.exec?.(c)
    if (custom) return custom
    if (cmd === 'uname') return ok('x86_64\n')
    if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'alice\n')
    if (cmd === 'sh' && args[1] === 'command -v "$1"')
      return h.commands.has(args[3]) ? ok(`/usr/bin/${args[2]}`) : fail('')
    if (cmd === 'docker' && !h.commands.has('docker')) return fail('docker: not found', 127)
    if (cmd === 'podman' && !h.commands.has('podman')) return fail('podman: not found', 127)
    if (cmd === 'tar') {
      const dest = args[args.indexOf('-C') + 1]
      for (const b of ['docker', 'dockerd', 'rootlesskit', 'dockerd-rootless.sh'])
        h.files.set(join(dest, b), 'bin')
      return ok()
    }
    if (cmd === 'systemctl') {
      if (!h.systemdUser) return fail('Failed to connect to bus')
      if (args.includes('enable') || args.includes('start')) engineSock = SOCK
      return ok()
    }
    if (cmd === 'loginctl') {
      if (args[0] === 'show-user') return ok(`${h.linger === 'yes' ? 'yes' : 'no'}\n`)
      if (h.linger === 'denied') return fail('Access denied')
      if (h.lingerStartsManager)
        for (const f of ['/sys/fs/cgroup/user.slice/user-1000.slice', XDG, `${XDG}/bus`])
          h.files.set(f, '')
      return ok()
    }
    if (cmd === 'sh' && args[1].includes('nohup setsid')) {
      engineSock = `unix://${c.env.XDG_RUNTIME_DIR}/docker.sock`
      return ok('4242\n')
    }
    if (cmd === 'journalctl') return ok(h.dockerdLog ?? '')
    if (cmd === P.docker && args[0] === 'info') {
      return engineSock !== null && h.dockerdComesUp && c.env.DOCKER_HOST === engineSock
        ? ok('29.10.2')
        : fail('Cannot connect')
    }
    if (cmd === P.docker && args[0] === 'compose') return fail("'compose' is not a docker command")
    if (cmd === 'docker' && args[0] === 'info')
      return h.rootfulEngine ? ok('27.0.0') : fail('Cannot connect')
    if (cmd === 'docker' && args[0] === 'compose') return ok('Docker Compose version v2.30.0')
    if (cmd === 'docker' && args[0] === '--version') return ok('Docker version 27.0.0')
    if (cmd === 'podman') return ok('podman version 5.2.0')
    if (cmd === 'kill') {
      h.files.delete(`/proc/${args[1]}/cmdline`)
      engineSock = null
      return ok()
    }
    if (cmd === P.rootlesskit) return ok()
    throw new Error(`unexpected exec: ${cmd} ${args.join(' ')}`)
  }
  const ctx = {
    exec,
    fs,
    homedir: HOME,
    env: h.env,
    interactive: false,
    log: (l: string) => logs.push(l),
    sleep: async () => {},
    async fetch(url: string) {
      fetched.push(url)
      const key = url.endsWith('.tgz')
        ? url.includes('rootless-extras')
          ? 'extras'
          : 'docker'
        : url.includes('/docker/buildx/')
          ? 'buildx'
          : 'compose'
      const bytes = ARTIFACTS[key]
      return {
        ok: true,
        status: 200,
        arrayBuffer: async () =>
          bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
      }
    },
  }
  return { ctx, calls, fetched, logs }
}

const runtime = linux.createLinuxRuntime(TEST_PINS)

test('a working Docker with compose is reused as-is: ready, compose via the docker plugin, no install', async () => {
  const h = host({ rootfulEngine: true })
  h.commands.add('docker')
  const w = world(h)
  const detected = await runtime.detect(w.ctx)
  assert.equal(detected.kind, 'ready')
  assert.equal(detected.engine, 'docker')
  assert.equal(detected.dockerHost, null)
  assert.deepEqual(detected.composeArgv(['up', '-d']), ['docker', 'compose', 'up', '-d'])
  const installed = await runtime.install(w.ctx)
  assert.equal(installed.kind, 'ready')
  assert.deepEqual(w.fetched, [])
})

test('Fedora-like host (no iptables, lingering denied): verified downloads, nftables backend, background dockerd', async () => {
  const h = host({ linger: 'denied' })
  h.commands.delete('iptables')
  const w = world(h)
  const detected = await runtime.detect(w.ctx)
  assert.equal(detected.kind, 'missing')
  assert.match(detected.plan, /rootless Docker 29\.10\.2/)

  const res = await runtime.install(w.ctx)
  assert.equal(res.kind, 'ready', JSON.stringify(res))
  assert.equal(res.engine, 'kovo-rootless-docker')
  assert.equal(res.dockerHost, SOCK)
  // Kovo's compose runs with DOCKER_CONFIG = the runtime root, so it finds the pinned buildx plugin beside it.
  assert.deepEqual(res.composeArgv(['ps']), ['env', `DOCKER_CONFIG=${P.root}`, P.compose, 'ps'])
  assert.deepEqual(w.fetched, [
    'https://download.docker.com/linux/static/stable/x86_64/docker-29.10.2.tgz',
    'https://download.docker.com/linux/static/stable/x86_64/docker-rootless-extras-29.10.2.tgz',
    'https://github.com/docker/compose/releases/download/v5.8.1/docker-compose-linux-x86_64',
    'https://github.com/docker/buildx/releases/download/v0.39.1/buildx-v0.39.1.linux-amd64',
  ])
  assert.equal(new TextDecoder().decode(h.files.get(P.buildx) as Uint8Array), 'fake buildx plugin')
  assert.equal(P.buildx, `${P.pluginDir}/docker-buildx`)
  const spawn = w.calls.find(c => c.cmd === 'sh' && c.args[1].includes('nohup setsid'))!
  assert.equal(spawn.args[2], P.dockerdRootless)
  assert.ok(spawn.args.includes('--firewall-backend=nftables'))
  assert.ok(spawn.args.includes(P.dataRoot))
  assert.equal(h.files.get(P.pidfile), '4242\n')
  assert.ok(!h.files.has(P.unit), 'no systemd unit when lingering is denied')
  assert.ok(h.files.has(P.compose) && h.files.has(P.manifest))
  assert.ok(!w.calls.some(c => c.cmd === 'sudo' || c.args.includes('sudo')), 'never calls sudo')
})

test('lingering user systemd: dockerd runs as the kovo-docker user service; iptables present means no nftables flag', async () => {
  const h = host()
  const w = world(h)
  const res = await runtime.install(w.ctx)
  assert.equal(res.kind, 'ready', JSON.stringify(res))
  const unit = String(h.files.get(P.unit))
  assert.match(
    unit,
    /ExecStart="\/fakehome\/alice\/\.kovo\/runtime\/docker\/bin\/dockerd-rootless\.sh" "--data-root"/,
  )
  assert.doesNotMatch(unit, /nftables/)
  assert.ok(
    w.calls.some(
      c => c.cmd === 'systemctl' && c.args.join(' ') === '--user enable --now kovo-docker.service',
    ),
  )
  assert.ok(!h.files.has(P.pidfile))
})

test('a tampered download fails the SHA-256 check before anything is unpacked', async () => {
  const w = world(host())
  const badPins = { ...TEST_PINS, x86_64: { ...TEST_PINS.x86_64, docker: '0'.repeat(64) } }
  await assert.rejects(linux.createLinuxRuntime(badPins).install(w.ctx), /SHA-256 mismatch/)
  assert.ok(!w.calls.some(c => c.cmd === 'tar'))
})

test('Ubuntu 24.04 AppArmor userns block + missing uidmap: one enable-sandbox.sh script, sudo command, no downloads', async () => {
  const h = host()
  h.commands.delete('newuidmap')
  h.commands.delete('newgidmap')
  h.commands.add('apt-get')
  h.files.set('/proc/sys/kernel/apparmor_restrict_unprivileged_userns', '1\n')
  const w = world(h)
  const res = await runtime.install(w.ctx)
  assert.equal(res.kind, 'needs_human')
  assert.equal(res.resumeCommand, 'kovo setup --json')
  assert.equal(
    res.action,
    `Run \`sudo sh ${P.enableScript}\` (in a terminal, as a user who can use sudo) to allow Kovo's sandbox, then run \`kovo setup --json\`.`,
  )
  assert.match(
    res.reason,
    /newuidmap\/newgidmap are missing; AppArmor blocks unprivileged user namespaces; AppArmor blocks the Chromium sandbox/,
  )
  assert.equal(
    h.files.get(P.enableScript),
    [
      '#!/bin/sh',
      '# One-time root setup so Kovo can run its sandbox without sudo.',
      'set -eu',
      `trap 'rc=$?; [ "$rc" -eq 0 ] || echo "Kovo: could not install package uidmap. Check the apt sources (/etc/apt/sources.list*), then re-run this script." >&2' EXIT`,
      'apt-get update',
      'apt-get install -y uidmap',
      'trap - EXIT',
      "cat > /etc/apparmor.d/kovo-rootlesskit <<'KOVO_EOF'",
      'abi <abi/4.0>,',
      'include <tunables/global>',
      `profile kovo-rootlesskit "${P.rootlesskit}" flags=(unconfined) {`,
      '  userns,',
      '  include if exists <local/kovo-rootlesskit>',
      '}',
      'KOVO_EOF',
      'apparmor_parser -r /etc/apparmor.d/kovo-rootlesskit',
      "cat > /etc/apparmor.d/kovo-chromium-userns <<'KOVO_EOF'",
      'abi <abi/4.0>,',
      'include <tunables/global>',
      '',
      'profile kovo-chromium-userns /opt/ms-playwright/chromium_headless_shell-*/** flags=(unconfined) {',
      '  userns,',
      '  include if exists <local/kovo-chromium-userns>',
      '}',
      'KOVO_EOF',
      'apparmor_parser -r /etc/apparmor.d/kovo-chromium-userns',
      '',
    ].join('\n'),
  )
  assert.doesNotMatch(String(h.files.get(P.enableScript)), /sysctl/, 'never a global sysctl change')
  assert.deepEqual(w.fetched, [])
  assert.deepEqual(JSON.parse(String(h.files.get(P.rootLedger))), { packages: ['apt-get:uidmap'] })
  const scriptLines = String(h.files.get(P.enableScript)).split('\n')
  assert.ok(scriptLines.indexOf('apt-get update') >= 0, 'refreshes apt lists')
  assert.ok(
    scriptLines.indexOf('apt-get update') < scriptLines.indexOf('apt-get install -y uidmap'),
    'update precedes install',
  )

  // After the human runs it, the re-check proceeds to install.
  h.commands.add('newuidmap')
  h.commands.add('newgidmap')
  h.files.set('/etc/apparmor.d/kovo-rootlesskit', 'profile')
  h.files.set('/etc/apparmor.d/kovo-chromium-userns', 'profile')
  assert.equal((await runtime.install(world(h).ctx)).kind, 'ready')
})

test('desktop session with pkexec: the action offers one GUI password dialog via pkexec', async () => {
  const h = host({ env: { XDG_RUNTIME_DIR: XDG, WAYLAND_DISPLAY: 'wayland-0' } })
  h.commands.add('pkexec')
  h.files.set('/proc/sys/kernel/apparmor_restrict_unprivileged_userns', '1')
  const res = await runtime.install(world(h).ctx)
  assert.equal(res.kind, 'needs_human')
  assert.match(
    res.action,
    new RegExp(`^Run \`pkexec sh ${P.enableScript}\` \\(one password dialog\\)`),
  )
})

test('missing subuid entry and userns sysctl 0 land in the same script with a non-overlapping id range', async () => {
  const h = host()
  h.files.set('/etc/subuid', 'bob:100000:65536\n')
  h.files.set('/etc/subgid', 'alice:100000:65536\nbob:165536:65536\n')
  h.files.set('/proc/sys/user/max_user_namespaces', '0\n')
  const res = await runtime.install(world(h).ctx)
  assert.equal(res.kind, 'needs_human')
  assert.match(res.reason, /user alice has no subordinate id range; user\.max_user_namespaces is 0/)
  const script = String(h.files.get(P.enableScript))
  assert.match(script, /^echo alice:231072:65536 >> \/etc\/subuid$/m)
  assert.doesNotMatch(script, /\/etc\/subgid/)
  assert.match(script, /^sysctl -w user\.max_user_namespaces=28633$/m)
})

test('Podman-only host: reported plainly as unusable, then rootless Docker is installed side by side', async () => {
  const h = host()
  h.commands.add('podman')
  const w = world(h)
  const detected = await runtime.detect(w.ctx)
  assert.equal(detected.kind, 'missing')
  assert.match(
    detected.plan,
    /Podman is installed but Kovo cannot use it yet \(it rejects Kovo's seccomp profile\)/,
  )
  const res = await runtime.install(w.ctx)
  assert.equal(res.kind, 'ready')
  assert.equal(res.engine, 'kovo-rootless-docker')
})

test('a podman-docker shim is not treated as Docker', async () => {
  const h = host({
    exec: c => (c.cmd === 'docker' ? ok('podman version 5.2.0 (emulating docker)') : undefined),
  })
  h.commands.add('docker')
  const detected = await runtime.detect(world(h).ctx)
  assert.equal(detected.kind, 'missing')
  assert.match(detected.plan, /Podman is installed/)
})

test('dockerd denied userns at runtime (fork/exec /proc/self/exe): needs_human with the AppArmor fix', async () => {
  const h = host({
    dockerdComesUp: false,
    dockerdLog: 'level=fatal msg="fork/exec /proc/self/exe: permission denied"',
  })
  const res = await runtime.install(world(h).ctx)
  assert.equal(res.kind, 'needs_human')
  assert.match(
    String(h.files.get(P.enableScript)),
    /apparmor_parser -r \/etc\/apparmor.d\/kovo-rootlesskit/,
  )
})

test('cleanup stops the user service and background dockerd, then removes only Kovo-owned paths', async () => {
  const h = host()
  h.files.set(P.unit, 'unit')
  h.files.set(P.pidfile, '4242\n')
  h.files.set('/proc/4242/cmdline', `${P.rootlesskit}\0dockerd`)
  h.files.set(P.rootlesskit, 'bin')
  h.files.set(join(P.dataRoot, 'overlay2', 'x'), 'layer')
  h.files.set(join(HOME, '.docker', 'config.json'), '{}')
  const w = world(h)
  const res = await linux.cleanup(w.ctx, { purge: false })
  assert.equal(res.kind, 'cleaned')
  assert.deepEqual(res.removed, [P.unit, P.pidfile, P.root])
  assert.deepEqual(res.rootFollowUp, { kind: 'none' })
  assert.ok(
    w.calls.some(
      c => c.cmd === 'systemctl' && c.args.join(' ') === '--user disable --now kovo-docker.service',
    ),
  )
  assert.ok(w.calls.some(c => c.cmd === 'kill' && c.args.join(' ') === '-TERM 4242'))
  assert.ok(
    w.calls.some(c => c.cmd === P.rootlesskit && c.args.join(' ') === `rm -rf ${P.dataRoot}`),
  )
  assert.ok(![...h.files.keys()].some(k => k.startsWith(P.root)))
  assert.ok(
    h.files.has(join(HOME, '.docker', 'config.json')),
    "leaves the user's own Docker config alone",
  )
})

test("cleanup never kills a recycled pid that is not Kovo's dockerd", async () => {
  const h = host()
  h.files.set(P.pidfile, '777\n')
  h.files.set('/proc/777/cmdline', '/usr/bin/firefox')
  const w = world(h)
  await linux.cleanup(w.ctx, { purge: false })
  assert.ok(!w.calls.some(c => c.cmd === 'kill'))
})

test('Ubuntu with a working system Docker: the scoped Chromium profile is the one root step, as needs_human', async () => {
  const h = host({ rootfulEngine: true })
  h.commands.add('docker')
  h.files.set('/proc/sys/kernel/apparmor_restrict_unprivileged_userns', '1\n')
  const w = world(h)
  assert.equal((await runtime.detect(w.ctx)).kind, 'ready', 'the engine itself is usable')
  const res = await runtime.install(w.ctx)
  assert.equal(res.kind, 'needs_human')
  assert.match(res.reason, /AppArmor blocks the Chromium sandbox/)
  assert.match(res.action, new RegExp(`sudo sh ${P.enableScript.replaceAll('.', '\\.')}`))
  const script = String(h.files.get(P.enableScript))
  assert.match(
    script,
    /profile kovo-chromium-userns \/opt\/ms-playwright\/chromium_headless_shell-\*\/\*\* flags=\(unconfined\)/,
  )
  assert.doesNotMatch(script, /kovo-rootlesskit|sysctl/)
  h.files.set('/etc/apparmor.d/kovo-chromium-userns', 'profile')
  assert.equal((await runtime.install(world(h).ctx)).kind, 'ready')
})

test('detect reports every root step up front before anything is downloaded', async () => {
  const h = host()
  h.commands.delete('newuidmap')
  h.commands.add('apt-get')
  h.files.set('/proc/sys/kernel/apparmor_restrict_unprivileged_userns', '1')
  const w = world(h)
  const res = await runtime.detect(w.ctx)
  assert.equal(res.kind, 'missing')
  assert.match(
    res.plan,
    /One-time root step first .*newuidmap.*unprivileged user namespaces.*Chromium sandbox/,
  )
  assert.deepEqual(w.fetched, [])
  assert.ok(!h.files.has(P.enableScript), 'detect writes nothing')
})

/** Installed rootless engine after a reboot: manifest present, nothing answering yet. */
function rebootedHost(overrides: Partial<Host> = {}) {
  const h = host({ linger: 'denied', ...overrides })
  h.files.set(P.manifest, '{}')
  for (const bin of [P.docker, P.dockerdRootless, P.compose]) h.files.set(bin, 'bin')
  return h
}

test('ensureRunning after a reboot without linger starts the background dockerd once, then reuses it', async () => {
  const h = rebootedHost()
  const w = world(h)
  const res = await runtime.ensureRunning(w.ctx)
  assert.equal(res.kind, 'ready', JSON.stringify(res))
  assert.equal(res.dockerHost, SOCK)
  assert.deepEqual(res.composeArgv(['ps']), ['env', `DOCKER_CONFIG=${P.root}`, P.compose, 'ps'])
  const spawns = () =>
    w.calls.filter(c => c.cmd === 'sh' && c.args[1].includes('nohup setsid')).length
  assert.equal(spawns(), 1)
  assert.equal(h.files.get(P.pidfile), '4242\n')
  assert.equal((await runtime.ensureRunning(w.ctx)).kind, 'ready')
  assert.equal(spawns(), 1, 'a running engine is not started twice')
  assert.deepEqual(w.fetched, [], 'nothing is downloaded')
})

test('ensureRunning waits for a live Kovo dockerd from the pidfile instead of spawning another', async () => {
  const h = rebootedHost({ dockerdComesUp: false })
  h.files.set(P.pidfile, '4242\n')
  h.files.set(P.engineDir, `${XDG}\n`)
  h.files.set('/proc/4242/cmdline', `${P.dockerdRootless}\0--data-root`)
  const w = world(h)
  const res = await runtime.ensureRunning(w.ctx)
  assert.equal(res.kind, 'blocked')
  assert.ok(!w.calls.some(c => c.cmd === 'sh' && c.args[1].includes('nohup setsid')))
})

test('ensureRunning starts the existing systemd user unit when Kovo installed one', async () => {
  const h = rebootedHost({ linger: 'yes' })
  h.files.set(P.unit, 'unit')
  const w = world(h)
  assert.equal((await runtime.ensureRunning(w.ctx)).kind, 'ready')
  assert.ok(
    w.calls.some(
      c => c.cmd === 'systemctl' && c.args.join(' ') === '--user start kovo-docker.service',
    ),
  )
  assert.ok(!w.calls.some(c => c.cmd === 'sh' && c.args[1].includes('nohup setsid')))
})

test('ensureRunning on a host with no engine installs nothing and reports the install plan', async () => {
  const w = world(host())
  const res = await runtime.ensureRunning(w.ctx)
  assert.equal(res.kind, 'missing')
  assert.deepEqual(w.fetched, [])
})

test('lingering Kovo enabled is disabled again by cleanup; purge lists root leftovers in a script outside ~/.kovo', async () => {
  const h = host({ linger: 'no' })
  const w = world(h)
  assert.equal((await runtime.install(w.ctx)).kind, 'ready')
  assert.equal(h.files.get(P.lingerMarker), 'alice\n')
  h.files.set('/etc/apparmor.d/kovo-rootlesskit', 'p')
  h.files.set('/etc/apparmor.d/kovo-chromium-userns', 'p')
  h.files.set(P.rootLedger, JSON.stringify({ packages: ['apt-get:uidmap'] }))

  const res = await linux.cleanup(w.ctx, { purge: true })
  assert.ok(w.calls.some(c => c.cmd === 'loginctl' && c.args.join(' ') === 'disable-linger alice'))
  assert.ok(res.removed.includes('linger for alice'))
  assert.ok(!h.files.has(P.lingerMarker))
  assert.equal(res.rootFollowUp.kind, 'needs_root')
  assert.equal(P.uninstallRootScript, join(HOME, '.kovo-uninstall-root.sh'))
  assert.equal(res.rootFollowUp.command, `sudo sh ${P.uninstallRootScript}`)
  assert.deepEqual(res.rootFollowUp.leftovers, [
    '/etc/apparmor.d/kovo-rootlesskit',
    '/etc/apparmor.d/kovo-chromium-userns',
    "package uidmap (installed by Kovo's enable-sandbox.sh; kept)",
  ])
  const script = String(h.files.get(P.uninstallRootScript))
  assert.match(
    script,
    /apparmor_parser -R \/etc\/apparmor.d\/kovo-chromium-userns \|\| true\nrm -f \/etc\/apparmor.d\/kovo-chromium-userns/,
  )
  assert.match(
    script,
    /^# apt-get remove -y uidmap/m,
    'packages are named but never removed silently',
  )
})

test('cleanup without purge or root leftovers asks for nothing and never touches linger it did not enable', async () => {
  const h = host()
  const w = world(h)
  const res = await linux.cleanup(w.ctx, { purge: true })
  assert.deepEqual(res.rootFollowUp, { kind: 'none' })
  assert.ok(!w.calls.some(c => c.cmd === 'loginctl'))
  assert.ok(!h.files.has(P.uninstallRootScript))
})

test('production pins are exact 64-hex SHA-256 digests for both architectures', () => {
  for (const arch of ['x86_64', 'aarch64']) {
    for (const k of ['docker', 'extras', 'compose', 'buildx'])
      assert.match(linux.PINS[arch][k], /^[0-9a-f]{64}$/)
  }
  assert.ok(Object.isFrozen(linux.PINS.x86_64))
})

const dns: any = await import(pathToFileURL(join(PKG_DIR, 'src/runtime/linux-dns.mjs')).href)

test("sandbox DNS: the sandbox subnet avoids every host resolver and dockerd uses the pinned driver's gateway forwarder", () => {
  assert.deepEqual(
    dns.resolvNameservers(
      '# generated\nnameserver 10.0.2.3\nnameserver ::1\nsearch lan\n  nameserver\t1.1.1.1\n',
    ),
    ['10.0.2.3', '1.1.1.1'],
  )
  assert.deepEqual(dns.sandboxNetwork([]), { cidr: '10.0.2.0/24', dns: '10.0.2.1' })
  assert.deepEqual(dns.sandboxNetwork(['192.168.1.1']), { cidr: '10.0.2.0/24', dns: '10.0.2.1' })
  // QEMU / VirtualBox NAT: the host resolver 10.0.2.3 sits in RootlessKit's default subnet.
  assert.deepEqual(dns.sandboxNetwork(['10.0.2.3']), { cidr: '10.0.3.0/24', dns: '10.0.3.1' })
  assert.deepEqual(dns.sandboxNetwork(['10.0.2.3', '10.0.3.1']), {
    cidr: '10.0.4.0/24',
    dns: '10.0.4.1',
  })
})

test('rootless install on a NAT VM behind systemd-resolved: dockerd gets the derived --dns and RootlessKit --cidr', async () => {
  const h = host()
  h.files.set('/etc/resolv.conf', 'nameserver 127.0.0.53\noptions edns0\n')
  h.files.set('/run/systemd/resolve/resolv.conf', 'nameserver 10.0.2.3\n')
  const w = world(h)
  assert.equal((await runtime.install(w.ctx)).kind, 'ready')
  const unit = String(h.files.get(P.unit))
  // gvisor-tap-vsock answers DNS on its gateway (.1); Kovo pins that driver so `--dns` is right on every host.
  assert.match(unit, /"--dns" "10\.0\.3\.1"/)
  assert.match(unit, /^Environment="DOCKERD_ROOTLESS_ROOTLESSKIT_NET=gvisor-tap-vsock"$/m)
  assert.match(unit, /^Environment="DOCKERD_ROOTLESS_ROOTLESSKIT_FLAGS=--cidr=10\.0\.3\.0\/24"$/m)

  const bg = host({ linger: 'denied' })
  bg.files.set('/etc/resolv.conf', 'nameserver 10.0.2.3\n')
  const wb = world(bg)
  assert.equal((await runtime.install(wb.ctx)).kind, 'ready')
  const spawn = wb.calls.find(c => c.cmd === 'sh' && c.args[1].includes('nohup setsid'))!
  assert.deepEqual(spawn.args.slice(spawn.args.indexOf('--dns'), spawn.args.indexOf('--dns') + 2), [
    '--dns',
    '10.0.3.1',
  ])
  assert.equal(spawn.env.DOCKERD_ROOTLESS_ROOTLESSKIT_NET, 'gvisor-tap-vsock')
  assert.equal(spawn.env.DOCKERD_ROOTLESS_ROOTLESSKIT_FLAGS, '--cidr=10.0.3.0/24')
})

test('ensureRunning rewrites a unit an older Kovo installed so it picks up the sandbox DNS', async () => {
  const h = rebootedHost({ linger: 'yes' })
  h.files.set(P.unit, 'unit')
  h.files.set('/etc/resolv.conf', 'nameserver 10.0.2.3\n')
  const w = world(h)
  assert.equal((await runtime.ensureRunning(w.ctx)).kind, 'ready')
  assert.match(String(h.files.get(P.unit)), /"--dns" "10\.0\.3\.1"/)
  const systemctl = w.calls.filter(c => c.cmd === 'systemctl').map(c => c.args.join(' '))
  assert.ok(
    systemctl.indexOf('--user daemon-reload') <
      systemctl.indexOf('--user start kovo-docker.service'),
  )
})

/** `su - alice` from root: no XDG_RUNTIME_DIR, no user bus, no /run/user/1000, no user slice. */
function suSession(overrides: Partial<Host> = {}) {
  const h = host({ systemdUser: false, linger: 'no', env: { PATH: '/usr/bin:/bin' }, ...overrides })
  h.files.delete(XDG)
  return h
}
const spawnCall = (w: ReturnType<typeof world>) =>
  w.calls.find(c => c.cmd === 'sh' && c.args[1].includes('nohup setsid'))!

test('su session: lingering is enabled even without a user bus, and dockerd runs in the new user manager', async () => {
  const h = suSession({ lingerStartsManager: true })
  const w = world(h)
  const res = await runtime.install(w.ctx)
  assert.equal(res.kind, 'ready', JSON.stringify(res))
  assert.equal(res.dockerHost, SOCK)
  assert.ok(w.calls.some(c => c.cmd === 'loginctl' && c.args.join(' ') === 'enable-linger alice'))
  assert.equal(h.files.get(P.lingerMarker), 'alice\n')
  const spawn = spawnCall(w)
  assert.equal(spawn.env.XDG_RUNTIME_DIR, XDG)
  assert.ok(
    !spawn.args.includes('native.cgroupdriver=cgroupfs'),
    'the systemd cgroup driver has its user slice + bus',
  )
  assert.equal(h.files.get(P.engineDir), `${XDG}\n`)
})

test('su session where lingering is refused: a background dockerd with the cgroupfs driver in a Kovo-owned dir', async () => {
  const h = suSession({ linger: 'denied' })
  const w = world(h)
  const res = await runtime.install(w.ctx)
  assert.equal(res.kind, 'ready', JSON.stringify(res))
  assert.equal(res.dockerHost, `unix://${P.xdgFallback}/docker.sock`)
  const spawn = spawnCall(w)
  assert.equal(spawn.env.XDG_RUNTIME_DIR, P.xdgFallback)
  const i = spawn.args.indexOf('--exec-opt')
  assert.deepEqual(spawn.args.slice(i, i + 2), ['--exec-opt', 'native.cgroupdriver=cgroupfs'])
  assert.equal(h.files.get(P.engineDir), `${P.xdgFallback}\n`)
})

test('a live dockerd keeps answering at its recorded runtime dir after /run/user/<uid> appears', async () => {
  const h = rebootedHost({
    env: { PATH: '/usr/bin:/bin' },
    runningEngine: `unix://${P.xdgFallback}/docker.sock`,
  })
  h.files.set(P.pidfile, '4242\n')
  h.files.set(P.engineDir, `${P.xdgFallback}\n`)
  const w = world(h)
  const res = await runtime.ensureRunning(w.ctx)
  assert.equal(res.kind, 'ready', JSON.stringify(res))
  assert.equal(res.dockerHost, `unix://${P.xdgFallback}/docker.sock`)
  assert.ok(
    !w.calls.some(c => c.cmd === 'kill' || (c.cmd === 'sh' && c.args[1].includes('nohup setsid'))),
  )
})

test('runtime dir moved under a live dockerd that does not answer: Kovo stops it and restarts it at the new dir', async () => {
  const h = rebootedHost({ env: { PATH: '/usr/bin:/bin' } })
  h.files.set(P.pidfile, '4242\n')
  h.files.set(P.engineDir, `${P.xdgFallback}\n`)
  h.files.set('/proc/4242/cmdline', `${P.dockerdRootless}\0--data-root`)
  const w = world(h)
  const res = await runtime.ensureRunning(w.ctx)
  assert.equal(res.kind, 'ready', JSON.stringify(res))
  assert.equal(res.dockerHost, SOCK)
  assert.ok(w.calls.some(c => c.cmd === 'kill' && c.args.join(' ') === '-TERM 4242'))
  assert.equal(spawnCall(w).env.XDG_RUNTIME_DIR, XDG)
  assert.equal(h.files.get(P.engineDir), `${XDG}\n`)
})

test('/dev/kvm exists but is denied: the kvm-group route to the Kovo VM comes first, with the literal user name', async () => {
  const h = host({ kvm: 'EACCES', commands: new Set(['iptables', 'tar', 'apt-get']) })
  const res = await runtime.install(world(h).ctx)
  assert.equal(res.kind, 'needs_human')
  assert.match(
    res.action,
    /^Quickest: use the Kovo VM .*`sudo usermod -aG kvm alice` once, then start a new login shell \(`su - alice`\).*`kovo setup --runtime vm --json`.*Or: Run `sudo sh /,
  )
  assert.doesNotMatch(res.action, /\$USER/)

  const plain = await runtime.install(
    world(host({ commands: new Set(['iptables', 'tar', 'apt-get']) })).ctx,
  )
  assert.match(plain.action, /^Run `sudo sh /, 'no /dev/kvm: only the sandbox script')

  const stuck = host({
    kvm: 'EACCES',
    linger: 'denied',
    dockerdComesUp: false,
    dockerdLog: 'some engine error',
  })
  const blocked = await runtime.install(world(stuck).ctx)
  assert.equal(blocked.kind, 'blocked')
  assert.equal(blocked.remediation[0].command, 'kovo setup --runtime vm --json')
  assert.match(blocked.remediation[0].title, /usermod -aG kvm alice/)
})
