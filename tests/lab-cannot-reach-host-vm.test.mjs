// An app under test cannot connect to the machine its containers run on: Kovo's VM on Linux and macOS, WSL on Windows (which
// Kovo shares with the user's other distros), and the network of Kovo's rootless Docker. The rules are there before Docker
// starts its first container and after every restart, and Kovo's gate, name lookups and published ports still work.
// Hermetic: the real scripts run under `sh` in a temp folder with fake firewall programs that keep the rules, and the test
// then judges packets by those rules.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  guestWallCommand,
  guestWallScript,
  labWallScript,
} from '../packages/cli/src/runtime/lab-wall.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux.mjs'
import { restartEngine, startEngine } from '../packages/cli/src/runtime/linux-engine.mjs'
import * as macos from '../packages/cli/src/runtime/macos.mjs'
import * as windows from '../packages/cli/src/runtime/windows.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = (stderr, code = 1) => ({ code, stdout: '', stderr })

/** Fake firewall programs: a rule set is a file in $ROOT, a jump from INPUT a line in another. */
const FIREWALL = {
  restore: tool => `cat >"$ROOT/${tool}.rules"`,
  tables: tool => `
[ "$1" = -w ] && shift
case "$1" in
  -C) shift 2; grep -qxF -- "$*" "$ROOT/${tool}.jumps" 2>/dev/null ;;
  -I) shift 3; echo "$*" >>"$ROOT/${tool}.jumps" ;;
  *) exit 64 ;;
esac`,
}
const TABLES = ['iptables', 'ip6tables']

/** A machine in a temp folder. `nics`: its network devices; `route`: the device of its default route. */
function machine(t, { nics = ['eth0'], route = 'eth0', tools = TABLES, init = 'openrc' } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lab-wall-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const bin = join(root, 'bin')
  for (const dir of ['bin', 'proc/net', 'etc/init.d', 'etc/systemd/system', 'usr/local/sbin'])
    mkdirSync(join(root, dir), { recursive: true })
  for (const nic of nics) mkdirSync(join(root, 'sys/class/net', nic, 'device'), { recursive: true })
  mkdirSync(join(root, 'sys/class/net/br-0a1b2c'), { recursive: true })
  const routes =
    route === null ? '' : `${route}\t00000000\t0202000A\t0003\n${route}\t0002000A\t00000000\t0001\n`
  writeFileSync(join(root, 'proc/net/route'), `Iface\tDestination\tGateway\tFlags\n${routes}`)
  writeFileSync(join(root, 'proc/net/if_inet6'), '')
  const program = (name, body) =>
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
  for (const tool of tools.filter(name => name !== 'nft')) {
    program(tool, FIREWALL.tables(tool))
    program(`${tool}-restore`, FIREWALL.restore(tool))
  }
  if (tools.includes('nft')) program('nft', 'cat >"$ROOT/nft.rules"')
  if (init === 'openrc') program('rc-update', 'echo "rc-update $*" >>"$ROOT/init"')
  else program('systemctl', 'echo "systemctl $*" >>"$ROOT/init"')
  // Only these: never a firewall program of the computer that runs the test.
  for (const name of ['cat', 'chmod', 'mv', 'mkdir', 'grep', 'sh'])
    program(name, `exec ${which(name)} "$@"`)
  const read = path => (existsSync(join(root, path)) ? readFileSync(join(root, path), 'utf8') : '')
  const mapped = text =>
    text
      .replace('PATH="$PATH:/usr/sbin:/sbin"', ':')
      .replace(/(?<![\w/])\/(etc|proc|sys|usr\/local)\//g, `${root}/$1/`)
  return {
    ...{ root, bin, read, program },
    sh: script => {
      const env = { PATH: bin, ROOT: root }
      return spawnSync(which('sh'), [], { env, input: mapped(script), encoding: 'utf8' })
    },
    /** The firewall forgets its rules when the machine restarts; its files stay. */
    restart: () => {
      for (const tool of TABLES)
        for (const kind of ['rules', 'jumps'])
          rmSync(join(root, `${tool}.${kind}`), { force: true })
    },
  }
}

/** Where this computer keeps a program. @param {string} name */
const which = name =>
  ['/usr/bin', '/bin'].map(dir => join(dir, name)).find(path => existsSync(path)) ?? name

/** Does a rule or jump (`-i br-+ -s 10.0.0.0/8 -p tcp --dport 53 ...`) match the packet? Fails on an option it does not know. */
function matches(rule, packet) {
  const words = rule.split(' ').filter(Boolean)
  for (let i = 0; i < words.length; i += 2) {
    const [option, value] = [words[i], words[i + 1]]
    const known = {
      '-i': () =>
        value.endsWith('+') ? packet.from.startsWith(value.slice(0, -1)) : packet.from === value,
      '-s': () => value === '10.0.0.0/8' && packet.source.startsWith('10.'),
      '-p': () => value === packet.protocol,
      '--dport': () => Number(value) === packet.port,
      '--icmpv6-type': () => Number(value) === packet.type,
      '--ctstate': () => value.split(',').includes(packet.state),
      '-m': () => value === 'conntrack',
    }[option]
    assert.ok(known, `unknown option ${option} in: ${rule}`)
    if (!known()) return false
  }
  return true
}

/** What the machine does with a new packet that is addressed to the machine itself. */
function verdict(host, packet, tool = 'iptables') {
  const p = { protocol: 'tcp', source: '10.75.202.9', state: 'NEW', ...packet }
  const jumps = host
    .read(`${tool}.jumps`)
    .split('\n')
    .filter(Boolean)
    .map(line => line.replace(/-j KOVO-LABS$/, ''))
  if (!jumps.some(jump => matches(jump, p))) return 'accept'
  const [table, chain, ...rules] = host.read(`${tool}.rules`).trimEnd().split('\n')
  assert.deepEqual([table, chain, rules.pop()], ['*filter', ':KOVO-LABS - [0:0]', 'COMMIT'])
  for (const rule of rules) {
    const [, match, target] = /^-A KOVO-LABS (.*)-j (RETURN|DROP)$/.exec(rule)
    if (matches(match, p)) return target === 'DROP' ? 'drop' : 'accept'
  }
  return 'accept'
}

/** The lab cannot connect to the machine; what Kovo needs still works. @param {string} bridge the lab network's bridge */
function assertClosed(host, bridge = 'br-0a1b2c') {
  const jumps = TABLES.map(tool => host.read(`${tool}.jumps`).split('\n').length - 1)
  assert.deepEqual(jumps, [1, 1], 'one jump each, however often the rules are put up')
  for (const port of [22, 80, 2375, 5432, 8000])
    assert.equal(verdict(host, { from: bridge, port }), 'drop', `port ${port}`)
  assert.equal(verdict(host, { from: bridge, port: 22 }, 'ip6tables'), 'drop')
  assert.equal(verdict(host, { from: bridge, protocol: 'icmp' }), 'drop')
  for (const protocol of ['udp', 'tcp'])
    assert.equal(verdict(host, { from: bridge, protocol, port: 53 }), 'accept', 'DNS')
  // The answers of a container whose published port the machine relays.
  assert.equal(verdict(host, { from: bridge, port: 40000, state: 'ESTABLISHED' }), 'accept')
  assert.equal(
    verdict(host, { from: bridge, protocol: 'ipv6-icmp', type: 135 }, 'ip6tables'),
    'accept',
  )
  // Kovo's own ssh login, and the machine talking to itself.
  assert.equal(verdict(host, { from: 'eth0', source: '10.0.2.2', port: 22 }), 'accept')
  assert.equal(verdict(host, { from: 'lo', source: '127.0.0.1', port: 8000 }), 'accept')
}

const done = result => assert.equal(result.status, 0, result.stderr)

for (const init of ['openrc', 'systemd']) {
  test(`a VM Kovo owns (${init}) is closed at once, and by a boot service before Docker at every later start`, t => {
    const vm = machine(t, { init })
    done(vm.sh(guestWallScript()))
    assertClosed(vm)
    assertClosed(vm, 'any-name-a-lab-file-gives')
    assertClosed(vm, 'docker0')
    done(vm.sh(guestWallScript()))
    assertClosed(vm)

    vm.restart()
    assert.equal(verdict(vm, { from: 'br-0a1b2c', port: 22 }), 'accept')
    const service = vm.read(
      init === 'openrc' ? 'etc/init.d/kovo-lab-wall' : 'etc/systemd/system/kovo-lab-wall.service',
    )
    assert.match(service, init === 'openrc' ? /^ {2}before docker$/m : /^Before=docker\.service$/m)
    assert.match(
      vm.read('init'),
      init === 'openrc'
        ? /^rc-update add kovo-lab-wall default$/m
        : /^systemctl enable --quiet kovo-lab-wall\.service$/m,
    )
    const start = /^(?: {2}|ExecStart=)(\S*\/usr\/local\/sbin\/kovo-lab-wall)$/m.exec(service)[1]
    done(vm.sh(`${start}\n`))
    assertClosed(vm)
  })
}

test('without a network device to spare the script fails and leaves Kovo its way in', t => {
  const vm = machine(t, { nics: [], route: null })
  assert.notEqual(vm.sh(labWallScript('machine')).status, 0)
  assert.equal(verdict(vm, { from: 'eth0', port: 22 }), 'accept')
})

test('on Windows only the labs are closed off: other distros share the network with Kovo', t => {
  const wsl = machine(t)
  done(wsl.sh(labWallScript('labs')))
  done(wsl.sh(labWallScript('labs')))
  assertClosed(wsl)
  for (const packet of [
    { from: 'br-9f8e7d', source: '172.18.0.4', port: 5432 }, // the user's Docker in another distro
    { from: 'cni0', source: '10.42.0.7', port: 6443 }, // their Kubernetes
    { from: 'eth1', source: '10.1.2.3', port: 22 }, // their network
  ])
    assert.equal(verdict(wsl, packet), 'accept', packet.from)
})

test('a rootless engine without iptables gets the same rules from nft, replaced in one step', t => {
  const host = machine(t, { nics: [], route: 'tap0', tools: ['nft'] })
  done(host.sh(labWallScript('machine')))
  const rules = host.read('nft.rules')
  assert.match(
    rules,
    /^table inet kovo_labs\ndelete table inet kovo_labs\ntable inet kovo_labs \{$/m,
  )
  const chain = /policy accept;\n([\s\S]*?)\n {2}\}/
    .exec(rules)[1]
    .split('\n')
    .map(line => line.trim())
  assert.deepEqual(chain, [
    'iifname { "lo", "tap0",  } accept',
    'ct state established,related accept',
    'udp dport 53 accept',
    'tcp dport 53 accept',
    'icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept',
    'drop',
  ])
})

// ---- Each engine puts them up at the right moment

test('Windows: the rules are up before dockerd is started, every time, and without them it is not started', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-lab-wall-win-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const did = []
  let works = true
  const ctx = {
    ...{
      homedir: () => home,
      fs: fsp,
      log: () => {},
      interactive: false,
      arch: 'x64',
      notice: () => {},
      sleep: async () => {},
    },
    exec: async (cmd, args, opts) => {
      if (cmd === 'docker') return fail('no Docker Desktop')
      if (cmd === 'wsl' && args[0] === '--list') return ok('kovo\r\n')
      if (opts?.input === labWallScript('labs')) {
        did.push('rules')
        return works ? ok() : fail('iptables-restore: not found', 127)
      }
      if (args.at(-1)?.includes('kovo-dockerd-up')) did.push('dockerd')
      return ok()
    },
  }
  assert.equal((await windows.ensureRunning(ctx)).kind, 'ready')
  assert.equal((await windows.install(ctx)).kind, 'ready')
  assert.deepEqual(did, ['rules', 'dockerd', 'rules', 'dockerd'])
  works = false
  const told = await windows.ensureRunning(ctx)
  assert.equal(told.kind, 'blocked')
  assert.match(told.reason, /iptables-restore: not found/)
  assert.deepEqual(did.slice(4), ['rules'])
})

test('macOS: Kovo’s own Colima VM gets them whenever it is made ready; a VM the user runs is not touched', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-lab-wall-mac-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const paths = macos.macPaths({ homedir: () => home, env: {} })
  let calls = []
  let result = ok()
  const ctx = {
    ...{ homedir: () => home, env: {}, fs: fsp, log: () => {}, interactive: false },
    exec: async (cmd, args) => {
      if (cmd === 'docker' && args[0] === 'context') return fail('no context')
      if (cmd !== paths.colima) return ok('ok')
      calls.push(args)
      return args.at(-1) === guestWallCommand() ? result : ok('kovo-chromium-userns: present\n')
    },
  }
  const put = path => {
    mkdirSync(join(path, '..'), { recursive: true })
    writeFileSync(path, '')
  }
  const closes = () => calls.filter(args => args.at(-1) === guestWallCommand())

  put(join(home, '.docker', 'run', 'docker.sock'))
  assert.equal((await macos.ensureRunning(ctx)).engine, 'Docker Desktop')
  assert.deepEqual(calls, [])

  put(paths.kovoSocket)
  assert.equal((await macos.ensureRunning(ctx)).kind, 'ready')
  assert.deepEqual(
    closes().map(args => args.slice(0, -1)),
    [['ssh', '--profile', 'kovo', '--', 'sudo', 'sh', '-c']],
  )
  calls = []
  result = fail('iptables: Permission denied\n')
  const told = await macos.ensureRunning(ctx)
  assert.equal(told.kind, 'blocked')
  assert.match(
    told.reason,
    /could not close its Colima VM to the apps under test: exit 1: iptables: Permission denied/,
  )
})

test('rootless Docker: every start of dockerd, also one by systemd itself, first closes the network of its containers', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-lab-wall-rootless-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const p = linuxPaths(home)
  const ctx = {
    ...{
      homedir: home,
      env: { XDG_RUNTIME_DIR: join(home, 'xdg') },
      fs: fsp,
      log: () => {},
      sleep: async () => {},
      interactive: false,
    },
    exec: async (cmd, args) => (cmd === 'loginctl' && args[0] === 'show-user' ? ok('yes\n') : ok()),
  }
  const program = join(p.bin, 'kovo-dockerd')
  for (const start of [startEngine, restartEngine]) {
    rmSync(program, { force: true })
    assert.equal((await start(ctx, { user: 'ana', uid: '1000' })).mode, 'systemd')
    // dockerd-rootless.sh runs `$DOCKERD` in the namespaces RootlessKit made.
    assert.ok(readFileSync(p.unit, 'utf8').includes(`Environment="DOCKERD=${program}"`))
    assert.ok(existsSync(program))
  }
  assert.equal(readFileSync(join(p.bin, 'kovo-lab-wall'), 'utf8'), labWallScript('machine'))

  const host = machine(t)
  const state = join(host.root, 'state')
  mkdirSync(state)
  writeFileSync(join(state, 'netns'), '')
  writeFileSync(join(p.bin, 'dockerd'), '#!/bin/sh\necho "dockerd $*" >>"$ROOT/did"\n', {
    mode: 0o755,
  })
  for (const works of [true, false]) {
    host.program('nsenter', `echo "nsenter $*" >>"$ROOT/did"; exit ${works ? 0 : 1}`)
    const env = { PATH: host.bin, ROOT: host.root, ROOTLESSKIT_STATE_DIR: state }
    const run = spawnSync(program, ['--data-root', '/d'], { env, encoding: 'utf8' })
    assert.equal(run.status, 0, run.stderr)
    assert.equal(
      run.stderr.includes('containers can still reach'),
      !works,
      'the log says when it did not work',
    )
  }
  const both = [`nsenter -n${state}/netns sh ${p.bin}/kovo-lab-wall`, 'dockerd --data-root /d']
  assert.deepEqual(host.read('did').trimEnd().split('\n'), [...both, ...both])
})
