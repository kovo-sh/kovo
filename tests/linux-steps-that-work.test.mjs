// Kovo never offers an admin step that cannot work: a package install on a read-only system, a script inside a container
// that lacks the user ids, a kvm group change that changes nothing. And the password dialog says whose password it wants.
// Commands and system files are fakes; scripts run in a real shell over a temp dir: no Docker, network, root or real home.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { after } from 'node:test'
import { pathToFileURL } from 'node:url'

const RUNTIME = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src', 'runtime')
const load = file => import(pathToFileURL(join(RUNTIME, file)).href)
const linux = await load('linux.mjs')
const { hostFixes, writeRootUninstall } = await load('linux-root-fixes.mjs')
const { kvmGroupSteps, probeKvm, recordKvmGroupAsk } = await load('linux-kvm.mjs')
const { kvmGroupRoute } = await load('linux-session.mjs')

/** A computer that systemd runs, with the network device its sandbox needs. */
const SYSTEM = { '/run/systemd/system': '', '/dev/net/tun': '' }
const IDENT = { user: 'ana', uid: '1000' }
const UIDMAP = ['newuidmap', 'newgidmap']
const FEDORA = { '/etc/os-release': 'ID=fedora\n' }
const IDS = { '/etc/subuid': 'ana:100000:65536\n', '/etc/subgid': 'ana:100000:65536\n' }
const mount = (point, options, superOptions = 'rw') =>
  `60 1 0:35 / ${point} ${options} shared:1 - btrfs /dev/vda3 ${superOptions}\n`
const mounts = text => ({ '/proc/self/mountinfo': text })
const READ_ONLY = mounts(mount('/', 'rw') + mount('/usr', 'ro,relatime'))
const OSTREE = { ...FEDORA, ...READ_ONLY, '/run/ostree-booted': '' }
/** The id map of a rootless Podman container (Toolbx, Distrobox): 65536 ids in all. */
const MAP = '0 1 1000\n1000 0 1\n1001 1001 64535\n'
const IN_CONTAINER = { '/proc/self/uid_map': MAP, '/proc/self/gid_map': MAP }
const TOOLBX = { ...FEDORA, ...IN_CONTAINER, '/run/.containerenv': '' }

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = { code: 1, stdout: '', stderr: '' }

/** Kovo's start lock is a real file, so the home of the fakes is a real folder. */
const FAKE_HOME = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-fake-home-')))
after(() => rmSync(FAKE_HOME, { recursive: true, force: true }))

/** `kvm`: what opening /dev/kvm gives ('usable' or an error code); `installed`: packages rpm finds. */
function fakeHost({ commands = [], files = {}, env = {}, kvm = 'ENOENT', installed = [] } = {}) {
  const contents = new Map(Object.entries({ ...SYSTEM, ...files }))
  const read = async path => {
    if (contents.has(path)) return contents.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const ctx = {
    homedir: FAKE_HOME,
    env: { PATH: '/usr/bin', ...env },
    interactive: false,
    log: () => {},
    sleep: async () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      readFile: read,
      readdir: read,
      access: async path => void (await read(path)),
      open: async () => {
        if (kvm === 'usable') return { close: async () => {} }
        throw Object.assign(new Error(kvm), { code: kvm })
      },
      mkdir: async () => {},
      chmod: async () => {},
      writeFile: async (path, text) => void contents.set(path, text),
      rm: async path => void contents.delete(path),
    },
    exec: async (cmd, args) => {
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok(args[0] === '-r' ? '6.12.0\n' : 'x86_64\n')
      if (cmd === 'loginctl' && args.includes('--property=Display')) return ok('2\n')
      if (cmd === 'loginctl' && args[0] === 'show-session')
        return ok('Remote=no\nActive=yes\nLockedHint=no\nIdleHint=no\nSeat=seat0\n')
      // The desktop's password dialog is registered with polkit for this session.
      if (cmd === 'busctl' && args.includes('RegisterAuthenticationAgent'))
        return {
          ...failed,
          stderr: 'Call failed: An authentication agent already exists for the given subject',
        }
      if (cmd !== 'sh') return failed
      const there = commands.includes(args.at(-1))
      return there || installed.some(pkg => args[1].includes(`rpm -q ${pkg} `)) ? ok() : failed
    },
  }
  return { ctx, contents, p: linux.linuxPaths(ctx.homedir, {}) }
}

test('read-only /usr that rpm-ostree runs: the script layers the package with rpm-ostree, never dnf', async () => {
  const commands = [...UIDMAP, 'dnf', 'rpm-ostree', 'sudo']
  const { ctx, contents, p } = fakeHost({
    commands,
    files: { ...OSTREE, ...IDS },
    installed: ['nftables'],
  })
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'needs_human', JSON.stringify(result))
  const script = contents.get(p.enableScript)
  assert.match(
    script,
    /^rpm-ostree install --idempotent --allow-inactive --assumeyes --apply-live nftables$/m,
  )
  // The random name of the home can spell the word; `dnf5` has to be found too, so no `\b`.
  assert.doesNotMatch(script.replaceAll(FAKE_HOME, '~'), /dnf/)
  assert.equal(spawnSync('sh', ['-n'], { input: script }).status, 0, 'the script parses')
  const undo = 'run `sudo rpm-ostree uninstall nftables` if nothing else needs it, then restart'
  assert.equal(result.script.changes[0].undo, undo)

  contents.set(p.rootLedger, 'rpm-ostree:nftables\n') // the script ran
  assert.deepEqual((await writeRootUninstall(ctx)).packages, [{ name: 'nftables', remove: undo }])
})

test('every way /usr can be read-only is seen, and a writable one keeps dnf', async () => {
  const commands = [...UIDMAP, 'dnf', 'rpm-ostree']
  for (const [text, ledger] of [
    [mount('/', 'ro'), 'rpm-ostree:nftables'],
    [mount('/', 'rw', 'ro,lowerdir=/x'), 'rpm-ostree:nftables'],
    [mount('/usr', 'rw') + mount('/usr', 'ro'), 'rpm-ostree:nftables'],
    [mount('/', 'rw') + mount('/boot', 'ro'), 'dnf:nftables'],
    [mount('/', 'ro') + mount('/usr', 'rw'), 'dnf:nftables'],
    ['', 'dnf:nftables'],
  ]) {
    const { ctx } = fakeHost({ commands, files: { ...OSTREE, ...IDS, ...mounts(text) } })
    const { steps } = await hostFixes(ctx, IDENT)
    assert.deepEqual(
      steps.map(step => step.ledger),
      [ledger],
      text,
    )
  }
})

test('any other read-only system: an administrator installs the programs, and the script does only the /etc steps', async () => {
  for (const [commands, files] of [
    [['dnf', 'sudo'], OSTREE],
    [['dnf', 'rpm-ostree', 'sudo'], { ...FEDORA, ...READ_ONLY }],
    [['pacman', 'sudo'], { ...READ_ONLY, '/etc/os-release': 'ID=arch\n' }],
  ]) {
    const { ctx, contents, p } = fakeHost({ commands, files })
    const result = await linux.install(ctx)
    assert.equal(result.kind, 'blocked', JSON.stringify(result))
    assert.match(
      result.reason,
      /\(\/usr\) are read-only.*an administrator.*has to install.*nftables/,
    )
    assert.doesNotMatch(result.reason, /does not know this distro/)
    assert.equal(result.remediation[0].command, null)
    const script = contents.get(p.enableScript)
    assert.match(script, /^echo ana:100000:65536 >> \/etc\/subuid$/m)
    assert.doesNotMatch(script, /dnf|pacman|rpm-ostree/)
  }
})

test('only the id ranges are missing on a read-only system: the script adds them', async () => {
  const { ctx, contents, p } = fakeHost({
    commands: [...UIDMAP, 'nft', 'dnf', 'sudo'],
    files: { ...FEDORA, ...READ_ONLY },
  })
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'needs_human', JSON.stringify(result))
  assert.equal(result.script.changes.length, 2)
  assert.match(contents.get(p.enableScript), />> \/etc\/subgid$/m)
})

test('inside a container without KVM: a plain message, no script and no password', async () => {
  for (const [files, where] of [
    [TOOLBX, /\/run\/\.containerenv/],
    [{ ...TOOLBX, ...IDS }, /\/run\/\.containerenv/],
    [{ ...IN_CONTAINER, '/.dockerenv': '' }, /\/\.dockerenv/],
    [IN_CONTAINER, /only some of the user ids/],
  ]) {
    for (const kvm of ['ENOENT', 'EACCES']) {
      const { ctx, contents, p } = fakeHost({ commands: ['dnf', 'sudo'], files, kvm })
      const result = await linux.install(ctx)
      assert.equal(result.kind, 'blocked', JSON.stringify(result))
      assert.match(result.reason, /^Kovo runs inside a container/)
      assert.match(result.reason, where)
      assert.match(result.remediation[0].title, /normal terminal of this computer.*`kovo setup`/)
      assert.ok(result.remediation.every(({ command }) => command === null))
      assert.ok(!contents.has(p.enableScript))
      assert.doesNotMatch(JSON.stringify(result), /sudo|password|administrator/)
      assert.equal((await linux.detect(ctx)).reason, result.reason)
    }
  }
})

test('a container goes on as before with KVM, with ids that it has, or with every id of the computer', async () => {
  const inside = 'ana:2000:60000\n'
  const full = '         0          0 4294967295\n'
  for (const { files, kvm } of [
    { files: TOOLBX, kvm: 'usable' },
    { files: { ...TOOLBX, '/etc/subuid': inside, '/etc/subgid': inside } },
    { files: { ...TOOLBX, '/proc/self/uid_map': full, '/proc/self/gid_map': full } },
  ]) {
    const { ctx } = fakeHost({ commands: ['dnf', 'sudo'], files, kvm })
    assert.equal((await linux.install(ctx)).kind, 'needs_human', JSON.stringify(files))
  }
})

test('inside a container nobody is asked for the kvm group or a kernel module', async () => {
  for (const kvm of ['ENOENT', 'EACCES']) {
    const { ctx, contents, p } = fakeHost({
      commands: ['sudo'],
      kvm,
      files: { ...TOOLBX, '/proc/cpuinfo': 'flags\t: vmx\n' },
    })
    const { kind, reason } = await probeKvm(ctx)
    assert.equal(kind, 'no_kvm')
    assert.match(reason, /inside a container .*cannot use \/dev\/kvm/)
    assert.doesNotMatch(reason, /admin|sudo/)
    assert.deepEqual(await kvmGroupRoute(ctx, 'ana'), { kind: 'none' })
    await recordKvmGroupAsk(ctx, 'ana')
    assert.ok(!contents.has(p.kvmGroupAsked))
  }
})

/** Run the advised command with a `usermod` that, like the real one, only knows the groups in /etc/group. */
async function runGroupStep(t, { commands, works = true }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kvm-group-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [etc, usr] = [join(dir, 'etc-group'), join(dir, 'usr-group')]
  writeFileSync(etc, 'root:x:0:\nqemu-kvm:x:5:ana\n')
  writeFileSync(usr, 'kvm:x:36:qemu\ntty:x:5:\n')
  const { ctx } = fakeHost({
    commands,
    files: { '/etc/group': 'root:x:0:\n', '/usr/lib/group': 'kvm:x:36:\n' },
  })
  const advice = await kvmGroupSteps(ctx, 'ana')
  const command = /^have an admin run `(.+)` once, then start a new login shell/.exec(advice)[1]
  const stubs = [
    'sudo() { "$@"; }',
    'su() { shift 2; eval "$1"; }',
    'sh() { ( eval "$2" ); }',
    `usermod() { ${works ? `sed -i 's/^kvm:.*/&,ana/' '${etc}'` : ':'}; }`,
    `id() { echo "ana qemu-kvm $(grep -q '^kvm:.*ana' '${etc}' && echo kvm)"; }`,
  ].join('\n')
  const line = command.replaceAll('/etc/group', etc).replaceAll('/usr/lib/group', usr)
  const run = () => spawnSync('/bin/sh', ['-c', `${stubs}\n${line}`], { encoding: 'utf8' })
  return { run, groups: () => readFileSync(etc, 'utf8') }
}

test('a kvm group that is only in /usr/lib/group is copied first, once, and the result is checked', async t => {
  for (const commands of [['sudo'], []]) {
    const step = await runGroupStep(t, { commands })
    for (let i = 0; i < 2; i++) {
      const ran = step.run()
      assert.equal(ran.status, 0, ran.stderr)
      assert.match(ran.stdout, /^Kovo: done\. Now start a new login shell\.$/m)
    }
    assert.equal(step.groups().match(/^kvm:/gm).length, 1)
    assert.doesNotMatch(step.groups(), /^tty:/m)
  }
  const silent = (await runGroupStep(t, { commands: ['sudo'], works: false })).run()
  assert.equal(silent.status, 1)
  assert.match(silent.stderr, /still not in the kvm group/)
})

test('a kvm group in /etc/group keeps the short command', async () => {
  const group = 'kvm:x:36:\n'
  const { ctx } = fakeHost({
    commands: ['sudo'],
    files: { '/etc/group': group, '/usr/lib/group': group },
  })
  assert.match(await kvmGroupSteps(ctx, 'ana'), /`sudo usermod -aG kvm ana`/)
})

test("the password dialog text asks for an administrator's password and says what happens; the script says it is done", async t => {
  const { ctx, contents, p } = fakeHost({
    commands: [...UIDMAP, 'nft', 'pkexec', 'sudo'],
    env: { WAYLAND_DISPLAY: 'wayland-0' },
  })
  const { action } = await linux.install(ctx)
  assert.match(
    action,
    /^Run `pkexec sh [^`]+` \(with one password dialog, which asks for an administrator's password and then makes only the listed/,
  )

  const dir = mkdtempSync(join(tmpdir(), 'kovo-script-done-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const script = contents.get(p.enableScript).replaceAll('/etc/', `${dir}/`)
  const ran = spawnSync('/bin/sh', ['-c', script], { encoding: 'utf8' })
  assert.equal(ran.status, 0, ran.stderr)
  assert.match(ran.stdout, /^Kovo: done\. Go back to your coding agent\.[^\n]*kovo setup[^\n]*\n$/)
})
