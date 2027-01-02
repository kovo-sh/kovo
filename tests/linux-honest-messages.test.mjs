// Three Linux messages say what is true: a missing /dev/kvm blames the firmware only when the processor offers no
// virtualization, the kvm group advice works without sudo, and an uninstall that leaves only packages asks for nothing.
// Commands are fakes, and system files are fakes or stubs over a temp home: no Docker, network, root or real home.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import fsp from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const { kvmGroupSteps, probeKvm } = await load('runtime/linux-kvm.mjs')
const { runtimeChoiceDeps } = await load('setup-runtime.mjs')
const { runCli } = await load('cli.mjs')

const RELEASE = '6.12.0-default'
const MODULES = `/lib/modules/${RELEASE}`
const FIRMWARE =
  'This machine has no /dev/kvm: hardware virtualization is off in the firmware (BIOS/UEFI) settings or ' +
  'not offered to this machine.'
const enoent = path => Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })

const exec = commands => async (cmd, args) => {
  if (cmd === 'uname') return { code: 0, stdout: `${RELEASE}\n`, stderr: '' }
  if (cmd === 'id') return { code: 0, stdout: args[0] === '-u' ? '1000\n' : 'ana\n', stderr: '' }
  return { code: commands.includes(args.at(-1)) ? 0 : 1, stdout: '', stderr: '' }
}

function kvmHost({ files = {}, commands = ['sudo'], open = 'ENOENT' } = {}) {
  return {
    env: {},
    exec: exec(commands),
    fs: {
      readFile: async path => {
        if (path in files) return files[path]
        throw enoent(path)
      },
      open: async () => {
        throw Object.assign(new Error(open), { code: open })
      },
    },
  }
}

const cpu = flag => `processor\t: 0\nflags\t\t: fpu ${flag} sse2\nvmx flags\t: vnmi\n`
const dep = name => `kernel/arch/x86/kvm/${name}.ko.zst: kernel/arch/x86/kvm/kvm.ko.zst\n`
const reasonOf = async options => {
  const result = await probeKvm(kvmHost(options))
  assert.equal(result.kind, 'no_kvm')
  return result.reason
}

test('a kernel package without the KVM module is named as the cause, not the firmware', async () => {
  for (const flag of ['vmx', 'svm']) {
    const files = { '/proc/cpuinfo': cpu(flag), [`${MODULES}/modules.dep`]: dep('other') }
    const suse = await reasonOf({
      files: { ...files, '/etc/os-release': 'ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n' },
    })
    assert.match(suse, /processor supports virtualization/)
    assert.match(
      suse,
      /no KVM module loaded.*kernel package \(6\.12\.0-default\) does not include one/,
    )
    assert.match(suse, /Optional.*full kernel package \(kernel-default\).*restart/)
    assert.doesNotMatch(suse, /BIOS/)

    const other = await reasonOf({ files: { ...files, '/etc/os-release': 'ID=arch\n' } })
    assert.match(other, /the distro's full kernel package/)
    assert.doesNotMatch(other, /kernel-default|BIOS/)
  }
})

test('an installed KVM module that is not loaded gets its load command, with or without sudo', async () => {
  for (const [flag, file, name] of [
    ['vmx', 'kvm-intel', 'kvm_intel'],
    ['svm', 'kvm-amd', 'kvm_amd'],
  ]) {
    const files = { '/proc/cpuinfo': cpu(flag), [`${MODULES}/modules.dep`]: dep(file) }
    const sudo = await reasonOf({ files })
    assert.ok(sudo.includes(`KVM module (${name}) is not loaded. Optional`), sudo)
    assert.ok(sudo.includes(`\`sudo modprobe ${name}\``), sudo)
    assert.ok((await reasonOf({ files, commands: [] })).includes(`\`su - -c 'modprobe ${name}'\``))
  }
})

test('KVM in the running kernel, or its module files gone after an update, is said as such', async () => {
  const cpuinfo = { '/proc/cpuinfo': cpu('vmx') }
  for (const files of [
    { '/proc/modules': 'kvm_intel 434176 0 - Live 0x0\n' },
    { [`${MODULES}/modules.builtin`]: 'kernel/arch/x86/kvm/kvm-intel.ko\n' },
  ])
    assert.match(
      await reasonOf({ files: { ...cpuinfo, ...files } }),
      /although the running kernel has KVM/,
    )
  assert.match(await reasonOf({ files: cpuinfo }), /module files are not on this computer.*restart/)
})

test('without the processor flags the firmware text stays', async () => {
  assert.equal(await reasonOf({ files: { '/proc/cpuinfo': cpu('hypervisor') } }), FIRMWARE)
  assert.equal(await reasonOf(), FIRMWARE)
})

test('the kvm group advice uses su on a computer without sudo', async () => {
  assert.equal(
    await kvmGroupSteps(kvmHost({ commands: [] }), 'ana'),
    "have an admin run `su - -c 'usermod -aG kvm ana'` once, then start a new login shell (`su - ana`)",
  )
  assert.match(await kvmGroupSteps(kvmHost(), 'ana'), /`sudo usermod -aG kvm ana`/)
  const denied = await reasonOf({ commands: [], open: 'EACCES' })
  assert.match(denied, /`su - -c 'usermod -aG kvm /)
  assert.doesNotMatch(denied, /sudo/)
})

/** Replace `node:fs/promises` functions for every module of the CLI until the test ends. */
function stubFs(t, stubs) {
  for (const [name, stub] of Object.entries(stubs)) t.mock.method(fsp, name, stub(fsp[name]))
  syncBuiltinESMExports()
  t.after(() => {
    t.mock.restoreAll()
    syncBuiltinESMExports()
  })
}

test("setup's own KVM check runs its commands through the CLI and gives the same advice", async t => {
  stubFs(t, {
    open: () => async () => {
      throw Object.assign(new Error('denied'), { code: 'EACCES' })
    },
  })
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-honest-kvm-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const result = await runtimeChoiceDeps.probeKvm({
    env: {},
    homedir,
    runner: exec([]),
    err: () => {},
  })
  assert.match(result.reason, /`su - -c 'usermod -aG kvm /)
})

/** `kovo uninstall --purge --json` on a host whose root script installed uidmap; `etc` are the system files it left. */
async function purge(t, etc) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-honest-uninstall-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  mkdirSync(join(home, '.kovo', 'run'), { recursive: true })
  writeFileSync(join(home, '.kovo', 'run', 'root-packages.txt'), 'apt-get:uidmap\n')
  stubFs(t, {
    access: real => async path => {
      if (!String(path).startsWith('/etc/')) return real(path)
      if (!etc.includes(path)) throw enoent(path)
    },
  })
  let stdout = ''
  await runCli(['uninstall', '--purge', '--json'], {
    env: {},
    homedir: home,
    platform: 'linux',
    runner: async (cmd, args) =>
      cmd === 'sh' && args[1].startsWith('dpkg -s uidmap ')
        ? { code: 0, stdout: '', stderr: '' }
        : exec(['sudo'])(cmd, args),
    stdout: text => {
      stdout += text
    },
  })
  assert.ok(!existsSync(join(home, '.kovo')))
  return { envelope: JSON.parse(stdout), home, script: join(home, '.kovo-uninstall-root.sh') }
}

const OFFER = 'uidmap: run `sudo apt-get remove uidmap` if nothing else needs it'

test('an uninstall that leaves only packages is ok, writes no script and offers each removal', async t => {
  const { envelope, script } = await purge(t, [])
  assert.equal(envelope.status, 'ok', JSON.stringify(envelope))
  assert.deepEqual(envelope.remediation, [])
  assert.ok(!existsSync(script))
  assert.ok(envelope.data.message.includes('Optional: '), envelope.data.message)
  assert.ok(envelope.data.message.includes(OFFER), envelope.data.message)
})

test('an uninstall that leaves a sysctl file still needs the script, with the package optional', async t => {
  const file = '/etc/sysctl.d/99-kovo-user-max_user_namespaces.conf'
  const { envelope, home, script } = await purge(t, [file])
  assert.equal(envelope.status, 'needs_human', JSON.stringify(envelope))
  assert.equal(envelope.remediation[0].command, `sudo sh ${script}`)
  assert.ok(envelope.remediation[0].message.includes(file))
  // The random name of the home can spell the word.
  assert.doesNotMatch(envelope.remediation[0].message.replaceAll(home, '~'), /uidmap/)
  assert.ok(envelope.data.message.includes(OFFER), envelope.data.message)
  const text = readFileSync(script, 'utf8')
  assert.ok(text.includes(`\nrm -f ${file}\n`), text)
  assert.match(text, /^# apt-get remove uidmap {2}# uncomment/m)
})
