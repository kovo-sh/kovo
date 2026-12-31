// A system update that replaces the running kernel (Arch, `pacman -Syu`) removes its module folder: no root script can load
// a module any more, so setup asks for a computer restart and goes on after it. Commands and files are fakes: no Docker,
// network, root or real home is used.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { after } from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const linux = await load('runtime/linux.mjs')
const { hostFixes, needsHuman } = await load('runtime/linux-root-fixes.mjs')
const { preflight } = await load('preflight.mjs')
const { managedEngineError } = await load('stack.mjs')

const OLD = '6.17.1-arch1-1'
const NEW = '6.17.2-arch1-1'
const NFT_REFUSED =
  'failed to start daemon: Error initializing network controller: error obtaining controller instance: ' +
  'running nft: Error: Could not process rule: Operation not supported exit status 1\n'
const PRINTED_AN_ERROR = 'If the script printed an error, show it to your agent.'
const RESTART =
  `The system was updated, and the files of the running kernel (${OLD}) are gone, so Kovo's sandbox cannot start. ` +
  'Restart the computer, then run `kovo setup --json`.'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = { code: 1, stdout: '', stderr: '' }

/** Kovo's start lock is a real file, so the home of the fakes is a real folder. */
const FAKE_HOME = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-fake-home-')))
after(() => rmSync(FAKE_HOME, { recursive: true, force: true }))

/**
 * An Arch host with Kovo's rootless Docker installed. The engine starts once its firewall module can load: it is loaded
 * (`host.module`). `folders` are the kernels with a folder in /lib/modules.
 */
function archHost(folders) {
  const home = FAKE_HOME
  const p = linux.linuxPaths(home, {})
  const files = new Map([
    ['/run/systemd/system', ''],
    ['/dev/net/tun', ''],
    ['/etc/os-release', 'ID=arch\n'],
    ['/etc/subuid', 'ana:100000:65536\n'],
    ['/etc/subgid', 'ana:100000:65536\n'],
    [p.manifest, '{}\n'],
    ...[p.docker, p.compose, p.buildx, p.dockerd, p.dockerdRootless, p.rootlesskit].map(program => [
      program,
      '',
    ]),
  ])
  const host = { release: OLD, module: false, started: false }
  const setFolders = names => {
    for (const path of files.keys()) if (path.startsWith('/lib/modules')) files.delete(path)
    if (names.length > 0) files.set('/lib/modules', '')
    for (const name of names) {
      files.set(`/lib/modules/${name}`, '')
      files.set(`/lib/modules/${name}/modules.dep`, '')
    }
  }
  setFolders(folders)
  const read = async path => {
    if (files.has(path)) return files.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const commands = ['newuidmap', 'newgidmap', 'nft', 'sudo', 'pacman']
  const ctx = {
    homedir: home,
    env: { PATH: '/usr/bin' },
    interactive: false,
    log: () => {},
    sleep: async () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      readFile: read,
      readdir: async path => {
        await read(path)
        const under = [...files.keys()].filter(file => file.startsWith(`${path}/`))
        return [...new Set(under.map(file => file.slice(path.length + 1).split('/')[0]))]
      },
      access: async path => void (await read(path)),
      open: read,
      mkdir: async () => {},
      chmod: async () => {},
      writeFile: async (path, text) => void files.set(path, text),
      rename: async (from, to) => {
        files.set(to, files.get(from))
        files.delete(from)
      },
      rm: async path => void files.delete(path),
    },
    exec: async (cmd, args) => {
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok(args[0] === '-r' ? `${host.release}\n` : 'x86_64\n')
      if (cmd === 'sh' && args[1] === 'command -v "$1"')
        return commands.includes(args.at(-1)) ? ok() : failed
      if (cmd === 'sh' && args[1].startsWith('nohup ')) {
        host.started = host.module
        if (!host.started) files.set(p.dockerdLog, NFT_REFUSED)
        return ok('4242\n')
      }
      if (args.includes(p.docker) && args.includes('--version'))
        return ok('Docker version 29.0.0\n')
      if ([cmd, ...args].includes(p.docker)) return host.started ? ok('29.0.0\n') : failed
      return failed
    },
  }
  const restart = () => {
    host.release = NEW
    host.module = true
  }
  return { ctx, files, host, p, restart, setFolders }
}

test('the running kernel lost its module folder: install and ensureRunning ask for a restart, with no root script', async () => {
  for (const start of [linux.install, linux.ensureRunning]) {
    const { ctx, files, p } = archHost([NEW])
    const result = await start(ctx)
    assert.deepEqual(result, {
      kind: 'restart_required',
      reason: RESTART,
      action: 'Restart the computer, then continue setup',
      resumeCommand: 'kovo setup --json',
    })
    assert.equal(files.has(p.enableScript), false)
    // A stack command (`kovo up`) relays the same words, not the Windows ones.
    assert.equal(managedEngineError(result).message, RESTART)
  }
  assert.match(managedEngineError({ kind: 'restart_required' }).message, /^Windows needs a restart/)
})

test('an earlier modules-load file does not hide the restart', async () => {
  const { ctx, files } = archHost([NEW])
  files.set('/etc/modules-load.d/kovo-nf_tables.conf', 'nf_tables\n')
  assert.equal((await linux.install(ctx)).kind, 'restart_required')
})

test('the module folder is there (or the host has none at all) and the module is not loaded: the modprobe step', async () => {
  for (const folders of [[OLD], [OLD, NEW], []]) {
    const { ctx, files, p } = archHost(folders)
    const result = await linux.install(ctx)
    assert.equal(result.kind, 'needs_human', JSON.stringify(result))
    assert.match(files.get(p.enableScript), /^modprobe nf_tables$/m)
    assert.ok(!result.reason.includes(PRINTED_AN_ERROR), result.reason)
  }
})

test('the same script offered again adds one sentence; another need, or a sandbox that worked since, does not', async () => {
  const { ctx, files, host, p } = archHost([OLD])
  const first = await linux.install(ctx)
  for (let call = 0; call < 2; call++) {
    const again = await linux.install(ctx)
    assert.equal(again.reason, `${first.reason} ${PRINTED_AN_ERROR}`)
    assert.equal(again.action, first.action)
  }

  files.delete('/etc/subuid')
  const other = await linux.install(ctx)
  assert.match(other.reason, /subordinate id range/)
  assert.ok(!other.reason.includes(PRINTED_AN_ERROR), other.reason)

  files.set('/etc/subuid', 'ana:100000:65536\n')
  await linux.install(ctx)
  host.module = true
  assert.equal((await linux.install(ctx)).kind, 'ready')
  assert.equal(files.has(p.enableScript), false)
  host.module = host.started = false
  assert.equal((await linux.install(ctx)).reason, first.reason)
})

test('the pacman hint says to restart after a kernel update before running the script again', async () => {
  const { ctx, files, p } = archHost([OLD])
  files.delete('/etc/subuid')
  const { exec } = ctx
  ctx.exec = async (cmd, args) => (args.at(-1) === 'nft' ? failed : exec(cmd, args))
  const fixes = await hostFixes(ctx, { user: 'ana', uid: '1000' })
  await needsHuman(ctx, fixes.reasons, fixes.steps)
  // Run in a real shell that finds no command, so the install fails and the hint is printed.
  const run = spawnSync('/bin/sh', ['-c', files.get(p.enableScript)], {
    env: { PATH: '/nonexistent' },
    encoding: 'utf8',
  })
  assert.match(
    run.stderr,
    /pacman -Syu\)\. If that update installed a new kernel, restart the computer\. Then re-run/,
  )
})

test('kovo setup asks for the restart until it happened, then goes on by itself', async t => {
  const h = harness(t, 'linux')
  const arch = archHost([NEW])
  h.setup.probeKvm = async () => ({ kind: 'no_kvm', reason: 'There is no /dev/kvm.' })
  h.setup.bootId = async () => assert.fail('the boot id is read on Windows only')
  h.setup.runtime = () => ({
    install: () => linux.install(arch.ctx),
    detect: () => linux.detect(arch.ctx),
    ensureRunning: () => linux.ensureRunning(arch.ctx),
  })

  for (let call = 0; call < 2; call++) {
    const { envelope, data } = await h.cli(['setup', '--json'])
    assert.equal(envelope.status, 'needs_human')
    assert.ok(data.message.endsWith(RESTART), data.message)
    assert.equal(data.complete, false)
    assert.equal(data.restartPending, false)
    assert.equal(data.sandboxScript, undefined)
    assert.deepEqual(data.next, {
      kind: 'needs_human',
      step: 'runtime',
      command: 'kovo setup --json',
    })
    assert.deepEqual(
      envelope.remediation.map(({ message, command }) => ({ message, command })),
      [{ message: 'Restart the computer, then continue setup', command: 'kovo setup --json' }],
    )
  }
  const status = await h.cli(['status', '--json'])
  assert.equal(status.data.message, RESTART)
  assert.equal(status.data.next.command, 'kovo setup --json')
  // No Windows hand-off: no image prefetch, resume task or toast, and no key or app step ahead of its turn.
  assert.deepEqual(h.win, [])
  assert.deepEqual(h.calls, ['preflight'])

  arch.restart()
  const resumed = await h.cli(['setup', '--json'])
  assert.ok(resumed.data.done.includes('runtime'), JSON.stringify(resumed.data))
  assert.ok(resumed.data.done.includes('start'), JSON.stringify(resumed.data))
  assert.ok(h.calls.includes('start') && h.calls.includes('model_key'))
  assert.deepEqual(h.win, [])
})

test('kovo status --full names the sandbox the runtime step chose, and preflight calls its own line a plan', async t => {
  const h = harness(t, 'linux')
  h.setup.preflight = () =>
    preflight({
      platform: 'linux',
      arch: 'x64',
      osRelease: OLD,
      totalMemBytes: 16 * 1024 ** 3,
      kovoHome: h.home,
      env: {},
      exec: async () => assert.fail('no process expected'),
      fetch: async () => ({ status: 200 }),
      statfs: async () => ({ bavail: 100 * 1024 ** 3, bsize: 1 }),
    })
  const vm = { ...h.readyRuntime, engine: 'kovo-vm' }
  h.setup.runtime = () => ({
    install: async () => vm,
    detect: async () => vm,
    ensureRunning: async () => vm,
  })
  await h.cli(['setup', '--json'])
  const { data } = await h.cli(['status', '--json', '--full'])
  const details = step => data.steps.find(rec => rec.step === step).details
  assert.equal(details('runtime').engine, 'kovo-vm')
  assert.deepEqual(data.runtime, { setting: 'vm', engine: 'vm' })
  assert.equal(
    details('preflight').checks[0].summary,
    `Linux ${OLD}; planned sandbox: the Kovo VM, or Docker on this machine without KVM`,
  )
})
