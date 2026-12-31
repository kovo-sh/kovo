// A Linux host with no firewall tool (minimal AlmaLinux, Rocky, RHEL) gets nft from Kovo's one-time root script. The
// command lookup is the real `sh` over temp bin dirs; everything else is a fake: no Docker, network, root or real home.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const RUNTIME = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src', 'runtime')
const load = file => import(pathToFileURL(join(RUNTIME, file)).href)
const linux = await load('linux.mjs')
const rootFixes = await load('linux-root-fixes.mjs')

const ok = stdout => ({ code: 0, stdout, stderr: '' })
const failed = { code: 1, stdout: '', stderr: '' }
const UIDMAP = ['newuidmap', 'newgidmap']
const FATAL =
  'failed to start daemon: Error initializing network controller: error obtaining controller instance: '
const NO_NFT = `${FATAL}firewall-backend is set to nftables: failed to find nft tool: exec: "nft": not found in $PATH\n`
const NFT_REFUSED = `${FATAL}running nft: Error: Could not process rule: Operation not supported exit status 1\n`

/**
 * A host whose user PATH is `<root>/usr/bin`; `bin` and `sbin` name the commands installed there and in `/usr/sbin`.
 * The lookup runs in real `sh`, with the system dirs of the PATH Kovo passes mapped into the temp root.
 */
function fakeHost(t, { bin = [], sbin = [], files = {}, engineLog = '' } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-firewall-tool-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const install = (dir, names) => {
    mkdirSync(join(root, dir), { recursive: true })
    for (const name of names) writeFileSync(join(root, dir, name), '#!/bin/sh\n', { mode: 0o755 })
  }
  install('usr/bin', bin)
  install('usr/sbin', sbin)
  const homedir = join(root, 'home')
  const p = linux.linuxPaths(homedir, {})
  const contents = new Map(
    Object.entries({
      '/run/systemd/system': '',
      '/dev/net/tun': '',
      '/etc/subuid': 'ana:100000:65536\n',
      '/etc/subgid': 'ana:100000:65536\n',
      ...files,
    }),
  )
  const spawned = []
  const read = async path => {
    if (contents.has(path)) return contents.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const ctx = {
    homedir,
    env: { PATH: '/usr/bin' },
    interactive: false,
    log: () => {},
    sleep: async () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      readFile: read,
      readdir: read, // no host here has a /lib/modules folder: ENOENT
      access: async path => void (await read(path)),
      open: read,
      mkdir: async () => {},
      chmod: async () => {},
      writeFile: async (path, text) => void contents.set(path, text),
      rename: async (from, to) => {
        contents.set(to, contents.get(from))
        contents.delete(from)
      },
      rm: async path => void contents.delete(path),
    },
    exec: async (cmd, args, opts) => {
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      // The package manager says nftables is installed.
      if (cmd === 'sh' && /^(rpm -q|dpkg -s) nftables /.test(args[1])) return ok()
      if (cmd === 'uname') return ok(args[0] === '-r' ? '6.12.0\n' : 'x86_64\n')
      if (cmd === 'sh' && args[1] === 'command -v "$1"') {
        const PATH = opts.env.PATH.split(':')
          .map(dir => join(root, dir))
          .join(':')
        const res = spawnSync('/bin/sh', args, { env: { PATH }, encoding: 'utf8' })
        return { code: res.status, stdout: res.stdout, stderr: res.stderr }
      }
      if (cmd === 'sh' && args[1].startsWith('nohup ')) {
        spawned.push({ args: args.slice(2), PATH: opts.env.PATH })
        contents.set(p.dockerdLog, engineLog)
        return ok('4242\n')
      }
      if (args.includes(p.docker) && args.includes('--version'))
        return ok('Docker version 29.0.0\n')
      return failed
    },
  }
  return { ctx, p, contents, spawned }
}

/** Kovo's Docker is installed: its record and its programs. */
function installed({ p, contents }) {
  contents.set(p.manifest, '{}\n')
  for (const program of [p.docker, p.dockerd, p.dockerdRootless, p.rootlesskit])
    contents.set(program, '')
}

const ident = { user: 'ana', uid: '1000' }

for (const [manager, install] of [
  ['dnf', ['dnf install -y nftables']],
  [
    'apt-get',
    ['apt-get update', 'apt-get install -y -o DPkg::Lock::Timeout=-1 nftables', "kovo_hint=''"],
  ],
]) {
  test(`no iptables and no nft on a ${manager} host: the root script installs nftables and uninstall names it`, async t => {
    const { ctx, p, contents } = fakeHost(t, { bin: [...UIDMAP, manager] })
    const result = await linux.install(ctx)
    assert.equal(result.kind, 'needs_human', JSON.stringify(result))
    assert.equal(result.script.changes.length, 1)
    assert.match(
      result.script.changes[0].change,
      /nftables.*lets Kovo's sandbox keep lab networks isolated/,
    )
    assert.match(result.reason, /no firewall tool \(iptables or nft\) is installed/)
    assert.match(result.action, /enable-sandbox\.sh/)

    const script = contents.get(p.enableScript)
    assert.ok(script.includes(`${install.join('\n')}\n`), script)
    if (manager === 'apt-get')
      assert.match(script, /^kovo_hint='.*could not install package nftables/m)
    assert.equal(spawnSync('sh', ['-n'], { input: script }).status, 0, 'the script parses')

    assert.equal(contents.get(p.rootLedger), '', 'an offer records nothing')
    contents.set(p.rootLedger, `${manager}:nftables\n`) // the script ran
    const undo = await rootFixes.writeRootUninstall(ctx)
    assert.deepEqual(
      undo.packages.map(({ name }) => name),
      ['nftables'],
    )
  })
}

test('iptables alone, or nft only in /usr/sbin outside the user PATH, needs no step and picks the matching backend', async t => {
  for (const [tools, nftables] of [
    [{ bin: [...UIDMAP, 'dnf', 'iptables'] }, false],
    [{ bin: [...UIDMAP, 'dnf'], sbin: ['iptables'] }, false],
    [{ bin: [...UIDMAP, 'dnf'], sbin: ['nft'] }, true],
  ]) {
    const { ctx, p, contents, spawned } = fakeHost(t, tools)
    assert.deepEqual(await rootFixes.hostFixes(ctx, ident), {
      kind: 'fixes',
      reasons: [],
      steps: [],
    })
    installed({ p, contents })
    await linux.install(ctx)
    assert.equal(spawned.length, 1)
    assert.equal(spawned[0].args.includes('--firewall-backend=nftables'), nftables)
    // dockerd looks the tool up itself, so it must search the same dirs.
    assert.ok(spawned[0].PATH.split(':').includes('/usr/sbin'), spawned[0].PATH)
  }
})

test('no firewall tool and an unknown package manager: blocked with a plain reason', async t => {
  const { ctx } = fakeHost(t, { bin: UIDMAP })
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'blocked')
  assert.match(
    result.reason,
    /no firewall tool \(iptables or nft\).*lab networks isolated.*package manager/,
  )
  assert.match(result.remediation[0].title, /nftables/)
})

test('an installed engine that stops for lack of nft points at the root script', async t => {
  const { ctx, p, contents } = fakeHost(t, { bin: [...UIDMAP, 'dnf'], engineLog: NO_NFT })
  installed({ p, contents })
  const result = await linux.ensureRunning(ctx)
  assert.equal(result.kind, 'needs_human', JSON.stringify(result))
  assert.match(contents.get(p.enableScript), /^dnf install -y nftables$/m)
})

test('a firewall error with nft installed: the script loads the missing kernel module, else the envelope names the cause', async t => {
  const tools = { bin: [...UIDMAP, 'dnf'], sbin: ['nft'], engineLog: NFT_REFUSED }
  const host = fakeHost(t, tools)
  installed(host)
  const first = await linux.install(host.ctx)
  assert.equal(first.kind, 'needs_human', JSON.stringify(first))
  assert.match(
    first.reason,
    /could not set up its firewall and the kernel module nf_tables is not loaded/,
  )
  assert.match(host.contents.get(host.p.enableScript), /^modprobe nf_tables$/m)

  for (const files of [
    { '/proc/modules': 'nf_tables 356352 0 - Live 0x0\n' },
    { '/lib/modules/6.12.0/modules.builtin': 'kernel/net/netfilter/nf_tables.ko\n' },
  ]) {
    const loaded = fakeHost(t, { ...tools, files })
    installed(loaded)
    const result = await linux.install(loaded.ctx)
    assert.equal(result.kind, 'blocked')
    assert.match(result.reason, /could not set up the firewall.*Operation not supported/)
  }
})

test('an engine that stops for another reason is not blamed on the firewall', async t => {
  const log = `${NO_NFT}failed to start daemon: error while opening volume store metadata database: timeout\n`
  const { ctx, p, contents } = fakeHost(t, { bin: UIDMAP, sbin: ['nft'], engineLog: log })
  installed({ p, contents })
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'blocked')
  assert.match(result.reason, /did not start \(background\).*volume store/s)
})
