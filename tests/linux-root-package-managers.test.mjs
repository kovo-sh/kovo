// Kovo's one-time root script installs a missing newuidmap or nft with the distro's own package manager (apt-get, dnf,
// pacman, zypper), and uninstall can undo it. Commands and files are fakes: nothing is installed, no root, no real home.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const RUNTIME = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src', 'runtime')
const load = file => import(pathToFileURL(join(RUNTIME, file)).href)
const { linuxPaths } = await load('linux-host.mjs')
const { hostFixes, needsHuman, writeRootUninstall } = await load('linux-root-fixes.mjs')

const IDENT = { user: 'ana', uid: '1000' }
const UIDMAP = ['newuidmap', 'newgidmap']

/** A host with exactly `commands` installed and an optional os-release text. */
function fakeHost(commands, osRelease) {
  const files = new Map([
    ['/run/systemd/system', ''],
    ['/dev/net/tun', ''],
    ['/etc/subuid', 'ana:100000:65536\n'],
    ['/etc/subgid', 'ana:100000:65536\n'],
  ])
  if (osRelease !== undefined) files.set('/etc/os-release', osRelease)
  const read = async path => {
    if (files.has(path)) return files.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  /** Packages the package manager's own query finds. */
  const installed = []
  const ctx = {
    homedir: '/fake-home',
    env: {},
    log: () => {},
    fs: {
      readFile: read,
      access: async path => void (await read(path)),
      open: read,
      mkdir: async () => {},
      writeFile: async (path, text) => void files.set(path, text),
      rm: async path => void files.delete(path),
    },
    exec: async (cmd, args) => {
      if (cmd === 'id')
        return { code: 0, stdout: args[0] === '-u' ? '1000\n' : 'ana\n', stderr: '' }
      const there =
        commands.includes(args.at(-1)) || installed.some(pkg => args[1].includes(` ${pkg} `))
      return { code: there ? 0 : 1, stdout: '', stderr: '' }
    },
  }
  return { ctx, installed, files, p: linuxPaths(ctx.homedir, {}) }
}

const MANAGERS = [
  {
    manager: 'apt-get',
    osRelease: 'ID=linuxmint\nID_LIKE="ubuntu debian"\n',
    uidmap: 'uidmap',
    install: pkg => `apt-get update\napt-get install -y -o DPkg::Lock::Timeout=-1 ${pkg}\n`,
    remove: pkg => `apt-get remove ${pkg}`,
    hint: /apt sources/,
  },
  {
    manager: 'dnf',
    osRelease: 'ID="rocky"\nID_LIKE="rhel centos fedora"\n',
    uidmap: 'shadow-utils',
    install: pkg => `dnf install -y ${pkg}\n`,
    remove: pkg => `dnf remove ${pkg}`,
    hint: null,
  },
  {
    manager: 'pacman',
    osRelease: 'NAME="Arch Linux"\nID=arch\n',
    uidmap: 'shadow',
    install: pkg => `pacman -S --noconfirm ${pkg}\n`,
    remove: pkg => `pacman -R ${pkg}`,
    hint: /package list is out of date.*pacman -Syu/,
  },
  {
    manager: 'zypper',
    osRelease: 'ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n',
    uidmap: 'shadow',
    install: pkg => `zypper --non-interactive install ${pkg}\n`,
    remove: pkg => `zypper remove ${pkg}`,
    hint: /zypper refresh.*kovo setup --json/,
  },
]

for (const { manager, osRelease, uidmap, install, remove, hint } of MANAGERS) {
  for (const { missing, present, pkg } of [
    { missing: 'newuidmap', present: ['nft'], pkg: uidmap },
    { missing: 'firewall tool', present: UIDMAP, pkg: 'nftables' },
  ]) {
    test(`missing ${missing} on a ${manager} host: the script installs ${pkg}, and uninstall can undo it`, async () => {
      const { ctx, installed, files, p } = fakeHost([...present, manager, 'sudo'], osRelease)
      const fixes = await hostFixes(ctx, IDENT)
      assert.equal(fixes.kind, 'fixes', JSON.stringify(fixes))
      assert.equal(fixes.steps.length, 1)
      assert.ok(fixes.steps[0].change.length <= 80, fixes.steps[0].change)
      const result = await needsHuman(ctx, fixes.reasons, fixes.steps)
      assert.equal(
        result.script.changes[0].undo,
        `run \`sudo ${remove(pkg)}\` if nothing else needs it`,
      )
      const script = files.get(p.enableScript)
      assert.ok(script.includes(`\n${install(pkg)}`), script)
      assert.equal(files.get(p.rootLedger), '', 'an offer records nothing')

      // Run it in a real shell that finds no command at all, so the install fails: the hint must survive the quoting.
      const failed = spawnSync('/bin/sh', ['-c', script], {
        env: { PATH: '/nonexistent' },
        encoding: 'utf8',
      })
      assert.equal(failed.status, 127, failed.stderr)
      if (hint !== null) assert.match(failed.stderr, hint)

      // The script ran: it left its record and the package is there.
      files.set(p.rootLedger, `${manager}:${pkg}\n`)
      installed.push(pkg)
      const offer = {
        name: pkg,
        remove: `run \`sudo ${remove(pkg)}\` if nothing else needs it`,
      }
      assert.deepEqual(await writeRootUninstall(ctx), { kind: 'none', packages: [offer] })
      assert.ok(!files.has(p.uninstallRootScript), 'packages alone need no script')

      // Next to real work the script names the package too, commented out.
      files.set('/etc/modules-load.d/kovo-nf_tables.conf', '')
      const undo = await writeRootUninstall(ctx)
      assert.equal(undo.kind, 'needs_root')
      assert.deepEqual(undo.packages, [offer])
      assert.ok(files.get(p.uninstallRootScript).includes(`\n# ${remove(pkg)}  # uncomment`))
    })
  }
}

test('the script that undoes the changes says it when it did not get to its end, and stays to be run again', async t => {
  const { ctx, files, p } = fakeHost(['sudo'])
  const profile = '/etc/apparmor.d/kovo-rootlesskit'
  const module = '/etc/modules-load.d/kovo-nf_tables.conf'
  for (const file of [profile, module]) files.set(file, '')
  const { leftovers } = await writeRootUninstall(ctx)
  assert.deepEqual(leftovers, [profile, module])
  const text = files.get(p.uninstallRootScript)
  for (const { parser, status, isLeft } of [
    { parser: ':', status: 0, isLeft: false },
    { parser: 'kill -INT 0; sleep 1', status: 130, isLeft: true },
    // A file that cannot be removed: a folder with its name.
    { parser: 'rm "$2"; mkdir "$2"', status: 1, isLeft: true },
  ]) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-undo-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    for (const folder of ['bin', 'etc/apparmor.d', 'etc/modules-load.d'])
      mkdirSync(join(dir, folder), { recursive: true })
    for (const file of leftovers) writeFileSync(join(dir, file), '')
    writeFileSync(join(dir, 'bin/apparmor_parser'), `#!/bin/sh\n${parser}\n`, { mode: 0o755 })
    const script = join(dir, '.kovo-uninstall-root.sh')
    writeFileSync(script, text.replaceAll('/etc/', `${dir}/etc/`).replaceAll('/fake-home', dir))
    const ran = await spawnAsync(t, '/bin/sh', [script], {
      ...{ cwd: dir, env: { PATH: `${dir}/bin:/usr/bin:/bin` }, signal: t.signal },
    })
    assert.equal(ran.status, status, ran.stderr)
    assert.equal(existsSync(script), isLeft)
    assert.equal(existsSync(join(dir, module)), isLeft)
    assert.equal(/^Kovo: done\./m.test(ran.stdout), !isLeft)
    assert.equal(/^Kovo: not all .* Run this script again\.$/m.test(ran.stderr), isLeft)
  }
})

test('the Arch install never refreshes the package list without a full upgrade', async () => {
  const { ctx } = fakeHost(['pacman'], 'ID=arch\n')
  const { steps } = await hostFixes(ctx, IDENT)
  assert.equal(steps.length, 2)
  for (const line of steps.flatMap(step => step.lines)) assert.doesNotMatch(line, /^pacman -Sy/)
})

test('with several managers installed, the one of the distro wins, whichever the extra one is', async () => {
  const all = MANAGERS.map(m => m.manager)
  for (const { manager, osRelease } of MANAGERS) {
    const { ctx } = fakeHost([...UIDMAP, ...all], osRelease)
    assert.equal((await hostFixes(ctx, IDENT)).steps[0].ledger, `${manager}:nftables`)
  }
})

test('without a usable os-release, pacman or zypper wins over an extra apt-get or dnf', async () => {
  for (const own of ['pacman', 'zypper']) {
    for (const extra of ['apt-get', 'dnf']) {
      for (const osRelease of [undefined, 'ID=somethingelse\n']) {
        const { ctx } = fakeHost([...UIDMAP, extra, own], osRelease)
        assert.equal((await hostFixes(ctx, IDENT)).steps[0].ledger, `${own}:nftables`)
      }
    }
  }
})

test('an unknown package manager is blocked with a plain reason for either missing tool', async () => {
  for (const [present, tool] of [
    [['nft'], /newuidmap/],
    [UIDMAP, /no firewall tool/],
  ]) {
    const result = await hostFixes(fakeHost([...present, 'apk'], 'ID=alpine\n').ctx, IDENT)
    assert.equal(result.kind, 'blocked')
    assert.match(result.reason, tool)
    assert.match(result.reason, /does not know this distro's package manager/)
  }
})
