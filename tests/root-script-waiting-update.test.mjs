// The one-time root script tells the truth on a system that installs into its next version (rpm-ostree): it says "done" only
// when the programs it was run for can be started, else it asks for a restart, and Kovo then asks for the same and never
// offers the script again. It asks no question, its package is recorded at once, and both kinds of uninstall name it.
// The real script runs in a real shell; every program it can find is a fake in a temp dir: no root, no Docker, no real home.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import fsp from 'node:fs/promises'
import { tmpdir, userInfo } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const linux = await load('runtime/linux.mjs')
const { hostFixes, limitsGap, userBusFix } = await load('runtime/linux-root-fixes.mjs')
const { probeKvm } = await load('runtime/linux-kvm.mjs')
const { runCli } = await load('cli.mjs')

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
const IDENT = { user: 'ana', uid: '1000' }
const DONE = /^Kovo: done\./m
const RESTART = /^Kovo: [^\n]*[Rr]estart the computer, then run setup again/m
const REFUSED = 'error: packages would be removed: 1, allow replacement to override'
const UNDO = 'run `sudo rpm-ostree uninstall nftables` if nothing else needs it, then restart'
const READ_ONLY_USR = '60 1 0:35 / /usr ro shared:1 - btrfs /dev/vda3 rw\n'

/** The programs each fake package brings. */
const PROGRAMS = { nftables: ['nft'], uidmap: ['newuidmap', 'newgidmap'] }
for (const pkg of ['shadow', 'shadow-utils', 'sys-apps/shadow']) PROGRAMS[pkg] = PROGRAMS.uidmap
/** What the root script may use of the real system. */
const REAL = ['sh', 'cat', 'touch', 'tr', 'grep', 'sleep']

/** rpm-ostree as it is: `next` is the version of the next start, `running` this one; `booted`: they are the same version. */
const RPM_OSTREE = `
world=$(cat "$KOVO_WORLD")
case "$1" in
status)
  [ "\${2:-}" = --json ] || { echo 'State: idle'; exit 0; }
  list() { sep=; for f in "$world/$1"/*; do [ -e "$f" ] && printf '%s "%s"' "$sep" "\${f##*/}" && sep=,; done; }
  booted=false; [ -e "$world/booted" ] && booted=true
  printf '{ "deployments" : [\\n { "requested-packages" : ['; list next
  printf ' ],\\n "booted" : %s }' "$booted"
  [ "$booted" = true ] || { printf ', { "booted" : true, "requested-packages" : ['; list old; printf ' ] }'; }
  printf ' ], "transaction" : null }\\n' ;;
install)
  yes=no live=no
  for arg; do case "$arg" in
    -y | --assumeyes) yes=yes ;; --apply-live) live=yes ;; --allow-replacement) echo 'replaced!' >&2; exit 9 ;;
  esac; pkg=$arg; done
  echo "$pkg" >> "$world/installs"
  if [ "$live$yes" = yesno ]; then echo 'Continue? [y/N]'; echo 'error: Operation aborted' >&2; exit 1; fi
  [ -e "$world/no-network" ] && { echo 'error: cannot update repo' >&2; exit 1; }
  [ -e "$world/next/$pkg" ] && { echo 'No change.'; exit 0; }
  touch "$world/next/$pkg"; rm -f "$world/booted"
  [ "$live" = yes ] || exit 0
  [ -e "$world/update" ] && { echo '${REFUSED}' >&2; exit 1; }
  touch "$world/running/$pkg"
  [ "$pkg" = nftables ] && names=nft || names='newuidmap newgidmap'
  for name in $names; do echo '#!/bin/sh' > "\${0%/*}/$name"; /bin/chmod 755 "\${0%/*}/$name"; done ;;
esac`

/**
 * A computer over a temp home. Its programs are fakes in one folder; `sync` gives it those of its running packages.
 * @param {{ update?: boolean, programs?: string[], tools?: Record<string, string>, system?: Record<string, string> }} options
 */
function computer(
  t,
  { update = false, programs = ['newuidmap', 'newgidmap'], tools, system } = {},
) {
  const homedir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-waiting-update-')))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const [bin, world] = [join(homedir, 'fake-bin'), join(homedir, 'world')]
  for (const dir of [bin, ...['', 'next', 'running', 'old'].map(name => join(world, name))])
    mkdirSync(dir)
  const tool = (name, body) =>
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
  for (const name of REAL) {
    const path = ['/usr/bin', '/bin'].map(dir => join(dir, name)).find(existsSync)
    symlinkSync(path, join(bin, name))
  }
  // Only what a fake does to its own world.
  tool(
    'rm',
    `for p; do case "$p" in -f | '${homedir}'/*) ;; *) exit 9 ;; esac; done; exec /bin/rm "$@"`,
  )
  tool('sudo', 'exit 9')
  for (const name of programs) tool(name, ':')
  const own = { 'rpm-ostree': RPM_OSTREE, rpm: `[ -e "$(cat "$KOVO_WORLD")/running/$2" ]` }
  for (const [name, body] of Object.entries(tools ?? own)) tool(name, body)
  writeFileSync(join(homedir, 'world-path'), world)
  if (update) writeFileSync(join(world, 'update'), '')
  else writeFileSync(join(world, 'booted'), '')

  const files = system ?? {
    '/etc/os-release': 'ID=fedora\n',
    '/proc/self/mountinfo': READ_ONLY_USR,
    '/run/ostree-booted': '',
  }
  const all = {
    ...{ '/run/systemd/system': '', '/dev/net/tun': '', ...files },
    ...{ '/etc/subuid': 'ana:100000:65536\n', '/etc/subgid': 'ana:100000:65536\n' },
  }
  const env = { PATH: bin, KOVO_WORLD: join(homedir, 'world-path') }
  const sync = () => {
    for (const pkg of readdirSync(join(world, 'running')))
      for (const name of PROGRAMS[pkg]) tool(name, ':')
  }
  const shell = args => {
    const res = spawnSync('/bin/sh', args, { env, encoding: 'utf8' })
    return { code: res.status, stdout: res.stdout, stderr: res.stderr }
  }
  const exec = async (cmd, args) => {
    if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
    if (cmd === 'uname') return ok(args[0] === '-r' ? '6.12.0\n' : 'x86_64\n')
    return cmd === 'sh' ? shell(args) : failed()
  }
  const mine = path => path.startsWith(homedir)
  const missing = path => Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  const read = async path => {
    if (mine(path)) return fsp.readFile(path, 'utf8')
    if (path in all) return all[path]
    throw missing(path)
  }
  const ctx = {
    ...{ homedir, env: {}, interactive: false, log: () => {}, sleep: async () => {}, exec },
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      ...fsp,
      readFile: read,
      access: async path => (mine(path) ? fsp.access(path) : void (await read(path))),
      open: async path => {
        throw missing(path)
      },
    },
  }
  const p = linux.linuxPaths(homedir, {})
  return {
    ...{ ctx, p, world, sync },
    installs: () => {
      const file = join(world, 'installs')
      return existsSync(file) ? readFileSync(file, 'utf8').trim().split('\n') : []
    },
    record: () => readFileSync(p.rootLedger, 'utf8'),
    setup: () => linux.install(ctx),
    /** What the person sees who runs the script. The system folders in it are this computer's. */
    runScript: () => {
      const text = readFileSync(p.enableScript, 'utf8').replaceAll(
        '/usr/sbin:/sbin',
        join(homedir, 'no-sbin'),
      )
      const ran = shell(['-c', text])
      sync()
      return { ...ran, said: ran.stdout + ran.stderr }
    },
    restart: () => {
      for (const pkg of readdirSync(join(world, 'next')))
        writeFileSync(join(world, 'running', pkg), '')
      rmSync(join(world, 'update'), { force: true })
      writeFileSync(join(world, 'booted'), '')
      sync()
    },
    uninstall: async (...flags) => {
      let stdout = ''
      const options = { env: {}, homedir, platform: 'linux', runner: exec }
      await runCli(['uninstall', ...flags, '--json'], {
        ...options,
        stdout: text => (stdout += text),
        stderr: () => {},
      })
      return JSON.parse(stdout).data
    },
  }
}

test('no update waits: the script adds the program to the running system, says that it is done, and Kovo needs nothing more', async t => {
  const pc = computer(t)
  assert.equal((await pc.setup()).kind, 'needs_human')
  const ran = pc.runScript()
  assert.equal(ran.code, 0, ran.said)
  assert.match(ran.stdout, DONE)
  assert.doesNotMatch(ran.said, /restart/i)
  assert.equal(pc.record(), 'rpm-ostree:nftables\n')
  assert.deepEqual(await hostFixes(pc.ctx, IDENT), { kind: 'fixes', reasons: [], steps: [] })
})

test('an update waits: the script asks for a restart, and so does Kovo, until the restart brings the program', async t => {
  const pc = computer(t, { update: true })
  assert.equal((await pc.setup()).kind, 'needs_human')
  // The second run before the restart: rpm-ostree then has nothing to do and reports no error at all.
  for (let i = 0; i < 2; i++) {
    const ran = pc.runScript()
    assert.equal(ran.code, 0, ran.said)
    assert.match(ran.stdout, RESTART)
    assert.doesNotMatch(ran.said, DONE)
    assert.equal(pc.record(), 'rpm-ostree:nftables\n', 'recorded at once, and once')

    for (const answer of [await pc.setup(), await linux.detect(pc.ctx)]) {
      assert.equal(answer.kind, 'blocked', JSON.stringify(answer))
      assert.match(answer.reason, /nftables.*next version of this system/)
      assert.deepEqual(
        answer.remediation.map(({ title, command }) => [title, command]),
        [
          ['Restart the computer', null],
          ['When that is done, continue setup', 'kovo setup --json'],
        ],
      )
      assert.doesNotMatch(JSON.stringify(answer), /enable-sandbox|sudo/)
    }
  }

  pc.restart()
  assert.deepEqual(await hostFixes(pc.ctx, IDENT), { kind: 'fixes', reasons: [], steps: [] })
  const ran = pc.runScript()
  assert.equal(ran.code, 0, ran.said)
  assert.match(ran.stdout, DONE)
  assert.equal(pc.record(), 'rpm-ostree:nftables\n')
})

test('an update waits and two packages are missing: one run and one restart bring both', async t => {
  const pc = computer(t, { update: true, programs: [] })
  assert.equal((await pc.setup()).kind, 'needs_human')
  const ran = pc.runScript()
  assert.equal(ran.code, 0, ran.said)
  assert.equal(ran.stdout.match(new RegExp(RESTART, 'gm')).length, 1)
  assert.deepEqual(pc.installs(), ['shadow-utils', 'nftables'])
  assert.match((await pc.setup()).reason, /shadow-utils and nftables/)
  pc.restart()
  assert.deepEqual((await hostFixes(pc.ctx, IDENT)).steps, [])
})

test('something else is still missing while a program waits for the restart: the script is offered for that alone', async t => {
  const pc = computer(t, { update: true, programs: [] })
  writeFileSync(join(pc.world, 'next', 'nftables'), '') // the user added it
  const asked = await pc.setup()
  assert.equal(asked.kind, 'needs_human', JSON.stringify(asked))
  assert.equal(asked.script.changes.length, 1)
  assert.match(asked.script.changes[0].change, /shadow-utils/)
})

test("a package the user added, which waits for the restart, is not recorded as Kovo's", async t => {
  const pc = computer(t, { update: true })
  await pc.setup()
  writeFileSync(join(pc.world, 'next', 'nftables'), '')
  assert.match(pc.runScript().stdout, RESTART)
  assert.equal(pc.record(), '')
})

test('an install that fails is an error with its reason: no "done", nothing recorded, and the script stays offered', async t => {
  const pc = computer(t, { update: true })
  writeFileSync(join(pc.world, 'no-network'), '')
  await pc.setup()
  const ran = pc.runScript()
  assert.notEqual(ran.code, 0)
  assert.match(ran.stderr, /cannot update repo[\s\S]*Kovo: could not install package nftables/)
  assert.doesNotMatch(ran.said, DONE)
  assert.doesNotMatch(ran.said, RESTART)
  assert.equal(pc.record(), '')
  assert.equal((await pc.setup()).kind, 'needs_human')
})

test('the user bus that waits for the restart: an engine without limits asks for the restart, not for the script', async t => {
  const pc = computer(t, { update: true, programs: ['newuidmap', 'newgidmap', 'nft'] })
  writeFileSync(join(pc.world, 'next', 'dbus-broker'), '')
  const { exec } = pc.ctx
  pc.ctx.exec = async (cmd, args) => {
    if (cmd !== 'systemctl') return exec(cmd, args)
    return ok(args.includes('show') ? 'not-found\n' : '')
  }
  const info = ok(
    JSON.stringify({
      ...{ driver: 'none', security: ['name=rootless'] },
      limits: { cpu: false, memory: false, pids: false },
    }),
  )
  const gap = await limitsGap(pc.ctx, info, [])
  assert.equal(gap.kind, 'blocked', JSON.stringify(gap))
  assert.equal(gap.remediation[0].title, 'Restart the computer')
  const fix = await userBusFix(pc.ctx, '1000')
  assert.equal(fix.kind, 'blocked', JSON.stringify(fix))
  assert.match(fix.reason, /dbus-broker.*next version of this system/)
})

const NEWUIDMAP_LATER = `for p in newuidmap newgidmap; do echo '#!/bin/sh' > "\${0%/*}/$p"; done; /bin/chmod 755 "\${0%/*}"/new*idmap`
const refuse = 'echo "Continue? [y/N]"; exit 1'
/** Each package manager asks unless it is told not to, as the real one does. */
const ASKING = [
  {
    ...{ name: 'apt-get', os: 'ID=ubuntu\n', query: { dpkg: 'exit 1', stat: 'exit 1' } },
    body: `[ "$1" = update ] && exit 0
      case " $* " in *" -y "*) ;; *) ${refuse} ;; esac
      [ "\${DEBIAN_FRONTEND:-}" = noninteractive ] || { ${refuse}; }
      case ",\${DPKG_FORCE:-}," in *,confold,*) ;; *) ${refuse} ;; esac`,
  },
  {
    name: 'dnf',
    os: 'ID=fedora\n',
    query: { rpm: 'exit 1' },
    body: `case " $* " in *" -y "*) ;; *) ${refuse} ;; esac`,
  },
  {
    ...{ name: 'pacman', os: 'ID=arch\n', query: { ls: ':' } },
    body: `[ "$1" = -Q ] && exit 1\ncase " $* " in *" --noconfirm "*) ;; *) ${refuse} ;; esac`,
  },
  {
    ...{ name: 'zypper', os: 'ID=opensuse-leap\n', query: { rpm: 'exit 1' } },
    body: `case " $* " in *" --non-interactive "*) ;; *) ${refuse} ;; esac`,
  },
  {
    ...{ name: 'emerge', os: 'ID=gentoo\n', query: { portageq: 'exit 1', 'emerge-webrsync': ':' } },
    body: `case " $* " in *" --ask=n "*) ;; *) ${refuse} ;; esac`,
  },
]
for (const { name, os, query, body } of ASKING) {
  for (const brings of [true, false]) {
    const outcome = brings
      ? 'is done without a question'
      : 'that brings no program is an error, never "done"'
    test(`${name}: an install ${outcome}`, async t => {
      const tools = { ...query, [name]: `${body}\n${brings ? NEWUIDMAP_LATER : ':'}` }
      const pc = computer(t, { programs: ['nft'], tools, system: { '/etc/os-release': os } })
      assert.equal((await pc.setup()).kind, 'needs_human')
      const ran = pc.runScript()
      assert.doesNotMatch(ran.said, /Continue\?/)
      assert.equal(ran.code === 0, brings, ran.said)
      assert.equal(DONE.test(ran.stdout), brings, ran.said)
      if (!brings) assert.match(ran.stderr, /^Kovo: .*newuidmap and newgidmap/m)
    })
  }
}

test('both kinds of uninstall name the package the script added, also before the restart', async t => {
  for (const flags of [[], ['--purge']]) {
    for (const restarted of [false, true]) {
      const pc = computer(t, { update: true })
      await pc.setup()
      pc.runScript()
      if (restarted) pc.restart()
      const data = await pc.uninstall(...flags)
      assert.deepEqual(
        data.keptPackages,
        [{ name: 'nftables', remove: UNDO }],
        `${flags} ${restarted}`,
      )
      assert.ok(data.message.includes(`nftables: ${UNDO}`), data.message)
    }
  }
})

test("a plain uninstall that keeps Kovo's sandbox names the package too, and a later purge names it again", async t => {
  const pc = computer(t)
  await pc.setup()
  pc.runScript()
  mkdirSync(pc.p.root, { recursive: true })
  writeFileSync(pc.p.manifest, '{}\n')
  const plain = await pc.uninstall()
  assert.equal(plain.keptSandboxes.length, 1, JSON.stringify(plain))
  assert.ok(plain.message.includes(`nftables: ${UNDO}`), plain.message)
  assert.deepEqual((await pc.uninstall('--purge')).keptPackages, [
    { name: 'nftables', remove: UNDO },
  ])
})

test('the advice for a user who may not open /dev/kvm ends with the command that uses it, and promises no more than is true', async t => {
  const pc = computer(t)
  pc.ctx.fs.open = async () => {
    throw Object.assign(new Error('denied'), { code: 'EACCES' })
  }
  const { reason } = await probeKvm(pc.ctx)
  const { username } = userInfo()
  const steps = ['usermod -aG kvm', `su - ${username}`, 'kovo setup --runtime vm --json']
  const at = steps.map(step => reason.indexOf(step))
  assert.ok(
    at.every((place, i) => place > (at[i - 1] ?? -1)),
    reason,
  )
  assert.doesNotMatch(reason, /also grants access/)
  assert.match(reason, /On some computers[^.]*desktop session/)
})

test('any other read-only system: the message says that the program can need a restart', async t => {
  const system = {
    '/etc/os-release': 'ID=opensuse-microos\nID_LIKE="suse opensuse"\n',
    '/proc/self/mountinfo': READ_ONLY_USR,
  }
  const pc = computer(t, { system, tools: { zypper: ':', 'transactional-update': ':' } })
  const result = await pc.setup()
  assert.equal(result.kind, 'blocked')
  assert.match(result.remediation[0].title, /nft.*[Rr]estart the computer/)
  // The script beside it only loads the firewall's kernel module.
  assert.doesNotMatch(readFileSync(pc.p.enableScript, 'utf8'), /zypper|transactional-update/)
})
