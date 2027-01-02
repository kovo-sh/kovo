/**
 * `npx @kovo-sh/cli setup` installs Kovo for good, then the installed copy does the setup. The CLI is packed with `npm pack` and
 * run by the real npx from that file, offline, in temp homes whose name has a space, an accent and an apostrophe.
 *
 * What it leaves is compared, file by file, with what the real install/install.sh leaves for the same release (from a 127.0.0.1
 * registry), and so is what the package's own `bin/install.mjs` leaves, which no installer calls yet; the Windows launcher is
 * compared with the one in install/install.ps1.
 *
 * The real npx costs far more than Kovo, so it runs once to fill one npm cache, then only where a case is about npx itself
 * ({@link realNpx}). The other cases run Kovo as that npx did: started from their own copy of the cache ({@link npx}), or, as
 * loading Kovo costs far more than what it does here, in one process that has it loaded ({@link npxAgain}). The Kovo that is
 * installed always runs in a process of its own. The cases that begin with one get a copy of one installed home
 * ({@link homeWith}).
 *
 * No setup step ever runs: each call either has two options that exclude each other (exit 8, which also proves that the options
 * arrived), or finds the setup lock held by this test (`needs_human`). Never touches Docker, the network or the real home.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, relative, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'

import { addToPath, windowsLauncher } from '../packages/cli/src/install-layout.mjs'
import { acquireSetupLock } from '../packages/cli/src/setup-lock.mjs'
import { compareReleaseTags } from '../packages/cli/src/stack-release.mjs'
import { writeSession } from '../packages/cli/src/rpc.mjs'
import { materializeStack, writeState } from '../packages/cli/src/stack-files.mjs'
import { fullPathKovo } from '../packages/cli/src/user-command.mjs'
import { encodePayload } from '../packages/cli/src/wire.mjs'
import { cliRunner } from './helpers/cheap-starts-cli.mjs'
import { addGuide, GUIDE_SOURCE } from './helpers/cli-guide.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { userPathRegistry } from './helpers/windows-user-path.ts'

const ROOT = resolve(import.meta.dirname, '..')
const INSTALL_SH = join(ROOT, 'install', 'install.sh')
const CLI_PKG = join(ROOT, 'packages', 'cli')
const NODE = realpathSync(process.execPath)
const [RELEASE, NEWER] = ['0.0.7', '0.0.9']
const [RC2, RC10] = ['0.0.8-rc.2', '0.0.8-rc.10']
/** Two options that exclude each other: setup refuses them before its first step. */
const REFUSED = ['--restart-now', '--restart-later']
const FULL = '~/.kovo/bin/kovo'
const COMMIT = 'a1'.repeat(20)

const npmBin = join(dirname(NODE), '..', 'lib', 'node_modules', 'npm', 'bin')
const skip =
  process.platform === 'win32'
    ? 'install.sh is POSIX-only'
    : process.getuid?.() === 0
      ? 'Kovo is never installed for root'
      : existsSync(join(npmBin, 'npx-cli.js'))
        ? false
        : 'no npm beside this Node'

const run = promisify(execFile)
const sh = s => `'${s.replaceAll("'", `'\\''`)}'`

let dir
let base
/** The packed file of {@link RELEASE}. */
let packed
const server = createServer((req, res) => {
  const path = decodeURIComponent(req.url ?? '/')
  const tags = { latest: RELEASE }
  if (path === '/-/package/@kovo-sh/cli/dist-tags') return res.end(JSON.stringify(tags))
  if (path === '/cli.tgz') return res.end(readFileSync(packed))
  if (path !== '/@kovo-sh/cli') return res.writeHead(404).end('{}')
  const integrity = `sha512-${createHash('sha512').update(readFileSync(packed)).digest('base64')}`
  const manifest = JSON.parse(readFileSync(join(CLI_PKG, 'package.json'), 'utf8'))
  const version = {
    ...manifest,
    version: RELEASE,
    dist: { tarball: `${base}/cli.tgz`, integrity },
  }
  const time = { [RELEASE]: '2026-01-01T00:00:00.000Z' }
  return res.end(
    JSON.stringify({
      name: '@kovo-sh/cli',
      'dist-tags': tags,
      time,
      versions: { [RELEASE]: version },
    }),
  )
})

/** The words of the setup in `home`, changed: an answer with them comes from that Kovo, not from the one npx runs. */
const KEPT_SAYS = 'Choose one restart option, says the kept Kovo.'
function markSetup(home) {
  const file = join(home, '.kovo', 'cli', 'src', 'setup.mjs')
  const text = readFileSync(file, 'utf8')
  assert.ok(text.includes('Choose one restart option.'))
  writeFileSync(file, text.replaceAll('Choose one restart option.', KEPT_SAYS))
}

/** Stamp the package in `cli` with `version` like the release workflow does. */
function stamp(cli, version) {
  const file = join(cli, 'package.json')
  const manifest = { ...JSON.parse(readFileSync(file, 'utf8')), version }
  writeFileSync(file, `${JSON.stringify(manifest, null, 2)}\n`)
}

/** `npm pack` of this checkout's CLI. */
async function pack() {
  const from = join(dir, 'src')
  cpSync(CLI_PKG, from, { recursive: true })
  addGuide(from)
  stamp(from, RELEASE)
  const out = join(dir, 'pack')
  mkdirSync(out)
  const args = [join(npmBin, 'npm-cli.js'), 'pack', '--ignore-scripts', '--pack-destination', out]
  await run(NODE, args, { cwd: from, env: env(join(dir, 'pack-home'), OFFLINE) })
  packed = join(out, readdirSync(out)[0])
}

/** npm without a network, and without what it would ask the registry after its work. */
const OFFLINE = {
  npm_config_offline: 'true',
  npm_config_audit: 'false',
  npm_config_fund: 'false',
  npm_config_update_notifier: 'false',
}

/** This computer's environment without what npm and Kovo read from it. */
function env(home, extra = {}) {
  const clean = Object.entries(process.env).filter(
    ([name]) => !/^(npm_|kovo_|zdotdir$|node_test_context$)/i.test(name),
  )
  return {
    ...Object.fromEntries(clean),
    HOME: home,
    SHELL: '/bin/sh',
    PATH: `${join(dir, 'bin')}${delimiter}/usr/bin${delimiter}/bin`,
    // Node compiles each file of Kovo once for all homes: it knows a file by its path from this folder.
    NODE_COMPILE_CACHE: join(dirname(home), 'compile-cache'),
    NODE_COMPILE_CACHE_PORTABLE: '1',
    ...extra,
  }
}

let homes = 0
function newHome() {
  const home = join(dir, `${(homes += 1)}`, "Zoë's home")
  mkdirSync(home, { recursive: true })
  symlinkSync(join(dir, 'compile-cache'), join(dirname(home), 'compile-cache'))
  return home
}

/** `npx @kovo-sh/cli@<RELEASE> <args>`, from the packed file and without a network. */
const realNpx = (t, home, args) =>
  spawnAsync(t, NODE, [join(npmBin, 'npx-cli.js'), '--yes', `file:${packed}`, ...args], {
    cwd: home,
    env: env(home, OFFLINE),
    signal: t.signal,
  })

/** What the real npx left in npm's cache for each version, and the environment it gave to the command it ran in `home`. */
const warm = { home: '', folder: '', env: {} }
const npxFolder = (home, version) => join(home, '.npm', '_npx', version)

/** One run of the real npx fills the cache. The other versions are the same package with another stamp. */
async function warmCache(versions) {
  const home = newHome()
  const show = ['--package', `file:${packed}`, '--', 'node', '-p', 'JSON.stringify(process.env)']
  const { stdout } = await run(NODE, [join(npmBin, 'npx-cli.js'), '--yes', ...show], {
    cwd: home,
    env: env(home, OFFLINE),
  })
  const cache = join(home, '.npm', '_npx')
  const [folder, ...others] = readdirSync(cache)
  assert.deepEqual(others, [])
  Object.assign(warm, { home, folder, env: JSON.parse(stdout) })
  assert.ok(warm.env.PATH.startsWith(join(cache, folder, 'node_modules', '.bin') + delimiter))
  assert.ok(warm.env.PATH.endsWith(delimiter + env(home).PATH))
  assert.ok(existsSync(warm.env.npm_config_global_prefix), 'npm says where its global packages are')
  for (const version of versions) {
    const to = npxFolder(home, version)
    cpSync(join(cache, folder), to, { recursive: true, verbatimSymlinks: true })
    stamp(join(to, 'node_modules', '@kovo-sh', 'cli'), version)
  }
}

/** The copy of the warm cache in `home`: the folder of the package there. */
function cachedCli(home, version) {
  const to = npxFolder(home, version)
  if (!existsSync(to)) {
    cpSync(npxFolder(warm.home, version), to, { recursive: true, verbatimSymlinks: true })
  }
  return join(to, 'node_modules', '@kovo-sh', 'cli')
}

/** What npx gives to the command it runs in `home`: the folder, and the environment with all that npx adds. */
function npxOptions(home, version, extra) {
  const mine = env(home, extra)
  const here = text =>
    text.replaceAll(join('_npx', warm.folder), join('_npx', version)).replaceAll(warm.home, home)
  const before = env(warm.home)
  const added = Object.entries(warm.env).filter(([name, value]) => before[name] !== value)
  const npxPath = here(warm.env.PATH.slice(0, -before.PATH.length))
  return {
    cwd: home,
    env: {
      ...mine,
      ...Object.fromEntries(added.map(([name, value]) => [name, here(value)])),
      ...extra,
      PATH: npxPath + mine.PATH,
    },
  }
}

/** What {@link realNpx} starts, started directly: the command in npm's cache. */
function npx(t, home, version, args, extra = {}) {
  cachedCli(home, version)
  const command = join(npxFolder(home, version), 'node_modules', '.bin', 'kovo')
  return spawnAsync(t, command, args, { ...npxOptions(home, version, extra), signal: t.signal })
}

/** The process of {@link npxAgain}. @type {ReturnType<typeof cliRunner> | undefined} */
let runner
/** The same as {@link npx}, in one process that keeps each version loaded, from the cache that every home shares. */
function npxAgain(t, home, version, args, extra = {}) {
  runner ??= cliRunner(join(dir, 'bin', 'node'), {
    cwd: dir,
    env: env(warm.home),
    stderrFile: join(dir, 'stderr'),
  })
  return runner.run(t, cachedCli(warm.home, version), args, npxOptions(home, version, extra))
}

const kovo = (t, home, args, extra = {}) =>
  spawnAsync(t, join(home, '.kovo', 'bin', 'kovo'), args, {
    cwd: home,
    env: env(home, extra),
    signal: t.signal,
  })

/** The one envelope on stdout, whose exit code is that of the process. */
function envelope(res) {
  assert.match(res.stdout, /^\{.*\}\n$/, `${res.stdout}\n${res.stderr}`)
  const answer = JSON.parse(res.stdout)
  assert.equal(answer.exitCode, res.status)
  return answer
}
/** The answer of a `setup --json` that the installed Kovo refused for its options. */
function refused(res, says = 'Choose one restart option.') {
  const answer = envelope(res)
  assert.equal(answer.exitCode, 8)
  assert.equal(answer.data.message, says)
  return answer
}
const SETUP = ['setup', '--json', ...REFUSED]
const refusedSetup = async (t, home, version, extra, says) =>
  refused(await npxAgain(t, home, version, SETUP, extra), says)

/** An empty home after one refused setup of each version, without npm's cache: it is installed there. */
const installedHomes = new Map()
/** A home of its own in which `version` is installed: a copy, with its own path in the files that hold it. */
function homeWith(version) {
  const [from, home] = [installedHomes.get(version), newHome()]
  const cli = join(from, '.kovo', 'cli')
  cpSync(from, home, { recursive: true, verbatimSymlinks: true })
  for (const entry of readdirSync(from, { recursive: true, withFileTypes: true })) {
    const path = join(entry.parentPath, entry.name)
    if (!entry.isFile() || path.startsWith(cli)) continue
    const text = readFileSync(path, 'utf8')
    if (text.includes(from))
      writeFileSync(join(home, relative(from, path)), text.replaceAll(from, home))
  }
  return home
}

const installedVersion = home =>
  JSON.parse(readFileSync(join(home, '.kovo', 'cli', 'package.json'), 'utf8')).version

/** Everything under `root` but npm's cache: kind, mode and contents, with `names` replaced in the contents. */
function snapshot(root, names = {}) {
  const found = {}
  const walk = under => {
    for (const name of readdirSync(join(root, under)).sort()) {
      const path = join(under, name)
      if (path === '.npm') continue
      const stat = lstatSync(join(root, path))
      const mode = (stat.mode & 0o777).toString(8)
      if (stat.isSymbolicLink()) found[path] = `link ${readlinkSync(join(root, path))}`
      else if (stat.isDirectory()) {
        found[path] = `dir ${mode}`
        walk(path)
      } else {
        let text = readFileSync(join(root, path), 'latin1')
        for (const [from, to] of Object.entries(names)) {
          text = text.replaceAll(Buffer.from(from).toString('latin1'), to)
        }
        found[path] = `file ${mode} ${text}`
      }
    }
  }
  walk('')
  return found
}

const GUARD = 'case $- in *i*) ;; *) return;; esac\nalias ll="ls -l"'
const BLOCK = '# >>> kovo >>>\nold line\n# <<< kovo <<<'
/** Homes as they are before Kovo comes: the login shell, and the shell files that are there. */
const HOMES = {
  'an empty home': { shell: '/bin/sh', files: {} },
  'bash, with files that end without a line break': {
    shell: '/usr/bin/bash',
    files: { '.bashrc': GUARD, '.bash_profile': 'export A=1', '.profile': '' },
  },
  'bash, with a block an older Kovo appended, and bytes that are no UTF-8': {
    shell: '/usr/bin/bash',
    files: { '.bashrc': `# caf\xe9\n${GUARD}\n\n${BLOCK}\nexport B=2\n`, '.profile': `${BLOCK}\n` },
  },
  'zsh, with its files in a folder of their own': {
    shell: '/bin/zsh',
    zdotdir: 'z dir',
    files: { 'z dir/.zshrc': 'export C=3\n', '.bashrc': `${BLOCK}\n${GUARD}\n` },
  },
  'fish, with a .bashrc whose block has no end': {
    shell: '/usr/bin/fish',
    files: { '.bashrc': '# mine\n# >>> kovo >>>\nold line\n' },
  },
  'an older Kovo with data, and a Node.js of its own that does not run': {
    shell: '/bin/sh',
    files: {
      '.profile': `export A=1\n\n${BLOCK}\n`,
      '.kovo/.env': 'B=2\n',
      '.kovo/bin/kovo': '#!/bin/sh\necho old\n',
      '.kovo/cli/package.json': '{"version":"0.0.5"}\n',
      '.kovo/cli/bin/kovo.mjs': '',
      '.kovo/cli/src/cli.mjs': '',
      '.kovo/cli/src/gone-since.mjs': '',
      '.kovo/runtime/node/bin/node': 'not a program',
    },
  },
}
/** What an installer says to a coding agent at its end, and how to use `kovo` in this terminal. */
const lastWords = res =>
  /kovo-install: coding agents:[\s\S]*export PATH=.*\n/.exec(res.stderr)?.[0] ??
  assert.fail(res.stderr)

describe('npx @kovo-sh/cli setup', { skip, concurrency: 4 }, () => {
  const stops = []
  before(async () => {
    dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-npx-')))
    mkdirSync(join(dir, 'bin'))
    symlinkSync(NODE, join(dir, 'bin', 'node'))
    for (const name of ['pack-home', 'compile-cache']) mkdirSync(join(dir, name))
    const versions = [RELEASE, NEWER, RC2, RC10]
    await pack()
    await warmCache(versions)
    const setupTest = { after: stop => void stops.push(stop), signal: undefined }
    await Promise.all(
      [
        [RELEASE, npx],
        [NEWER, npxAgain],
      ].map(async ([version, start]) => {
        const home = newHome()
        refused(await start(setupTest, home, version, SETUP))
        rmSync(join(home, '.npm'), { recursive: true, force: true })
        installedHomes.set(version, home)
      }),
    )
    await new Promise(ok => server.listen(0, '127.0.0.1', () => ok(undefined)))
    const address = server.address()
    assert.ok(address && typeof address === 'object')
    base = `http://127.0.0.1:${address.port}`
    // The installer checks npm's signatures online: this npm says yes to that. The first install is one of the real npm, and
    // the later ones, of the same version from the same registry, are a copy of what it made. The Node.js beside it names
    // itself, so the installer takes both.
    const tools = join(dir, 'installer-bin')
    mkdirSync(tools)
    const npmVersion = JSON.parse(readFileSync(join(npmBin, '..', 'package.json'), 'utf8')).version
    writeFileSync(
      join(tools, 'npm'),
      `#!/bin/sh
real() { ${sh(NODE)} ${sh(join(npmBin, 'npm-cli.js'))} "$@"; }
made=${sh(join(dir, 'npm-made'))}
case "$1" in
  audit) exit 0 ;;
  --version) printf '%s\\n' ${sh(npmVersion)}; exit ;;
  install) ;;
  *) real "$@"; exit ;;
esac
project=
last=
for arg in "$@"; do
  [ "$last" = --prefix ] && project=$arg
  last=$arg
done
[ -n "$project" ] || exit 1
if [ -d "$made" ]; then exec cp -Rp "$made" "$project/node_modules"; fi
real "$@" && cp -Rp "$project/node_modules" "$made.new" && mv "$made.new" "$made"
`,
    )
    writeFileSync(
      join(tools, 'node'),
      `#!/bin/sh
case "$*" in
  '-p process.execPath') echo ${sh(join(tools, 'node'))} ;;
  '-p process.versions.node') echo ${process.versions.node} ;;
  *) exec ${sh(NODE)} "$@" ;;
esac
`,
    )
    for (const tool of ['npm', 'node']) chmodSync(join(tools, tool), 0o755)
  })
  after(async () => {
    for (const stop of stops) await stop()
    await runner?.stop()
    server.closeAllConnections()
    await new Promise(ok => server.close(ok))
    rmSync(dir, { recursive: true, force: true })
  })

  /** The first installer runs alone, as its npm makes what the npm of the others copies. */
  let firstInstaller
  const afterFirstInstaller = async start => {
    if (firstInstaller === undefined) return (firstInstaller = start())
    await firstInstaller.catch(() => {})
    return start()
  }
  for (const [name, { shell, zdotdir, files }] of Object.entries(HOMES)) {
    test(`leaves the same files as install.sh, and so does bin/install.mjs: ${name}`, async t => {
      const [byNpx, byInstaller, byPackage] = [newHome(), newHome(), newHome()]
      const shellEnv = home => ({
        SHELL: shell,
        ...(zdotdir === undefined ? {} : { ZDOTDIR: join(home, zdotdir) }),
      })
      for (const home of [byNpx, byInstaller, byPackage]) {
        for (const [file, text] of Object.entries(files)) {
          mkdirSync(dirname(join(home, file)), { recursive: true })
          writeFileSync(join(home, file), text, 'latin1')
        }
      }
      const tools = join(dir, 'installer-bin')
      const ownInstaller = join(cachedCli(warm.home, RELEASE), 'bin', 'install.mjs')
      const [, installer, own] = await Promise.all([
        refusedSetup(t, byNpx, RELEASE, shellEnv(byNpx)),
        afterFirstInstaller(() =>
          spawnAsync(t, 'sh', [INSTALL_SH, '--no-setup'], {
            cwd: byInstaller,
            env: env(byInstaller, {
              ...shellEnv(byInstaller),
              PATH: `${tools}${delimiter}/usr/bin${delimiter}/bin`,
              KOVO_INSTALL_TEST_NPM_REGISTRY_URL: base,
            }),
            signal: t.signal,
          }),
        ),
        spawnAsync(t, NODE, [ownInstaller, '--system-node', NODE], {
          cwd: byPackage,
          env: env(byPackage, shellEnv(byPackage)),
          signal: t.signal,
        }),
      ])
      assert.equal(installer.status, 0, installer.stderr)
      assert.equal(own.status, 0, own.stderr)
      assert.equal(lastWords(own), lastWords(installer))
      const expected = snapshot(byInstaller, {
        [byInstaller]: '<home>',
        [join(tools, 'node')]: NODE,
      })
      assert.ok(expected['.kovo/bin/kovo']?.includes(NODE), 'the installer took the same Node.js')
      assert.deepEqual(snapshot(byNpx, { [byNpx]: '<home>' }), expected)
      assert.deepEqual(snapshot(byPackage, { [byPackage]: '<home>' }), expected)
    })
  }

  test('no folder of Kovo is open to a group, and a link that leads nowhere in the place of Kovo is replaced', async t => {
    const home = newHome()
    mkdirSync(join(home, '.kovo'))
    symlinkSync('nowhere', join(home, '.kovo', 'cli'))
    cachedCli(home, RELEASE)
    const command = join(npxFolder(home, RELEASE), 'node_modules', '.bin', 'kovo')
    const umask = ['-c', 'umask 002; exec "$0" "$@"', command, ...SETUP]
    const options = { ...npxOptions(home, RELEASE, {}), signal: t.signal }
    assert.equal(refused(await spawnAsync(t, '/bin/sh', umask, options)).data.cli.kind, 'installed')
    const folders = Object.entries(snapshot(join(home, '.kovo', 'cli'))).filter(([, entry]) =>
      entry.startsWith('dir '),
    )
    assert.ok(folders.length > 0)
    for (const [folder, mode] of folders) assert.equal(mode, 'dir 755', folder)
    assert.ok(lstatSync(join(home, '.kovo', 'cli')).isDirectory())
  })

  test('one call installs Kovo, sets it up with the same options, and answers with one envelope', async t => {
    const home = newHome()
    const { data, warnings } = refused(await realNpx(t, home, ['setup', '--json', ...REFUSED]))
    assert.deepEqual(data.cli, { kind: 'installed', version: RELEASE, command: FULL })
    // This call is the end of the install: it says how to read the guide in this terminal.
    assert.equal(data.guide.command, `${FULL} guide`)
    assert.match(data.guide.when, /go on without opening it again/)
    const guide = await kovo(t, home, ['guide'])
    assert.ok(guide.stdout.endsWith(readFileSync(join(GUIDE_SOURCE, 'guide.md'), 'utf8')))
    assert.equal(warnings[0].code, 'npx_setup')
    assert.match(warnings[0].message, /^Kovo 0\.0\.7 is now installed in ~\/\.kovo/)
    assert.ok(warnings[0].message.includes(`run every \`kovo\` command here as \`${FULL}\``))

    // Another setup runs: the answer names a command, which has to work in this terminal.
    const kovoDir = join(home, '.kovo')
    const lock = acquireSetupLock(kovoDir, Date.now())
    assert.equal(lock.kind, 'acquired')
    const known = { PATH: `${join(kovoDir, 'bin')}${delimiter}${env(home).PATH}` }
    const busy = envelope(await npxAgain(t, home, RELEASE, ['setup', '--json']))
    const busyOnPath = envelope(await npxAgain(t, home, RELEASE, ['setup', '--json'], known))
    lock.release()
    assert.deepEqual([busy.status, busy.exitCode], ['needs_human', 0])
    assert.equal(busy.remediation[0].command, `${FULL} wait --json`)
    assert.equal(busy.data.cli.kind, 'unchanged')
    assert.equal(busyOnPath.remediation[0].command, 'kovo wait --json')
    assert.deepEqual(busyOnPath.warnings, [], 'nothing was done and nothing is to be said')

    // npm empties its cache; a new terminal finds `kovo`.
    rmSync(join(home, '.npm'), { recursive: true })
    const status = envelope(await kovo(t, home, ['status', '--json']))
    assert.equal(status.exitCode, 0)
    const login = await spawnAsync(t, 'sh', ['-c', '. "$HOME/.profile"; kovo --version'], {
      env: env(home),
      signal: t.signal,
    })
    assert.equal(login.stdout, `${RELEASE}\n`, login.stderr)
  })

  test('without --json the user reads what was done, and the exit code is that of the setup', async t => {
    const home = newHome()
    const res = await realNpx(t, home, ['setup', ...REFUSED])
    assert.equal(res.status, 8, res.stderr)
    assert.equal(res.stdout, '')
    const said = ['is now installed in ~/.kovo', 'Choose one restart option.', `as \`${FULL}\`.`]
    const at = said.map(text => res.stderr.indexOf(text))
    assert.ok(at[0] >= 0 && at[0] < at[1] && at[1] < at[2], res.stderr)
  })

  test('the same version again changes nothing; one with a damaged file is repaired', async t => {
    const home = homeWith(RELEASE)
    const [first, inode] = [snapshot(home), lstatSync(join(home, '.kovo', 'cli')).ino]
    const again = await refusedSetup(t, home, RELEASE)
    assert.equal(again.data.cli.kind, 'unchanged')
    assert.deepEqual(snapshot(home), first)
    assert.equal(
      lstatSync(join(home, '.kovo', 'cli')).ino,
      inode,
      'a job that runs from it goes on',
    )

    rmSync(join(home, '.kovo', 'cli', 'src', 'doctor.mjs'))
    assert.equal((await refusedSetup(t, home, RELEASE)).data.cli.kind, 'repaired')
    assert.deepEqual(snapshot(home), first)
  })

  test('an older Kovo is updated, a newer one is kept, and the data of the user stays', async t => {
    const home = homeWith(RELEASE)
    const data = { 'kovo-cli.json': '{"port":8123}\n', '.env': 'A=1\n', 'apps/app-a/x': 'mine\n' }
    for (const [file, text] of Object.entries(data)) {
      mkdirSync(dirname(join(home, '.kovo', file)), { recursive: true })
      writeFileSync(join(home, '.kovo', file), text)
    }
    const updated = await refusedSetup(t, home, NEWER)
    assert.deepEqual(updated.data.cli, {
      kind: 'updated',
      version: NEWER,
      from: RELEASE,
      command: FULL,
    })
    assert.match(updated.warnings[0].message, /went from 0\.0\.7 to 0\.0\.9\./)
    assert.equal(installedVersion(home), NEWER)

    markSetup(home)
    const before = snapshot(home)
    // Its words show that the kept Kovo did the setup.
    const kept = await refusedSetup(t, home, RELEASE, {}, KEPT_SAYS)
    assert.deepEqual(kept.data.cli, {
      kind: 'kept_newer',
      version: NEWER,
      offered: RELEASE,
      command: FULL,
    })
    assert.match(kept.warnings[0].message, /0\.0\.9 is already installed .* newer than the 0\.0\.7/)
    assert.deepEqual(snapshot(home), before)
    for (const [file, text] of Object.entries(data)) {
      assert.equal(readFileSync(join(home, '.kovo', file), 'utf8'), text)
    }
  })

  test('an install from a git branch is kept, and the answer has the command that replaces it', async t => {
    const home = homeWith(RELEASE)
    const server = { kind: 'exact', imageTag: `sha-${COMMIT}` }
    writeFileSync(
      join(home, '.kovo', 'cli', 'install.json'),
      JSON.stringify({ ref: 'some-branch', commit: COMMIT, server }),
    )
    markSetup(home)
    const before = snapshot(home)
    // Its words show that the kept Kovo did the setup.
    const { data, warnings } = await refusedSetup(t, home, NEWER, {}, KEPT_SAYS)
    assert.equal(data.cli.kind, 'kept_git')
    assert.match(
      warnings[0].message,
      /installed from git \(some-branch @ a1a1a1a1a1a1\), so it was kept/,
    )
    assert.match(
      warnings[0].message,
      /`(curl|wget) .*\/main\/install\/install\.sh \| sh -s -- --no-setup`/,
    )
    assert.deepEqual(snapshot(home), before)
  })

  test('a newer Kovo that is kept gets its missing command and PATH entry back, from its own files', async t => {
    const home = homeWith(NEWER)
    // Its own launcher is not the one the older Kovo would write.
    const layout = join(home, '.kovo', 'cli', 'src', 'install-layout.mjs')
    const own = readFileSync(layout, 'utf8').replace('# Kovo CLI shim', '# The newer Kovo CLI shim')
    writeFileSync(layout, own)
    rmSync(join(home, '.kovo', 'bin'), { recursive: true })
    rmSync(join(home, '.profile'))
    const { data, warnings } = await refusedSetup(t, home, RELEASE)
    assert.equal(data.cli.kind, 'kept_newer')
    assert.doesNotMatch(warnings[0].message, /missing/)
    const launcher = readFileSync(join(home, '.kovo', 'bin', 'kovo'), 'utf8')
    assert.match(launcher, /# The newer Kovo CLI shim/)
    assert.match(launcher, /\/v0\.0\.9\/install\/install\.sh/)
    const login = await spawnAsync(t, 'sh', ['-c', '. "$HOME/.profile"; kovo --version'], {
      ...{ cwd: home, env: env(home), signal: t.signal },
    })
    assert.equal(login.stdout, `${NEWER}\n`, login.stderr)
  })

  test('when the command of a kept Kovo cannot be put back, the answer says so and names what does it', async t => {
    const home = homeWith(NEWER)
    const cli = join(home, '.kovo', 'cli')
    const launcher = join(home, '.kovo', 'bin', 'kovo')
    rmSync(launcher)
    writeFileSync(join(cli, 'src', 'install-layout.mjs'), 'export const other = 1\n')
    // The rest of that Kovo has to run for its setup.
    for (const file of ['self-install.mjs', 'uninstall.mjs']) {
      const text = readFileSync(join(cli, 'src', file), 'utf8')
      writeFileSync(
        join(cli, 'src', file),
        text.replace(/^import \{.*\} from '\.\/install-layout\.mjs'\n/m, ''),
      )
    }
    const said = async version => (await refusedSetup(t, home, version)).warnings[0].message
    const newer = await said(RELEASE)
    assert.ok(newer.includes(`is missing (${launcher})`), newer)
    assert.match(newer, /`(curl|wget) .*\/main\/install\/install\.sh \| sh -s -- --no-setup`: your/)

    // The launcher of a git install names its ref, so only its installer writes it.
    const server = { kind: 'exact', imageTag: `sha-${COMMIT}` }
    const record = { ref: 'some-branch', commit: COMMIT, server }
    writeFileSync(join(cli, 'install.json'), JSON.stringify(record))
    const git = await said(RELEASE)
    assert.ok(git.includes(`is missing (${launcher})`), git)
    assert.match(
      git,
      /First put it back with `[^`]*KOVO_INSTALL_REF=some-branch sh -s -- --no-setup`/,
    )
    assert.ok(!existsSync(launcher))
  })

  /**
   * An update to {@link NEWER} while another program has the files open, as on Windows: no rename to `~/.kovo/cli` works, and one
   * that puts the old Kovo back works after `backFails` tries. The pauses between the tries are counted, not waited for.
   */
  async function updateWhileOpen(t, home, backFails) {
    const cli = cachedCli(home, NEWER)
    const script = `
      import fs from 'node:fs'
      import { syncBuiltinESMExports } from 'node:module'
      const [src, target, backFails] = process.argv.slice(1)
      Atomics.wait = () => 'timed-out'
      const real = Object.getOwnPropertyDescriptor(process, 'platform')
      Object.defineProperty(process, 'platform', { ...real, value: 'win32' })
      await import(src + '/private-file.mjs')
      Object.defineProperty(process, 'platform', real)
      const rename = fs.renameSync
      let back = 0
      fs.renameSync = (from, to) => {
        const open = to === target && (!String(from).endsWith('old') || (back += 1) <= Number(backFails))
        if (open) throw Object.assign(new Error('EPERM: operation not permitted'), { code: 'EPERM' })
        rename(from, to)
      }
      syncBuiltinESMExports()
      const { runCli } = await import(src + '/cli.mjs')
      process.exitCode = await runCli(['setup', '--json'])`
    const src = pathToFileURL(join(cli, 'src')).href
    const args = [
      '--input-type=module',
      '-e',
      script,
      src,
      join(home, '.kovo', 'cli'),
      `${backFails}`,
    ]
    const res = await spawnAsync(t, NODE, args, { cwd: home, env: env(home), signal: t.signal })
    const answer = envelope(res)
    assert.equal(answer.exitCode, 1)
    return `${answer.data.message} ${answer.remediation[0].message}`
  }
  const stages = home =>
    readdirSync(join(home, '.kovo')).filter(name => name.startsWith('.install-tmp.'))

  test('an update that fails puts the old Kovo back, also when that takes many tries', async t => {
    const home = homeWith(RELEASE)
    const said = await updateWhileOpen(t, home, 40)
    assert.match(said, /could not replace .*EPERM.* Nothing was changed/)
    assert.equal((await kovo(t, home, ['--version'])).stdout, `${RELEASE}\n`)
    assert.deepEqual(stages(home), [])
  })

  test('an old Kovo that cannot be put back is kept, and the answer says where and how to go on', async t => {
    const home = homeWith(RELEASE)
    const said = await updateWhileOpen(t, home, Infinity)
    const [stage, ...others] = stages(home)
    assert.deepEqual(others, [])
    const old = join(home, '.kovo', stage, 'old')
    assert.equal(JSON.parse(readFileSync(join(old, 'package.json'), 'utf8')).version, RELEASE)
    assert.ok(said.includes(`The old Kovo is kept in ${old}`), said)
    assert.ok(said.includes(`move ${old} to ${join(home, '.kovo', 'cli')}`), said)
    assert.match(said, /run the same line again/)
    assert.doesNotMatch(said, /Nothing was changed/)

    // Both ways to go on.
    renameSync(old, join(home, '.kovo', 'cli'))
    assert.equal((await kovo(t, home, ['--version'])).stdout, `${RELEASE}\n`)
    renameSync(join(home, '.kovo', 'cli'), old)
    assert.equal((await refusedSetup(t, home, NEWER)).data.cli.kind, 'installed')
    assert.equal((await kovo(t, home, ['--version'])).stdout, `${NEWER}\n`)
  })

  test('a prerelease stays on prereleases until its release is out', async t => {
    const home = newHome()
    assert.equal((await refusedSetup(t, home, RC2)).data.cli.version, RC2)
    const { data } = await refusedSetup(t, home, RC10)
    assert.deepEqual([data.cli.kind, data.cli.from], ['updated', RC2])
    assert.equal((await refusedSetup(t, home, RELEASE)).data.cli.kind, 'kept_newer')

    const launcher = readFileSync(join(home, '.kovo', 'bin', 'kovo'), 'utf8')
    const tag = `v${RC10}`
    assert.ok(
      launcher.includes(`/${tag}/install/install.sh | KOVO_INSTALL_REF=${tag} sh'`),
      launcher,
    )
    const installed = join(home, '.kovo', 'cli', 'src', 'install-behind.mjs')
    const { updateCommand } = await import(pathToFileURL(installed).href)
    const ctx = { platform: 'linux', env: {} }
    assert.equal(updateCommand(ctx).command, 'npx @kovo-sh/cli@next setup')
    assert.match(updateCommand(ctx, 'release').command, /\/main\/install\/install\.sh \| sh -s/)
  })

  test('when the Node.js of the install is gone, Kovo runs on another one, and npx puts that in its place', async t => {
    const home = homeWith(RELEASE)
    const launcher = join(home, '.kovo', 'bin', 'kovo')
    const good = readFileSync(launcher, 'utf8')
    assert.ok(good.includes(`SYSTEM_NODE=${sh(NODE)}\n`), 'the real path, not the link on the PATH')
    writeFileSync(launcher, good.replace(sh(NODE), sh(join(dir, 'removed', 'node'))))

    const tools = join(dir, 'no-node')
    mkdirSync(tools)
    for (const tool of ['sh', 'dirname', 'curl']) {
      const path = ['/usr/bin', '/bin'].map(bin => join(bin, tool)).find(p => existsSync(p))
      if (path !== undefined) symlinkSync(path, join(tools, tool))
    }
    const other = await kovo(t, home, ['--version'])
    assert.equal(other.stdout, `${RELEASE}\n`, other.stderr)
    const none = envelope(await kovo(t, home, ['status', '--json'], { PATH: tools }))
    assert.equal(none.status, 'env_missing')
    assert.match(none.remediation[0].command, /install\.sh \| sh -s -- --no-setup$/)

    await refusedSetup(t, home, RELEASE)
    assert.equal(readFileSync(launcher, 'utf8'), good)
    assert.equal((await kovo(t, home, ['--version'], { PATH: tools })).stdout, `${RELEASE}\n`)
  })

  test("Kovo's own Node.js stays when it works, and goes when it does not", async t => {
    const home = homeWith(RELEASE)
    const own = join(home, '.kovo', 'runtime', 'node', 'bin', 'node')
    mkdirSync(dirname(own), { recursive: true })
    writeFileSync(own, `#!/bin/sh\necho used >> ${sh(join(home, 'used'))}\nexec ${sh(NODE)} "$@"\n`)
    chmodSync(own, 0o755)
    await refusedSetup(t, home, NEWER)
    assert.equal(readFileSync(join(home, 'used'), 'utf8'), 'used\nused\n', 'asked, then used')
    writeFileSync(own, '#!/bin/sh\nexit 1\n')
    await refusedSetup(t, home, NEWER)
    assert.ok(!existsSync(own))
  })

  test('npx on a Node.js that is too old installs nothing and names the installer', async t => {
    const home = newHome()
    const cli = join(cachedCli(home, RELEASE), 'src', 'cli.mjs')
    const { runCli } = await import(pathToFileURL(cli).href)
    let stdout = ''
    const code = await runCli(['setup', '--json'], {
      ...{ homedir: home, env: env(home), nodeVersion: '18.20.0', stderr: () => {} },
      stdout: text => (stdout += text),
    })
    assert.equal(code, 4)
    assert.match(JSON.parse(stdout).remediation[0].command, /install\.sh \| sh -s -- --no-setup$/)
    assert.deepEqual(snapshot(home), {})
  })

  test('a shell file that cannot be changed does not stop the install, and the answer says so', async t => {
    const home = newHome()
    writeFileSync(join(home, '.profile'), 'export A=1\n', { mode: 0o444 })
    const { data, warnings } = await refusedSetup(t, home, RELEASE)
    assert.equal(data.cli.kind, 'installed')
    assert.ok(
      warnings[0].message.includes(`could not put itself on the PATH (${join(home, '.profile')})`),
      warnings[0].message,
    )
    assert.equal((await kovo(t, home, ['--version'])).stdout, `${RELEASE}\n`)
  })

  /**
   * The server of Kovo `version`, set up in `home`, with a stand-in for Docker: `serverVersion` is the one whose image the last
   * `docker compose up` named, and `scans` are at work in it.
   */
  async function serverIn(t, home, version) {
    const kovoHome = join(home, '.kovo')
    const bin = join(home, 'docker-bin')
    mkdirSync(bin, { recursive: true })
    const running = join(bin, 'running')
    writeFileSync(running, `ghcr.io/kovo-sh/kovo:v${version}`)
    writeFileSync(
      join(bin, 'docker'),
      `#!/bin/sh
case " $* " in
  *' up -d '*) printf %s "$KOVO_IMAGE" > ${sh(running)} ;;
  *' compose version '*) echo v2.40.0 ;;
  ' version '*) echo '{"Server":{"Version":"29.0.0","ApiVersion":"1.52"}}' ;;
  *' ps -q kovo '*) echo kovoid ;;
  *'.Config.Labels'*)
    for image in "$@"; do :; done
    [ "$image" = kovoid ] && image=$(cat ${sh(running)})
    echo "{\\"org.opencontainers.image.version\\":\\"\${image##*:}\\"}" ;;
esac
`,
      { mode: 0o755 },
    )
    const kovoServer = { scans: [] }
    const http = createServer((req, res) => {
      if (req.url === '/health') return res.end('ok')
      const workspace = { projects: [], recentRuns: [], openRuns: kovoServer.scans }
      return res.end(JSON.stringify(encodePayload({ result: workspace }).t))
    })
    await new Promise(ok => http.listen(0, '127.0.0.1', () => ok(undefined)))
    t.after(() => (http.closeAllConnections(), http.close()))
    const { port } = http.address()
    const url = `http://127.0.0.1:${port}`
    materializeStack(kovoHome)
    writeSession(kovoHome, { url, origin: url, token: 'a'.repeat(64) })
    const tag = `v${version}`
    const pin = { kind: 'release', tag }
    writeState(kovoHome, {
      ...{ tag, port, kovoImage: `ghcr.io/kovo-sh/kovo:${tag}` },
      workerImage: `ghcr.io/kovo-sh/kovo-worker:${tag}`,
      server: { pinned: pin, running: { kind: 'labeled', revision: null, version: tag } },
    })
    return Object.assign(kovoServer, {
      env: {
        ...{ PATH: `${bin}${delimiter}${env(home).PATH}`, KOVO_DOCKER_SOCK: '/run/d.sock' },
        ...{ KOVO_DISABLE_UPDATE_CHECK: '1', npm_config_global_prefix: join(home, 'npm') },
      },
      serverVersion: () => readFileSync(running, 'utf8').split(':v')[1],
    })
  }
  const UPGRADE = ['upgrade', '--json']

  test('npx upgrade updates the installed Kovo together with the server', async t => {
    const home = homeWith(RELEASE)
    const server = await serverIn(t, home, RELEASE)
    const { data } = envelope(await npx(t, home, NEWER, UPGRADE, server.env))
    assert.deepEqual([installedVersion(home), server.serverVersion()], [NEWER, NEWER], data.message)
    assert.deepEqual([data.kind, data.cli.kind, data.cli.from], ['upgraded', 'updated', RELEASE])
  })

  test('npx upgrade installs Kovo again when an update was cut off and only its launcher is left', async t => {
    const home = homeWith(RELEASE)
    const server = await serverIn(t, home, RELEASE)
    rmSync(join(home, '.kovo', 'cli'), { recursive: true })
    const { status, data } = envelope(await npxAgain(t, home, NEWER, UPGRADE, server.env))
    assert.deepEqual([status, data.cli?.kind], ['ok', 'installed'], data.message)
    assert.equal(server.serverVersion(), NEWER)
    assert.equal((await kovo(t, home, ['--version'])).stdout, `${NEWER}\n`)
  })

  test('with a damaged package.json, which hides whether it is a newer Kovo, npx changes nothing and names the line that installs it again', async t => {
    for (const ref of [null, 'some-branch']) {
      const home = homeWith(NEWER)
      const server = await serverIn(t, home, NEWER)
      const cli = join(home, '.kovo', 'cli')
      writeFileSync(join(cli, 'package.json'), '{"name":"@kovo-sh/cli","ver')
      if (ref !== null)
        writeFileSync(join(cli, 'install.json'), JSON.stringify({ ref, commit: COMMIT }))
      const before = snapshot(cli)
      for (const args of [UPGRADE, SETUP]) {
        const { status, data, remediation } = envelope(
          await npxAgain(t, home, RELEASE, args, server.env),
        )
        assert.equal(status, 'error')
        assert.match(
          data.message,
          /is damaged: its package\.json cannot be read\. Nothing was changed\./,
        )
        assert.match(remediation[0].command, ref === null ? /install\.sh/ : /some-branch/)
      }
      assert.deepEqual([snapshot(cli), server.serverVersion()], [before, NEWER])
    }
  })

  test('npx upgrade during a scan updates the installed Kovo only, and both the same line and the installed one go on', async t => {
    for (const isForced of [true, false]) {
      const home = homeWith(RELEASE)
      const server = await serverIn(t, home, RELEASE)
      server.scans = [{ id: 'run-7', status: 'running' }]
      const refusal = envelope(await npxAgain(t, home, NEWER, UPGRADE, server.env))
      assert.match(refusal.data.message, /^Active scan\(s\) in progress .* re-run with --force/)
      assert.match(refusal.warnings[0].message, /went from 0\.0\.7 to 0\.0\.9\./)
      assert.deepEqual([installedVersion(home), server.serverVersion()], [NEWER, RELEASE])
      if (!isForced) server.scans = []
      const goesOn = isForced
        ? npxAgain(t, home, NEWER, [...UPGRADE, '--force'], server.env)
        : kovo(t, home, UPGRADE, server.env)
      const done = envelope(await goesOn)
      assert.equal(done.status, 'ok', done.data.message)
      assert.deepEqual([installedVersion(home), server.serverVersion()], [NEWER, NEWER])
    }
  })

  test('npx upgrade keeps a newer Kovo, whose version the server gets, and one from git, which moves no server so', async t => {
    const newer = homeWith(NEWER)
    const server = await serverIn(t, newer, RELEASE)
    const kept = envelope(await npxAgain(t, newer, RELEASE, UPGRADE, server.env))
    assert.deepEqual([kept.status, kept.data.cli.kind], ['ok', 'kept_newer'], kept.data.message)
    assert.deepEqual([installedVersion(newer), server.serverVersion()], [NEWER, NEWER])

    const git = homeWith(RELEASE)
    const gitServer = await serverIn(t, git, RELEASE)
    const pin = { kind: 'exact', imageTag: `sha-${COMMIT}` }
    const record = JSON.stringify({ ref: 'some-branch', commit: COMMIT, server: pin })
    writeFileSync(join(git, '.kovo', 'cli', 'install.json'), record)
    const { data, remediation } = envelope(await npxAgain(t, git, NEWER, UPGRADE, gitServer.env))
    assert.equal(data.cli.kind, 'kept_git')
    assert.match(data.message, new RegExp(`this CLI pins .*sha-${COMMIT}`))
    assert.equal(remediation[0].command, `${FULL} up --pull --json`)
    assert.deepEqual([installedVersion(git), gitServer.serverVersion()], [RELEASE, RELEASE])
  })

  test('npx up and npx lab boot update the installed Kovo too, and the address of a lab can be asked without that', async t => {
    const home = homeWith(RELEASE)
    const server = await serverIn(t, home, RELEASE)
    const planned = ['lab', 'boot', '--plan', '--service', 'web', '--port', '3000', '--json']
    assert.equal(envelope(await npxAgain(t, home, NEWER, planned, server.env)).data.cli, undefined)
    assert.equal(installedVersion(home), RELEASE)
    const up = ['up', '--pull', '--no-wait', '--json']
    const { status, data } = envelope(await npxAgain(t, home, NEWER, up, server.env))
    assert.deepEqual([status, data.cli.kind], ['ok', 'updated'], data.message)
    assert.deepEqual([installedVersion(home), server.serverVersion()], [NEWER, NEWER])

    const other = homeWith(RELEASE)
    const boot = envelope(await npxAgain(t, other, NEWER, ['lab', 'boot', '--json'], server.env))
    assert.deepEqual([boot.command, boot.data.cli.kind], ['lab boot', 'updated'])
    assert.equal(installedVersion(other), NEWER)
  })

  test('without a Kovo in ~/.kovo, npx upgrade moves the server itself, but not behind the back of one from npm install -g', async t => {
    const home = newHome()
    const server = await serverIn(t, home, RELEASE)
    const global = join(home, 'npm', 'lib', 'node_modules', '@kovo-sh', 'cli')
    for (const [version, command] of [
      [RC2, 'npm install -g @kovo-sh/cli@0.0.9'],
      ['0.1.0', 'kovo upgrade --json'],
    ]) {
      cpSync(cachedCli(warm.home, NEWER), global, { recursive: true })
      stamp(global, version)
      const before = snapshot(home)
      const refusal = envelope(await npxAgain(t, home, NEWER, UPGRADE, server.env))
      assert.equal(refusal.status, 'error')
      assert.match(refusal.data.message, new RegExp(`^Kovo ${version} is installed with npm`))
      assert.deepEqual(
        refusal.remediation.map(fix => fix.command),
        [command],
      )
      assert.deepEqual(snapshot(home), before)
    }
    stamp(global, NEWER)
    const { status, data } = envelope(await npxAgain(t, home, NEWER, UPGRADE, server.env))
    assert.deepEqual([status, data.kind, data.cli], ['ok', 'upgraded', undefined], data.message)
    assert.equal(server.serverVersion(), NEWER)
    assert.ok(!existsSync(join(home, '.kovo', 'cli')))
  })

  test('every other command works as before and installs nothing', async t => {
    const home = newHome()
    for (const [start, args] of [
      [npxAgain, ['status', '--json']],
      [npxAgain, ['setup', '--help']],
      [npxAgain, ['up', '--help']],
      [npxAgain, ['scan', '--help']],
      [npxAgain, ['doctor', '--help']],
      [npx, ['mcp']],
    ]) {
      const res = await start(t, home, RELEASE, args)
      assert.equal(res.status, 0, `${args}: ${res.stderr}`)
      assert.ok(!existsSync(join(home, '.kovo', 'cli')), `${args}`)
      assert.ok(!existsSync(join(home, '.profile')), `${args}`)
    }
  })
})

/**
 * The value of a PowerShell expression in install.ps1 that only joins strings: 'literal', "with $variables", $variable, +.
 * @param {string} source @param {Record<string, string>} vars also by the text of a `$(…)` in a string
 */
function powerShellString(source, vars) {
  const look = name =>
    vars[name] ?? assert.fail(`install.ps1 uses $${name}, which this test does not know`)
  let value = ''
  let rest = source.trim()
  while (rest !== '') {
    const part = /^(?:'((?:[^']|'')*)'|"((?:`[\s\S]|[^"`])*)"|\$(\w+))\s*\+?\s*/.exec(rest)
    assert.ok(part, `install.ps1 has an expression this test cannot read: ${rest.slice(0, 80)}`)
    const [all, single, double, name] = part
    if (single !== undefined) value += single.replaceAll("''", "'")
    else if (double !== undefined) {
      value += double.replace(
        /`([\s\S])|\$\(((?:[^()]|\([^()]*\))*)\)|\$\{(\w+)\}|\$(\w+)/g,
        (_, escaped, sub, braced, plain) =>
          escaped !== undefined ? escaped : look(sub ?? braced ?? plain),
      )
    } else value += look(name)
    rest = rest.slice(all.length)
  }
  return value
}

/** The `kovo.cmd` that install.ps1 writes. `ref`: a git ref, else the release `version`. */
function installerCmd(systemNode, version, ref) {
  const ps1 = readFileSync(join(ROOT, 'install', 'install.ps1'), 'utf8').replaceAll('\r\n', '\n')
  const constant = name => new RegExp(`\\$${name} = '([^']+)'`).exec(ps1)?.[1] ?? assert.fail(name)
  const vars = {
    ...{ NodeMinVersion: constant('NodeMinVersion'), GithubRepo: constant('GithubRepo') },
    ...{ ref: ref ?? '', reinstallRef: ref ?? `v${version}` },
    "$systemNode.Replace('%', '%%')": systemNode.replaceAll('%', '%%'),
  }
  vars["$minParts -join ','"] = vars.NodeMinVersion.replaceAll('.', ',')
  for (const name of ['nodeOk', 'reinstall', 'setRef', 'fixRef', 'fix', 'noNode']) {
    const from = ps1.indexOf(`\n    $${name} = `)
    assert.ok(from > 0, name)
    // A statement ends where the next line at its own depth starts.
    const statement = ps1.slice(from + `\n    $${name} = `.length).split(/\n {4}(?! |\})/)[0]
    const choice = /^if \(\$ref\) \{\s*([\s\S]*?)\s*\} else \{\s*([\s\S]*?)\s*\}$/.exec(statement)
    vars[name] = powerShellString(choice === null ? statement : choice[ref === null ? 2 : 1], vars)
  }
  const lines =
    /\n {4}\$shim = @\(\n([\s\S]*?)\n {4}\) -join "`r`n"/.exec(ps1)?.[1] ?? assert.fail('$shim')
  const values = lines
    .split('\n')
    .map(line => line.trim().replace(/,$/, ''))
    .filter(line => !line.startsWith('#'))
  return `${values.map(line => powerShellString(line, vars)).join('\r\n')}\r\n`
}

test('the Windows launcher is the one install.ps1 writes', () => {
  const node = 'C:\\Program Files\\100%\\nodejs\\node.exe'
  const home = 'C:\\Users\\Zoë Löwe'
  assert.equal(
    windowsLauncher({ systemNode: node, version: RELEASE }, home),
    installerCmd(node, RELEASE, null),
  )
  // A prerelease names the installer the way an install of its tag does.
  assert.equal(
    windowsLauncher({ systemNode: '', version: RC2 }, home),
    installerCmd('', RC2, `v${RC2}`),
  )
})

test('the Windows launcher holds a Node.js in a home folder with an accent, and only ASCII', () => {
  const home = 'C:\\Users\\Zoë Löwe'
  const saved = systemNode => {
    const text = windowsLauncher({ systemNode, version: RELEASE }, home)
    assert.match(text, /^[\x00-\x7f]*$/)
    return /set "SYSTEM_NODE=(.*)"/.exec(text)?.[1]
  }
  assert.equal(
    saved(`${home}\\AppData\\Roaming\\nvm\\v24.1.0\\node.exe`),
    '%USERPROFILE%\\AppData\\Roaming\\nvm\\v24.1.0\\node.exe',
  )
  assert.equal(
    saved('D:\\Zoë\\node.exe'),
    '',
    'no batch file can hold it: the one on the PATH is used',
  )
  assert.equal(fullPathKovo({ platform: 'win32' }), '& "$HOME\\.kovo\\bin\\kovo.cmd"')
})

test('on Windows the folder goes on the PATH of the user, and a refusal is reported', async () => {
  const said = []
  const ctx = runner => ({
    ...{ platform: 'win32', env: {}, homedir: 'C:\\Users\\Zoë', err: line => said.push(line) },
    runner: async (...call) => runner(...call),
  })
  const registry = userPathRegistry({ kind: 'String', value: 'C:\\Tools' })
  assert.deepEqual(await addToPath(ctx(registry.run), 'kovo-dir'), [])
  assert.deepEqual(registry.path, {
    kind: 'String',
    value: `${join('kovo-dir', 'bin')};C:\\Tools`,
  })
  const refuse = () => ({ code: 1, stdout: '', stderr: 'refused' })
  assert.deepEqual(await addToPath(ctx(refuse), 'kovo-dir'), [{ kind: 'windows_path' }])
  assert.deepEqual(said, ['[kovo] refused'])
})

test('releases and prereleases are in the order of SemVer', () => {
  const order = [
    '0.0.7',
    '0.0.8-alpha',
    '0.0.8-rc',
    '0.0.8-rc.2',
    '0.0.8-rc.10',
    '0.0.8-rc.x',
    '0.0.8',
    'v0.0.9',
  ]
  for (const [i, a] of order.entries())
    for (const [j, b] of order.entries())
      assert.equal(compareReleaseTags(a, b), Math.sign(i - j), `${a} ${b}`)
})
