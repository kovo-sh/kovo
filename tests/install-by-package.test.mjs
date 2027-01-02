/**
 * The package puts itself in place: its real `bin/install.mjs` with a Node.js of its own, in one temp home that goes from no Kovo over
 * an install that fails to a newer Kovo. No installer calls it yet. That it leaves the same files as install/install.sh is in
 * npx-setup-installs-kovo.test.mjs (`--system-node`, a release) and cli-installer.test.ts (`--own-node`, a git ref), and what it
 * does with the user's shell files in shell-file-marks.test.mjs.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

import { installForScript } from '../packages/cli/src/self-install.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { CLI_VERSION, parseInstallMetadata, versionLabel } from '../packages/cli/src/version.mjs'
import { spawnAsync } from './helpers/spawn-async.ts'

const CLI_PKG = resolve(import.meta.dirname, '..', 'packages', 'cli')
const skip =
  process.platform === 'win32'
    ? 'install.ps1 installs Kovo on Windows'
    : process.getuid?.() === 0
      ? 'Kovo is never installed for root, whom no folder mode stops'
      : false

/** Every file and folder under `root` with its mode, and the contents of the files. */
const snapshot = root =>
  Object.fromEntries(
    readdirSync(root, { recursive: true })
      .map(String)
      .sort()
      .map(path => {
        const stat = statSync(join(root, path))
        const text = stat.isFile() ? readFileSync(join(root, path), 'latin1') : null
        return [path, [(stat.mode & 0o777).toString(8), text]]
      }),
  )

test('a first install, one that fails and changes nothing, and an update', { skip }, async t => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-by-package-')))
  const home = join(dir, "Zoë's home")
  const kovoDir = join(home, '.kovo')
  const cliDir = join(kovoDir, 'cli')
  t.after(() => {
    if (existsSync(cliDir)) chmodSync(cliDir, 0o755)
    rmSync(dir, { recursive: true, force: true })
  })
  mkdirSync(home)
  const env = { HOME: home, SHELL: '/bin/sh', PATH: '/usr/bin:/bin' }
  const start = (file, args) => spawnAsync(t, file, args, { cwd: home, env, signal: t.signal })

  const packageOf = version => {
    const to = join(dir, `package-${version}`)
    cpSync(CLI_PKG, to, { recursive: true })
    rmSync(join(to, 'guide'), { recursive: true, force: true })
    const file = join(to, 'package.json')
    writeFileSync(file, JSON.stringify({ ...JSON.parse(readFileSync(file, 'utf8')), version }))
    return to
  }
  /** A downloaded Node.js, which says that it runs. */
  const download = name => {
    const bin = join(dir, name, 'bin')
    mkdirSync(bin, { recursive: true })
    const real = process.execPath.replaceAll("'", `'\\''`)
    const text = `#!/bin/sh\necho "on ${name}" >&2\nexec '${real}' "$@"\n`
    writeFileSync(join(bin, 'node'), text, { mode: 0o755 })
    return join(dir, name)
  }
  const install = (from, ...node) =>
    start(process.execPath, [join(from, 'bin', 'install.mjs'), ...node])
  const works = async (version, node) => {
    const { stdout, stderr } = await start(join(kovoDir, 'bin', 'kovo'), ['--version'])
    assert.equal(stdout, `${version}\n`, stderr)
    assert.ok(stderr.startsWith(`on ${node}\n`), stderr)
  }

  const [older, newer] = [packageOf('0.0.7'), packageOf('0.0.9')]
  const first = await install(older, '--own-node', download('first-node'))
  assert.equal(first.status, 0, first.stderr)
  assert.match(first.stderr, /installed Kovo CLI \(@kovo-sh\/cli@0\.0\.7\) with Node\.js v/)
  // This package has no guide of its own.
  assert.match(
    first.stderr,
    /guide for this version:\n.*\/kovo\/v0\.0\.7\/docs\/llms-install\.md\n/,
  )
  await works('0.0.7', 'first-node')

  // The folder of the old CLI cannot be moved away: by then the new Node.js is in the place of the old one.
  chmodSync(cliDir, 0o555)
  const before = snapshot(home)
  const next = download('next-node')
  for (const node of [
    ['--own-node', next],
    ['--own-node', join(dir, 'not-there')],
    ['--system-node', process.execPath],
  ]) {
    const failed = await install(newer, ...node)
    assert.equal(failed.status, 1, failed.stderr)
    assert.match(failed.stderr, /^kovo-install: error: .*(?:EACCES|ENOENT)/)
    assert.deepEqual(snapshot(home), before, node.join(' '))
    assert.deepEqual(readdirSync(next), ['bin'], 'the download is where it was')
  }
  await works('0.0.7', 'first-node')

  chmodSync(cliDir, 0o755)
  // Its text is right, but nobody can run it.
  chmodSync(join(kovoDir, 'bin', 'kovo'), 0o644)
  // An old installer recorded no commit.
  writeFileSync(join(newer, 'install.json'), '{"ref":"some-branch","commit":""}\n')
  const updated = await install(newer, '--own-node', next)
  assert.equal(updated.status, 0, updated.stderr)
  assert.match(updated.stderr, /installed Kovo CLI \(some-branch\) with/)
  assert.match(updated.stderr, /\.profile has the Kovo PATH entry of an earlier install/)
  await works('0.0.9 (installed from some-branch)', 'next-node')
  assert.match(
    readFileSync(join(kovoDir, 'bin', 'kovo'), 'utf8'),
    /\/some-branch\/install\/install\.sh \| KOVO_INSTALL_REF=some-branch sh'/,
  )
})

test('an installed release tag gives the version number, and every other install the one of the package', () => {
  const commit = 'fdd24be738ed'.padEnd(40, '0')
  const late = { behind: { newestCommit: 'b'.repeat(40), skipped: 2 } }
  const label = (ref, more = {}) =>
    versionLabel(
      parseInstallMetadata({ json: JSON.stringify({ ref, commit, ...more }), ref: null }),
    )
  const from = ref => `(installed from ${ref} @ fdd24be738ed)`

  assert.equal(label('v98.7.6'), `98.7.6 ${from('v98.7.6')}`)
  assert.equal(label('v98.7.6-rc.3'), `98.7.6-rc.3 ${from('v98.7.6-rc.3')}`)
  // Its images were late, so an older commit is installed.
  assert.equal(label('v98.7.6-rc.3', late), `${CLI_VERSION} ${from('v98.7.6-rc.3')}`)
  for (const ref of ['main', 'v98.7.6/fix', commit])
    assert.equal(label(ref), `${CLI_VERSION} ${from(ref)}`)
  assert.equal(versionLabel(parseInstallMetadata({ json: null, ref: null })), CLI_VERSION)
})

test('bin/install.mjs without one of its two forms installs nothing and says what to run', async () => {
  for (const argv of [[], ['--own-node'], ['--help', 'x']]) {
    let said = ''
    const homedir = join(tmpdir(), 'kovo-no-such-home')
    const ctx = createContext({ homedir, env: {}, stderr: text => (said += text) })
    assert.equal(await installForScript(argv, ctx), 1)
    assert.match(said, /^kovo-install: error: .*`npx @kovo-sh\/cli setup`\.\n$/)
    assert.ok(!existsSync(homedir))
  }
})
