// install/install.sh `extract_tgz`: tar when present; python3's tarfile when tar is missing (refusing hostile members
// before extracting); else one clear message naming the distro's package command. Runs the real block from install.sh
// under /bin/sh with a fake PATH holding only the tools each case allows.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { entry, tgz } from './helpers/tar-fixture.mjs'

const installer = readFileSync(
  fileURLToPath(new URL('../install/install.sh', import.meta.url)),
  'utf8',
)
const block = installer.slice(
  installer.indexOf('# >>> extract_tgz'),
  installer.indexOf('# <<< extract_tgz'),
)
const scratch = mkdtempSync(join(tmpdir(), 'kovo-install-extract-'))
after(() => rmSync(scratch, { recursive: true, force: true }))
let n = 0

/** Absolute path of a host tool, or null. */
function which(tool) {
  const res = spawnSync('/bin/sh', ['-c', 'command -v "$1"', 'sh', tool], { encoding: 'utf8' })
  return res.status === 0 ? res.stdout.trim() : null
}
const realTar = which('tar')
const realPython = which('python3')

/**
 * Run `extract_tgz <archive> <dest> [strip]` with a PATH of wrappers for `tools` only.
 * @param {{ tools: string[], members: Buffer[], strip?: string, osRelease?: string }} c
 */
function run({ tools, members, strip, osRelease }) {
  const dir = join(scratch, `case-${n++}`)
  const bin = join(dir, 'bin')
  const dest = join(dir, 'dest')
  const outside = join(dir, 'outside')
  for (const d of [bin, dest, outside]) mkdirSync(d, { recursive: true })
  const log = join(dir, 'tar.log')
  for (const tool of ['sed', 'tr', 'basename', ...tools]) {
    const real = which(tool)
    assert.ok(real, `host has ${tool}`)
    const record = tool === 'tar' ? `printf '%s\\n' "$*" >> '${log}'\n` : ''
    writeFileSync(join(bin, tool), `#!/bin/sh\n${record}exec '${real}' "$@"\n`)
    chmodSync(join(bin, tool), 0o755)
  }
  const archive = join(dir, 'pkg.tar.gz')
  writeFileSync(archive, tgz(members))
  const releaseFile = join(dir, 'os-release')
  if (osRelease !== undefined) writeFileSync(releaseFile, osRelease)
  const script = [
    'say() { printf \'kovo-install: %s\\n\' "$*" >&2; }',
    'die() { printf \'kovo-install: error: %s\\n\' "$*" >&2; exit 1; }',
    `OS_RELEASE_FILE='${releaseFile}'`,
    block,
    'extract_tgz "$@"',
  ].join('\n')
  const args = [join(dir, 'run.sh'), archive, dest, ...(strip === undefined ? [] : [strip])]
  writeFileSync(args[0], script)
  const res = spawnSync('/bin/sh', args, { encoding: 'utf8', env: { PATH: bin, HOME: dir } })
  return { ...res, dest, outside, tarLog: existsSync(log) ? readFileSync(log, 'utf8') : '' }
}

const layout = [
  entry({ name: 'node-v1/', type: '5', mode: 0o755 }),
  entry({ name: 'node-v1/bin/node', mode: 0o755, data: '#!/bin/sh\necho node\n' }),
  entry({ name: 'node-v1/bin/npm', type: '2', linkname: '../lib/npm-cli.js' }),
  entry({ name: 'node-v1/lib/npm-cli.js', mode: 0o644, data: 'npm' }),
]

test(
  'extract_tgz uses tar when it is on PATH (with --strip-components when asked)',
  { skip: !realTar && 'no tar' },
  () => {
    const plain = run({ tools: ['tar', 'gzip'], members: layout })
    assert.equal(plain.status, 0, plain.stderr)
    assert.equal(readFileSync(join(plain.dest, 'node-v1/lib/npm-cli.js'), 'utf8'), 'npm')
    assert.match(plain.tarLog, /^-xzf \S+pkg\.tar\.gz -C \S+dest\n$/)

    const stripped = run({ tools: ['tar', 'gzip', 'python3'], members: layout, strip: '1' })
    assert.equal(stripped.status, 0, stripped.stderr)
    assert.ok(existsSync(join(stripped.dest, 'bin/node')))
    assert.match(stripped.tarLog, /--strip-components=1\n$/)
    assert.doesNotMatch(stripped.stderr, /python3/, 'tar present: no python fallback')
  },
)

test(
  'without tar, extract_tgz unpacks with python3 -I and keeps exec bits, symlinks and strip',
  { skip: !realPython && 'no python3' },
  () => {
    const plain = run({ tools: ['python3'], members: layout })
    assert.equal(plain.status, 0, plain.stderr)
    assert.match(plain.stderr, /'tar' is not installed; unpacking pkg\.tar\.gz with python3/)
    assert.equal(statSync(join(plain.dest, 'node-v1/bin/node')).mode & 0o100, 0o100)
    assert.equal(readlinkSync(join(plain.dest, 'node-v1/bin/npm')), '../lib/npm-cli.js')

    const stripped = run({ tools: ['python3'], members: layout, strip: '1' })
    assert.equal(stripped.status, 0, stripped.stderr)
    assert.deepEqual(readdirSync(stripped.dest).sort(), ['bin', 'lib'])
  },
)

const hostile = {
  'an absolute path': [entry({ name: '/tmp/kovo-install-abs-escape', data: 'x' })],
  "a '..' path": [entry({ name: 'pkg/../../outside/owned', data: 'x' })],
  'a symlink escaping the target': [
    entry({ name: 'pkg/esc', type: '2', linkname: '../../outside' }),
  ],
  'an absolute symlink': [entry({ name: 'pkg/abs', type: '2', linkname: '/etc' })],
  'a member under a symlink': [
    entry({ name: 'pkg/d/', type: '5' }),
    entry({ name: 'pkg/d/ln', type: '2', linkname: '..' }),
    entry({ name: 'pkg/d/ln/ln2', type: '2', linkname: '../../outside' }),
  ],
  'a hard link outside the target': [
    entry({ name: 'pkg/hl', type: '1', linkname: '../outside/secret' }),
  ],
  'a device file': [entry({ name: 'pkg/null', type: '3' })],
}

for (const [label, members] of Object.entries(hostile)) {
  test(
    `without tar, the python3 fallback refuses ${label} before extracting anything`,
    { skip: !realPython && 'no python3' },
    () => {
      const res = run({
        tools: ['python3'],
        members: [entry({ name: 'pkg/first', data: 'ok' }), ...members],
      })
      assert.equal(res.status, 1, res.stderr)
      assert.match(res.stderr, /kovo-install: error: refusing pkg\.tar\.gz: member /)
      assert.deepEqual(
        readdirSync(res.dest),
        [],
        'refused before extracting the first (benign) member',
      )
      assert.deepEqual(readdirSync(res.outside), [])
      assert.ok(!existsSync('/tmp/kovo-install-abs-escape'))
    },
  )
}

const distros = {
  fedora: ['ID=fedora\nVERSION_ID=41\n', 'sudo dnf install -y tar'],
  rocky: ['ID="rocky"\nID_LIKE="rhel centos fedora"\n', 'sudo dnf install -y tar'],
  'ubuntu (ID_LIKE)': ['ID=pop-custom\nID_LIKE="ubuntu debian"\n', 'sudo apt-get install -y tar'],
  opensuse: ['ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n', 'sudo zypper install -y tar'],
  alpine: ['ID=alpine\n', 'sudo apk add tar'],
  arch: ['ID=arch\n', 'sudo pacman -S --needed tar'],
  unknown: ['ID=plan9\n', "install the 'tar' package with your system's package manager"],
}

for (const [label, [osRelease, command]] of Object.entries(distros)) {
  test(`with neither tar nor python3, extract_tgz stops with the ${label} package command`, () => {
    const res = run({ tools: [], members: layout, osRelease })
    assert.equal(res.status, 1)
    assert.ok(
      res.stderr.includes(`cannot unpack pkg.tar.gz: neither 'tar' nor 'python3' is installed`),
      res.stderr,
    )
    assert.ok(
      res.stderr.includes(`Install tar (${command}), then rerun the installer.`),
      res.stderr,
    )
    assert.deepEqual(readdirSync(res.dest), [])
  })
}

test('with neither tool and no /etc/os-release, the message still names a next step', () => {
  const res = run({ tools: [], members: layout })
  assert.equal(res.status, 1)
  assert.match(
    res.stderr,
    /Install tar \(install the 'tar' package with your system's package manager\)/,
  )
})

test('install.sh no longer requires tar up front and routes both tarballs through extract_tgz', () => {
  assert.doesNotMatch(installer, /^need tar$/m)
  assert.doesNotMatch(installer.replace(block, ''), /^\s*tar -x/m)
  assert.match(installer, /extract_tgz "\$STAGE\/\$NODE_TARBALL" "\$STAGE\/node-extract"/)
  assert.match(installer, /extract_tgz "\$STAGE\/kovo-src\.tar\.gz" "\$STAGE\/src-extract"/)
})
