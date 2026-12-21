// extractTarGz: the system tar when it is on PATH, else the built-in reader, which must unpack real layouts (strip,
// member filter, long names, symlinks, hard links, exec bits) and refuse hostile archives before writing outside dest.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { extractTarGz } from '../packages/cli/src/extract-tgz.mjs'
import { entry, gnuLong, header, pax, tgz } from './helpers/tar-fixture.mjs'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-extract-tgz-'))
after(() => rmSync(scratch, { recursive: true, force: true }))
let n = 0

/** A fresh case dir: `outside/` (must stay empty), `dest/` and an empty PATH dir (no tar). */
function fresh(members) {
  const dir = join(scratch, `case-${n++}`)
  for (const sub of ['outside', 'dest', 'emptybin']) mkdirSync(join(dir, sub), { recursive: true })
  const file = join(dir, 'a.tar.gz')
  if (members) writeFileSync(file, tgz(members))
  const calls = []
  const exec = async (cmd, args, opts) => {
    calls.push([cmd, args, opts])
    return { code: 0, stdout: '', stderr: '' }
  }
  return {
    dir,
    file,
    dest: join(dir, 'dest'),
    outside: join(dir, 'outside'),
    calls,
    host: { env: { PATH: join(dir, 'emptybin') }, exec },
  }
}

test('without tar on PATH the built-in reader strips components, keeps exec bits, dirs, symlinks and hard links', async () => {
  const c = fresh([
    entry({ name: 'pkg-1.0/', type: '5', mode: 0o755 }),
    entry({ name: 'pkg-1.0/bin/', type: '5', mode: 0o755 }),
    entry({ name: 'pkg-1.0/bin/tool', mode: 0o755, data: '#!/bin/sh\necho hi\n' }),
    entry({ name: './pkg-1.0/README', mode: 0o666, data: 'read me' }),
    entry({ name: 'pkg-1.0/bin/alias', type: '2', linkname: 'tool' }),
    entry({ name: 'pkg-1.0/lib/up', type: '2', linkname: '../README' }),
    entry({ name: 'pkg-1.0/README.hard', type: '1', linkname: 'pkg-1.0/README' }),
  ])
  const res = await extractTarGz(c.host, c.file, c.dest, { stripComponents: 1 })
  assert.deepEqual(res, { kind: 'extracted', via: 'builtin' })
  assert.deepEqual(c.calls, [], 'no tar on PATH: nothing is spawned')
  assert.equal(readFileSync(join(c.dest, 'bin/tool'), 'utf8'), '#!/bin/sh\necho hi\n')
  assert.equal(statSync(join(c.dest, 'bin/tool')).mode & 0o777, 0o755)
  assert.equal(statSync(join(c.dest, 'README')).mode & 0o777, 0o644, 'group/other write is dropped')
  assert.equal(readlinkSync(join(c.dest, 'bin/alias')), 'tool')
  assert.equal(readlinkSync(join(c.dest, 'lib/up')), '../README')
  assert.equal(readFileSync(join(c.dest, 'README.hard'), 'utf8'), 'read me')
  assert.equal(statSync(join(c.dest, 'README.hard')).ino, statSync(join(c.dest, 'README')).ino)
  assert.ok(!existsSync(join(c.dest, 'pkg-1.0')))
})

test('the built-in reader extracts only the requested member (docker/docker with strip 1) and fails on a missing one', async () => {
  const members = [
    entry({ name: 'docker/', type: '5' }),
    entry({ name: 'docker/docker', mode: 0o755, data: 'cli' }),
    entry({ name: 'docker/dockerd', mode: 0o755, data: 'engine' }),
    entry({ name: 'docker/docker-proxy', mode: 0o755, data: 'proxy' }),
  ]
  const c = fresh(members)
  assert.deepEqual(
    await extractTarGz(c.host, c.file, c.dest, { stripComponents: 1, only: ['docker/docker'] }),
    {
      kind: 'extracted',
      via: 'builtin',
    },
  )
  assert.deepEqual(readdirSync(c.dest), ['docker'])
  assert.equal(statSync(join(c.dest, 'docker')).mode & 0o111, 0o111)

  const d = fresh(members)
  const res = await extractTarGz(d.host, d.file, d.dest, {
    stripComponents: 1,
    only: ['docker/nope'],
  })
  assert.equal(res.kind, 'failed')
  assert.match(res.reason, /has no docker\/nope/)
})

test('the built-in reader honors GNU long names, pax paths, ustar prefixes and skips pax global headers', async () => {
  const deep = `root/${'d'.repeat(60)}/${'e'.repeat(60)}/long-file.txt`
  const paxDeep = `root/${'p'.repeat(120)}/pax-file.txt`
  const longTarget = `${'t'.repeat(110)}.txt`
  const c = fresh([
    pax({ comment: '0123456789abcdef' }, 'g'),
    gnuLong(deep),
    entry({ name: deep.slice(0, 99), data: 'gnu' }),
    pax({ path: paxDeep }),
    entry({ name: 'ignored-short-name', data: 'pax' }),
    entry({ name: 'prefixed.txt', prefix: 'root/from-prefix', data: 'ustar' }),
    entry({ name: `root/${longTarget}`, data: 'target' }),
    gnuLong(longTarget, 'K'),
    entry({ name: 'root/to-long', type: '2', linkname: 'x' }),
  ])
  assert.deepEqual(await extractTarGz(c.host, c.file, c.dest, { stripComponents: 1 }), {
    kind: 'extracted',
    via: 'builtin',
  })
  assert.equal(readFileSync(join(c.dest, deep.slice(5)), 'utf8'), 'gnu')
  assert.equal(readFileSync(join(c.dest, paxDeep.slice(5)), 'utf8'), 'pax')
  assert.equal(readFileSync(join(c.dest, 'from-prefix/prefixed.txt'), 'utf8'), 'ustar')
  assert.equal(readlinkSync(join(c.dest, 'to-long')), longTarget)
  assert.ok(!existsSync(join(c.dest, 'ignored-short-name')))
})

const hostile = {
  'an absolute path': [entry({ name: '/tmp/kovo-abs-escape', data: 'x' })],
  "a '..' path": [entry({ name: 'pkg/../../outside/owned', data: 'x' })],
  'a symlink escaping dest': [entry({ name: 'pkg/esc', type: '2', linkname: '../../outside' })],
  'an absolute symlink': [entry({ name: 'pkg/abs', type: '2', linkname: '/etc/passwd' })],
  'a write through an in-archive symlink': [
    entry({ name: 'pkg/ln', type: '2', linkname: '.' }),
    entry({ name: 'pkg/ln/file', data: 'x' }),
  ],
  'a symlink chain (link under a link)': [
    entry({ name: 'pkg/d/', type: '5' }),
    entry({ name: 'pkg/d/ln', type: '2', linkname: '..' }),
    entry({ name: 'pkg/d/ln/ln2', type: '2', linkname: '../../outside' }),
  ],
  'a hard link outside dest': [entry({ name: 'pkg/hl', type: '1', linkname: '../outside/secret' })],
  'a hard link to an absolute path': [
    entry({ name: 'pkg/hl', type: '1', linkname: '/etc/passwd' }),
  ],
  'a character device': [entry({ name: 'pkg/null', type: '3' })],
  'a block device': [entry({ name: 'pkg/sda', type: '4' })],
  'a FIFO': [entry({ name: 'pkg/fifo', type: '6' })],
  'an unknown entry type': [entry({ name: 'pkg/sparse', type: 'S' })],
}

for (const [label, members] of Object.entries(hostile)) {
  test(`the built-in reader refuses ${label}`, async () => {
    const c = fresh(members)
    writeFileSync(join(c.outside, 'secret'), 'keep')
    const res = await extractTarGz(c.host, c.file, c.dest, { stripComponents: 1 })
    assert.equal(res.kind, 'failed', JSON.stringify(res))
    assert.equal(res.via, 'builtin')
    assert.match(res.reason, /^refusing a\.tar\.gz: member /)
    assert.deepEqual(readdirSync(c.outside), ['secret'])
    assert.equal(readFileSync(join(c.outside, 'secret'), 'utf8'), 'keep')
    assert.ok(!existsSync('/tmp/kovo-abs-escape'))
  })
}

test('the built-in reader refuses a hostile member even when it is filtered out by only', async () => {
  const c = fresh([
    entry({ name: 'docker/docker', data: 'cli' }),
    entry({ name: '../evil', data: 'x' }),
  ])
  const res = await extractTarGz(c.host, c.file, c.dest, {
    stripComponents: 1,
    only: ['docker/docker'],
  })
  assert.equal(res.kind, 'failed')
})

test('the built-in reader never writes through a symlink already in dest', async () => {
  const c = fresh([entry({ name: 'pkg/link/file', data: 'x' })])
  symlinkSync(c.outside, join(c.dest, 'link'))
  const res = await extractTarGz(c.host, c.file, c.dest, { stripComponents: 1 })
  assert.equal(res.kind, 'failed')
  assert.match(res.reason, /sits under a symlink/)
  assert.deepEqual(readdirSync(c.outside), [])
})

test('the built-in reader replaces an existing symlink at a file path instead of following it', async () => {
  const c = fresh([entry({ name: 'pkg/target', data: 'new' })])
  writeFileSync(join(c.outside, 'victim'), 'keep')
  symlinkSync(join(c.outside, 'victim'), join(c.dest, 'target'))
  assert.equal(
    (await extractTarGz(c.host, c.file, c.dest, { stripComponents: 1 })).kind,
    'extracted',
  )
  assert.equal(readFileSync(join(c.outside, 'victim'), 'utf8'), 'keep')
  assert.ok(!lstatSync(join(c.dest, 'target')).isSymbolicLink())
  assert.equal(readFileSync(join(c.dest, 'target'), 'utf8'), 'new')
})

test('the built-in reader fails closed on a bad checksum and on truncated archives', async () => {
  const bad = header({ name: 'pkg/file', size: 3 })
  bad[0] ^= 1
  const c = fresh([Buffer.concat([bad, Buffer.from('abc'), Buffer.alloc(509)])])
  const res = await extractTarGz(c.host, c.file, c.dest)
  assert.equal(res.kind, 'failed')
  assert.match(res.reason, /bad checksum/)

  const d = fresh()
  const { gzipSync } = await import('node:zlib')
  writeFileSync(d.file, gzipSync(header({ name: 'pkg/big', size: 4096 })))
  const short = await extractTarGz(d.host, d.file, d.dest)
  assert.equal(short.kind, 'failed')
  assert.match(short.reason, /truncated/)

  const e = fresh([entry({ name: 'pkg/file', data: 'x'.repeat(5000) })])
  writeFileSync(e.file, readFileSync(e.file).subarray(0, 40))
  assert.equal((await extractTarGz(e.host, e.file, e.dest)).kind, 'failed')
})

test('with tar on PATH the CLI runs it with the same arguments and reports its failure', async () => {
  const c = fresh([entry({ name: 'docker/docker', data: 'cli' })])
  const bin = join(c.dir, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'tar'), '#!/bin/sh\nexit 0\n')
  chmodSync(join(bin, 'tar'), 0o755)
  const host = { ...c.host, env: { PATH: `${c.dir}/emptybin:${bin}` } }
  const res = await extractTarGz(host, c.file, c.dest, {
    stripComponents: 1,
    only: ['docker/docker'],
    timeoutMs: 1234,
  })
  assert.deepEqual(res, { kind: 'extracted', via: 'tar' })
  assert.deepEqual(c.calls, [
    [
      'tar',
      ['-xzf', c.file, '-C', c.dest, '--strip-components=1', 'docker/docker'],
      { timeoutMs: 1234 },
    ],
  ])
  assert.deepEqual(readdirSync(c.dest), [], 'the built-in reader did not run')

  const failing = {
    env: host.env,
    exec: async () => ({
      code: 2,
      stdout: '',
      stderr: 'tar: x: Not found in archive\ntar: Exiting with failure status',
    }),
  }
  assert.deepEqual(await extractTarGz(failing, c.file, c.dest), {
    kind: 'failed',
    via: 'tar',
    reason: 'tar: Exiting with failure status',
  })
})

test('a non-executable file named tar on PATH does not count as tar', async () => {
  const c = fresh([entry({ name: 'pkg/file', data: 'x' })])
  writeFileSync(join(c.dir, 'emptybin', 'tar'), 'not a program')
  chmodSync(join(c.dir, 'emptybin', 'tar'), 0o644)
  assert.deepEqual(await extractTarGz(c.host, c.file, c.dest, { stripComponents: 1 }), {
    kind: 'extracted',
    via: 'builtin',
  })
  assert.deepEqual(c.calls, [])
})

const systemTar = spawnSync('tar', ['--version'], { encoding: 'utf8' })
test(
  'the built-in reader unpacks archives written by the system tar (gnu and posix formats)',
  { skip: systemTar.status !== 0 && 'no system tar' },
  async () => {
    for (const format of ['gnu', 'posix']) {
      const c = fresh()
      const src = join(c.dir, 'src')
      const longDir = join(src, 'app', 'x'.repeat(90), 'y'.repeat(90))
      mkdirSync(longDir, { recursive: true })
      writeFileSync(join(longDir, 'deep.txt'), 'deep')
      writeFileSync(join(src, 'app', 'run.sh'), '#!/bin/sh\n')
      chmodSync(join(src, 'app', 'run.sh'), 0o755)
      symlinkSync('run.sh', join(src, 'app', 'run'))
      writeFileSync(join(src, 'app', 'big.bin'), Buffer.alloc(300_000, 7))
      const made = spawnSync('tar', [`--format=${format}`, '-czf', c.file, '-C', src, 'app'], {
        encoding: 'utf8',
      })
      assert.equal(made.status, 0, made.stderr)
      assert.deepEqual(await extractTarGz(c.host, c.file, c.dest, { stripComponents: 1 }), {
        kind: 'extracted',
        via: 'builtin',
      })
      assert.equal(
        readFileSync(join(c.dest, 'x'.repeat(90), 'y'.repeat(90), 'deep.txt'), 'utf8'),
        'deep',
        format,
      )
      assert.equal(statSync(join(c.dest, 'run.sh')).mode & 0o111, 0o111, format)
      assert.equal(readlinkSync(join(c.dest, 'run')), 'run.sh', format)
      assert.deepEqual(readFileSync(join(c.dest, 'big.bin')), Buffer.alloc(300_000, 7), format)
    }
  },
)
