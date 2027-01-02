// The code of an app goes to Docker while it is read: Kovo holds one file at a time, never the whole app, which can be larger than
// the memory. A real program reads the archive, and stands in for `docker cp -`.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { copyFilesIn } from '../packages/cli/src/lab-repo-copy.mjs'
import { copyRepo } from '../packages/cli/src/lab-server-copy.mjs'
import { mirrorRepo } from '../packages/cli/src/lab-vm.mjs'
import { defaultRunner } from '../packages/cli/src/util.mjs'

const POSIX = { skip: process.platform === 'win32' ? 'needs tar and sh' : false }
const OWNER = { uid: 1000, gid: 1000 }

/** An app of `count` files, and an empty folder for its copy. */
function app(t, count) {
  const top = mkdtempSync(join(tmpdir(), 'kovo-copy-'))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const repo = join(top, 'app')
  const to = join(top, 'to')
  for (const dir of [repo, to]) mkdirSync(dir)
  const files = Array.from({ length: count }, (_, i) => `${String(i).padStart(3, '0')}.txt`)
  for (const file of files) writeFileSync(join(repo, file), `text of ${file}`)
  return { repo, to, files }
}

test('every file arrives as it is, also an empty and a large one', POSIX, async t => {
  const { repo, to, files } = app(t, 3)
  const large = Buffer.alloc(3_000_017, 'kovo')
  writeFileSync(join(repo, 'large.bin'), large)
  writeFileSync(join(repo, 'empty'), '')
  const docker = (_args, options) =>
    defaultRunner('tar', ['-xf', '-', '--no-same-owner', '-C', to], options)
  const all = [...files, 'large.bin', 'empty']
  const copied = await copyFilesIn(docker, 'c:/', repo, all, { prefix: 'app', ...OWNER })
  assert.equal(copied.code, 0, copied.stderr)
  for (const file of all)
    assert.ok(readFileSync(join(to, 'app', file)).equals(readFileSync(join(repo, file))), file)
})

test('a file is read only when Docker has taken those before it', async t => {
  const { repo, files } = app(t, 50)
  let first = ''
  const docker = async (_args, { feed }) => {
    for (const piece of feed.pieces) {
      if (!piece.includes('text of 000.txt')) continue
      first = piece.toString()
      // Nothing of the rest has been read yet, so it can still change.
      writeFileSync(join(repo, '049.txt'), 'changed')
      break
    }
    return { code: 0, stdout: '', stderr: '' }
  }
  await copyFilesIn(docker, 'c:/', repo, files, { prefix: 'app', ...OWNER })
  assert.equal(first, 'text of 000.txt')
  const late = async (_args, { feed }) => {
    const seen = []
    for (const piece of feed.pieces) {
      if (piece.includes('text of 000.txt')) writeFileSync(join(repo, '049.txt'), 'changed again')
      seen.push(piece)
    }
    return Buffer.concat(seen)
  }
  const tar = await copyFilesIn(late, 'c:/', repo, files, { prefix: 'app', ...OWNER })
  assert.ok(tar.includes('changed again'))
})

test('both copies of an app are fed to Docker, never given in one piece', async t => {
  const { repo } = app(t, 2)
  const seen = []
  const docker = async (args, options) => {
    if (args[0] === 'cp') seen.push([options.input, options.feed.kind])
    const stdout = args[0] === 'create' ? 'c0de00000000\n' : args[0] === 'exec' ? '1000\n' : ''
    return { code: 0, stdout, stderr: '' }
  }
  const ctx = { runner: async () => assert.fail('a plain folder needs no git') }
  const server = await copyRepo(ctx, { docker }, 'kovo1', repo, 'p1')
  const vm = await mirrorRepo(ctx, docker, { repo, image: 'kovo', ...OWNER, mode: 'merge' })
  assert.deepEqual([server.kind, vm.kind], ['copied', 'mirrored'])
  assert.deepEqual(seen, [
    [undefined, 'pieces'],
    [undefined, 'pieces'],
  ])
})

test(
  'a file that cannot be read is named, not what Docker says about half an archive',
  POSIX,
  async t => {
    const { repo, files } = app(t, 3)
    const pieces = function* () {
      yield Buffer.from('half')
      throw new Error('Kovo could not read 001.txt')
    }
    const got = await defaultRunner('sh', ['-c', 'cat >/dev/null; echo short >&2; exit 4'], {
      feed: { kind: 'pieces', pieces: pieces() },
    })
    assert.deepEqual(got, { code: 4, stdout: '', stderr: 'Kovo could not read 001.txt\nshort\n' })
    // A name with a NUL cannot be opened on any system, whoever runs the test.
    const docker = (_args, options) =>
      defaultRunner('sh', ['-c', 'cat >/dev/null; echo unexpected EOF >&2; exit 1'], options)
    await assert.rejects(
      copyFilesIn(docker, 'c:/', repo, [...files, 'no\0name'], { prefix: 'app', ...OWNER }),
      /no\\x00name|null bytes/,
    )
  },
)

test('a reader that fails early ends the command with its own reason', POSIX, async () => {
  const endless = function* () {
    for (;;) yield Buffer.alloc(65_536)
  }
  const got = await defaultRunner('sh', ['-c', 'head -c 1 >/dev/null; echo full >&2; exit 3'], {
    feed: { kind: 'pieces', pieces: endless() },
  })
  assert.deepEqual(got, { code: 3, stdout: '', stderr: 'full\n' })
})
