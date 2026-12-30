// A command whose input is what another program prints: a program that feeds it and fails is always noticed, and one that Kovo stops,
// because its reader has failed, is not blamed. Real programs, and what they do decides, not how fast they are.
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { defaultRunner } from '../packages/cli/src/util.mjs'

const POSIX = { skip: process.platform === 'win32' ? 'needs sh and head' : false }

/** Run the script `reader` in `sh`, fed by the script `feeder`. */
const fed = (feeder, reader, options = {}) =>
  defaultRunner('sh', ['-c', reader], {
    ...options,
    feed: { kind: 'command', command: 'sh', args: ['-c', feeder] },
  })

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-feed-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test(
  'a program that fails after its last byte is reported, also when the reader has gone',
  POSIX,
  async t => {
    const gone = join(tempDir(t), 'gone')
    // The feeder waits for the reader to close its input, writes once more, and fails by itself.
    const feeder = `echo one; until [ -e '${gone}' ]; do sleep 0.01; done; echo two; echo 'locked.db: denied' >&2; exit 1`
    for (const last of ['exit 0', 'sleep 0.1; exit 0']) {
      rmSync(gone, { force: true })
      const got = await fed(feeder, `head -n 1; exec <&-; : > '${gone}'; ${last}`)
      assert.deepEqual(got, {
        code: 1,
        stdout: 'one\n',
        stderr: 'sh failed (exit 1): locked.db: denied\n',
      })
    }
  },
)

test('a program that fails later than its reader ended is reported', POSIX, async () => {
  const got = await fed('echo one; sleep 0.3; echo late >&2; exit 7', 'head -n 1')
  assert.deepEqual(got, { code: 1, stdout: 'one\n', stderr: 'sh failed (exit 7): late\n' })
})

test('a reader that has enough early is a success when the feeder is fine', POSIX, async () => {
  const got = await fed('head -c 5000000 /dev/zero', 'head -c 3 | wc -c')
  assert.deepEqual({ ...got, stdout: got.stdout.trim() }, { code: 0, stdout: '3', stderr: '' })
})

test(
  'a reader that fails early ends the command at once, whatever still feeds it',
  POSIX,
  async () => {
    // Endless feeds, one that prints and one that is silent: only stopping them ends the command.
    for (const feeder of ['exec yes', 'echo one; exec sleep 60', 'yes & yes']) {
      const got = await fed(feeder, 'head -n 1 >/dev/null; echo full >&2; exit 3')
      assert.deepEqual(got, { code: 3, stdout: '', stderr: 'full\n' })
    }
  },
)

test(
  'a program that failed first is named, also when the reader fails for want of the rest',
  POSIX,
  async () => {
    const got = await fed(
      'echo half; echo broken >&2; exit 2',
      'cat >/dev/null; echo short >&2; exit 4',
    )
    assert.deepEqual(got, { code: 4, stdout: '', stderr: 'sh failed (exit 2): broken\nshort\n' })
  },
)

test('a command that cannot start does not leave its feeder running', POSIX, async t => {
  const pid = join(tempDir(t), 'pid')
  const feed = { kind: 'command', command: 'sh', args: ['-c', `echo $$ > '${pid}'; exec yes`] }
  const got = await defaultRunner('kovo-no-such-command', [], { feed })
  assert.equal(got.code, 127)
  // Killed before it wrote its number, or after: with one, that process has to go.
  const number = existsSync(pid) ? Number(readFileSync(pid, 'utf8')) : 0
  const runs = () => {
    try {
      return process.kill(number, 0)
    } catch (error) {
      assert.equal(error.code, 'ESRCH')
      return false
    }
  }
  for (let i = 0; i < 100 && number > 0 && runs(); i++) await new Promise(r => setTimeout(r, 20))
  assert.ok(number === 0 || !runs(), 'the feeder still runs')
})

test('a feeder that cannot start is named', POSIX, async () => {
  const feed = { kind: 'command', command: 'kovo-no-such-command', args: [] }
  const got = await defaultRunner('cat', [], { feed })
  assert.equal(got.code, 1)
  assert.match(got.stderr, /^kovo-no-such-command did not start: .*ENOENT/)
})

test('everything arrives and is counted, from a program and from a file', POSIX, async t => {
  const path = join(tempDir(t), 'file')
  writeFileSync(path, Buffer.alloc(3_000_000, 'a'))
  const feeds = [
    { kind: 'command', command: 'cat', args: [path] },
    { kind: 'file', path },
  ]
  for (const feed of feeds) {
    let count = 0
    const got = await defaultRunner('wc', ['-c'], { feed, onFed: piece => (count += piece.length) })
    assert.deepEqual(
      [got.code, got.stdout.trim(), got.stderr, count],
      [0, '3000000', '', 3_000_000],
    )
  }
  const none = await defaultRunner('cat', [], { feed: { kind: 'file', path: `${path}-none` } })
  assert.equal(none.code, 1)
  assert.match(none.stderr, /could not be read: ENOENT/)
  assert.equal((await defaultRunner('true', [], { feed: { kind: 'file', path } })).code, 0)
})
