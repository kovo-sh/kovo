/**
 * A command whose output is longer than one text can be (512 MiB in V8) still gives an answer: the runner holds only as many of the
 * newest lines as were asked for (`packages/cli/src/newest-lines.mjs`). Real child processes, no Docker.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { newestLines } from '../packages/cli/src/newest-lines.mjs'
import { defaultRunner } from '../packages/cli/src/util.mjs'

const printed = (script, newest) =>
  defaultRunner(process.execPath, ['-e', script], { newestLines: newest })

test('each stream gives its newest lines, however its text was cut into pieces', async () => {
  const lines = "for (let i = 0; i < 50000; i++) process.stdout.write('line ' + i + '\\n');"
  const res = await printed(`${lines} console.error('first'); console.error('last')`, 3)
  assert.deepEqual(res, {
    code: 0,
    stdout: 'line 49997\nline 49998\nline 49999\n',
    stderr: 'first\nlast\n',
  })
  for (const [text, count, kept] of [
    ['a\nb\nc\n', 2, 'b\nc\n'],
    ['a\nb\nc', 2, 'b\nc'],
    ['a\n\nc\n', 2, '\nc\n'],
    ['a\nb\n', 9, 'a\nb\n'],
    ['', 2, ''],
    ['a\nb', 0, ''],
  ])
    for (const size of [1, 2, 100]) {
      const newest = newestLines(count, 100)
      for (let at = 0; at < text.length; at += size) newest.add(text.slice(at, at + size))
      assert.equal(newest.text(), kept, JSON.stringify([text, count, size]))
    }
})

test('a line without an end keeps its start', () => {
  const newest = newestLines(2, 4)
  for (const chunk of ['ab', 'cdef', 'gh\nij']) newest.add(chunk)
  assert.equal(newest.text(), 'abcd\nij')
})

test('600 MiB of log ends in the newest lines, and lines that are too long for one text in a failure', async () => {
  const flood =
    "const line = Buffer.alloc(2 ** 20, 'x'); line[line.length - 1] = 10; let n = 600;" +
    "const more = () => n-- > 0 ? process.stdout.write(line, more) : process.stdout.write('the end\\n'); more()"
  const res = await printed(flood, 1)
  assert.deepEqual(res, { code: 0, stdout: 'the end\n', stderr: '' })
  const all = await printed(flood, 1000)
  assert.equal(all.code, 1)
  assert.match(all.stderr, /newest 1000 lines are too long for one answer: ask for fewer/)
})
