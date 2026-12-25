// The CLI's command runner pipes large inputs (a repo tar into `docker cp`) to real child processes.
// The child's own exit code and stderr are the result, whether or not it read all of that input.
import assert from 'node:assert/strict'
import test from 'node:test'
import { defaultRunner } from '../packages/cli/src/util.mjs'

const input = Buffer.alloc(32 * 1024 * 1024, 'a')

test('a child that exits before reading its input returns its own code and stderr', async () => {
  const result = await defaultRunner(
    process.execPath,
    ['-e', 'process.stderr.write("no such container");process.exit(1)'],
    { input },
  )
  assert.deepEqual(result, { code: 1, stdout: '', stderr: 'no such container' })
})

test('a child that closes stdin early but keeps working is still waited for', async () => {
  const script =
    'require("node:fs").closeSync(0);setTimeout(() => { process.stdout.write("finished");process.exitCode = 3 }, 200)'
  const result = await defaultRunner(process.execPath, ['-e', script], { input })
  assert.deepEqual(result, { code: 3, stdout: 'finished', stderr: '' })
})

test('a child that reads its input gets every byte', async () => {
  const script =
    'let n = 0;process.stdin.on("data", d => { n += d.length }).on("end", () => process.stdout.write(String(n)))'
  const result = await defaultRunner(process.execPath, ['-e', script], { input })
  assert.deepEqual(result, { code: 0, stdout: String(input.length), stderr: '' })
})

test('a command that cannot start still returns 127 when it was given input', async () => {
  const result = await defaultRunner('kovo-no-such-command', [], { input })
  assert.equal(result.code, 127)
  assert.match(result.stderr, /ENOENT/)
})
