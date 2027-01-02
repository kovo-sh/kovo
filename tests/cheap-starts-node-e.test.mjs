/**
 * Scripts that one helper process answers (`helpers/cheap-starts-node-e.mjs`) start as clean as in a `node -e` of their own.
 * The first call of each script here is a real `node -e`, the second goes to the helper: both must say the same.
 */
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import test, { after } from 'node:test'
import { nodeEvalRunner } from './helpers/cheap-starts-node-e.mjs'

const runner = nodeEvalRunner(process.cwd())
after(() => runner.stop())

const SCRIPTS = {
  'environment, arguments, folder and exit code are its own': {
    script: `const seen = [process.env.LEFT ?? null, process.argv.slice(1), process.cwd(), process.exitCode ?? null]
      process.env.LEFT = 'x'; process.argv.push('y'); process.exitCode = 3
      console.log(JSON.stringify(seen))`,
    status: 3,
  },
  'nothing runs after exit': {
    script: `(async () => { await 1; process.exit(4); console.log('after') })()`,
    status: 4,
  },
  'an unhandled rejection fails': { script: `Promise.reject(new Error('lost'))`, status: 1 },
  'an error thrown later fails': {
    script: `setTimeout(() => { throw new Error('late') }, 5)`,
    status: 1,
  },
  'standard input is its own': {
    script: `process.stdin.on('data', d => process.stdout.write(d)).on('end', () => console.log('end'))`,
    status: 0,
  },
}

for (const [what, { script, status }] of Object.entries(SCRIPTS))
  test(what, async t => {
    const once = () => runner.run(t, [script, 'one'], { cwd: tmpdir(), input: 'given' })
    const [real, helped, again] = [await once(), await once(), await once()]
    assert.equal(real.status, status, real.stderr)
    for (const res of [helped, again]) {
      assert.deepEqual([res.status, res.stdout], [real.status, real.stdout])
      assert.equal(res.stderr === '', real.stderr === '')
    }
  })

test('a script that leaves a global behind fails in the helper', async t => {
  const script = `globalThis.leftBehind = 1`
  const once = () => runner.run(t, [script], { cwd: tmpdir() })
  assert.equal((await once()).status, 0)
  const helped = await once()
  assert.deepEqual([helped.status, helped.stderr], [1, 'the script changed globals: leftBehind\n'])
})
