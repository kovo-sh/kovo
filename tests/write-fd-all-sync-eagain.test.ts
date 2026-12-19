import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const helper = pathToFileURL(resolve('scripts/lib/write-fd-all-sync.mts')).href
const BYTES = 1 << 20

/**
 * A child writes BYTES (16x a pipe's capacity) in one synchronous call to its stderr. Touching `process.stderr` first
 * opens fd 2 as a libuv pipe handle, which makes it non-blocking, as ssh does to a pool node's stdio.
 */
function runChild(t: TestContext, write: 'writeFdAllSync' | 'writeFileSync') {
  const src = [
    `import { writeFileSync } from 'node:fs'`,
    `import { writeFdAllSync } from ${JSON.stringify(helper)}`,
    `void writeFileSync`,
    `void writeFdAllSync`,
    `void process.stderr.fd`,
    `${write}(2, 'x'.repeat(${BYTES}) + '\\n')`,
    `process.stdout.write('ok')`,
  ].join('\n')
  return spawnAsync(t, process.execPath, ['--input-type=module', '-e', src], {
    cwd: process.cwd(),
    signal: t.signal,
  })
}

test('writeFdAllSync delivers a line larger than the pipe to a non-blocking fd', async t => {
  const r = await runChild(t, 'writeFdAllSync')
  assert.equal(r.status, 0, r.stderr.slice(-400))
  assert.equal(r.stdout, 'ok')
  assert.equal(r.stderr.length, BYTES + 1)
})

test('run-fast-tests writes its report and file manifest through writeFdAllSync', () => {
  const src = readFileSync(resolve('scripts/run-fast-tests.sh'), 'utf8')
  assert.doesNotMatch(src, /writeFileSync\(\s*[12]\s*,/)
  assert.match(src, /createGateFileManifest\(line => writeFdAllSync\(2,/)
})
