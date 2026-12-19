import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'

const helper = pathToFileURL(resolve('scripts/lib/write-fd-all-sync.mts')).href
const BYTES = 1 << 20

/** Run a child that writes BYTES to its non-blocking stderr pipe while this side holds off reading. */
function runChild(write: string): Promise<{ code: number | null; errBytes: number; out: string }> {
  const src = [
    `import { writeFileSync } from 'node:fs'`,
    `import { writeFdAllSync } from ${JSON.stringify(helper)}`,
    `void writeFileSync`,
    // Touching process.stderr opens fd 2 as a libuv pipe handle, which makes it non-blocking (as ssh does on a pool node).
    `void process.stderr.fd`,
    `${write}(2, 'x'.repeat(${BYTES}) + '\\n')`,
    `process.stdout.write('ok')`,
  ].join('\n')
  return new Promise(done => {
    const c = spawn(process.execPath, ['--input-type=module', '-e', src], {
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let out = ''
    let errBytes = 0
    c.stdout.on('data', d => (out += d))
    c.stderr.pause()
    setTimeout(() => {
      c.stderr.on('data', (d: Buffer) => (errBytes += d.length))
      c.stderr.resume()
    }, 300)
    c.on('close', code => done({ code, errBytes, out }))
  })
}

test('writeFdAllSync delivers a line larger than the pipe to a non-blocking fd', async () => {
  const r = await runChild('writeFdAllSync')
  assert.equal(r.code, 0)
  assert.equal(r.out, 'ok')
  assert.equal(r.errBytes, BYTES + 1)
})

test('run-fast-tests writes its report and file manifest through writeFdAllSync', async () => {
  const { readFileSync } = await import('node:fs')
  const src = readFileSync(resolve('scripts/run-fast-tests.sh'), 'utf8')
  assert.doesNotMatch(src, /writeFileSync\(\s*[12]\s*,/)
  assert.match(src, /createGateFileManifest\(line => writeFdAllSync\(2,/)
})
