/**
 * A test of the CLI that asks a registry fails, with the address, also when the CLI takes the refusal for "nobody told the
 * size" and goes on (`helpers/no-outside-fetch.ts`). This computer still answers. No network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

const urlOf = path => JSON.stringify(new URL(path, import.meta.url).href)

/** The outcome of each test of a file that imports `helper` and does what a CLI test may do by accident. */
function outcomes(t, helper) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-offline-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'asks.test.mjs')
  writeFileSync(
    file,
    `import assert from 'node:assert/strict'
import http from 'node:http'
import test from 'node:test'
import ${urlOf(helper)}
import { imageDownloadSize } from ${urlOf('../packages/cli/src/image-prefetch.mjs')}
test('asks a registry', async () => {
  const image = 'registry-1.docker.io/library/postgres:16'
  assert.equal(await imageDownloadSize((url, init) => fetch(url, init), image), null)
})
test('asks this computer', async () => {
  const server = http.createServer((_req, res) => res.end('here'))
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  try {
    assert.equal(await (await fetch('http://127.0.0.1:' + server.address().port)).text(), 'here')
  } finally {
    server.closeAllConnections()
    server.close()
  }
})
`,
  )
  const { NODE_TEST_CONTEXT: _nested, ...env } = process.env
  const ran = spawnSync(process.execPath, ['--test', '--test-reporter=tap', file], {
    encoding: 'utf8',
    env,
  })
  return { code: ran.status, tap: ran.stdout }
}

for (const helper of ['./helpers/cli-setup-harness.ts', './helpers/lab-egress-engine.ts'])
  test(`a test with ${helper} that asks a registry fails and names it`, t => {
    const { code, tap } = outcomes(t, helper)
    assert.equal(code, 1, tap)
    assert.match(tap, /^not ok 1 - asks a registry$/m)
    assert.match(tap, /this test asked another computer/)
    assert.match(tap, /https:\/\/registry-1\.docker\.io\/v2\/library\/postgres\/manifests\/16/)
    assert.match(tap, /^ok 2 - asks this computer$/m)
  })
