/**
 * Real-process loopback test for `scripts/kovo-explore-sequences.mts`: requests go to `<base-url><request.path>`
 * (a base path prefix survives) and a path that could leave the base origin is a spec error.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { spawnAsync } from './helpers/spawn-async.ts'

const SCRIPT = resolve(import.meta.dirname, '../scripts/kovo-explore-sequences.mts')
const dir = mkdtempSync(join(tmpdir(), 'kovo-explore-seq-'))
after(() => rmSync(dir, { recursive: true, force: true }))

async function run(
  t: TestContext,
  args: string[],
): Promise<{ code: number | null; stderr: string }> {
  const r = await spawnAsync(t, process.execPath, [SCRIPT, ...args], { cwd: dir, signal: t.signal })
  return { code: r.status, stderr: r.stderr }
}

const specFile = (name: string, path: string): string => {
  const file = join(dir, name)
  const step = { id: 'read', role: 'act', request: { method: 'GET', path } }
  const budget = { sends: 4, compactSends: 2, maxSequenceLength: 1, raceWidth: 1 }
  writeFileSync(file, JSON.stringify({ steps: [step], seed: 1, rps: 50, budget }))
  return file
}

test('requests keep the --base-url path prefix', async t => {
  const seen: string[] = []
  const server = createServer((req, res) => {
    seen.push(req.url ?? '')
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  try {
    const { port } = server.address() as AddressInfo
    const r = await run(t, [
      '--spec',
      specFile('ok.json', '/items?x=1'),
      '--base-url',
      `http://127.0.0.1:${port}/api/v1/`,
    ])
    assert.ok(seen.length > 0, r.stderr)
    for (const url of seen) assert.equal(url, '/api/v1/items?x=1')
  } finally {
    server.closeAllConnections()
    server.close()
  }
})

test('a protocol-relative or relative path is rejected as a spec error', async t => {
  for (const path of ['//elsewhere.invalid/x', 'items', 'http://elsewhere.invalid/x']) {
    const r = await run(t, [
      '--spec',
      specFile('bad.json', path),
      '--base-url',
      'http://127.0.0.1:9/',
    ])
    assert.equal(r.code, 2, `${path}: ${r.stderr}`)
    assert.match(r.stderr, /request\.path must start with a single '\/'/u)
  }
})
