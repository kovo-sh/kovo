/** The run viewer's answers on the wire: what is compressed, and what a browser may keep. */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { get, type IncomingHttpHeaders, type IncomingMessage, request } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { brotliDecompressSync, gunzipSync } from 'node:zlib'
import { Store } from '../src/server/store.ts'
import { RunViewer } from '../tools/run-viewer/server/app.ts'

const TOKEN = 'test-token-0123456789-0123456789-abcdef'
const KEEP_FOREVER = 'public, max-age=31536000, immutable'
const HTML = `<!doctype html><title>pages</title>${'<p>page</p>'.repeat(200)}`
const SCRIPT = 'export const answer = 42\n'.repeat(500)
const STYLE = '.row { color: red }\n'.repeat(500)
const FONT = Buffer.from('wOF2 stands in for a font '.repeat(50))

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-viewer-cache-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function makeRun(dataDir: string): string {
  const store = new Store(dataDir)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: ['https://app-a.example.test'] },
    environment: 'public',
  })
  const { id } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check app-a', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  store.event(id, 'note', 'started')
  store.close()
  return id
}

const setStatus = (dataDir: string, status: string): void => {
  using db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.prepare('UPDATE runs SET status = ?').run(status)
}

interface Answer {
  readonly status: number | undefined
  readonly headers: IncomingHttpHeaders
  readonly bytes: Buffer
}

/** Plain `node:http`, as `fetch` asks for compression by itself and hides it. */
async function openViewer(t: TestContext) {
  const dataDir = tempDir(t)
  const runId = makeRun(dataDir)
  setStatus(dataDir, 'complete')
  const pagesDir = tempDir(t)
  mkdirSync(join(pagesDir, 'assets'))
  writeFileSync(join(pagesDir, 'index.html'), HTML)
  writeFileSync(join(pagesDir, 'assets/index-abc12345.js'), SCRIPT)
  writeFileSync(join(pagesDir, 'assets/index-abc12345.css'), STYLE)
  writeFileSync(join(pagesDir, 'assets/inter-abc12345.woff2'), FONT)
  const viewer = new RunViewer({
    ...{ roots: [dataDir], auth: { kind: 'token', token: TOKEN }, pagesDir, workRoot: tempDir(t) },
  })
  const server = await viewer.listen(0, '127.0.0.1')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const { port } = server.address() as AddressInfo
  const optionsFor = (path: string, accept?: string, auth = `Bearer ${TOKEN}`) => ({
    ...{ host: '127.0.0.1', port, path },
    headers: { authorization: auth, ...(accept !== undefined && { 'accept-encoding': accept }) },
  })
  const ask = async (path: string, accept?: string, method = 'GET', auth?: string) => {
    const sent = request({ ...optionsFor(path, accept, auth), method }).end()
    const [response] = (await once(sent, 'response')) as [IncomingMessage]
    const chunks: Buffer[] = []
    for await (const chunk of response as AsyncIterable<Buffer>) chunks.push(chunk)
    const { statusCode: status, headers } = response
    return { status, headers, bytes: Buffer.concat(chunks) } satisfies Answer
  }
  return { ask, optionsFor, dataDir, runId }
}

const BROWSER = 'gzip, deflate, br, zstd'

test('pages, built files and run data are compressed as the browser asks, and read the same', async t => {
  const { ask, runId } = await openViewer(t)
  const paths = [
    ...['/', `/runs/${runId}`, '/assets/index-abc12345.js', '/assets/index-abc12345.css'],
    ...['/api/runs', `/api/runs/${runId}/timeline`, '/api/none'],
  ]
  for (const path of paths) {
    const plain = await ask(path)
    for (const [accept, encoding] of [
      ['br, gzip', 'br'],
      [BROWSER, 'br'],
      ['*', 'br'],
      ['gzip', 'gzip'],
      ['GZIP;q=0.5, br;q=0', 'gzip'],
      ['br;q=0, *', 'gzip'],
      ['', undefined],
      ['deflate', undefined],
      ['br;q=0, gzip;q=0', undefined],
      ['br;q=0.0, *;q=0', undefined],
    ] as const) {
      const { status, headers, bytes } = await ask(path, accept)
      const label = `${path} for "${accept}"`
      assert.equal(status, plain.status, label)
      assert.equal(headers['content-encoding'], encoding, label)
      assert.equal(headers.vary, 'Accept-Encoding', label)
      assert.equal(headers['content-length'], String(bytes.length), label)
      const read =
        encoding === 'br'
          ? brotliDecompressSync(bytes)
          : encoding === 'gzip'
            ? gunzipSync(bytes)
            : bytes
      assert.deepEqual(read, plain.bytes, label)
    }
    assert.equal(plain.headers['content-encoding'], undefined, path)
    assert.equal(plain.headers.vary, 'Accept-Encoding', path)
  }
  assert.equal((await ask('/')).bytes.toString(), HTML)
  const script = await ask('/assets/index-abc12345.js', 'br')
  assert.ok(script.bytes.length < SCRIPT.length)
})

test('HEAD names the same encoding and length as GET, without a body', async t => {
  const { ask } = await openViewer(t)
  for (const path of ['/', '/assets/index-abc12345.js', '/api/runs']) {
    const got = await ask(path, 'br')
    const head = await ask(path, 'br', 'HEAD')
    assert.equal(head.bytes.length, 0)
    for (const name of ['content-encoding', 'content-length', 'vary', 'cache-control'])
      assert.equal(head.headers[name], got.headers[name], `${path} ${name}`)
  }
})

test('a font is sent as it is, since its format is compressed already', async t => {
  const { ask } = await openViewer(t)
  const { headers, bytes } = await ask('/assets/inter-abc12345.woff2', BROWSER)
  assert.equal(headers['content-encoding'], undefined)
  assert.equal(headers['content-length'], String(FONT.length))
  assert.deepEqual(bytes, FONT)
})

test('a browser may keep the files named by their content, and nothing else', async t => {
  const { ask, runId } = await openViewer(t)
  const lockdown = (headers: IncomingHttpHeaders) => ({
    csp: headers['content-security-policy'],
    referrer: headers['referrer-policy'],
    sniff: headers['x-content-type-options'],
    frame: headers['x-frame-options'],
  })
  const expected = {
    csp:
      "default-src 'self'; img-src 'self' data:; font-src 'self' data:; " +
      "style-src 'self' 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    ...{ referrer: 'same-origin', sniff: 'nosniff', frame: 'DENY' },
  }
  for (const accept of [undefined, BROWSER]) {
    for (const name of ['index-abc12345.js', 'index-abc12345.css', 'inter-abc12345.woff2']) {
      const { status, headers } = await ask(`/assets/${name}`, accept)
      assert.equal(status, 200, name)
      assert.equal(headers['cache-control'], KEEP_FOREVER, name)
      assert.deepEqual(lockdown(headers), expected, name)
    }
    for (const path of [
      ...['/', '/index.html', `/runs/${runId}`, '/api/runs', `/api/runs/${runId}`],
      ...[`/api/runs/${runId}/timeline`, `/api/runs/${runId}/files`, '/api/none'],
      // Under the same folder, but no built file: a missing one, and the page any plain path gets.
      ...['/assets/index-gone1234.js', '/assets/none'],
    ]) {
      const { headers } = await ask(path, accept)
      assert.equal(headers['cache-control'], 'no-store', path)
      assert.deepEqual(lockdown(headers), expected, path)
    }
    // Without signing in, a built file's address answers with the sign-in form, which must not be kept in its place.
    const refused = await ask('/assets/index-abc12345.js', accept, 'GET', 'Bearer wrong')
    assert.equal(refused.status, 401)
    assert.equal(refused.headers['cache-control'], 'no-store')
  }
})

test('the live event stream is never compressed, and its first bytes come while it is open', async t => {
  const { ask, optionsFor, dataDir, runId } = await openViewer(t)
  setStatus(dataDir, 'running')
  const sent = get(optionsFor(`/api/runs/${runId}/events`, 'br, gzip'))
  const [response] = (await once(sent, 'response')) as [IncomingMessage]
  assert.equal(response.headers['content-type'], 'text/event-stream')
  assert.equal(response.headers['content-encoding'], undefined)
  assert.equal(response.headers['content-length'], undefined)
  assert.equal(response.headers['cache-control'], 'no-store')
  const [first] = (await once(response, 'data')) as [Buffer]
  assert.match(first.toString(), /^: watching\n\n/)
  assert.equal(response.complete, false)
  sent.destroy()

  // Nothing new to say about a finished run: no body, so no encoding.
  setStatus(dataDir, 'complete')
  const done = await ask(`/api/runs/${runId}/events?since=${Number.MAX_SAFE_INTEGER}`, 'br, gzip')
  assert.equal(done.status, 204)
  assert.equal(done.headers['content-encoding'], undefined)
  assert.equal(done.headers['cache-control'], 'no-store')
  assert.equal(done.bytes.length, 0)
})
