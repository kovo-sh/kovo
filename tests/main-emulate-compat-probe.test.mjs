/**
 * Emulate compatibility probe entry point (`scripts/emulate-compat/probe/main.js`) spawned as a real process against
 * loopback fake Emulate servers (no Docker, no network). The real `main.js` and `lib.js` are copied into a temp dir laid
 * out like the probe image (`/opt/probe`: seed.json, package.json, services/); only the container-network host alias is
 * swapped for 127.0.0.1 by a thin `lib.js` that re-exports the real one. Covers the PROBE_SERVICES selection: the
 * empty-env fallback to every seeded service, narrowing to the named services (unselected modules and ports never
 * touched), and the fail-closed throw on a name the seed lacks.
 */
import assert from 'node:assert/strict'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const PROBE = resolve(import.meta.dirname, '..', 'scripts', 'emulate-compat', 'probe')

/** Loopback fake Emulate service: records every request path it receives. */
async function fakeEmulate(t) {
  const hits = []
  const server = createServer((req, res) => {
    hits.push(`${req.method} ${req.url}`)
    res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
  })
  await new Promise(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { port: server.address().port, hits }
}

/** A probe module for `service` that calls its fake Emulate once and reports one `works` row. */
const serviceModule = service => `
export const service = ${JSON.stringify(service)}
export async function run({ seed }) {
  const res = await fetch('http://127.0.0.1:' + seed.port + '/probe-${service}')
  return [{ service, call: 'GET /probe-${service}', result: { kind: res.ok ? 'works' : 'differs' } }]
}
`

async function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-emulate-probe-main-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const alpha = await fakeEmulate(t)
  const beta = await fakeEmulate(t)
  copyFileSync(join(PROBE, 'main.js'), join(dir, 'main.js'))
  writeFileSync(
    join(dir, 'lib.js'),
    [
      `export * from ${JSON.stringify(pathToFileURL(join(PROBE, 'lib.js')).href)}`,
      `export const emulateUrl = port => \`http://127.0.0.1:\${port}\``,
      'export const RECEIVER_PORT = 0',
      '',
    ].join('\n'),
  )
  writeFileSync(
    join(dir, 'seed.json'),
    JSON.stringify({ tokens: {}, alpha: { port: alpha.port }, beta: { port: beta.port } }),
  )
  writeFileSync(
    join(dir, 'package.json'),
    JSON.stringify({ dependencies: { emulate: '0.0.0-test' } }),
  )
  mkdirSync(join(dir, 'services'))
  writeFileSync(join(dir, 'services', 'alpha.js'), serviceModule('alpha'))
  writeFileSync(join(dir, 'services', 'beta.js'), serviceModule('beta'))
  const run = async probeServices => {
    const env = { ...process.env }
    if (probeServices === undefined) delete env.PROBE_SERVICES
    else env.PROBE_SERVICES = probeServices
    const { status, stdout, stderr } = await spawnAsync(
      t,
      process.execPath,
      [join(dir, 'main.js')],
      {
        cwd: dir,
        env,
        signal: t.signal,
      },
    )
    return { code: status, stdout, stderr }
  }
  return { alpha, beta, run }
}

const services = stdout => JSON.parse(stdout.trim().split('\n').at(-1)).records.map(r => r.service)

test('empty PROBE_SERVICES runs every seeded service', async t => {
  const { alpha, beta, run } = await setup(t)
  for (const value of [undefined, '']) {
    alpha.hits.length = 0
    beta.hits.length = 0
    const { code, stdout, stderr } = await run(value)
    assert.equal(code, 0, stderr)
    assert.deepEqual(services(stdout), ['alpha', 'beta'])
    assert.ok(alpha.hits.includes('GET /probe-alpha'), alpha.hits.join())
    assert.ok(beta.hits.includes('GET /probe-beta'), beta.hits.join())
  }
})

test('PROBE_SERVICES narrows the run: unselected modules and ports are never touched', async t => {
  const { alpha, beta, run } = await setup(t)
  const { code, stdout, stderr } = await run('beta')
  assert.equal(code, 0, stderr)
  assert.deepEqual(services(stdout), ['beta'])
  assert.deepEqual(alpha.hits, [])
  assert.deepEqual(beta.hits, ['GET /', 'GET /probe-beta'])
  assert.doesNotMatch(stderr, /\[probe\] alpha/)
})

test('PROBE_SERVICES naming a service the seed lacks fails closed before any probe runs', async t => {
  const { alpha, beta, run } = await setup(t)
  const { code, stdout, stderr } = await run('beta,gamma')
  assert.notEqual(code, 0)
  assert.equal(stdout, '')
  assert.match(stderr, /PROBE_SERVICES names gamma, which the seed lacks/)
  assert.deepEqual([...alpha.hits, ...beta.hits], [])
})
