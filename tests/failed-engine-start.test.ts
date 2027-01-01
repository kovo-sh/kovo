/**
 * A server whose scan engine cannot start (here: a canary socket path that cannot exist) must say so and stop. It used to
 * drop the rejected start, and the process-wide rejection guard hid it, so the server answered but never scanned. The
 * server entry, the built server and the guard each run in a process of their own.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { runNode } from './helpers/drainer-fixture.ts'
import { HARDENED_NODE_FLAGS, spawnKovoServer } from './helpers/kovo-server.ts'

const ROOT = resolve(import.meta.dirname, '..')
const REASON = /KOVO_CANARY_RELAY_SOCKET is invalid: .*not accessible \(ENOENT\)/

function serverEnv(t: TestContext, socket: 'good' | 'bad') {
  const root = mkdtempSync(join(tmpdir(), 'kovo-engine-start-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const dataDir = join(root, 'data')
  mkdirSync(dataDir)
  const env = {
    ...process.env,
    KOVO_DATA_DIR: dataDir,
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_NODE_LOCKS_DIR: join(root, 'node-locks'),
    KOVO_OFFLINE: '1',
    KOVO_CANARY_RELAY_SOCKET: join(root, ...(socket === 'bad' ? ['missing'] : []), 'relay.sock'),
    DOCKER_HOST: 'unix:///nonexistent/kovo-test-docker.sock',
  }
  return { dataDir, env }
}

const evalModule = (t: TestContext, code: string, env: NodeJS.ProcessEnv) =>
  runNode(t, [...HARDENED_NODE_FLAGS, '--input-type=module', '-e', code], env, ROOT)

/** Starts the engine of a server entry, then asks that entry for a page. */
const entry = (module: string) => `
  const { default: app, initialize, engineStarted } = await import(${JSON.stringify(join(ROOT, module))})
  const runtime = initialize({ maintenance: false })
  const start = await engineStarted().then(() => 'ok', error => error.message)
  const { status: page } = await app.fetch(new Request('http://127.0.0.1/'))
  console.log(JSON.stringify({ start, page }))
  await runtime.dispose()
  process.exit(0)`

const BUILT = 'build/server/server.js'
const skip = existsSync(join(ROOT, BUILT)) ? false : `${BUILT} not built (run \`npm run build\`)`

// Without its build the entry answers every page with 500, so only the built one shows what a page request gets.
for (const module of ['src/server.ts', BUILT])
  for (const socket of ['good', 'bad'] as const)
    test(
      `${module}: engine start with a ${socket} canary socket`,
      { skip: module === BUILT && skip },
      async t => {
        const r = await evalModule(t, entry(module), serverEnv(t, socket).env)
        assert.equal(r.code, 0, r.stderr)
        const { start, page } = JSON.parse(r.stdout.trim().split('\n').at(-1)!)
        if (module === BUILT) assert.equal(page, socket === 'good' ? 200 : 500)
        const logged = r.stderr.match(/\[kovo\] The scan engine failed to start/g)?.length ?? 0
        assert.equal(logged, socket === 'good' ? 0 : 1, r.stderr)
        if (socket === 'good') return assert.equal(start, 'ok')
        assert.match(start, REASON)
        assert.match(r.stderr, REASON)
      },
    )

test(
  'built server: a failed engine start ends the process before it listens',
  { skip },
  async t => {
    const { dataDir, env } = serverEnv(t, 'bad')
    const { DOCKER_HOST: _, ...rest } = env
    await assert.rejects(
      spawnKovoServer({
        ...{ dataDir, cwd: ROOT, env: rest },
        teardown: { defer: fn => t.after(fn) },
      }),
      ({ message }: Error) => {
        assert.match(message, /failed to start on \S+: exited \(1\)/)
        assert.match(message, REASON)
        assert.doesNotMatch(message, /Kovo listening/)
        return true
      },
    )
  },
)

test('built server: a good canary socket serves', { skip }, async t => {
  const { dataDir, env } = serverEnv(t, 'good')
  // /health is 503 without Docker, and this server needs none to start.
  const { DOCKER_HOST: _, ...rest } = env
  const server = await spawnKovoServer({
    ...{ dataDir, cwd: ROOT, env: rest },
    teardown: { defer: fn => t.after(fn) },
  })
  assert.doesNotMatch(server.output(), /failed to start/)
  await server.stop('SIGTERM')
})

test('the rejection guard reports a rejection that is no run abort, without its secrets', async t => {
  const r = await evalModule(
    t,
    `const { installRunActorRejectionGuard } = await import(${JSON.stringify(join(ROOT, 'src/server/run-actor.ts'))})
    installRunActorRejectionGuard()
    Promise.reject(new TypeError('dropped work; Authorization: Bearer abcdefghijklmnop1234567890'))
    Promise.reject(Object.assign(new Error('run over'), { name: 'AbortError' }))
    setTimeout(() => console.log('alive'), 50)`,
    process.env,
  )
  assert.equal(r.code, 0, r.stderr)
  assert.match(r.stdout, /alive/)
  const entries = r.stderr
    .split('\n')
    .filter(line => line.startsWith('{'))
    .map(line => JSON.parse(line))
  assert.deepEqual(
    entries.map(({ kind, isAbort }) => ({ kind, isAbort })),
    [
      { kind: 'host.unhandled_rejection', isAbort: false },
      { kind: 'run_actor.orphaned_abort_rejection', isAbort: true },
    ],
  )
  assert.equal(entries[0].name, 'TypeError')
  assert.match(entries[0].message, /^dropped work/)
  assert.match(entries[0].stack, /at /)
  assert.doesNotMatch(r.stderr, /abcdefghijklmnop/)
})
