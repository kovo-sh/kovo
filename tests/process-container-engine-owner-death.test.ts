/**
 * `helpers/process-container-engine.ts` under a SIGKILLed test process: no `t.after` runs, and still neither the fixture
 * server, nor a helper it ran for a `docker exec`, nor the CLI process a suite scans with may live on.
 */
import assert from 'node:assert/strict'
import { EventEmitter, once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { fromTest, spawnDisposable } from './helpers/disposable.ts'

const ENGINE = new URL('./helpers/process-container-engine.ts', import.meta.url).href
const SPAWN = new URL('./helpers/spawn-async.ts', import.meta.url).href

/** Holds one connection to the test for as long as it lives (and ends with it, should the test fail). */
const APP = `import { connect } from 'node:net'
connect(Number(process.argv[2]), '127.0.0.1').on('close', () => process.exit())
console.log(1)
`

/** Stands in for a test process: it starts a server, a `docker exec` helper and a CLI process, and never tears down. */
const OWNER = `import { execFile } from 'node:child_process'
import { startProcessContainerEngine } from ${JSON.stringify(ENGINE)}
import { spawnTetheredAsync } from ${JSON.stringify(SPAWN)}
const [dir, port] = process.argv.slice(1)
const engine = await startProcessContainerEngine({ after() {} }, dir)
engine.addImage('app', '/srv/app-a', dir)
await engine.runTarget({
  name: 'app-a', image: 'app', workdir: '/srv/app-a', cmd: ['node', 'server.mjs', port], env: { PORT: '3000' },
  data: { hostDir: dir, target: '/data' }, port: 3000,
})
execFile('docker', ['exec', 'app-a', 'node', '/srv/app-a/server.mjs', port], { env: engine.env })
void spawnTetheredAsync({ after() {} }, process.execPath, ['server.mjs', port], { cwd: dir, timeout: 60_000 })
`

test('a SIGKILLed test process takes its fixture server, exec helper and CLI process with it', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kpe-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(join(dir, 'server.mjs'), APP)
  const alive = new Set<Socket>()
  const seen = new EventEmitter()
  const listener = await listenDisposableStream(
    fromTest(t),
    socket => {
      alive.add(socket.on('error', () => undefined).resume())
      if (alive.size === 3) seen.emit('all')
    },
    {},
  )
  assert.ok(listener.kind === 'tcp')
  const args = ['--input-type=module', '-e', OWNER, dir, String(listener.port)]
  const { child: owner } = spawnDisposable(t, process.execPath, args, {
    stdio: ['ignore', 'ignore', 'inherit'],
  })
  await once(seen, 'all', { signal: AbortSignal.any([t.signal, AbortSignal.timeout(4_000)]) })

  const gone = Promise.all([...alive].map(socket => once(socket, 'close')))
  owner.kill('SIGKILL')
  await Promise.race([
    gone,
    once(AbortSignal.timeout(2_000), 'abort').then(() => assert.fail('a fixture process lives on')),
  ])
})
