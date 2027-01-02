/**
 * A run session's close outlasts the container CLI child of its lab DB prewarm (hermetic, < 5s): the REAL
 * `openRunSession`, whose `docker` on PATH is a shim that never answers and takes a moment to leave on SIGTERM. The
 * close aborts the prewarm; `dispose()` resolves only once that child's process is gone.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

test('dispose resolves only after the DB prewarm child it aborted has exited', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-db-prewarm-teardown-'))
  const { port } = await listenDisposable(t, (_req, res) => res.end('ok'))
  const shimDir = join(dir, 'bin')
  const started = join(dir, 'started')
  const exited = join(dir, 'exited')
  mkdirSync(shimDir)
  writeFileSync(
    join(shimDir, 'docker'),
    `#!${process.execPath}
const fs = require('node:fs')
process.on('SIGTERM', () => setTimeout(() => { fs.writeFileSync(${JSON.stringify(exited)}, ''); process.exit(143) }, 200))
setInterval(() => {}, 1000)
fs.writeFileSync(${JSON.stringify(started)}, '')
`,
  )
  chmodSync(join(shimDir, 'docker'), 0o755)
  const env = withEnv({
    KOVO_ALLOW_LOCAL_LAB: '1',
    PATH: `${shimDir}:${process.env.PATH ?? ''}`,
    DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
    KOVO_LAB_STATE_DIR: join(dir, 'lab-state'),
  })
  const storage = new Store(dir)
  const { runId, repoDir } = await setupApprovedRun(storage, {
    environment: 'local-lab',
    seeds: [`http://127.0.0.1:${port}`],
    tier: 2,
    budgetRequests: 10,
  })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    env[Symbol.dispose]()
    rmSync(dir, { recursive: true, force: true })
  })
  placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
  const graph = composeRun(
    {
      storage,
      broker: new RequestBroker({ resolve: async () => [] }),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  const open = () =>
    openRunSession(
      graph,
      storage.run(runId),
      {
        kind: 'null',
        worker: { title: 'prewarm teardown', objective: 'close while the DB prewarm runs' },
      },
      sourceDirOf(storage, runId),
    )
  const away = join(dir, 'source-away')
  renameSync(repoDir, away)
  const workers = storage.workerList(runId).length
  assert.throws(open, { code: 'source_missing' })
  assert.equal(storage.workerList(runId).length, workers, 'a session without source opens nothing')
  renameSync(away, repoDir)
  const session = open()
  while (!existsSync(started)) await delay(10, undefined, { signal: t.signal })
  await session.dispose()
  assert.ok(existsSync(exited), 'the aborted prewarm child outlived the session dispose')
})
