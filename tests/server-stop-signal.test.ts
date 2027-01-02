/**
 * The real `scripts/serve.ts` that gets SIGTERM (`docker stop`) while a shell command of a scan runs and a client is
 * connected: the exit hooks remove the containers first, and the engine must be stopped before it can see a command fail
 * for that. Only the model and the container engine are stood in for.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import { Store } from '../src/server/store.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'
import { bashReply } from './helpers/engine-chaos-harness.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { HARDENED_NODE_FLAGS, spawnKovoServer } from './helpers/kovo-server.ts'
import { placeRun } from './helpers/place-run.ts'
import { startProcessContainerEngine } from './helpers/process-container-engine.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const PRELOAD = new URL('./helpers/unbuilt-server-preload.mjs', import.meta.url).href

test('SIGTERM during a shell command: the server stops the scan before the command fails', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-stop-serve-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const dataDir = join(dir, 'data')
  mkdirSync(dataDir, { mode: 0o700 })
  let signalled = false
  let askedAfterStop = 0
  const model = await createSynthLlmServer({
    policy: {
      id: 'scripted',
      plan: view => {
        if (signalled) askedAfterStop += 1
        const isFirst = view.results.length === 0
        return bashReply('work', isFirst ? 'echo long-command; sleep 60' : 'echo next-command')
      },
    },
    seed: 'server-stop-signal',
  })
  t.after(() => model.close())
  const app = await listenDisposable(t, (_req, res) => void res.end('ok'))
  const store = new Store(dataDir)
  await seedEnabledModelProfile(store, { endpoint: model.baseUrlFor('default') })
  const { runId } = await setupApprovedRun(store, { seeds: [app.origin] })
  placeRun(store, runId, { status: 'paused' })
  store.close()

  const engine = await startProcessContainerEngine(t, dir)
  const server = await spawnKovoServer({
    ...{ dataDir, cwd: resolve(import.meta.dirname, '..'), teardown: fromTest(t) },
    nodeArgs: [...HARDENED_NODE_FLAGS, '--import', PRELOAD],
    env: hermeticHostEnv(join(dir, 'host'), {
      ...engine.env,
      KOVO_ALLOW_LOCAL_MODEL: '1',
      KOVO_ALLOW_LOCAL_LAB: '1',
      KOVO_TEST_RESUME_RUN: runId,
    }),
  })
  const exited = once(server.child, 'exit')
  const commands = () => engine.sessionCommands.map(({ command }) => command)
  while (!commands().some(command => command.includes('long-command'))) {
    assert.equal(server.child.exitCode, null, server.output())
    await new Promise(done => setTimeout(done, 10))
  }
  const client = connect(server.port, '127.0.0.1').on('error', () => {})
  t.after(() => client.destroy())
  await once(client, 'connect')
  const before = commands().length
  signalled = true
  server.child.kill('SIGTERM')
  assert.deepEqual(await exited, [0, null], server.output())

  const after = new Store(dataDir, { autoRecover: false })
  t.after(() => after.close())
  // Why the command failed, as the engine saw it: the stopped run, not the container that is gone.
  const failures = after
    .eventsAfter(runId, 0, 10_000)
    .filter(({ kind, message }) => kind === 'timeline.loop_step_ended' && /bash/.test(message))
    .map(({ detail }) => JSON.stringify(detail?.['outcome']))
  assert.equal(failures.length, 1)
  assert.match(failures[0]!, /RunAbortError: .*execution stopped/)
  assert.deepEqual(
    { status: after.run(runId).status, commands: commands().slice(before), askedAfterStop },
    { status: 'paused', commands: [], askedAfterStop: 0 },
  )
})
