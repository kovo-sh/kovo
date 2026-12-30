/**
 * `LabRunner.bindExternalServices` bounds its attach-mode container-engine read (`labSensorContainers` ->
 * `resolveAttachContainersByOrigin`: `ps -q` + `inspect`) by the run signal and the registered probe timeout: a wedged
 * engine fails the bind closed (ext host closed, nothing bound) instead of hanging pre-scan forever.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { LabRunner, type DockerRunner } from '../src/server/lab-runner.ts'
import { labRunAttachScope } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import type {
  LabExtHostPlaneCaptures,
  LabRunExtServicesBinding,
} from '../src/server/runtime/lab/lab-run-ext-services.ts'
import { NO_CLONE_HOST, testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const ORIGIN = 'http://127.0.0.1:18080'

/** A container engine that never answers: each call settles only when its signal aborts (as a killed CLI would). */
function wedgedEngine(calls: string[][]): DockerRunner {
  return (args, signal) => {
    calls.push(args)
    if (signal === undefined) return assert.fail('the attach engine read is always signal-bound')
    return new Promise((_resolve, reject) => {
      if (signal.aborted) return reject(signal.reason)
      signal.addEventListener('abort', () => reject(signal.reason), { once: true })
    })
  }
}

const unread = (): never => assert.fail('the bind never reads capture planes')
const planeCaptures: LabExtHostPlaneCaptures = {
  smtp: { list: () => [], get: unread, extractLinks: () => [], telemetry: unread },
  http: { exchanges: () => [], exchange: unread, telemetry: unread },
  sensors: {
    envelopeFor: unread,
    envelopeSince: unread,
    status: unread,
    telemetry: unread,
    watchSecret: unread,
  },
  oidc: { signedSnapshot: unread, read: unread },
}

function binding(): { binding: LabRunExtServicesBinding; closes: () => number } {
  let closes = 0
  const endpoint = { socketPath: '/nonexistent.sock', loopback: null }
  return {
    binding: {
      host: NO_CLONE_HOST,
      endpoints: { oidc: endpoint, smtp: endpoint, http: endpoint },
      canonical: [],
      planeCaptures,
      sensorJournal: testRunSensorJournal(),
      close: async () => {
        closes += 1
      },
    },
    closes: () => closes,
  }
}

function runner(t: TestContext, docker: DockerRunner): LabRunner {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-bind-ext-bound-'))
  const lab = new LabRunner({
    listSqliteFiles: noSqliteSearch,
    docker,
    stateDir: join(dir, 'state'),
  })
  t.after(async () => {
    await lab.stopAll()
    rmSync(dir, { recursive: true, force: true })
  })
  return lab
}

test('a wedged engine read times out at the probe budget and fails the bind closed', async t => {
  const calls: string[][] = []
  const lab = runner(t, wedgedEngine(calls))
  const b = binding()
  await assert.rejects(
    lab.bindExternalServices(
      'run-wedged',
      b.binding,
      labRunAttachScope(false, ORIGIN),
      new AbortController().signal,
      50,
    ),
    (err: unknown) => err instanceof DOMException && err.name === 'TimeoutError',
  )
  assert.deepEqual(calls[0]?.slice(0, 2), ['ps', '-q'], 'the attach read reached the engine')
  assert.equal(b.closes(), 1, 'the never-bound ext host is closed')
  assert.deepEqual(lab.extResolverFor('run-wedged').bindings(), [])
})

test('aborting the run signal cancels the wedged engine read and fails the bind closed', async t => {
  const lab = runner(t, wedgedEngine([]))
  const b = binding()
  const run = new AbortController()
  const pending = lab.bindExternalServices(
    'run-cancel',
    b.binding,
    labRunAttachScope(false, ORIGIN),
    run.signal,
    60_000,
  )
  run.abort(new Error('run cancelled'))
  await assert.rejects(pending, /run cancelled/)
  assert.equal(b.closes(), 1)
  assert.deepEqual(lab.extResolverFor('run-cancel').bindings(), [])
})

test('a responsive engine binds under the default registered budget', async t => {
  const signals: (AbortSignal | undefined)[] = []
  const lab = runner(t, async (_args, signal) => {
    signals.push(signal)
    return '' // no running container: the attached origin is unresolved (`[]` sensor targets)
  })
  const b = binding()
  await lab.bindExternalServices(
    'run-ok',
    b.binding,
    labRunAttachScope(false, ORIGIN),
    new AbortController().signal,
  )
  assert.equal(signals.length, 1)
  assert.equal(signals[0]?.aborted, false)
  assert.equal(b.closes(), 0, 'a bound ext host stays open until stop')
})
