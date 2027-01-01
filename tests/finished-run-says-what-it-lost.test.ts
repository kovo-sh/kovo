/**
 * A run that ends as complete says which of its proof attempts never got a fair try. The run session, its close, the store, the
 * request broker and the run's round ledger are the product's own; only the target is scripted: it drops its connections.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { eq } from 'drizzle-orm'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { buildV9LiveSeam } from '../src/server/engine/live-adapters.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { openRunSession, type RunSession } from '../src/server/orchestration/run-session.ts'
import {
  exportReportMarkdown,
  exportReportText,
  exportRunReceiptBundle,
} from '../src/server/report-export.ts'
import { On } from '../src/server/storage/run-machine.ts'
import { reports } from '../src/server/storage/schema.ts'
import { goBack } from '../src/server/storage/store-before-migration.ts'
import { Store } from '../src/server/store.ts'
import {
  exportedAccountOf,
  readUnfinishedChecks,
  unfinishedNote,
  type UnfinishedChecks,
} from '../src/shared/unfinished-checks.ts'
import { holdEnv } from './helpers/env-hold.ts'
import { realRoundLedger, realScanRuntime } from './helpers/real-scan-seam.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { STORE_DB_FILE } from './helpers/store-template.ts'

/** A target that answers until `cut()`; from then on it drops every connection. */
async function scriptedTarget(t: TestContext) {
  let answers = true
  const server = createServer((req, res) => {
    if (answers) res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
    else req.socket.destroy()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const { port } = server.address() as AddressInfo
  return { origin: `http://127.0.0.1:${port}`, cut: () => void (answers = false) }
}

const SEND = `await kovo.users.alice.fetch('/api/items', { method: 'POST' })`
/** Drops enough requests in a row for the broker to stop asking this target. */
const SEND_UNTIL_CUT_OFF = `for (let i = 0; i < 12; i++) { try { ${SEND} } catch {} }\n${SEND}`
/** No lab hands out copies of this app, so the environment cannot run this script. */
const NEEDS_A_COPY = `await kovo.fork(async () => { ${SEND} })`
const SCRIPT_MISTAKES = [`throw new Error('my bug')`, `kovo.mint('noSuchKind')`]

const MISSING = 'Results for these parts may be missing.'
const NOT_RECORDED =
  'This run began in an older version of Kovo, which did not record whether all of its checks could be finished.'
const SAYS_SOMETHING = /could (not )?be finished/

async function scan(t: TestContext) {
  const env = holdEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ORIGIN_RESTART_GRACE_MS: '20' })
  t.after(() => env[Symbol.dispose]())
  const target = await scriptedTarget(t)
  const { runtime, session, run, broker, stored } = realScanRuntime(t, {
    origins: [target.origin],
    personas: [{ handle: 'alice', authKind: 'bearer', secret: 'token-of-alice-0123456789' }],
  })
  const { store } = stored
  const causes: string[] = []
  const proverOver = (srt: MinimalSwarmRuntime) => {
    const { rounds } = realRoundLedger(srt, target.origin, name => {
      const [, cause] = name.split('attempt_disposition.')
      if (cause !== undefined) causes.push(cause)
    })
    const { kernel } = rounds.runtimeFor('worker-1')
    return (script: string) => kernel.runProofScript({ oracle: 'cross_tenant_read', script })
  }
  const closeSession = async (ended: RunSession, runStatus: 'complete' | 'failed' = 'complete') => {
    await closeRunSession(
      ended,
      {
        ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
        ...{ partialReport: false, runStatus, threatModel: null, sweep: null },
      },
      () => undefined,
      null,
      () => null,
    )
    return store.run(run.id)
  }
  /** What a person gets of the run's last report, as Markdown and as text. */
  const reportOf = () => {
    const last = store.db.select().from(reports).where(eq(reports.runId, run.id)).all().at(-1)
    assert.ok(last)
    const { content } = exportReportMarkdown(store, run.id, last.id)
    return [content, exportReportText(store, run.id, last.id).content]
  }
  /** The operator pauses the run, its session closes, and the run goes on in a new one. */
  const resume = async () => {
    store.send(run.id, On.Pause())
    const paused = await closeSession(session)
    assert.equal(paused.status, 'paused')
    assert.deepEqual(paused.unfinishedChecks, { kind: 'not_recorded' })
    store.send(run.id, On.Resume())
    const now = store.run(run.id)
    const graph = composeRun(
      {
        ...{ storage: store, broker, canaryBroker: new CanaryBroker({ storage: store }) },
        ...{ personaAuth: new PersonaAuthManager(), profiles: [], maxDurationMs: 60_000 },
        ...{ signal: new AbortController().signal, permitted: () => true },
      },
      now,
    )
    const next = openRunSession(graph, now, {
      kind: 'null',
      worker: { title: 'Scan', objective: 'Scan the target' },
    })
    const seam = buildV9LiveSeam(next, { kind: 'disabled_no_llm' })
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, now)
    const end = async () => {
      await bridge.close()
      await next.dispose()
    }
    return { session: next, prove: proverOver(bridge.runtime), end }
  }
  const prove = proverOver(runtime)
  return { store, run, session, target, causes, prove, closeSession, reportOf, resume }
}

test('a run whose target stopped answering ends as complete and says what it lost', async t => {
  const { store, run, session, target, causes, prove, closeSession, reportOf } = await scan(t)
  await prove(SEND)
  target.cut()
  await prove(SEND_UNTIL_CUT_OFF)
  await prove(SEND)
  assert.deepEqual(causes.slice(1), ['origin_outage', 'origin_outage'])
  const row = await closeSession(session)
  assert.equal(row.status, 'complete')
  const lost = { kind: 'some', checks: 3, originOutage: 2, throttled: 0, envFailure: 0 }
  assert.deepEqual(row.unfinishedChecks, lost)
  const sentence = `2 of 3 checks could not be finished because the target stopped answering. ${MISSING}`
  for (const report of reportOf()) assert.ok(report.includes(sentence), report)
  assert.deepEqual(exportRunReceiptBundle(store, run.id).payload.unfinishedChecks, lost)
})

test('a run that only met script mistakes and judgments lost nothing, and its report looks as before', async t => {
  const { store, run, session, causes, prove, closeSession, reportOf } = await scan(t)
  await prove(SEND)
  for (const script of SCRIPT_MISTAKES) await prove(script)
  assert.deepEqual(causes.slice(1), ['runtime_misuse', 'preflight_misuse'])
  const row = await closeSession(session)
  assert.deepEqual(row.unfinishedChecks, { kind: 'none' })
  assert.equal(unfinishedNote(row), null)
  for (const report of reportOf()) assert.doesNotMatch(report, SAYS_SOMETHING)
  const { payload } = exportRunReceiptBundle(store, run.id)
  assert.deepEqual(payload.unfinishedChecks, { kind: 'none' })
})

test('a resumed run adds the losses of its earlier session, each under its own cause', async t => {
  const { store, run, target, causes, prove, resume, closeSession, reportOf } = await scan(t)
  await prove(NEEDS_A_COPY)
  await prove(SEND)
  assert.equal(causes[0], 'env_failure')
  // In the store as soon as the attempt ends: a server that is killed here loses none of it.
  const before = { kind: 'counted', checks: 2, originOutage: 0, throttled: 0, envFailure: 1 }
  assert.deepEqual(store.run(run.id).proofAttempts, before)
  const second = await resume()
  target.cut()
  await second.prove(SEND_UNTIL_CUT_OFF)
  await second.prove(SEND)
  const row = await closeSession(second.session)
  await second.end()
  assert.deepEqual(row.unfinishedChecks, {
    ...{ kind: 'some', checks: 4, originOutage: 2, throttled: 0, envFailure: 1 },
  })
  const sentence =
    '3 of 4 checks could not be finished: 2 because the target stopped answering, ' +
    `1 because the test environment or the connection to the target failed. ${MISSING}`
  for (const report of reportOf()) assert.ok(report.includes(sentence), report)
})

test('a failed and a stopped run say nothing new', async t => {
  const { store, run, session, prove, closeSession, reportOf } = await scan(t)
  await prove(NEEDS_A_COPY)
  const row = await closeSession(session, 'failed')
  assert.equal(row.status, 'failed')
  for (const report of reportOf()) assert.doesNotMatch(report, SAYS_SOMETHING)
  for (const one of [row, { ...row, status: 'stopped' }]) {
    assert.equal(unfinishedNote(one), null)
    assert.deepEqual(exportedAccountOf(one), {})
  }
  assert.ok(!('unfinishedChecks' in exportRunReceiptBundle(store, run.id).payload))
})

test('a run of an older Kovo says that it was not recorded, ended before or resumed after, and going back works', t => {
  const dir = storeScratchDir('kovo-older-run-')
  const open = () => new Store(dir, { autoRecover: false })
  const first = open()
  const seeds = ['https://app-a.example']
  const { id: projectId } = first.createProject({
    ...{ requestId: randomUUID(), name: 'Old', seeds, environment: 'public' },
  })
  const add = (goal: string) => {
    const { id } = first.createRun({
      ...{ requestId: randomUUID(), projectId, goal, budgetUsd: 5, budgetRequests: 100 },
      ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 10 },
      sourceMode: 'public',
      capabilityTier: 1,
    })
    first.send(id, On.Approve({ phase: 'investigation' }))
    return id
  }
  const [ended, paused] = [add('ended'), add('paused')]
  first.setStatus(first.run(ended), 'complete')
  first.send(paused, On.Pause())
  first.close()
  const onFile = <T>(act: (db: DatabaseSync) => T): T => {
    const db = new DatabaseSync(join(dir, STORE_DB_FILE))
    try {
      return act(db)
    } finally {
      db.close()
    }
  }
  const hasAccount = () =>
    onFile(db => db.prepare(`SELECT name FROM pragma_table_info('runs')`).all()).some(
      column => column['name'] === 'unfinished_checks',
    )
  onFile(db =>
    db.exec(`ALTER TABLE runs DROP COLUMN proof_attempts;
      ALTER TABLE runs DROP COLUMN unfinished_checks;
      PRAGMA user_version = 20`),
  )

  const store = open()
  t.after(() => store.close())
  store.send(paused, On.Resume())
  store.recordProofAttempt(paused, 'origin_outage')
  store.setStatus(store.run(paused), 'complete')
  for (const id of [ended, paused]) {
    const row = store.run(id)
    assert.deepEqual(row.unfinishedChecks, { kind: 'not_recorded' })
    assert.equal(unfinishedNote(row), NOT_RECORDED)
  }
  assert.equal(unfinishedNote({ ...store.run(ended), status: 'completed' }), NOT_RECORDED)
  store.close()
  assert.equal(hasAccount(), true)
  const back = goBack(dir)
  assert.deepEqual([back.kind, back.kind === 'back' && back.form], ['back', 20])
  assert.equal(hasAccount(), false)
})

test('the sentence names one cause, or how many checks each cause took', () => {
  const of = (checks: number, originOutage: number, throttled: number, envFailure: number) => {
    const account: UnfinishedChecks = { kind: 'some', checks, originOutage, throttled, envFailure }
    return unfinishedNote({ status: 'complete', unfinishedChecks: account })
  }
  assert.equal(
    of(117, 38, 0, 0),
    `38 of 117 checks could not be finished because the target stopped answering. ${MISSING}`,
  )
  assert.equal(
    of(1, 0, 1, 0),
    `1 of 1 check could not be finished because the target limited the number of requests. ${MISSING}`,
  )
  assert.equal(
    of(9, 4, 0, 1),
    '5 of 9 checks could not be finished: 4 because the target stopped answering, ' +
      `1 because the test environment or the connection to the target failed. ${MISSING}`,
  )
})

test('a stored account that does not add up is refused', () => {
  const some = { kind: 'some', checks: 3, originOutage: 1, throttled: 0, envFailure: 0 }
  assert.deepEqual(readUnfinishedChecks(some), some)
  const broken = [
    null,
    {},
    { kind: 'lost' },
    { ...some, originOutage: 0 },
    { ...some, originOutage: 4 },
    { ...some, throttled: -1 },
    { ...some, envFailure: 0.5 },
    { ...some, checks: '3' },
  ]
  for (const raw of broken) assert.throws(() => readUnfinishedChecks(raw), JSON.stringify(raw))
})
