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
import type { ProveOutcomeEvidence } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { endOfAttempt } from '../src/server/core/coverage/proof-attempt-end.ts'
import { On } from '../src/server/storage/run-machine.ts'
import { reports } from '../src/server/storage/schema.ts'
import { goBack } from '../src/server/storage/store-before-migration.ts'
import { Store } from '../src/server/store.ts'
import {
  endedInLossesNote,
  exportedAccountOf,
  readUnfinishedChecks,
  NO_LOSSES,
  unfinishedNote,
  type AttemptEnd,
  type UnfinishedChecks,
} from '../src/shared/unfinished-checks.ts'
import { holdEnv } from './helpers/env-hold.ts'
import { realRoundLedger, realScanRuntime } from './helpers/real-scan-seam.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { STORE_DB_FILE } from './helpers/store-template.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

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
const NEVER_ENDS = 'await new Promise(() => {})'
const SCRIPT_MISTAKES = [`throw new Error('my bug')`, `kovo.mint('noSuchKind')`]

const MISSED = 'Kovo may have missed problems.'
const WENT_ON = 'Kovo went on afterwards.'
const NOT_RECORDED =
  'This run began in an older version of Kovo, which did not record whether all of its checks could be finished.'
const SAYS_SOMETHING = /could (not )?be finished|cut off/

type Losses = Partial<Record<Exclude<AttemptEnd, 'fairTry'>, number>>

async function scan(t: TestContext) {
  const env = holdEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ORIGIN_RESTART_GRACE_MS: '20' })
  t.after(() => env[Symbol.dispose]())
  const target = await scriptedTarget(t)
  const { runtime, session, run, broker, stored, bridge, stop } = realScanRuntime(t, {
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
    return (script: string, timeoutMs = 20_000) =>
      kernel.runProofScript({ oracle: 'cross_tenant_read', script, timeoutMs })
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
    const next = openRunSession(
      graph,
      now,
      {
        kind: 'null',
        worker: { title: 'Scan', objective: 'Scan the target' },
      },
      sourceDirOf(graph.storage, now.id),
    )
    const seam = buildV9LiveSeam(next, { kind: 'disabled_no_llm' })
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, now)
    const end = async () => {
      await bridge.close()
      await next.dispose()
    }
    return { session: next, prove: proverOver(bridge.runtime), end }
  }
  const prove = proverOver(runtime)
  return {
    store,
    run,
    session,
    target,
    causes,
    prove,
    closeSession,
    reportOf,
    resume,
    bridge,
    stop,
  }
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
  const two = { ...NO_LOSSES, originOutage: 2 }
  const lost = { kind: 'some', checks: 3, ...two, atEnd: two }
  assert.deepEqual(row.unfinishedChecks, lost)
  const sentence = `The last 2 of 3 proof attempts could not be finished because the target stopped answering. ${MISSED}`
  assert.equal(endedInLossesNote(row), sentence)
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

test('a run that is resumed and ends in losses counts both sessions, and warns of its end', async t => {
  const { store, run, target, causes, prove, resume, closeSession, reportOf } = await scan(t)
  await prove(NEEDS_A_COPY)
  await prove(SEND)
  assert.equal(causes[0], 'env_failure')
  // In the store as soon as the attempt ends: a server that is killed here loses none of it.
  const before = {
    ...{ kind: 'counted', checks: 2, ...NO_LOSSES, envFailure: 1, atEnd: NO_LOSSES },
  }
  assert.deepEqual(store.run(run.id).proofAttempts, before)
  const second = await resume()
  target.cut()
  await second.prove(SEND_UNTIL_CUT_OFF)
  await second.prove(SEND)
  const row = await closeSession(second.session)
  await second.end()
  assert.deepEqual(row.unfinishedChecks, {
    ...{ kind: 'some', checks: 4, ...NO_LOSSES, originOutage: 2, envFailure: 1 },
    atEnd: { ...NO_LOSSES, originOutage: 2 },
  })
  const sentence = `The last 2 of 4 proof attempts could not be finished because the target stopped answering. ${MISSED}`
  for (const report of reportOf()) assert.ok(report.includes(sentence), report)
})

test('losses in a row go on through a pause, until an attempt gets a fair try', async t => {
  const { store, run, prove, resume, closeSession, reportOf } = await scan(t)
  await prove(SEND)
  await prove(NEEDS_A_COPY)
  await prove(NEEDS_A_COPY)
  const second = await resume()
  await second.prove(NEEDS_A_COPY)
  const inARow = () => {
    const attempts = store.run(run.id).proofAttempts
    return attempts.kind === 'counted' ? attempts.atEnd : attempts.kind
  }
  assert.deepEqual(inARow(), { ...NO_LOSSES, envFailure: 3 })
  await second.prove(SCRIPT_MISTAKES[0]!)
  assert.deepEqual(inARow(), NO_LOSSES)
  const row = await closeSession(second.session)
  await second.end()
  const account = { kind: 'some', checks: 5, ...NO_LOSSES, envFailure: 3, atEnd: NO_LOSSES }
  assert.deepEqual(row.unfinishedChecks, account)
  assert.equal(endedInLossesNote(row), null)
  const fact =
    '3 of 5 proof attempts were cut off because the test environment or the connection to the target failed. ' +
    WENT_ON
  for (const report of reportOf()) assert.ok(report.includes(fact), report)
  assert.deepEqual(exportRunReceiptBundle(store, run.id).payload.unfinishedChecks, account)
})

test('an attempt past its own time, one the ending scan cuts and one it refuses each have their cause', async t => {
  const { store, run, prove, bridge, stop } = await scan(t)
  await prove(NEVER_ENDS, 300)
  const cut = prove(`${SEND}\n${NEVER_ENDS}`)
  setTimeout(() => stop.abort(new Error('the scan ends')), 200)
  assert.equal((await cut).reasonCode, 'run_aborted')
  await bridge.close()
  assert.equal((await prove(SEND)).reasonCode, 'seam_closed')
  const lost = { ...NO_LOSSES, timeLimit: 1, scanEnding: 2 }
  const counted = { kind: 'counted', checks: 3, ...lost, atEnd: lost }
  assert.deepEqual(store.run(run.id).proofAttempts, counted)
})

test('each code the host cuts an attempt with has one cause', () => {
  const settlement = (end: string) => {
    const gap = { gap: 'settlement_phase_ended', end, budgetKind: 'operator_timeout' }
    const witness = { kind: 'typed_fact', fact: { kind: 'control_or_budget_gap', gap } }
    const code = 'settlement_phase_ended'
    return { reasonCode: code, errorClass: 'sandbox_timeout', rejectionFacts: { witness } } as const
  }
  const http = (reasonCode: string) => ({ reasonCode, errorClass: 'http_error' }) as const
  const ends = {
    originOutage: [{ reasonCode: 'infra_unavailable', failedStage: 'probe_not_ok' }],
    throttled: [{ reasonCode: 'throttled_429' }, http('ws_BROKER_THROTTLED')],
    timeLimit: [
      { reasonCode: 'sandbox_timeout', errorClass: 'sandbox_timeout' },
      settlement('deadline'),
    ],
    envFailure: [
      ...[settlement('hold_lost'), http('ECONNRESET'), { reasonCode: 'transport_timeout' }],
      // The host refused the script before it ran: no time of its own had passed.
      {
        ...{ reasonCode: 'host_promise_hooks_active', errorClass: 'sandbox_timeout' },
        preflightRefused: true,
      },
    ],
    scanEnding: [
      ...[{ reasonCode: 'run_aborted', errorClass: 'script_error' }, settlement('cancelled')],
      ...[http('run_duration_limit'), http('ws_run_budget_limit'), { reasonCode: 'seam_closed' }],
    ],
    fairTry: [{ reasonCode: 'enforced_control' }, { reasonCode: 'setup_rejected_non2xx' }],
  } as const satisfies Record<AttemptEnd, readonly Omit<ProveOutcomeEvidence, 'confirmed'>[]>
  for (const [end, outcomes] of Object.entries(ends))
    for (const outcome of outcomes)
      assert.equal(endOfAttempt({ confirmed: false, ...outcome }), end, JSON.stringify(outcome))
})

test('a failed and a stopped run say nothing new', async t => {
  const { store, run, session, prove, closeSession, reportOf } = await scan(t)
  await prove(NEEDS_A_COPY)
  const row = await closeSession(session, 'failed')
  assert.equal(row.status, 'failed')
  for (const report of reportOf()) assert.doesNotMatch(report, SAYS_SOMETHING)
  for (const one of [row, { ...row, status: 'stopped' }]) {
    assert.equal(unfinishedNote(one), null)
    assert.equal(endedInLossesNote(one), null)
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
  store.recordProofAttempt(paused, 'originOutage')
  store.setStatus(store.run(paused), 'complete')
  for (const id of [ended, paused]) {
    const row = store.run(id)
    assert.equal(endedInLossesNote(row), null, 'the run page has no sentence about an older run')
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

test('the sentence names one cause, or how many proof attempts each cause took', () => {
  const noteOf = (checks: number, lost: Losses, atEnd: Losses) => {
    const ended = { ...NO_LOSSES, ...atEnd }
    const account: UnfinishedChecks = { kind: 'some', checks, ...NO_LOSSES, ...lost, atEnd: ended }
    return unfinishedNote({ status: 'complete', unfinishedChecks: account })
  }
  const cases: [number, Losses, Losses, string][] = [
    [
      ...([117, { originOutage: 40, timeLimit: 3 }, { originOutage: 38, timeLimit: 3 }] as const),
      'The last 41 of 117 proof attempts could not be finished: 38 because the target stopped answering, ' +
        `3 because they ran out of time. ${MISSED}`,
    ],
    [
      ...([70, { timeLimit: 2 }, { timeLimit: 1 }] as const),
      `The last of 70 proof attempts could not be finished because it ran out of time. ${MISSED}`,
    ],
    [
      ...([1, { throttled: 1 }, { throttled: 1 }] as const),
      `The only proof attempt could not be finished because the target limited the number of requests. ${MISSED}`,
    ],
    [
      ...([39, { originOutage: 10, envFailure: 5, scanEnding: 1 }, {}] as const),
      '16 of 39 proof attempts were cut off: 10 because the target stopped answering, ' +
        '5 because the test environment or the connection to the target failed, ' +
        `1 because the scan was ending. ${WENT_ON}`,
    ],
    [
      ...([70, { timeLimit: 1 }, {}] as const),
      `1 of 70 proof attempts was cut off because it ran out of time. ${WENT_ON}`,
    ],
    // The scan's own end cuts attempts in any run: a fact, no warning.
    [
      ...([39, { scanEnding: 2 }, { scanEnding: 2 }] as const),
      '2 of 39 proof attempts were cut off because the scan was ending.',
    ],
    [
      ...([39, { originOutage: 4, scanEnding: 1 }, { originOutage: 4, scanEnding: 1 }] as const),
      'The last 5 of 39 proof attempts could not be finished: 4 because the target stopped answering, ' +
        `1 because the scan was ending. ${MISSED}`,
    ],
  ]
  for (const [checks, lost, atEnd, sentence] of cases)
    assert.equal(noteOf(checks, lost, atEnd), sentence)
})

test('a stored account that does not add up is refused', () => {
  const one = { ...NO_LOSSES, originOutage: 1 }
  const some = { kind: 'some', checks: 3, ...one, atEnd: one }
  assert.deepEqual(readUnfinishedChecks(some), some)
  const broken = [
    null,
    {},
    { kind: 'lost' },
    { ...some, ...NO_LOSSES, atEnd: NO_LOSSES },
    { ...some, originOutage: 4 },
    { ...some, throttled: -1 },
    { ...some, envFailure: 0.5 },
    { ...some, checks: '3' },
    { kind: 'some', checks: 3, ...one },
    { ...some, atEnd: { ...one, originOutage: 2 } },
    { ...some, atEnd: { ...NO_LOSSES, throttled: 1 } },
  ]
  for (const raw of broken) assert.throws(() => readUnfinishedChecks(raw), JSON.stringify(raw))
})
