/**
 * A run-wide operational fault (persona sign-in failed, persona session dead, OOB relay stage fault) is recorded by
 * its production emitter without a `detail.origin`. The exported Markdown report must still list it as a coverage gap,
 * and no export may print an approved asset id where an origin belongs.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { rmSync } from 'node:fs'
import test from 'node:test'
import { createPersona, newProject, newRun } from '../src/domain.ts'
import type { CoverageGapKind } from '../src/server/app/export/coverage-gaps/coverage-gaps.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { reportCanaryStageFailure } from '../src/server/boundary/transport/canary-broker-second-order.ts'
import { PersonaAuthLifecycle } from '../src/server/boundary/transport/persona-auth-lifecycle.ts'
import type { CustodyHost } from '../src/server/boundary/transport/persona-custody-host.ts'
import { stageFault } from '../src/server/core/result/stage-result.ts'
import type { ExecutionContext } from '../src/server/orchestration/execution-contract.ts'
import { ensureRunPersonasAuthenticated } from '../src/server/orchestration/execution-lanes.ts'
import { exportReportMarkdown, exportRunReceiptBundle } from '../src/server/report-export.ts'
import { Store } from '../src/server/store.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'

const ORIGIN = 'https://gap-origin.example.test'
const OUT_OF_SCOPE = 'https://elsewhere.example.test'

function approvedRun(t: test.TestContext): { store: Store; runId: string } {
  const dir = storeScratchDir('kovo-gap-origin-')
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'Gap origin',
      environment: 'public',
      seeds: [ORIGIN],
    }),
  )
  const persona = createProjectPersona(
    store,
    createPersona.parse({
      requestId: randomUUID(),
      projectId: project.id,
      handle: 'member',
      roleLabel: 'Member',
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      secret: 'gap-origin-bearer-0001',
    }),
  )
  const { id: runId } = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Report run-wide gaps',
      capabilityTier: 2,
    }),
  )
  store.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  const discovered = store.run(runId)
  store.command({
    requestId: randomUUID(),
    runId,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    capabilityTier: 2,
    approvedPersonaIds: [persona.id],
  })
  return { store, runId }
}

/** The run's sign-in lane with a persona login that rejects: the production lane pauses the run and records why. */
async function failPersonaSignIn(store: Store, runId: string): Promise<void> {
  const tasks: Promise<unknown>[] = []
  const ctx = {
    storage: store,
    runAuthInFlight: new Map(),
    runAuthStarted: new Map(),
    threatModeling: new Map([[runId, new AbortController()]]),
    personaAuth: {
      startRunRefreshers: () => Promise.reject(new Error('login form rejected the account')),
      stopRunRefreshers: () => {},
    },
    spawnRunTask: (
      _runId: string,
      _name: string,
      fn: (signal: AbortSignal) => Promise<unknown>,
    ) => {
      const promise = fn(new AbortController().signal)
      tasks.push(promise)
      return { started: true, promise }
    },
    scheduleWake: () => {},
  } as unknown as ExecutionContext
  ensureRunPersonasAuthenticated(ctx, store.run(runId))
  await Promise.all(tasks)
  assert.equal(store.run(runId).status, 'paused')
}

function degradePersonaSession(store: Store, runId: string): void {
  const host: CustodyHost = {
    probe: () => Promise.reject(new Error('a degrade sends no probe')),
    probeAnonymous: () => Promise.reject(new Error('a degrade sends no probe')),
    registerSecret: () => {},
    reauthSignal: () => new AbortController().signal,
    callerAborted: () => false,
    now: () => Date.now(),
    event: (kind: string, message: string, detail: Record<string, unknown>) =>
      void store.event(runId, kind, message, detail),
  }
  new PersonaAuthLifecycle().degrade(
    { runKey: runId, personaKey: `${runId}\0member`, handle: 'member' },
    { source: 'shared_session', reason: 'no_refresh_handler' },
    null,
    {},
    host,
  )
}

const faults: readonly {
  name: string
  eventKind: string
  gapKind: CoverageGapKind
  emit: (store: Store, runId: string) => void | Promise<void>
}[] = [
  {
    name: 'a failed persona sign-in',
    eventKind: 'persona.auth_failed',
    gapKind: 'auth_failed',
    emit: failPersonaSignIn,
  },
  {
    name: 'a dead persona session',
    eventKind: 'broker.persona_auth.degraded',
    gapKind: 'auth_failed',
    emit: degradePersonaSession,
  },
  {
    name: 'an OOB relay stage fault',
    eventKind: 'canary.stage_degraded',
    gapKind: 'oob_unreachable',
    emit: (store, runId) =>
      reportCanaryStageFailure(
        store,
        runId,
        stageFault('canary.promote_oob', new Error('relay offline')),
      ),
  },
]

/** Stop the run (the production path that writes a partial report) and export that report as Markdown. */
function stopAndExportMarkdown(store: Store, runId: string): string {
  store.command({ requestId: randomUUID(), runId, action: 'stop' })
  const report = store.runDetail(runId).reports.at(-1)
  assert.ok(report, 'stopping the run wrote a report')
  return exportReportMarkdown(store, runId, report.id).content
}

for (const fault of faults) {
  test(`Markdown report lists ${fault.name} recorded without an origin`, async t => {
    const { store, runId } = approvedRun(t)
    await fault.emit(store, runId)
    store.flushNow()
    const recorded = store.eventsAfter(runId, 0, 1_000).filter(e => e.kind === fault.eventKind)
    assert.equal(recorded.length, 1, 'the production emitter recorded the fault')
    const markdown = stopAndExportMarkdown(store, runId)
    assert.ok(
      markdown.includes(`| \`${fault.gapKind}\` |`),
      `Markdown report omits the ${fault.gapKind} gap`,
    )
  })

  test(`receipt bundle lists ${fault.name} without an asset id as its origin`, async t => {
    const { store, runId } = approvedRun(t)
    await fault.emit(store, runId)
    const { payload } = exportRunReceiptBundle(store, runId)
    const gap = payload.coverageGaps.gaps.find(g => g.kind === fault.gapKind)
    assert.ok(gap, `receipt bundle omits the ${fault.gapKind} gap`)
    assert.ok(!store.run(runId).approved.includes(gap.origin), 'gap origin is an approved asset id')
  })
}

test('Markdown report lists an in-scope fault by origin and never one on an unapproved origin', t => {
  const { store, runId } = approvedRun(t)
  store.event(runId, 'broker.target_throttled', 'Throttled', { origin: ORIGIN })
  store.event(runId, 'broker.origin_quarantined', 'Stalled', { origin: OUT_OF_SCOPE })
  const markdown = stopAndExportMarkdown(store, runId)
  assert.ok(markdown.includes(`| \`waf_blocked\` | ${ORIGIN} |`))
  assert.ok(!markdown.includes('`host_skipped`'))
  assert.ok(!markdown.includes('`auth_failed`'), 'no sign-in fault was recorded')
})
