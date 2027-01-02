/**
 * Why a scan, a check, a "Verify Fix" or the mapping before a scan failed is stored without the secrets of the run, and
 * withheld when those cannot be read. Real store and `Execution`; only the step that fails is replaced, by one whose
 * error quotes the password as an app's answer would. No assertion prints a text that may hold a secret.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync } from 'node:fs'
import { describe, test, type TestContext } from 'node:test'
import { createPersona } from '../src/domain.ts'
import { getOrCreatePrincipalCustodyStore } from '../src/server/boundary/custody/principal.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { Execution } from '../src/server/execution.ts'
import { approvedOriginsSet } from '../src/server/orchestration/execution-grants.ts'
import { startRetestWorker } from '../src/server/orchestration/execution-scheduling.ts'
import { buildSecretEncodingVariants } from '../src/server/redact.ts'
import type { Run } from '../src/server/store.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { withEnv } from './helpers/with-env.ts'
import { simWorkerBackend } from './sim/sim-engine-exec.ts'
import { startHttpFixture } from './v4-tier-helpers.ts'

const runId = 'run-failures'
// Made up, and of a shape no pattern names a secret: only the run's own accounts can.
const PASSWORD = 'plum orchard/17&west'
const RENEWED = 'quiet harbor/23&north'
const SHOWN = 'The app answered 401 to [persona:member-a:secret]'
const WITHHELD =
  "the error is withheld, because the run's persona credentials could not be read to redact it. " +
  "Check the personas' saved credentials."

/** A running scan of one loopback app with one account. Nothing wakes it but the test. */
async function runWithAccount(t: TestContext, phase: Run['phase'], secretsReadable: boolean) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const closeStore: (() => void)[] = []
  const { origin } = await startHttpFixture(t, (_req, _body, res) => {
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"rows":[]}')
  })
  const { store, projectId, events } = realRunStore(close => void closeStore.push(close), {
    runs: [{ id: runId, status: 'running', phase, capabilityTier: 1, maxRpsPerOrigin: 1000 }],
    project: { seeds: [origin] },
  })
  mountSourceRepo(store.directory, projectId)
  const execution = new Execution(store, {
    ...{ broker: new SealedRunBroker(), backend: simWorkerBackend(), deterministicOnly: true },
  })
  execution.scheduleWake = () => undefined
  t.after(async () => {
    await execution.stop()
    for (const close of closeStore) close()
  })
  const { id: personaId } = createProjectPersona(
    store,
    createPersona.parse({
      ...{ requestId: randomUUID(), projectId, handle: 'member-a', roleLabel: 'Member' },
      ...{ originAllowlist: [origin], authKind: 'bearer', secret: PASSWORD },
    }),
  )
  const asset = {
    ...{ id: 'asset-app', origin, source: 'seed', thirdParty: false, includeSubdomains: false },
    sourceEvidenceId: '',
  }
  store.updateRun(runId, {
    ...{ candidates: [asset], approved: [asset.id], approvedPersonaIds: [personaId] },
  })
  const secretPath = resolveRunPersonas(store, projectId, [personaId]).get('member-a')?.secretPath
  assert.ok(secretPath)
  /** The failure of the step under test. */
  const fail = (secret = PASSWORD): never => {
    if (!secretsReadable) chmodSync(secretPath, 0o644)
    throw new Error(`The app answered 401 to ${secret}`)
  }
  /** The only event of `kind`, its text checked against `expected`, and no event of the run holds the password. */
  const only = (kind: string, expected: string) => {
    const [event, ...more] = events(kind)
    assert.ok(event && more.length === 0, `${events(kind).length} events of ${kind}`)
    assertHidden(JSON.stringify(events()), 'an event')
    assert.equal(event.message === expected, true, `${kind} is not as expected`)
    return event
  }
  return { store, execution, asset, origin, fail, only }
}

/** `text` holds neither secret, in no spelling the redaction knows. */
function assertHidden(text: string, holder: string): void {
  for (const secret of [PASSWORD, RENEWED])
    buildSecretEncodingVariants(secret).forEach((spelling, index) =>
      assert.equal(text.includes(spelling), false, `${holder} holds a secret (spelling ${index})`),
    )
}

async function until(done: () => boolean): Promise<void> {
  for (let turn = 0; !done(); turn++) {
    assert.ok(turn < 2_000, 'still under way')
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

for (const [title, readable, why] of [
  ['the reason is shown without the password it quotes', true, SHOWN],
  ['the reason is withheld when the secrets to hide in it cannot be read', false, WITHHELD],
] as const)
  describe(title, () => {
    test('a failed scan', async t => {
      const { store, execution, fail, only } = await runWithAccount(t, 'threat_model', readable)
      execution.reconPlanner.prepareRunForV9 = async () => fail()
      execution.startThreatModel(store.run(runId), [])
      await until(() => !execution.threatModeling.has(runId))
      assert.equal(store.run(runId).status, 'failed')
      only('threat_model.failed', `Threat modeling failed: ${why}`)
    })

    test('a failed check that is tried again, and its last attempt', async t => {
      const { store, execution, fail, only } = await runWithAccount(t, 'verification', readable)
      execution.verifier.verifyBaselineJob = async () => fail()
      const attempt = async () => {
        const run = store.run(runId)
        execution.driveVerification(run, approvedOriginsSet(run))
        await until(() => execution.active.size === 0)
        const worker = store.workerList(runId).find(w => w.phase === 'verification')
        assert.ok(worker)
        return worker
      }
      const first = await attempt()
      assert.equal(first.status, 'queued')
      assertHidden(first.outcome ?? '', 'the outcome')
      assert.equal(first.outcome === `Attempt 1/2 failed (retrying): ${why}`, true)
      only('worker.retrying', `Verification failed (attempt 1/2); requeuing: ${why}`)

      const last = await attempt()
      assert.equal(last.status, 'failed')
      assertHidden(last.outcome ?? '', 'the outcome')
      assert.equal(last.outcome === why, true)
      only('worker.failed', `Verification failed: ${why}`)
    })

    test('a failed check whose run cannot be read right after', async t => {
      const { store, execution, fail, only } = await runWithAccount(t, 'verification', readable)
      execution.verifier.verifyBaselineJob = async () => {
        const read = store.findWorker.bind(store)
        store.findWorker = () => {
          store.findWorker = read // the next read answers
          throw Object.assign(new Error('database is locked'), {
            ...{ code: 'ERR_SQLITE_ERROR', errcode: 5 },
          })
        }
        return fail()
      }
      const run = store.run(runId)
      execution.driveVerification(run, approvedOriginsSet(run))
      await until(() => execution.active.size === 0)
      only('worker.retrying', `Verification failed (attempt 1/2); requeuing: ${why}`)
      const fault = store
        .eventsAfter(runId, 0, 1_000)
        .find(e => e.kind === 'lifecycle.settlement_failed')
      assert.equal(fault?.detail.failure === why, true, 'the detail is not as expected')
    })

    test('a failed Verify Fix', async t => {
      const scan = await runWithAccount(t, 'verification', readable)
      const { store, execution, asset, origin, fail, only } = scan
      execution.verifier.runRetestJob = async () => fail()
      const run = store.run(runId)
      const retest = store.makeWorker(run, 'retest', asset, 'Verify Fix', 'Verify the fix', {
        ...{ subject: { kind: 'finding', findingId: 'f-1' }, sourceOrigins: [origin] },
      })
      assert.equal(startRetestWorker(execution, run, retest), true)
      await until(() => execution.active.size === 0)
      const { status, outcome } = store.worker(retest.id)
      assert.equal(status, 'failed')
      assertHidden(outcome ?? '', 'the outcome')
      assert.equal(outcome === why, true)
      only('retest.failed', `Verify Fix retest failed: ${why}`)
    })

    test('the warning that the mapping before a scan failed', async t => {
      const { store, execution, fail, only } = await runWithAccount(t, 'threat_model', readable)
      store.updateRunPhase0Completed = () => fail()
      await mapSurface(execution, store.run(runId))
      const hook = 'phase0.recon'
      const warning = only(
        'planner.lifecycle_warning',
        `Planner lifecycle hook "${hook}" failed: ${why}`,
      )
      assert.equal(warning.detail.error === why, true, 'the detail is not as expected')
      assert.equal(warning.detail.hook, hook)
    })
  })

const mapSurface = (execution: Execution, run: Run) =>
  execution.reconPlanner.runPhase0IfNeeded(
    run,
    {
      ...{ controller: new AbortController(), goalRevision: run.goalRevision },
      scopeRevision: run.scopeRevision,
    },
    approvedOriginsSet(run),
  )

test('no event shows a credential that the app issued after the mapping began', async t => {
  const { store, execution, fail } = await runWithAccount(t, 'threat_model', true)
  store.updateRunPhase0Completed = () => {
    getOrCreatePrincipalCustodyStore(runId).recordAdoptedCredential('member-a', RENEWED)
    return fail(RENEWED)
  }
  await mapSurface(execution, store.run(runId))
  const events = store.eventsAfter(runId, 0, 1_000)
  const warnings = events.filter(e => e.kind === 'planner.lifecycle_warning')
  assert.equal(warnings.length, 1)
  for (const event of events) assertHidden(JSON.stringify(event), event.kind)
  assert.equal(warnings[0]!.message.includes('The app answered 401 to [redacted:'), true)
  const failedSteps = events.filter(
    e => e.kind === 'timeline.step_ended' && e.message === 'save the endpoint map: failed',
  )
  assert.equal(failedSteps.length, 1, 'the step that failed is on the timeline')
  assert.equal(
    JSON.stringify(failedSteps[0]!.detail).includes('The app answered 401 to [redacted:'),
    true,
    'its reason is shown without the credential',
  )
})
