/**
 * One whole run, from the proofs of its scan to its stored report, over the product's own code: store, run session, broker,
 * prove host, kernel, mail and webhook records of the lab, lead selection, early and closing review, report.
 *
 * Scripted is only what is outside: the app and its copies on 127.0.0.1, the container engine, the proofs the agents would
 * write, and the model server. The model convicts every case but one whose file says that no change was observed.
 */
import { statedAs } from './stated-verdict.ts'
import assert from 'node:assert/strict'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { labForkIds } from '../../src/server/core/ids/lab-ids.ts'
import { composeRun } from '../../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import type { KovoEngine } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { getSharedLabRunner } from '../../src/server/lab-runner.ts'
import { permitted } from '../../src/server/orchestration/execution-grants.ts'
import { createLlmTurnSource } from '../../src/server/orchestration/run-session-turn-sources.ts'
import { runRunSession } from '../../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../../src/server/run-disposers.ts'
import { labExtServicesBinding } from '../../src/server/runtime/lab/lab-ext-binding.ts'
import {
  LabExternalServicesHost,
  type LabExternalEndpoints,
} from '../../src/server/runtime/lab/lab-external-host.ts'
import type { LabForkPort } from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import { setupApprovedRun } from '../v4-tier-helpers.ts'
import { listenDisposable } from './disposable.ts'
import { holdEnv } from './env-hold.ts'
import { independentForks, pooledFork, testForkSql } from './fork-db-ports.ts'
import { forkableAtS0 } from './forkable-at-s0.ts'
import { placeRun } from './place-run.ts'
import { backendOf, modelServer } from './post-loop-close.ts'
import { storeScratchDir } from './store-scratch-root.ts'
import { openPrimedStore } from './store-template.ts'
import { sourceDirOf } from './source-repo.ts'

/** A signed-in JSON request to `/api/<kind>/<id>`; `op` is `<METHOD> <kind>`. */
interface AppRequest {
  readonly who: string
  readonly op: string
  readonly id: string
  readonly body: Readonly<Record<string, string>>
}
type Answer = readonly [status: number, body: unknown]

/** Makes a fresh copy of the app, which sends its mail and webhooks to the services of the lab. */
export type ScriptedApp = (
  lab: LabExternalEndpoints,
) => (req: AppRequest) => Answer | Promise<Answer>
export type AgentStep =
  /** A proof, on its own copy of the app. */
  | { readonly oracle: string; readonly script: string }
  /** A single read of the live app. */
  | { readonly who: string; readonly reads: string }

interface ReviewedRunSetup {
  readonly app: ScriptedApp
  readonly accounts: Readonly<
    Record<string, { readonly team: string; readonly role: 'guest' | 'member' | 'admin' }>
  >
  /** The app's `src/app.js`. The model cites its first two lines. */
  readonly source: string
  /** What the agents do, in order. */
  readonly scripts: readonly AgentStep[]
}

/** What the model argues when it convicts. */
export const CASE =
  'The list shows a user only the notes of their own team, but this route asks nothing.'
const cite = (line: number) => ({ path: 'src/app.js', startLine: line, endLine: line })
const CONVICTS = { reasoning: CASE, ...statedAs('high'), citations: [cite(1), cite(2)] }
/** How a case file states a write that was answered `2xx` and that nothing recorded shows the effect of. */
export const NO_CHANGE_SEEN = 'answer with no observed change (host-recorded)'
const ACQUITS = { reasoning: 'Nothing shows a change.', ...statedAs('open'), citations: [cite(1)] }

const tokenOf = (handle: string): string => `token-of-${handle}-41c79f1c`
const nothing = async (): Promise<void> => undefined

/** Runs the scan to its end and its report; what it left is read back from the store. */
export async function reviewedRun(t: TestContext, setup: ReviewedRunSetup) {
  const env = holdEnv({
    ...{ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' },
    DOCKER_HOST: 'unix:///nonexistent/kovo-test-docker.sock',
  })
  const { bodies, profile } = await modelServer(t, [
    {
      text: '',
      // Read as a request is answered: the last body is that request's own.
      get calls() {
        const showsNone = bodies.at(-1)?.includes(NO_CHANGE_SEEN)
        return [{ name: 'submit_verdict', arguments: showsNone ? ACQUITS : CONVICTS }]
      },
    },
  ])
  t.after(() => env[Symbol.dispose]()) // after the model server gave its own hold back
  const dir = storeScratchDir('kovo-reviewed-run-')
  const storage = openPrimedStore(join(dir, 'data'))
  const ended = new AbortController()
  const { signal } = ended
  const canaryBroker = new CanaryBroker({ storage })
  const broker = new RequestBroker({ storage, canaryBroker })

  const socketDir = join(dir, 'lab')
  mkdirSync(socketDir, { mode: 0o700 })
  const host = await LabExternalServicesHost.create(
    { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 600, captureBudgetBytes: 1 << 20 },
    { statePath: join(socketDir, 'state.json'), socketDir, loopback: 'enabled', nowMs: Date.now },
  )
  const endpoints = await host.start()

  const handles = Object.keys(setup.accounts)
  const serve = async (): Promise<string> => {
    const answer = setup.app(endpoints)
    const { origin } = await listenDisposable(t, (req, res) => {
      let raw = ''
      req.on('data', chunk => (raw += String(chunk)))
      req.on('end', async () => {
        const who = handles.find(h => req.headers.authorization === `Bearer ${tokenOf(h)}`)
        const [, , kind, id = ''] = (req.url ?? '').split('/')
        const body = raw === '' ? {} : JSON.parse(raw)
        const [status, said] =
          who === undefined
            ? [401, { error: 'login' }]
            : await answer({ who, op: `${req.method} ${kind}`, id, body })
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(said))
      })
    })
    return origin
  }
  let copies = 0
  const containers: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${String(++copies).padStart(16, '0')}`
      const containerName = `kovo-lab-fork-${forkId}`
      const launched = {
        ...{
          forkId: labForkIds.of(forkId),
          backend: 'sqlite_s0' as const,
          containerName,
          origin: await serve(),
        },
        sql: testForkSql({ engine: 'sqlite', container: containerName, file: `/${forkId}.db` }),
        fsSentinel: { kind: 'not_armed' as const },
      }
      return { kind: 'forked', fork: pooledFork(launched, nothing) }
    }),
  }

  const { runId, repoDir } = await setupApprovedRun(storage, {
    ...{ seeds: [await serve()], tier: 3, maxRpsPerOrigin: 1000 },
    personas: Object.entries(setup.accounts).map(([handle, { team, role }]) => ({
      ...{ handle, roleLabel: role, privilege: role === 'admin' ? 'admin' : 'member' },
      ...{ tenantRef: team, authKind: 'bearer', secret: tokenOf(handle) },
    })),
  })
  t.after(async () => {
    ended.abort()
    await getSharedLabRunner().releaseExternalServices(runId)
    await broker.closeTransport()
    await disposeRunScope(runId)
    canaryBroker.closeOob()
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  mkdirSync(join(repoDir, 'src'), { recursive: true })
  writeFileSync(join(repoDir, 'src/app.js'), setup.source)
  const close = (): Promise<void> => host.close()
  const binding = labExtServicesBinding({ host, endpoints, signal, close })
  await getSharedLabRunner().bindExternalServices(runId, binding, { kind: 'no_lab' }, signal)

  placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
  const teardown = { disposeAttachForks: nothing, disposeBootedForks: nothing }
  const graph = composeRun(
    {
      ...{
        storage,
        broker,
        canaryBroker,
        personaAuth: new PersonaAuthManager(),
        signal,
        permitted,
      },
      ...{ backend: backendOf(() => ''), profiles: [profile], maxDurationMs: 60_000 },
      forkSource: { kind: 'port', source: { forkPortFor: () => containers, ...teardown } },
    },
    storage.run(runId),
  )
  const hints: string[] = []
  const agents: KovoEngine = {
    id: 'scripted-agents',
    run: async ({ broker: requests, kernel }, { target }) => {
      for (const step of setup.scripts) {
        if ('reads' in step) {
          await requests.send(step.who, {
            round: { kind: 'no_round', reason: 'scripted_agent_read' },
            method: 'GET',
            url: target + step.reads,
          })
          continue
        }
        const { confirmed, hint = '' } = await kernel.runProofScript(step)
        assert.equal(confirmed, false, 'the strict check leaves it to the review')
        hints.push(hint)
      }
      return {
        ...{ engineId: 'scripted-agents', target, confirmedCount: 0, nonAuthzConfirmedCount: 0 },
        ...{ confirmedByOracle: {}, distinct2xxOps: 0, twoXxRate: 0, turnsUsed: 0 },
        ...{ spendUsd: 0, elapsedSec: 0 },
      }
    },
  }
  await runRunSession(
    graph,
    storage.run(runId),
    createLlmTurnSource(undefined, agents),
    sourceDirOf(storage, runId),
  )
  // The product ends a run whose agents threw, and reports it.
  const failed = storage.eventsAfter(runId, 0).filter(e => e.kind === 'v9.option7.failed')
  assert.deepEqual(
    failed.map(e => e.detail['error']),
    [],
    'every script ran',
  )
  assert.equal(storage.run(runId).status, 'complete', hints.join('\n'))
  const judged = storage.listPolicyCorroboratedAssessmentsForRun(runId)
  return {
    ...{ storage, runId, hints },
    /** The requests the model was sent: one per case. */
    asked: bodies,
    operations: storage
      .listVerificationLeadsForRun(runId)
      .map(l => l.operationKey)
      .toSorted(),
    judged: judged.map(row => row.operationKey).toSorted(),
  }
}
