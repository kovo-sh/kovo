/**
 * PROOF BRANCH, never merged. Shared setup of the `state-proof-scanend-*` tests; it holds no test itself.
 *
 * A scan under the real `Execution`, real store (`real-run-store.ts`), real operator commands, composed run, session,
 * coding swarm, judging and close. Scripted: the model (a loopback `/v1/responses` server whose every answer the test
 * gives, and may hold back), the target app (a loopback server) and the container programs.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { desc, eq } from 'drizzle-orm'
import { prepareCalls, serverResponseSink, writeSseReply } from '../scripts/lib/synth-llm/wire.ts'
import { AppRuntime } from '../src/server/app-runtime.ts'
import { type HostRuntime, liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { Execution } from '../src/server/execution.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { reports } from '../src/server/storage/schema.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { mountSourceRepo } from './helpers/source-repo.ts'
import { withEnv } from './helpers/with-env.ts'
import { stubWorkerBackend, stubWorkerSession } from './helpers/worker-backend-stub.ts'

export interface ModelAnswer {
  readonly text?: string
  readonly calls?: readonly { readonly name: string; readonly arguments: Record<string, unknown> }[]
}
/** `root`: the agent that runs the scan. `reviewer`: the one that judges what the scan found. */
export interface ModelRequest {
  readonly from: 'root' | 'reviewer' | 'other'
  /** 0-based, among the requests of the same kind of agent. */
  readonly nth: number
  /** The whole request as sent. */
  readonly body: string
}

export const FINISH: ModelAnswer = {
  calls: [
    { name: 'finish_scan', arguments: { disposition: 'inconclusive', summary: 'scan is over' } },
  ],
}

/** A promise the test settles, and the promise that something reached it. */
export function held<T>() {
  const arrived = Promise.withResolvers<void>()
  const gate = Promise.withResolvers<T>()
  return {
    arrived: arrived.promise,
    release: gate.resolve,
    wait: (): Promise<T> => {
      arrived.resolve()
      return gate.promise
    },
  }
}

export async function startScan(
  t: TestContext,
  answer: (request: ModelRequest) => ModelAnswer | Promise<ModelAnswer>,
  hostRuntime: HostRuntime = liveHostRuntime,
) {
  const closers: (() => unknown)[] = []
  const stored = realRunStore(fn => void closers.push(fn), {
    project: { environment: 'local-lab' },
  })
  const { store, projectId } = stored
  // A scan of an app on this computer asks Docker for its database: this computer has no container.
  const bin = join(store.directory, 'bin')
  mkdirSync(bin, { recursive: true })
  writeFileSync(join(bin, 'docker'), '#!/bin/sh\nexit 1\n')
  chmodSync(join(bin, 'docker'), 0o755)
  const env = withEnv({
    ...{ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_DATA_DIR: store.directory },
    ...{ KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined },
    DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
    PATH: `${bin}:${process.env.PATH ?? ''}`,
  })
  const requests: ModelRequest[] = []
  const model = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8')
      const { tools = [] } = JSON.parse(body) as { tools?: { name?: string }[] }
      const names = tools.map(tool => tool.name)
      const from = names.includes('spawn_worker')
        ? 'root'
        : names.includes('submit_verdict')
          ? 'reviewer'
          : 'other'
      const request = { from, nth: requests.filter(r => r.from === from).length, body } as const
      const seq = requests.push(request)
      void Promise.resolve(answer(request)).then(({ text = '', calls = [] }) =>
        writeSseReply(
          serverResponseSink(res),
          {
            ...{ responseId: `resp_${seq}`, model: 'scripted', text },
            calls: prepareCalls([...calls], seq),
            usage: { input: 100, output: 10, cached: 0 },
          },
          undefined,
          { sleep: async () => undefined },
        ),
      )
    })
  })
  const target = await listenDisposable(t, (req, res) => {
    req.resume()
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"rows":[]}')
  })
  const repo = mountSourceRepo(store.directory, projectId)
  // What `review-lead-premise-fixture.ts` shows on the wire, in source: an unguarded handler and a guarded sibling.
  mkdirSync(join(repo, 'src'), { recursive: true })
  writeFileSync(
    join(repo, 'src/keys.js'),
    'export const rotate = (req, res) => res.json({})\n' +
      "export const list = (req, res) => (req.user.role === 'owner' ? res.json(keys) : res.status(403).end())\n",
  )
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'fixture'],
  ])
    execFileSync('git', ['-C', repo, ...identity, ...args], { stdio: 'ignore' })
  await saveModelProfile(
    {
      ...{ name: 'scripted', endpoint: `${model.origin}/v1`, model: 'scripted' },
      ...{ protocol: 'responses', key: 'fixture-provider-key-0001', priority: 100, enabled: true },
      ...{ contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'off', roleAffinity: 'any' },
      ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
    },
    store,
    { skipConnectionCheck: true },
  )
  const runId = randomUUID()
  const assetId = randomUUID()
  stored.addRun({
    ...{ id: runId, budgetUsd: 5, budgetRequests: 400, capabilityTier: 2 },
    candidates: [{ id: assetId, origin: target.origin, source: 'operator', thirdParty: false }],
    ...{ approved: [assetId], phase0CompletedAt: Date.now() },
  })
  const runtime = new AppRuntime({ dataDir: store.directory, store, maintenance: false })
  const execution = new Execution(store, {
    ...{ runtime, hostRuntime },
    backend: stubWorkerBackend({ openSession: async () => stubWorkerSession() }),
  })
  t.after(async () => {
    await execution.stop()
    for (const close of closers) close() // reads the store once more, and the runtime's own end closes it
    await runtime.dispose()
    env[Symbol.dispose]()
  })
  /** Resolves with the first event of `kind` from now on. */
  const nextEvent = (kind: string): Promise<void> =>
    new Promise(resolve => {
      const off = store.onRunEvent(runId, event => {
        if (event.kind !== kind) return
        off()
        resolve()
      })
    })
  return {
    ...{ store, execution, runId, requests, nextEvent, origin: target.origin },
    events: stored.events,
    start: () => execution.start(),
    /** The operator's own button. */
    command: (action: 'pause' | 'resume') =>
      store.command({ requestId: randomUUID(), runId, action }),
    requestsOf: (from: ModelRequest['from']) => requests.filter(r => r.from === from),
    /** Sessions of the main part this run has opened. */
    mainSessions: () =>
      store.workerList(runId).filter(w => w.title === 'Root agent and provers').length,
    lastReport: () => {
      const [report] = store.db
        .select()
        .from(reports)
        .where(eq(reports.runId, runId))
        .orderBy(desc(reports.version))
        .all()
      assert.ok(report, 'a report was saved')
      return report
    },
  }
}
