/**
 * A run closed for real with a review behind it, for the run timeline tests. The reviewer is scripted (`scripted`), or
 * the real live binder against a loopback `/v1/responses` server (`liveBinder`): only the model and the container exec
 * boundary are stand-ins.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import type { TestContext } from 'node:test'
import { SCRIPTED_SPAN_CLAIMS } from '../../scripts/lib/scripted-span-claims.mts'
import {
  prepareCalls,
  serverResponseSink,
  writeSseReply,
} from '../../scripts/lib/synth-llm/wire.ts'
import { runTimelineResponse, type RunTimeline } from '../../src/server/api/routes/run-timeline.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { bindSwarmLeadPersistence } from '../../src/server/engine/live-adapters.ts'
import { POST_LOOP_EVENT_KINDS } from '../../src/server/observability/post-loop-timeline.ts'
import { openReviewWall } from '../../src/server/orchestration/pinned-repo-reviewer.ts'
import {
  closeRunSession,
  startPostLoopReview,
} from '../../src/server/orchestration/run-session-close.ts'
import {
  bindLiveAttorney,
  startTier2JudgedPass,
  type Tier2AttorneyBinder,
} from '../../src/server/orchestration/run-session-judged.ts'
import type { ResolvedModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import type {
  AttorneyInvocation,
  AttorneyPort,
} from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import { ACQUITS, closeScan, type Argue, type RunStatus } from './close-scan.ts'
import { synthProfile } from './synth-turn-driver.ts'
import { withEnv } from './with-env.ts'
import { stubWorkerBackend, stubWorkerSession } from './worker-backend-stub.ts'

export type Scan = Awaited<ReturnType<typeof closeScan>>
export type Session = ReturnType<Scan['open']>

export const verdict = (patch: Record<string, unknown>): AttorneyInvocation => {
  assert.ok(ACQUITS.kind === 'submitted')
  return { kind: 'submitted', args: { ...(ACQUITS.args as object), ...patch } }
}
export const cite = (line: number, role: string) => ({
  ...{ path: 'src/keys.js', startLine: line, endLine: line, role },
})
export const CONVICTS = verdict({
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: [cite(1, 'unguarded_path'), cite(2, 'restriction')],
})

export const scripted =
  (argue: Argue, spanClaims: AttorneyPort['spanClaims'] = SCRIPTED_SPAN_CLAIMS) =>
  (): ReturnType<Tier2AttorneyBinder> => ({
    ...{ kind: 'bound', model: 'scripted', port: { argue, spanClaims } },
    ...{ close: async () => undefined, spendUsd: () => 0 },
  })

/** Closes the run for real with `binder` behind its review. `wallMs` replaces the pass's registered wall. */
export const close = (
  s: Scan,
  binder: Tier2AttorneyBinder,
  {
    session = s.open(),
    disposeClones = () => undefined,
    wallMs,
    runStatus = 'complete',
    asReviewEnds = review => review,
  }: {
    session?: Session
    disposeClones?: () => void
    wallMs?: number
    runStatus?: RunStatus
    asReviewEnds?: (review: Promise<void> | null) => Promise<void> | null
  } = {},
) =>
  closeRunSession(
    session,
    {
      ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
      ...{ partialReport: true, runStatus, threatModel: null, sweep: null },
    },
    disposeClones,
    null,
    (own, reviewed, parent, released) =>
      asReviewEnds(
        startPostLoopReview(
          own,
          reviewed,
          (rs, plan, intake, wall) =>
            startTier2JudgedPass(
              rs,
              plan,
              intake,
              wallMs === undefined
                ? wall
                : openReviewWall({ signal: parent, runtime: liveHostRuntime }, wallMs),
              binder,
            ),
          parent,
          released,
        ),
      ),
  )

/** Every pass, through the API, and the raw records behind them. */
export async function served(s: Scan) {
  const response = runTimelineResponse(() => s.storage, { kind: 'timeline', runId: s.runId })
  assert.equal(response.status, 200)
  const timeline = (await response.json()) as RunTimeline
  const phase = timeline.phases.find(row => row.kind === 'post_loop')
  assert.ok(phase?.kind === 'post_loop')
  assert.equal(timeline.unreadableRecords, 0)
  const events = s.storage.eventsOfKinds(s.runId, POST_LOOP_EVENT_KINDS)
  return { timeline, events, passes: phase.passes, last: phase.passes.at(-1)! }
}

export const board = (s: Scan, seq: number, route: string | null, text: string): void =>
  bindSwarmLeadPersistence(
    s.storage,
    s.storage.run(s.runId),
    [],
  )({
    ...{ source: 'board_lead', workerId: 'w1', mode: 'root', area: 'src/keys', targetArea: null },
    ...{ boardSeq: seq, attachedFrom: null, oracle: 'intra_tenant_rbac', text },
    ...{ route: route === null ? null : `POST ${route}`, origin: null, routePath: route },
  })

interface Reply {
  readonly text: string
  readonly calls: readonly {
    readonly name: string
    /** A string goes on the wire verbatim, so it can be malformed JSON. */
    readonly arguments: Record<string, unknown> | string
  }[]
}

/**
 * A loopback model that answers its n-th served request with `replies[n]`; `bodies` are the requests as sent. A request
 * `refusalOf` gives an HTTP status for is refused with it, and uses up no reply.
 */
export async function modelServer(
  t: TestContext,
  replies: readonly Reply[],
  refusalOf: (request: number) => number | null = () => null,
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  const bodies: string[] = []
  let served = 0
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => {
      const status = refusalOf(bodies.push(Buffer.concat(chunks).toString('utf8')) - 1)
      if (status !== null) {
        const error = { message: 'temporarily unavailable' }
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify({ error }))
        return
      }
      const seq = served++
      const { text, calls } = replies[seq % replies.length]!
      const wire = {
        ...{ responseId: `resp_${seq}`, model: 'kovo-synth', text },
        calls: prepareCalls([...calls], seq % replies.length),
        usage: { input: 10, output: 5, cached: 0 },
      }
      void writeSseReply(serverResponseSink(res), wire, undefined, { sleep: async () => undefined })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
    env[Symbol.dispose]()
  })
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`
  return {
    bodies,
    profile: synthProfile({ baseUrlFor: () => baseUrl } as never, 's', 'synth', 100),
  }
}

export const backendOf = (shell: () => string) =>
  stubWorkerBackend({
    openSession: async () =>
      stubWorkerSession({
        shellExec: async () => ({
          exitCode: 0,
          signal: null,
          timedOut: false,
          durationMs: 1,
          totalBytes: 0,
          truncated: false,
          stdout: shell(),
          stderr: '',
        }),
      }),
  })

/** The production binder on the loopback model; more than one profile is a failover pool in priority order. */
export const liveBinder =
  (
    profile: ResolvedModelProfile | readonly ResolvedModelProfile[],
    shell: () => string = () => '',
  ): Tier2AttorneyBinder =>
  input =>
    bindLiveAttorney({
      ...input,
      config: { kind: 'run_pool' },
      session: Object.create(input.session, {
        graph: {
          value: Object.create(input.session.graph, {
            backend: { value: backendOf(shell) },
            profiles: { value: [profile].flat() },
          }),
        },
      }),
    })

export const SHELL = { name: 'bash', arguments: { command: 'cat /repos/src/keys.js' } }
