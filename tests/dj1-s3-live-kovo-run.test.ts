/**
 * DJ-1 S3: the scan's live broker stays open READ-ONLY past `engine.run` for the Tier 2 Defense-Attorney.
 *
 *   1. Live loopback: a real 127.0.0.1 target behind the seam send. `runCodingSwarmOnSeam` hands the post-worker
 *      adjudicator to `onComplete` AFTER the bridge closed; the attorney's `kovo-run` heredoc (parsed exactly as its
 *      `bash` call) reads a sibling route (`GET` -> 404) through it; disposing it fails later rounds closed.
 *   2. Clean twin + read-only: `POST` / `PUT` / `DELETE` under `post_worker_adjudicator` are refused before the wire
 *      (the target never sees them); a genuinely open resource answers 200 and nothing is confirmed or persisted.
 *   3. Lifecycle: `closeRunSession` keeps the handle live while the Judged pass runs, disposes it in the pass's
 *      `finally` BEFORE teardown, and disposes it at once when no pass runs.
 *   4. Prompt + tool surface: `There is no network.` / `No network` only offline; the live text names `kovo-run`.
 */
import { livePhase2Signal } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { PostWorkerAdjudicator } from '../src/server/core/ports/post-worker-adjudicator.ts'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { runCodingSwarmOnSeam } from '../src/server/engine/coding-swarm/index.ts'
import {
  ADJUDICATOR_CLOSED_EVENT,
  createPostWorkerAdjudicator,
} from '../src/server/engine/coding-swarm/post-worker-adjudicator.ts'
import { attorneyBashToolDefOf } from '../src/server/engine/coding-swarm/tool-surface.ts'
import type { V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { liveReadOnlyKovoRun } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

/** Loopback target: alice owns project 1; project 2 is another tenant's (404 to alice); `/api/status` is public. */
interface Hit {
  readonly method: string
  readonly path: string
  readonly persona: string
}
const hits: Hit[] = []
let server: Server
let origin = ''

before(async () => {
  server = createServer((req, res) => {
    const persona = String(req.headers['x-persona'] ?? 'anonymous')
    const path = req.url ?? '/'
    hits.push({ method: req.method ?? 'GET', path, persona })
    const json = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(req.method === 'HEAD' ? undefined : JSON.stringify(body))
    }
    if (path === '/api/status') return json(200, { ok: true })
    if (path === '/api/projects/1' && persona === 'alice')
      return json(200, { id: 1, name: 'alpha' })
    if (path.startsWith('/api/projects/')) return json(404, { error: 'not found' })
    return json(404, { error: 'no route' })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => {
  server.closeAllConnections()
  server.close()
})

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** The seam's broker transport over real loopback HTTP (the persona rides a header the target reads). */
let exchangeSeq = 0
const loopbackTransport = async (wire: V9EngineHttpRequest) => {
  const res = await fetch(`${wire.origin}${wire.path}`, {
    method: wire.method,
    headers: { ...wire.headers, 'x-persona': wire.principalId ?? 'anonymous' },
    ...(wire.body !== undefined ? { body: wire.body } : {}),
    redirect: 'manual',
  })
  return {
    status: res.status,
    exchangeId: `ex-${++exchangeSeq}`,
    headers: Object.fromEntries(res.headers),
    bodyText: await res.text(),
    // The real broker attests the persona credential that rode the wire (never a secret).
    ...(wire.principalId !== undefined ? { credentialFingerprint: `fp-${wire.principalId}` } : {}),
  }
}

type SeamEvent = { kind: string; detail: Record<string, unknown> }

/** The run grant's `alice` persona (a header credential scoped to the loopback origin). */
const aliceGrant = (): ResolvedPersona => ({
  id: 'alice',
  handle: 'alice',
  roleLabel: 'member',
  originAllowlist: [origin],
  authKind: 'header',
  headerName: 'x-persona',
  secret: 'alice-fixture-credential',
  canaryMarkers: [],
})

function loopbackSeam(onComplete: V9Option7ExecutionSeam['onComplete']) {
  const dir = mkdtempSync(join(tmpdir(), 'dj1-s3-seam-'))
  dirs.push(dir)
  const events: SeamEvent[] = []
  const seam = createTestExecutionSeam({
    hostRuntime: liveHostRuntime,
    storage: {
      event: (_r, kind, _m, detail = {}) => void events.push({ kind, detail }),
      run: id => ({ id, approvedPersonaIds: ['alice'], budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: loopbackTransport,
    v9AdjudicatorTransportOf: () => loopbackTransport,
    allowedOrigins: [origin],
    principals: [
      {
        id: 'alice',
        tenantId: 'tenant-a',
        role: 'member',
        privilegeTier: 'low',
        authState: 'active',
        multiTenant: false,
      },
    ],
    swarmRuntime: {
      persistSwarmLead: () => {},
      factLog: new HostFactLog(),
      personas: new Map([['alice', aliceGrant()]]),
    },
    transcript: { directory: dir, sessionId: 'session-1' },
    ...(onComplete ? { onComplete } : {}),
  })
  return { events, seam }
}

const idleEngine: KovoEngine = {
  id: 'dj1-s3-engine',
  async run(_rt, cfg) {
    return {
      engineId: 'dj1-s3-engine',
      target: cfg.target,
      confirmedCount: 0,
      nonAuthzConfirmedCount: 0,
      confirmedByOracle: {},
      distinct2xxOps: 0,
      twoXxRate: 0,
      turnsUsed: 0,
      spendUsd: 0,
      elapsedSec: 0,
    }
  },
}

/** The attorney's `bash` call exactly as `runAttorneyBash` parses it (heredoc -> stdin). */
async function attorneyKovoRun(
  adjudicator: Extract<PostWorkerAdjudicator, { kind: 'live' }>,
  command: string,
  scriptId = 'r1',
): Promise<string> {
  const parsed = parseCodingSwarmCommand(command, undefined, 'execute')
  assert.equal(parsed.kind, 'builtin', command)
  if (parsed.kind !== 'builtin') throw new Error('unreachable')
  return liveReadOnlyKovoRun(adjudicator, {
    nowMs: Date.now,
    argv: parsed.argv,
    stdin: parsed.stdin,
    scriptId,
    leadId: 'lead-1',
    signal: new AbortController().signal,
    passDeadlineMs: Date.now() + 5_000,
    passSignal: livePhase2Signal(),
  })
}

const heredoc = (script: string): string => `kovo-run <<'EOF'\n${script}\nEOF`

describe('1. live loopback: the handle outlives engine.run and serves the attorney a read-only GET', () => {
  test('a sibling-route GET returns 404 through the handle handed to onComplete; dispose fails closed', async () => {
    let handed: PostWorkerAdjudicator | null = null
    const { events, seam } = loopbackSeam((_result, adjudicator) => {
      handed = adjudicator
    })
    const ok = await runCodingSwarmOnSeam(seam, { id: 'dj1-s3-run' } as never, idleEngine)
    assert.equal(ok, true)
    const adjudicator = handed as PostWorkerAdjudicator | null
    assert.ok(
      adjudicator !== null && adjudicator.kind === 'live',
      'a completed scan hands a live handle',
    )
    const completedAt = events.findIndex(e => e.kind === 'v9.option7.completed')
    assert.ok(
      completedAt >= 0,
      'the bridge closed and completion was reported before the attorney ran',
    )
    hits.length = 0
    const out = await attorneyKovoRun(
      adjudicator,
      heredoc(
        "const r = await kovo.user(kovo.personas[0].id).fetch('/api/projects/2')\nconsole.log('sibling', r.status)",
      ),
    )
    assert.match(out, /sibling 404/, out)
    assert.deepEqual(hits, [{ method: 'GET', path: '/api/projects/2', persona: 'alice' }])
    adjudicator.dispose()
    adjudicator.dispose() // idempotent
    hits.length = 0
    const closed = await attorneyKovoRun(
      adjudicator,
      heredoc("await kovo.user('alice').fetch('/api/projects/1')"),
      'r2',
    )
    assert.match(closed, /no longer reachable/)
    assert.equal(hits.length, 0, 'a disposed handle sends nothing')
    assert.equal(events.filter(e => e.kind === ADJUDICATOR_CLOSED_EVENT).length, 1)
  })

  test('a seam without a completion receiver disposes the handle itself (never leaked)', async () => {
    const { events, seam } = loopbackSeam(undefined)
    assert.equal(
      await runCodingSwarmOnSeam(seam, { id: 'dj1-s3-run-2' } as never, idleEngine),
      true,
    )
    assert.equal(events.filter(e => e.kind === ADJUDICATOR_CLOSED_EVENT).length, 1)
  })

  test('a failed engine hands no handle: onError, and nothing is left open', async () => {
    let completed = false
    const { events, seam } = loopbackSeam(() => {
      completed = true
    })
    const failing: KovoEngine = {
      id: 'dj1-s3-failing',
      run: async () => Promise.reject(new Error('boom')),
    }
    assert.equal(await runCodingSwarmOnSeam(seam, { id: 'dj1-s3-run-3' } as never, failing), false)
    assert.equal(completed, false)
    assert.equal(events.filter(e => e.kind === ADJUDICATOR_CLOSED_EVENT).length, 0)
  })
})

describe('2. clean twin: mutations never reach the wire; an open resource stays unconfirmed', () => {
  test('POST / PUT / DELETE are refused before the wire; a public GET answers 200 and nothing settles', async () => {
    const { events, seam } = loopbackSeam(undefined)
    const adjudicator = createPostWorkerAdjudicator({
      seam,
      runId: 'dj1-s3-clean',
      allowedOrigins: [origin],
      personas: [
        {
          id: 'alice',
          tenant: 'tenant-a',
          role: 'member',
          authenticated: true,
          routingHeaders: {},
        },
      ],
    })
    assert.equal(adjudicator.kind, 'live')
    if (adjudicator.kind !== 'live') return
    hits.length = 0
    for (const method of ['POST', 'PUT', 'DELETE', 'PATCH']) {
      const out = await attorneyKovoRun(
        adjudicator,
        heredoc(
          `const init = { method: '${method}', json: { name: 'x' } }\n` +
            "const r = await kovo.user('alice').fetch('/api/projects/2', init)\nconsole.log(r.status)",
        ),
      )
      assert.match(out, /ADJUDICATOR_READ_ONLY/, `${method}: ${out}`)
    }
    assert.deepEqual(hits, [], 'the target never saw a mutating request')
    const open = await attorneyKovoRun(
      adjudicator,
      heredoc(
        "const r = await kovo.http('anonymous', '/api/status')\nconsole.log('open', r.status)",
      ),
    )
    assert.match(open, /open 200/, open)
    assert.deepEqual(hits, [{ method: 'GET', path: '/api/status', persona: 'anonymous' }])
    const proved = await attorneyKovoRun(
      adjudicator,
      `kovo-run --prove tenant_isolation <<'EOF'\n1\nEOF`,
    )
    assert.match(proved, /read-only/)
    adjudicator.dispose()
    // Zero FP: no verdict / finding / receipt event was emitted by any adjudicator round.
    const settled = events.filter(e => /verify_result|confirmed|receipt|finding/.test(e.kind))
    assert.deepEqual(settled, [])
    const closed = events.find(e => e.kind === ADJUDICATOR_CLOSED_EVENT)!
    const refusals = closed.detail['refusals'] as Record<string, number>
    assert.equal(refusals['ADJUDICATOR_READ_ONLY'], 4)
  })
})

describe('3. closeRunSession disposes the handle after the Judged pass, before teardown', () => {
  async function sessionFixture(t: import('node:test').TestContext) {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const dir = mkdtempSync(join(tmpdir(), 'dj1-s3-close-'))
    const storage = new Store(dir)
    const { runId } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: ['https://close.example.test'],
      tier: 2,
      budgetRequests: 10,
    })
    storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
    // The run broker's outer wire edge refuses every hop: this fixture only closes the session.
    const broker = new RequestBroker({
      transport: async () => Promise.reject(new Error('no network')),
    })
    t.after(async () => {
      await broker.closeTransport()
      disposeRunScope(runId)
      storage.close()
      rmSync(dir, { recursive: true, force: true })
      env[Symbol.dispose]()
    })
    const graph = composeRun(
      {
        storage,
        broker,
        personaAuth: new PersonaAuthManager(),
        canaryBroker: new CanaryBroker({ storage }),
        profiles: [],
        signal: new AbortController().signal,
        maxDurationMs: 60_000,
        permitted: () => true,
      },
      storage.run(runId),
    )
    return { session: openRunSession(graph, storage.run(runId), createLlmTurnSource()) }
  }
  const closeInput = (adjudicator: PostWorkerAdjudicator) =>
    ({
      workerStatus: 'complete',
      workerOutcome: 'done',
      turnsUsed: 0,
      partialReport: false,
      runStatus: 'complete',
      threatModel: null,
      sweep: null,
      adjudicator,
    }) as const
  const spy = () => {
    const log: string[] = []
    const adjudicator: PostWorkerAdjudicator = {
      kind: 'live',
      explore: async () => ({ kind: 'disposed' }),
      dispose: () => void log.push('disposed'),
    }
    return { log, adjudicator }
  }

  test('live during the pass, disposed once it settled, then the teardown tail', async t => {
    const { session } = await sessionFixture(t)
    const { log, adjudicator } = spy()
    let clonesDisposed = false
    let received: PostWorkerAdjudicator | null = null
    const pending = closeRunSession(
      session,
      closeInput(adjudicator),
      () => {
        clonesDisposed = true
        log.push('clones')
      },
      null,
      (_s, a) => {
        received = a
        return new Promise<void>(resolve =>
          setImmediate(() => {
            log.push(`pass:${clonesDisposed}`)
            resolve()
          }),
        )
      },
    )
    assert.ok(pending !== null)
    assert.equal(received, adjudicator, 'the pass starter receives the live handle')
    assert.deepEqual(log, [], 'nothing is disposed while the pass runs')
    await pending
    assert.deepEqual(log, ['pass:false', 'disposed', 'clones'])
  })

  test('no pass: the handle is disposed at once with the synchronous teardown', async t => {
    const { session } = await sessionFixture(t)
    const { log, adjudicator } = spy()
    const pending = closeRunSession(
      session,
      closeInput(adjudicator),
      () => log.push('clones'),
      null,
      () => null,
    )
    assert.equal(pending, null)
    assert.deepEqual(log, ['disposed', 'clones'])
  })
})

describe('4. prompt + tool network text', () => {
  test('`There is no network.` only offline; the live surfaces name read-only kovo-run', () => {
    const offline = defenseAttorneySystemPromptOf({ kind: 'offline' })
    const live = defenseAttorneySystemPromptOf({ kind: 'live_read_only' })
    assert.match(offline, /There is no network\./)
    assert.doesNotMatch(live, /There is no network/)
    assert.match(live, /kovo-run/)
    assert.match(live, /only GET and HEAD reach the wire/)
    const offlineTool = attorneyBashToolDefOf({ kind: 'offline' }).function.description
    const liveTool = attorneyBashToolDefOf({ kind: 'live_read_only' }).function.description
    assert.match(offlineTool, /No network; there are no host builtins\./)
    assert.doesNotMatch(liveTool, /No network;/)
    assert.match(liveTool, /kovo-run/)
  })
})
