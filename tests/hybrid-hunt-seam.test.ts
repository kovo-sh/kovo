/**
 * Hybrid hunt seam (< 5s, $0): the `$0` pre-LLM preflight and the Root's KV-stable Turn 0.
 *
 *   (1) Turn-0 prefix identity: unseeded, seeded and operator `--report` runs open the Root with byte-identical
 *       requests (no report byte inline: the report travels only as a shared-plane file), and every later Root request
 *       extends the previous one verbatim (`kvPrefixMutations === 0`);
 *   (2) every approved origin dead at Phase 0 -> `runRunSession` refuses with `ORIGIN_UNREACHABLE_PREFLIGHT` before the
 *       turn source drives (no send, no LLM turn); a partially dead target is still driven;
 *   (3) a tampered seeded cookie (every authenticated floor send answered 401) fails the engine with
 *       `PERSONA_AUTH_UNHEALTHY_PREFLIGHT` before the Root's Turn 0 ($0.00 LLM); an anonymous-only run is unaffected;
 *   (4) a mid-run 401 drift renders the raw `persona_401=<persona>:<n401>/<sends>` footer on the next Root turn and
 *       never stops the engine: the Root's `finish_scan` on an unmeasured runway (`proves_run=0`) settles the run.
 */
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { composeRun, type RunComposeDeps } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { inspectExternalReport } from '../src/server/discovery/external-report-intake.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { SEED_MANIFEST_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import type { SeedManifest } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { COORDINATOR_BOARD_ID } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { V9PriorQuarantine } from '../src/server/engine/live-adapters.ts'
import {
  classifyPreflightTargetHealth,
  ORIGIN_UNREACHABLE_PREFLIGHT,
} from '../src/server/orchestration/preflight-target-health.ts'
import { runRunSession, type TurnSource } from '../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { brokerQuiesceLeaseMethods } from './helpers/verify-quiesce-custody.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ROOT = COORDINATOR_BOARD_ID
const dirs: string[] = []
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

// ---- the real engine over an in-memory host runtime, with a scripted LLM ----

let seq = 0
const reply = (text: string, calls: readonly [string, unknown][] = []): SwarmLlmResponse => ({
  text,
  toolCalls: calls.map(([name, args]) => ({
    id: `c${++seq}`,
    type: 'function' as const,
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.01 },
  model: 'mock',
})
const finish: [string, unknown] = ['finish_scan', { disposition: 'inconclusive', summary: 'done' }]
const isRoot = (id: string): boolean => id === ROOT || id.startsWith(`${ROOT}.`)

type Script = (id: string, turn: number, req: SwarmLlmRequest) => SwarmLlmResponse

/** A scripted LLM recording every Root request byte-exactly (messages + offered tool names). */
function scriptedLlm(script: Script) {
  const rootRequests: string[][] = []
  let calls = 0
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => calls,
    spendUsd: () => 0,
    async complete(req) {
      calls += 1
      const { id, turn } = req.conversation!
      if (isRoot(id)) rootRequests.push(requestBytes(req))
      await new Promise(r => setImmediate(r))
      return script(id, turn, req)
    },
  }
  return { llm, rootRequests }
}

/**
 * One request as the ordered byte strings a provider's KV prefix covers. This harness has no container workspace, so
 * the engine's run scratch is a fresh host `mkdtemp` dir per run (production renders fixed container paths): only that
 * random suffix is folded before comparing runs.
 */
function requestBytes(req: SwarmLlmRequest): string[] {
  const tools = JSON.stringify((req.tools ?? []).map(t => t.function.name))
  const scratch = (b: string) =>
    b.replace(/coding-swarm-coordinator-[A-Za-z0-9]{6}\//g, '<scratch>/')
  return [tools, ...req.messages.map(m => scratch(JSON.stringify(m)))]
}

/** Requests whose prefix is not the previous request verbatim (a rewrite / reorder of prior history). */
function kvPrefixMutations(requests: readonly (readonly string[])[]): number {
  let mutations = 0
  for (let i = 1; i < requests.length; i += 1) {
    const prev = requests[i - 1]!
    const next = requests[i]!
    if (next.length < prev.length || prev.some((b, k) => next[k] !== b)) mutations += 1
  }
  return mutations
}

type Persona = NonNullable<MinimalSwarmRuntime['personas']>[number]
const ALICE: Persona = { id: 'alice', authenticated: true, tenant: null, role: null }
const ANON: Persona = { id: 'anonymous', authenticated: false, tenant: null, role: null }

interface RuntimeOpts {
  readonly personas: readonly Persona[]
  /** The status the target answers per persona on floor sends. */
  readonly status: (persona: string) => number
  /** Parameter-free read templates the floor probes. */
  readonly templates?: readonly string[]
  readonly surface?: MinimalSwarmRuntime['surface']
  readonly explore?: MinimalSwarmRuntime['kernel']['runExploreScript']
}

function runtime(llm: SwarmLlmPort, o: RuntimeOpts) {
  const counters = new Map<string, number>()
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: `run-hybrid-${randomUUID()}`,
    allowedOrigins: [ORIGIN],
    llm,
    personas: [...o.personas],
    broker: {
      send: async persona => ({ status: o.status(persona), headers: {}, body: '{}' }),
      factLogCount: () => 0,
    },
    kernel: {
      prove: async input => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient',
      }),
      listOracles: () => ['cross_tenant_read'],
      runProofScript: async input => ({ confirmed: false, oracle: input.oracle, round: 1 }),
      runExploreScript:
        o.explore ??
        (async () => ({
          ok: true,
          exitCode: 0 as const,
          consoleLines: [],
          notes: [],
          exchanges: [],
          browserExchanges: 0,
          autoSettle: NO_AUTO_SETTLE,
        })),
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
    },
    vault: {
      listTemplates: () =>
        (o.templates ?? []).map(pathTemplate => ({ method: 'GET', pathTemplate })),
      listConcreteGets: () => [],
      roleDenialCount: () => 0,
    },
    surface: o.surface ?? { read: () => null },
    repo: null,
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    runScratchDir: null,
  }
  return { rt, counters }
}

const runEngine = (rt: MinimalSwarmRuntime) =>
  codingSwarmEngine.run(rt, {
    target: `${ORIGIN}/`,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: 1 },
    signal: AbortSignal.timeout(20_000),
  })

/** A lab seed manifest (host-side shape): its object id must never reach the Root's Turn 0. */
const seedManifest = (objectId: string): SeedManifest => ({
  personas: [
    { handle: 'alice', tenantRef: 't1', roleLabel: 'owner', privilege: null, authKind: 'cookie' },
  ],
  objects: [
    {
      slot: 'doc-a',
      ownerHandle: 'alice',
      tenantRef: 't1',
      visibility: 'private',
      objectId,
      readPath: `/api/docs/${objectId}`,
      uses: ['cross_tenant_read'],
    },
  ],
  featureFlags: [],
  mockServices: [],
  recipePinDigest: 'sha256:hybrid',
})

/** The run's advisory surface binding, built exactly as the live seam builds it (seeded / report or neither). */
function seamSurface(
  externalReport: ReturnType<typeof inspectExternalReport> | null,
  manifest: SeedManifest | null,
) {
  return createSeamSurface({
    repoRoot: null,
    listTemplates: () => [],
    rolePairs: () => [],
    bump: () => {},
    externalReport,
    seedManifest: manifest,
  })
}

describe('Root Turn-0 prefix identity (unseeded / seeded / --report)', () => {
  it('opens byte-identically and never mutates the KV prefix of a later Root turn', async () => {
    const REPORT_MARKER = `hybrid-report-${randomUUID()}`
    const SEED_MARKER = `seedobj${randomUUID().replace(/-/g, '')}`
    const reportPath = join(tempDir('kovo-hybrid-report-'), 'scanner.json')
    writeFileSync(reportPath, JSON.stringify({ findings: [{ id: REPORT_MARKER, path: '/x' }] }))
    const report = inspectExternalReport(reportPath)
    const surfaces = {
      unseeded: seamSurface(null, null),
      seeded: seamSurface(null, seedManifest(SEED_MARKER)),
      report: seamSurface(report, null),
    }
    const opened: Record<string, string[][]> = {}
    for (const [name, surface] of Object.entries(surfaces)) {
      // The seeded / report docs reach agents as shared-plane files only.
      const plane = tempDir(`kovo-hybrid-plane-${name}-`)
      surface.seedSharedPlane(plane)
      const docs = [join(plane, SEED_MANIFEST_FILE), join(plane, report.sharedDoc)]
      const staged = docs.filter(d => existsSync(d)).map(d => readFileSync(d, 'utf8'))
      assert.equal(staged.length, name === 'unseeded' ? 0 : 1, `${name}: plane docs`)
      if (name !== 'unseeded')
        assert.ok(staged[0]!.includes(name === 'seeded' ? SEED_MARKER : REPORT_MARKER), name)
      const { llm, rootRequests } = scriptedLlm((id, turn) => {
        if (!isRoot(id)) return reply('noop')
        return turn === 0 ? reply('look', [['bash', { command: 'true' }]]) : reply('end', [finish])
      })
      const { rt, counters } = runtime(llm, {
        personas: [ANON, ALICE],
        surface: surface.port,
        status: () => 200,
        templates: ['/api/me'],
      })
      await runEngine(rt)
      assert.ok(rootRequests.length >= 2, `${name}: the Root ran past Turn 0`)
      assert.equal(kvPrefixMutations(rootRequests), 0, `${name}: kvPrefixMutations === 0`)
      assert.equal(counters.get('coding_swarm.stop.persona_auth_unhealthy_preflight'), undefined)
      opened[name] = rootRequests
    }
    const turn0 = (name: string) => opened[name]![0]!
    assert.deepEqual(turn0('seeded'), turn0('unseeded'), 'seeded Turn 0 === unseeded Turn 0')
    assert.deepEqual(turn0('report'), turn0('unseeded'), '--report Turn 0 === unseeded Turn 0')
    assert.equal(turn0('report').join('').includes(REPORT_MARKER), false, 'no inline report byte')
    assert.equal(turn0('seeded').join('').includes(SEED_MARKER), false, 'no inline seed byte')
  })
})

describe('$0 pre-LLM origin preflight (run session, both turn sources)', () => {
  const dead = (origin: string): V9PriorQuarantine => ({
    origin,
    source: 'phase0_dead_host',
    detail: 'transport_error:ECONNREFUSED',
    reason: 'unreachable',
    cause: 'fast_fail',
  })

  it('assesses every-origin-dead only; partial, edge-wall and anonymous-only targets stay healthy', () => {
    const a = 'https://a.example.test'
    const b = 'https://b.example.test'
    assert.deepEqual(classifyPreflightTargetHealth([a], [dead(a)]), {
      kind: 'origin_unreachable',
      code: ORIGIN_UNREACHABLE_PREFLIGHT,
      origins: [{ origin: a, detail: 'transport_error:ECONNREFUSED' }],
    })
    assert.equal(classifyPreflightTargetHealth([a, b], [dead(a)]).kind, 'healthy')
    const wall: V9PriorQuarantine = {
      ...dead(a),
      source: 'phase0_edge_protected',
      reason: 'edge_protected',
      cause: 'edge_protected',
    }
    assert.equal(classifyPreflightTargetHealth([a], [wall]).kind, 'healthy')
    assert.equal(classifyPreflightTargetHealth([a], []).kind, 'healthy')
    assert.equal(classifyPreflightTargetHealth([], [dead(a)]).kind, 'healthy')
  })

  const SEED = 'https://preflight.example.test'

  async function openApprovedRun(t: { after: (fn: () => void) => void }, personas: boolean) {
    const dir = tempDir('kovo-hybrid-preflight-')
    const storage = new Store(dir)
    const { runId } = await setupApprovedRun(storage, {
      environment: 'public',
      seeds: [SEED],
      tier: 2,
      budgetRequests: 50,
      personas: personas
        ? [
            {
              handle: 'owner-a',
              roleLabel: 'org-a owner',
              authKind: 'bearer',
              secret: `tok_hybrid_${randomUUID().replace(/-/g, '')}`,
            },
          ]
        : [],
    })
    storage.updateRun(runId, { status: 'running', phase: 'threat_model' })
    const sends: string[] = []
    const broker = {
      ...brokerQuiesceLeaseMethods(),
      executeHttp: async (req: BrokerHttpRequest) => {
        sends.push(`${req.method} ${req.pathAndQuery}`)
        throw new Error('no send expected before the preflight settles')
      },
    }
    t.after(() => {
      disposeRunScope(runId)
      storage.close()
    })
    const deps = (prior: readonly V9PriorQuarantine[]): RunComposeDeps => ({
      storage,
      broker: broker as never,
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
      priorQuarantine: () => prior,
    })
    return { storage, runId, sends, deps }
  }

  const recordingSource = (driven: string[]): TurnSource<void> => ({
    kind: 'llm',
    worker: { title: 'hybrid preflight', objective: 'preflight seam' },
    prepare: (_graph, run) => run,
    drive: async session => void driven.push(session.run.id),
  })

  for (const personas of [true, false]) {
    it(`refuses an unreachable origin before any turn (${personas ? 'seeded' : 'anonymous-only'})`, async t => {
      const { storage, runId, sends, deps } = await openApprovedRun(t, personas)
      const driven: string[] = []
      const graph = composeRun(deps([dead(SEED)]), storage.run(runId))
      await assert.rejects(
        runRunSession(graph, storage.run(runId), recordingSource(driven)),
        (err: Error) => err.message.startsWith(`${ORIGIN_UNREACHABLE_PREFLIGHT}: `),
      )
      assert.deepEqual(driven, [], 'the turn source never drove ($0.00 LLM spend)')
      assert.deepEqual(sends, [], 'no send reached the target')
      const refused = storage.eventsAfter(runId, 0).filter(e => e.kind === 'run.preflight.failed')
      assert.equal(refused.length, 1)
      assert.equal(refused[0]!.detail.code, ORIGIN_UNREACHABLE_PREFLIGHT)
      assert.equal(refused[0]!.detail.llmSpendUsd, 0)
    })
  }

  it('drives a run whose origin Phase 0 found live', async t => {
    const { storage, runId, deps } = await openApprovedRun(t, true)
    const driven: string[] = []
    const graph = composeRun(deps([]), storage.run(runId))
    await runRunSession(graph, storage.run(runId), recordingSource(driven))
    assert.deepEqual(driven, [runId])
    assert.equal(
      storage.eventsAfter(runId, 0).some(e => e.kind === 'run.preflight.failed'),
      false,
    )
  })
})

describe('$0 seeded-session preflight (engine, after the floor, before Turn 0)', () => {
  it('fails a tampered seeded cookie with PERSONA_AUTH_UNHEALTHY_PREFLIGHT at $0.00 LLM spend', async () => {
    const { llm } = scriptedLlm(() => assert.fail('no LLM turn expected'))
    const { rt, counters } = runtime(llm, {
      personas: [ANON, ALICE],
      status: persona => (persona === 'alice' ? 401 : 200),
      templates: ['/api/me', '/api/projects'],
    })
    await assert.rejects(runEngine(rt), (err: Error) =>
      /PERSONA_AUTH_UNHEALTHY_PREFLIGHT: persona_401=alice:2\/2 \(\$0\.00 LLM\)/.test(err.message),
    )
    assert.equal(llm.calls(), 0, 'no LLM call')
    assert.equal(counters.get('coding_swarm.stop.persona_auth_unhealthy_preflight'), 1)
    assert.equal(counters.get('coding_swarm.agentic.skipped_stopped'), 1)
  })

  it('never refuses an anonymous-only run (a 401 to an anonymous persona is expected)', async () => {
    const { llm } = scriptedLlm((id, _turn) =>
      isRoot(id) ? reply('end', [finish]) : reply('noop'),
    )
    const { rt, counters } = runtime(llm, {
      personas: [ANON],
      status: () => 401,
      templates: ['/api/me'],
    })
    await runEngine(rt)
    assert.ok(llm.calls() > 0, 'the Root ran')
    assert.equal(counters.get('coding_swarm.stop.persona_auth_unhealthy_preflight'), undefined)
  })
})

describe('mid-run 401 drift is a raw footer fact, never a stop', () => {
  it('renders persona_401=alice:n401/sends on the next Root turn and settles on the Root finish', async () => {
    let footer = ''
    const { llm } = scriptedLlm((id, turn, req) => {
      if (!isRoot(id)) return reply('noop')
      if (turn === 0)
        return reply('explore', [
          ['bash', { command: 'kovo-run', stdin: "await kovo.http('alice', '/a')" }],
        ])
      if (turn === 1) {
        footer = req.messages.map(m => (typeof m.content === 'string' ? m.content : '')).join('\n')
        return reply('end', [finish])
      }
      return reply('end', [finish])
    })
    const drift = async () => ({
      ok: true,
      exitCode: 0 as const,
      consoleLines: [],
      notes: [],
      exchanges: [
        {
          exchangeId: 'ex-d1',
          persona: 'alice',
          method: 'GET',
          path: '/a',
          status: 401,
          bytes: 2,
          preview: '',
          bodyDigest: 'sha256:0',
          foreignCanaryHits: [],
        },
      ],
      browserExchanges: 0,
      autoSettle: NO_AUTO_SETTLE,
    })
    const { rt, counters } = runtime(llm, {
      personas: [ANON, ALICE],
      status: () => 200,
      templates: ['/api/me'],
      explore: drift,
    })
    const result = await runEngine(rt)
    assert.match(footer, /persona_401=alice:1\/2/, 'raw n401/sends of the drifted seeded session')
    assert.equal(counters.get('coding_swarm.stop.persona_auth_unhealthy_preflight'), undefined)
    assert.equal(counters.get('coding_swarm.root.preflight.seeded_sessions_live'), 1)
    assert.equal(counters.get('coding_swarm.stop.finished'), 1, 'the Root finish settled the run')
    assert.equal(result.confirmedCount, 0)
  })
})
