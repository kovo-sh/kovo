/**
 * c57 `kovo seed synthesize` production port: the synthesizer's tool schemas, caller-injected tool schemas on the
 * shared live turn driver (scan callers keep `OPTION7_PI_TOOLS`), the dirty-stack explore session over the applier's
 * own step executor, and the port's fail-closed edges. Loopback only (127.0.0.1 app + mock Responses provider).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { parseSeedRecipe, type SeedRecipeStep } from '../src/domain/seed-recipe.ts'
import { createSeedSynthPort } from '../src/server/app/cli/seed-cli-ports.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import {
  createV9TurnDriver,
  UNDECLARED_TOOL_DROPPED_COUNTER,
  type V9TurnDriverMetrics,
} from '../src/server/engine/live-turn-driver.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { createSeedExploreSession } from '../src/server/runtime/lab/seed-apply.ts'
import { SEED_SYNTH_TOOL_NAMES } from '../src/server/runtime/lab/seed-synthesizer-prompt.ts'
import { SEED_SYNTH_TOOL_SCHEMAS } from '../src/server/runtime/lab/seed-synthesizer.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'
import { createMockResponsesServer } from './sim/mock-provider.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-c57-synth-port-'))
const env = withEnv({
  KOVO_DATA_DIR: dataDir,
  KOVO_OFFLINE: undefined,
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
})
after(() => {
  env[Symbol.dispose]()
  rmSync(dataDir, { recursive: true, force: true })
})

const PIN = {
  baseTreeSha256: 'a'.repeat(64),
  composeSha256: 'b'.repeat(64),
  registryBaseImageDigests: {},
}

function profile(endpoint: string): ResolvedModelProfile {
  return {
    id: 'seed-synth-fixture',
    name: 'seed-synth-fixture',
    endpoint,
    model: 'seed-synth-fixture-model',
    protocol: 'responses',
    key: 'sk-seed-synth-fixture-0123456789abcdef',
    enabled: true,
    priority: 100,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

/** Minimal cookie-session app: `POST /signup` sets `sid`, `GET /me` echoes the signed-in id. */
async function startApp(t: TestContext): Promise<string> {
  const sessions = new Map<string, string>()
  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    for await (const _ of req) void _
    const sid = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
    const send = (status: number, body: unknown, headers = {}): void => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(body))
    }
    if (req.method === 'POST' && req.url === '/signup') {
      const token = randomBytes(12).toString('hex')
      sessions.set(token, `u${sessions.size + 1}`)
      return send(201, { ok: true }, { 'set-cookie': `sid=${token}; Path=/; HttpOnly` })
    }
    const user = sid === undefined ? undefined : sessions.get(sid)
    if (req.method === 'GET' && req.url === '/me' && user) return send(200, { id: user })
    return send(401, { error: 'signed_out' })
  }
  return (await listenDisposable(t, (req, res) => void handler(req, res))).origin
}

const DRAFT = {
  boot: { env: {} },
  personas: [
    {
      handle: 'alice',
      roleLabel: 'member',
      authKind: 'cookie',
      tenantRef: 'acme',
      privilege: 'member',
      whoami: {
        method: 'GET',
        path: '/me',
        expectStatus: 200,
        principalIdCapture: { pointer: '/id', capture: 'alice.principal' },
      },
    },
  ],
  objects: [],
}

/** Parse one probe step through the one recipe schema (exactly what the synthesizer hands the explore port). */
function probe(step: Record<string, unknown>) {
  const recipe = parseSeedRecipe({ version: 1, pin: PIN, ...DRAFT, steps: [step] })
  const { boot, personas, objects } = recipe
  return { step: recipe.steps[0] as SeedRecipeStep, draft: { boot, personas, objects } }
}

function turn(toolNames: readonly string[]): Option7TurnRequest {
  return {
    asset: { assetId: 'seed-synth', title: 'seed-synth', routes: [], invariants: [] } as never,
    branchId: 'seed-synth',
    turn: 1,
    toolNames: [...toolNames],
    messages: [
      { role: 'system', content: 'Synthesize.' },
      { role: 'user', content: 'Dossier.' },
    ],
  } as Option7TurnRequest
}

describe('c57 seed synthesize port', () => {
  it('SEED_SYNTH_TOOL_SCHEMAS covers exactly SEED_SYNTH_TOOL_NAMES with strict object parameters', () => {
    assert.deepEqual(
      SEED_SYNTH_TOOL_SCHEMAS.map(s => s.name),
      [...SEED_SYNTH_TOOL_NAMES],
    )
    for (const schema of SEED_SYNTH_TOOL_SCHEMAS) {
      assert.ok(schema.description.length > 0, schema.name)
      assert.equal(schema.parameters.type, 'object', schema.name)
      assert.equal(schema.parameters.additionalProperties, false, schema.name)
    }
    const byName = new Map(SEED_SYNTH_TOOL_SCHEMAS.map(s => [s.name, s.parameters]))
    assert.deepEqual(byName.get('set_draft')?.required, ['boot', 'personas', 'objects'])
    assert.deepEqual(byName.get('propose_recipe')?.required, ['stepIds'])
    assert.deepEqual(byName.get('declare_need')?.required, [
      'reason',
      'fileLine',
      'category',
      'unblockAction',
    ])
  })

  it('the live driver offers caller-injected tool schemas; the default surface stays OPTION7_PI_TOOLS', async t => {
    const server = await createMockResponsesServer({
      strategy: () => ({ kind: 'text', text: 'ok' }),
    })
    const runIds = [`seed-tools-${process.pid}-a`, `seed-tools-${process.pid}-b`]
    t.after(async () => {
      await server.close()
      for (const id of runIds) runAllRunDisposers(id)
    })
    const drive = (runId: string, tools: typeof SEED_SYNTH_TOOL_SCHEMAS | null) => {
      const metrics: V9TurnDriverMetrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' }
      const driver = createV9TurnDriver({
        storage: { event: () => undefined, recordLlmSpend: () => undefined } as never,
        signal: new AbortController().signal,
        run: { id: runId, projectId: 'p', budgetUsd: 5, candidates: [], approved: [] } as never,
        pool: [profile(server.baseUrl)],
        secrets: [],
        metrics,
        horizon: testRunHorizon(Date.now() + 30_000),
        turnTimeouts: { firstEventTimeoutMs: 2_000, idleTimeoutMs: 2_000, totalTimeoutMs: 4_000 },
        checkRunLimit: () => null,
        assertRunLimit: () => undefined,
        ...(tools === null ? {} : { tools }),
      })
      return { metrics, served: driver(turn(SEED_SYNTH_TOOL_NAMES)) }
    }
    const injected = drive(runIds[0]!, SEED_SYNTH_TOOL_SCHEMAS)
    await injected.served
    const defaulted = drive(runIds[1]!, null)
    await defaulted.served
    const [seedTurn, scanTurn] = server.telemetry.requests
    assert.deepEqual(seedTurn!.toolNames, [...SEED_SYNTH_TOOL_NAMES])
    const wire = (seedTurn!.body as { tools: { name: string; parameters: unknown }[] }).tools
    assert.deepEqual(
      wire.find(tool => tool.name === 'propose_recipe')?.parameters,
      SEED_SYNTH_TOOL_SCHEMAS.find(s => s.name === 'propose_recipe')?.parameters,
    )
    assert.equal(injected.metrics.traceCounters?.[UNDECLARED_TOOL_DROPPED_COUNTER], undefined)
    // A scan driver (no `tools`) never offers a seed tool: the names are counted as undeclared and dropped.
    assert.deepEqual(scanTurn!.toolNames, [])
    assert.equal(defaulted.metrics.traceCounters?.[UNDECLARED_TOOL_DROPPED_COUNTER], 1)
  })

  it('the explore session runs probes through the applier executor: facts, secrets, stable mints, drift', async t => {
    const origin = await startApp(t)
    const session = createSeedExploreSession({
      observedPin: PIN,
      baseOrigin: origin,
      origins: new Map(),
      // HTTP probes never read the ext host (only `ext_mock` steps do).
      extHost: {} as LabExternalServicesHost,
      containerExec: { kind: 'denied', reason: 'no --allow-exec in this test' },
      browser: { kind: 'unavailable', reason: 'no browser hook in this test' },
    })
    const signal = AbortSignal.timeout(3000)
    const signup = probe({
      kind: 'http',
      id: 'signup-alice',
      as: 'alice',
      method: 'POST',
      path: '/signup',
      body: { email: '$ref(mint:email:alice)', password: '$ref(mint:secret:alice)' },
      expectStatus: 201,
    })
    const done = await session.runStep({ ...signup, signal })
    assert.equal(done.kind, 'completed')
    if (done.kind !== 'completed') return
    assert.equal(done.status, 201)
    assert.equal(done.exitCode, null)
    assert.match(done.headers['set-cookie'] ?? '', /^sid=/)
    assert.deepEqual(JSON.parse(done.body), { ok: true })
    assert.deepEqual(
      done.cookies.map(c => c.name),
      ['sid'],
    )
    const email = done.minted.find(m => m.ref === '$ref(mint:email:alice)')
    assert.ok(email && email.value.length > 0)

    // The persona's jar carries across probes; the same mint slot resolves to the same value.
    const me = probe({
      kind: 'assert',
      id: 'me-alice',
      as: 'alice',
      method: 'GET',
      path: '/me',
      expectStatus: 200,
      expectContains: ['"id"'],
    })
    const second = await session.runStep({ ...me, signal })
    assert.equal(second.kind, 'completed')
    assert.equal(second.minted.find(m => m.ref === email.ref)?.value, email.value)

    // A failed expectation is a typed drift observation that still carries the response body.
    const anon = probe({
      kind: 'http',
      id: 'me-anon',
      as: null,
      method: 'GET',
      path: '/me',
      expectStatus: 200,
    })
    const drift = await session.runStep({ ...anon, signal })
    assert.equal(drift.kind, 'drift')
    if (drift.kind !== 'drift') return
    assert.equal(drift.site.reason, 'STATUS_MISMATCH')
    assert.equal(drift.site.path, '$.steps[0]')
    assert.deepEqual(JSON.parse(drift.body), { error: 'signed_out' })
  })

  it('the port fails closed: a turn before exploration, and a store without a tactical profile', async t => {
    const storage = new Store(join(dataDir, 'store'), { autoRecover: false })
    t.after(() => storage.close())
    const port = createSeedSynthPort({
      openStore: () => storage,
      profiles: () => [],
      signal: new AbortController().signal,
      observedPin: () => PIN,
    })
    assert.equal(port.kind, 'available')
    if (port.kind !== 'available') return
    const req = {
      branchId: 'b',
      turn: 1,
      messages: [],
      toolNames: SEED_SYNTH_TOOL_NAMES,
      signal: AbortSignal.timeout(2000),
      budgetUsd: 1,
      deadlineMs: Date.now() + 10_000,
    }
    await assert.rejects(port.driver(req), /SEED_SYNTH_EXPLORE_UNBOUND/)
    port.explore({
      baseOrigin: 'http://127.0.0.1:9',
      origins: new Map(),
      extHost: {} as LabExternalServicesHost,
      containerExec: { kind: 'denied', reason: 'none' },
      browser: { kind: 'unavailable', reason: 'none' },
    })
    await assert.rejects(port.driver(req), /SEED_SYNTH_MODEL_REQUIRED/)
    assert.deepEqual(storage.listRunsForTenant('default'), [], 'no orphan synthesis run row')
  })
})
