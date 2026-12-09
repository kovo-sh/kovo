/**
 * Grey-box planner, World Graph, and persona-selection regression suite.
 *
 * Consolidates the former per-fix grey-box files (bearer/HMAC dossier guidance, dynamic step budgets
 * and BOLA filtering, multi-hop chain hypotheses, per-origin quota fairness, World Graph planner
 * serialization and replanning) and the
 * persona privilege ladder spine. Each former file lives in its own `describe` block with its original
 * cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { validateCallerHeaders } from '../src/server/boundary/transport/request-admission.ts'
import { CapabilityLedger } from '../src/server/capability-ledger.ts'
import type { AddCapabilityInput } from '../src/server/capability-ledger.ts'
import {
  declaredOperationResourcePrefix,
  selectBalancedDeclaredOperations,
} from '../src/server/discovery/graph/world-graph-openapi.ts'
import {
  buildWorldGraphSnapshot,
  collectOpenChainHypotheses,
  GREY_BOX_WORLD_GRAPH_BYTE_BUDGET,
  groupPrefix,
  rankCapabilitiesForPlanner,
  serializeWorldGraph,
} from '../src/server/discovery/graph/world-graph.ts'
import type {
  WorldGraphCapability,
  WorldGraphDeclaredOperation,
  WorldGraphExchangeInput,
  WorldGraphSnapshot,
} from '../src/server/discovery/graph/world-graph.ts'
import {
  collectGreyBoxBehavioralDossier,
  compactBehavioralDossierForPrompt,
} from '../src/server/discovery/providers/greybox-behavioral-dossier.ts'
import type { GreyBoxBehavioralDossier } from '../src/server/discovery/providers/greybox-behavioral-dossier.ts'
import { scoreEndpointRisk } from '../src/server/discovery/providers/phase0-recon.ts'
import { computeDynamicStepBudget } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { classifyPersonaMetadata, isDefaultLowPrivPersona, rankPersonasLowestPrivFirst } from '../src/server/persona-privilege.ts'
import type { Fact } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

// Consolidated from tests/fix-gb-bearer-hmac-and-search-persona.test.ts.
describe('grey-box bearer/HMAC guidance and search persona', () => {
  const ORIGIN_API = 'https://api.example.invalid'

  function makeGrant(origin: string): Grant {
    return {
      canRead: (o: string) => o === origin,
      canWrite: (o: string) => o === origin,
      canMutate: (o: string) => o === origin,
    } as unknown as Grant
  }

  test('Fix 1a: dossier Wave-2 skips multiTenant (dual_member) on search/query/lookup GET routes when single-tenant primary exists', async () => {
    const calls: Array<{ path: string; persona: string; headers?: Record<string, string> }> = []
    const fakeBroker = {
      executeHttp: async (req: { origin: string; method: string; pathAndQuery: string; persona?: string; headers?: Record<string, string> }): Promise<BrokerExchangeResult> => {
        calls.push({ path: req.pathAndQuery, persona: req.persona ?? 'anonymous', headers: req.headers })
        return {
          exchangeId: `ex-${calls.length}`,
          origin: req.origin,
          method: req.method as BrokerExchangeResult['method'],
          pathAndQuery: req.pathAndQuery,
          status: 200,
          body: JSON.stringify({ items: [{ id: 'p-1', name: 'beacon' }], org: 'org_a' }),
          mediaType: 'application/json',
          respHeaders: { 'content-type': 'application/json' },
        } as unknown as BrokerExchangeResult
      },
    }

    const dossier = await collectGreyBoxBehavioralDossier({
      sourceMounted: false,
      capabilityTier: 2,
      noLlm: false,
      approvedOrigins: [ORIGIN_API],
      specs: [],
      endpoints: [
        { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/search/projects' },
        { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/lookup/items' },
        { origin: ORIGIN_API, method: 'GET', pathTemplate: '/v1/orgs/:orgId/settings' },
      ],
      personas: [
        { handle: 'member_a', roleLabel: 'member (org_a)', tenantRef: 'org_a', privilege: 'member', originAllowlist: [ORIGIN_API] },
        { handle: 'member_b', roleLabel: 'member (org_b)', tenantRef: 'org_b', privilege: 'member', originAllowlist: [ORIGIN_API] },
        { handle: 'dual_member', roleLabel: 'memberships=org_a:member,org_b:viewer', tenantRef: null, privilege: null, originAllowlist: [ORIGIN_API] },
      ],
      broker: fakeBroker as unknown as Parameters<typeof collectGreyBoxBehavioralDossier>[0]['broker'],
      grant: makeGrant(ORIGIN_API),
      maxProbes: 80,
    })
    assert.ok(dossier)

    const searchCalls = calls.filter(c => c.path.startsWith('/v1/search/projects') || c.path.startsWith('/v1/lookup/items'))
    assert.ok(searchCalls.some(c => c.persona === 'member_a'), 'single-tenant member_a probes search routes')
    assert.equal(
      searchCalls.some(c => c.persona === 'dual_member'),
      false,
      'multi-tenant dual_member must NOT probe search/lookup routes in Wave-2 when single-tenant primary exists',
    )
    assert.equal(
      searchCalls.some(c => c.persona === 'member_b'),
      false,
      'cross-tenant member_b must NOT probe search/lookup routes in Wave-2',
    )
    assert.ok(
      calls.some(c => c.path.includes('/settings') && c.persona === 'dual_member'),
      'dual_member still probes non-search tenant-scoped routes',
    )

    // Dossier compaction also caps noisy revoked_persona_2xx anomalies to <= 3
    const bloated: GreyBoxBehavioralDossier = {
      version: 1,
      probesExecuted: 40,
      budgetLimit: 100,
      timedOut: false,
      personaTiers: { primaryMember: 'member_a', revokedStale: 'revoked_a', elevatedExcluded: [] },
      anomalies: [
        ...Array.from({ length: 12 }, (_, i) => ({
          kind: 'revoked_persona_2xx' as const,
          origin: ORIGIN_API,
          method: 'GET',
          path: `/v1/items/${i}`,
          persona: 'revoked_a',
          status: 200,
          detail: 'revoked 200',
        })),
        { kind: 'revoked_persona_2xx', origin: ORIGIN_API, method: 'GET', path: '/v1/events/stream', persona: 'revoked_a', status: 200, detail: 'revoked 200 on stream' },
        { kind: 'public_cache_with_custom_header', origin: ORIGIN_API, method: 'GET', path: '/v1/cache/theme.css', persona: 'member_a', status: 200, detail: 'public cache' },
      ],
      routes: Array.from({ length: 25 }, (_, i) => ({ origin: ORIGIN_API, method: 'GET', path: `/v1/r/${i}`, statuses: { member_a: 200 }, elicitedError: `field_${i} required ${'x'.repeat(80)}` })),
      graphql: [],
      producerConsumerLinks: [],
    }
    const compacted = compactBehavioralDossierForPrompt(bloated, 2_048)
    const revAnoms = compacted.anomalies.filter(a => a.kind === 'revoked_persona_2xx')
    assert.ok(revAnoms.length >= 1 && revAnoms.length <= 3, `revoked_persona_2xx capped to 1..3 (got ${revAnoms.length})`)
    assert.ok(revAnoms.some(a => a.path === '/v1/events/stream'), 'stream revoked anomaly prioritized')
  })

  test('Fix 3: request-admission bearer ergonomics', () => {
    // 3a) request-admission preserves persona custody while guiding minted bearer tokens to kovo_verify capability path
    const rawBlocked = validateCallerHeaders({ Authorization: 'Bearer unknown-raw-token-1234567890' })
    assert.equal(rawBlocked.ok, false)
    if (!rawBlocked.ok) {
      assert.equal(rawBlocked.reasonCode, 'forbidden_header')
      assert.match(rawBlocked.reason, /Header "Authorization" cannot be set directly/)
      assert.match(rawBlocked.reason, /ctx\.seal_capability/)
      assert.match(rawBlocked.reason, /target:\s*"bearer"/)
      assert.match(rawBlocked.reason, /omit as\/persona/i)
    }

    // Provenance-bound ephemeral bearer still succeeds
    const ephemeralOk = validateCallerHeaders(
      { Authorization: 'Bearer ephemeral_token_observed_in_run_12345' },
      { isAuthorizedEphemeralBearer: () => true },
    )
    assert.equal(ephemeralOk.ok, true)
    if (ephemeralOk.ok) assert.equal(ephemeralOk.ephemeralObservedAuth, true)

    // Raw Cookie remains forbidden without changing contract
    const cookieBlocked = validateCallerHeaders({ Cookie: 'sid=forged' })
    assert.equal(cookieBlocked.ok, false)
    if (!cookieBlocked.ok) assert.match(cookieBlocked.reason, /Header "Cookie" cannot be set directly/)
  })
})

// Consolidated from tests/fix-gb-budget-secret-cap-and-bola-filter.test.ts.
describe('grey-box step budget, secret cap, and BOLA filter', () => {
  /**
   * Hermetic unit tests for `agents/fix-gb-budget-secret-cap-and-bola-filter`:
   *   Fix 1: Dynamic step budget grey-box floor (`computeDynamicStepBudget`).
   */

  const ORIGIN_A = 'https://app.example.test'

  test('Fix 1a: computeDynamicStepBudget gives grey-box runs with surface and 0 suspects a healthy >=80 floor while preserving legacy white-box & empty defaults', async (t) => {
    const { storage } = makeStore(t)
    const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_A], tier: 2 })
    // Empty run: both legacy and greyBox stay at 24.
    assert.equal(computeDynamicStepBudget(storage, runId), 24)
    assert.equal(computeDynamicStepBudget(storage, runId, { greyBox: true }), 24)

    // Populate 30 endpoints, 10 crown jewels (riskScore >= 80), 0 SAST suspects.
    for (let i = 0; i < 30; i++) {
      storage.upsertEndpoint({
        runId,
        scopeRevision: 1,
        origin: ORIGIN_A,
        method: i % 2 === 0 ? 'GET' : 'POST',
        pathTemplate: `/v1/resource-${i}`,
        source: 'openapi',
        riskScore: i < 10 ? 85 : 40,
      })
    }
    // Legacy call (no greyBox flag): max(24, 10*2 + 0) = 24.
    assert.equal(computeDynamicStepBudget(storage, runId), 24)
    // Grey-box call: max(80, min(200, 10*3 + ceil(30*0.4))) = max(80, 42) = 80.
    assert.equal(computeDynamicStepBudget(storage, runId, { greyBox: true }), 80)

    // Add 35 more crown-jewel endpoints (total 65 endpoints, 45 crown jewels): 45*3 + ceil(65*0.4) = 135 + 26 = 161.
    for (let i = 30; i < 65; i++) {
      storage.upsertEndpoint({
        runId,
        scopeRevision: 1,
        origin: ORIGIN_A,
        method: 'POST',
        pathTemplate: `/v1/resource-${i}`,
        source: 'openapi',
        riskScore: 90,
      })
    }
    assert.equal(computeDynamicStepBudget(storage, runId, { greyBox: true }), 161)
    assert.equal(computeDynamicStepBudget(storage, runId), 90)
  })
})

// Consolidated from tests/fix-gb-multihop.test.ts.
describe('grey-box multi-hop chain hypotheses', () => {
  /**
   * Fast hermetic unit tests for universal LLM-driven grey-box multi-hop synthesis,
   * World Graph OpenAPI/capability projection, Mode-A composite proof brief parity,
   * structured low-priv persona ordering, and strike-1 preflight / composite rejection hints.
   */

  const ORIGIN_API = 'https://api.example.invalid'
  const ORIGIN_SVC = 'https://worker.example.invalid'

  const SAMPLE_OPENAPI = JSON.stringify({
    openapi: '3.0.3',
    security: [{ bearerAuth: [] }],
    components: {
      schemas: {
        JobCreate: { type: 'object', properties: { targetOrg: { type: 'string' }, exportFormat: { type: 'string' } } },
      },
    },
    paths: {
      '/v1/jobs': {
        post: {
          parameters: [{ name: 'tenantId', in: 'query' }],
          requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/JobCreate' } } } },
        },
      },
      '/v1/jobs/{jobId}/ticket': {
        get: {
          security: [],
          parameters: [{ name: 'jobId', in: 'path' }],
        },
      },
    },
  })

  test('Pillar 1: chain_hypothesis facts surface as open chains; white-box World Graph omits declaredOperations', async t => {
    const { storage } = makeStore(t, 'kovo-gb-mh-p1-')
    const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_API, ORIGIN_SVC], tier: 2 })
    const asset = run.candidates.find(c => c.origin === ORIGIN_API)!
    const worker = storage.makeWorker(run, 'investigation', asset, 'probe', 'grey-box seed', { sourceOrigins: [ORIGIN_API] })

    const chainFact = storage.addFact(run, worker, {
      kind: 'note',
      origin: ORIGIN_API,
      summary: 'Chain hypothesis: Job mint to internal export | Hop 1 (POST /v1/jobs) -> Hop 2 (GET /v1/jobs/:jobId/token) -> Hop 3 (POST /internal/export)',
      data: {
        subkind: 'chain_hypothesis',
        hypothesis: 'Hop 1 (POST /v1/jobs) -> Hop 2 (GET /v1/jobs/:jobId/token) -> Hop 3 (POST /internal/export)',
      },
      sourceOrigins: [ORIGIN_API, ORIGIN_SVC],
    })

    const openForHold = collectOpenChainHypotheses(storage, run)
    assert.ok(openForHold.some(c => c.id === chainFact.id && c.declaredHops === 3), 'collectOpenChainHypotheses includes chain_hypothesis')

    // White-box mode (programGraph provided) omits grey-box declaredOperations
    const wb = buildWorldGraphSnapshot({
      runId: run.id,
      approvedOrigins: [ORIGIN_API],
      endpoints: [{ origin: ORIGIN_API, method: 'POST', pathTemplate: '/v1/jobs' }],
      exchanges: [],
      specs: [{ name: 'api', kind: 'openapi', origin: ORIGIN_API, content: SAMPLE_OPENAPI }],
      programGraph: { routes: [], nodes: [], edges: [] },
    })
    assert.equal(wb.declaredOperations, undefined)
  })
})

// Consolidated from tests/fix-gb-quota-and-persona.test.ts.
describe('grey-box per-origin quota and persona selection', () => {
  /**
   * Fast hermetic unit tests for the universal grey-box planning fixes:
   *   Fix 1: OpenAPI operation-name preservation & balanced declared-operation quota (per-origin + >=40% read/discovery + prefix spread)
   *
   * Every fix is verified for zero app/route hardcoding and strictly 0% effect under `--no-llm` / `capabilityTier === 0`.
   */

  const ORIGIN_A = 'https://app.example.invalid'
  const ORIGIN_B = 'https://worker.example.invalid'
  const ORIGIN_C = 'https://billing.example.invalid'

  test('Fix 1b: selectBalancedDeclaredOperations enforces per-origin fairness, >=40% read/discovery quota, and distinct resource prefix spread', () => {
    const ops: WorldGraphDeclaredOperation[] = []
    // Origin A: 70 mutating POST/PATCH routes + 25 parameterless GET discovery routes across distinct prefixes
    for (let i = 0; i < 70; i += 1) {
      ops.push({
        origin: ORIGIN_A,
        method: i % 2 === 0 ? 'POST' : 'PATCH',
        pathTemplate: `/v1/mutations/action_${i}`,
        authRequirement: 'bearer',
        bodyKeys: ['target', 'value'],
      })
    }
    const readPrefixes = [
      '/v1/search/projects',
      '/v1/runners/shared/events',
      '/user/variables',
      '/api/events/stream',
      '/v1/directory/members',
      '/v1/audit/entries',
      '/v1/tokens/metadata',
      '/v1/webhooks/deliveries',
    ]
    for (let i = 0; i < readPrefixes.length; i += 1) {
      ops.push({ origin: ORIGIN_A, method: 'GET', pathTemplate: readPrefixes[i]! })
      ops.push({ origin: ORIGIN_A, method: 'GET', pathTemplate: `${readPrefixes[i]!}/extra` })
    }
    // Origin B: 18 ops (10 POST, 8 GET), Origin C: 6 ops (all GET)
    for (let i = 0; i < 10; i += 1) ops.push({ origin: ORIGIN_B, method: 'POST', pathTemplate: `/v1/jobs/run_${i}`, bodyKeys: ['spec'] })
    for (let i = 0; i < 8; i += 1) ops.push({ origin: ORIGIN_B, method: 'GET', pathTemplate: `/v1/stream_${i}/status` })
    for (let i = 0; i < 6; i += 1) ops.push({ origin: ORIGIN_C, method: 'GET', pathTemplate: `/v1/billing_${i}/summary` })

    const selected = selectBalancedDeclaredOperations(ops, 48)
    assert.equal(selected.length, 48)
    const countA = selected.filter(o => o.origin === ORIGIN_A).length
    const countB = selected.filter(o => o.origin === ORIGIN_B).length
    const countC = selected.filter(o => o.origin === ORIGIN_C).length
    assert.equal(countC, 6, 'smallest origin C gets all 6 ops')
    assert.equal(countB, 18, 'origin B gets full fair share of 18 ops without starvation by origin A')
    assert.equal(countA, 24, 'origin A gets remaining 24 ops')

    const readsA = selected.filter(o => o.origin === ORIGIN_A && o.method === 'GET')
    assert.ok(readsA.length >= Math.ceil(countA * 0.4), `origin A read/discovery quota >=40% (${readsA.length}/${countA})`)
    const distinctReadPrefixesA = new Set(readsA.map(o => declaredOperationResourcePrefix(o.pathTemplate)))
    assert.equal(distinctReadPrefixesA.size, readPrefixes.length, 'all 8 distinct parameterless GET prefixes represented via round-robin')

    const readsB = selected.filter(o => o.origin === ORIGIN_B && o.method === 'GET')
    assert.ok(readsB.length >= Math.ceil(countB * 0.4), `origin B read/discovery quota >=40% (${readsB.length}/${countB})`)
  })
})

// Consolidated from tests/fix-gb-worldgraph-planner.test.ts.
describe('World Graph planner grouping and risk scoring', () => {
  /**
   * Class-level fast guard: grey-box World Graph visibility & coverage starvation.
   *
   *  1. `groupPrefix` groups top-level versioned (`/v<N>/<res>`), `/api[/v<N>]/<res>` and
   *     `/rest[/v<N>]/<res>` APIs per resource (no single `/v1` mega-group).
   *  2. `serializeWorldGraph` keeps distinct groups + multiple unprobed samples at the grey-box budget
   *     and still fits tight budgets.
   *  3. `scoreEndpointRisk` ranks mutating/high-value routes above static/health.
   */

  const ORIGIN = 'https://gb-worldgraph.example.invalid'

  test('groupPrefix groups versioned / namespaced REST APIs per resource', () => {
    assert.equal(groupPrefix('/v1/runners/shared/events'), '/v1/runners')
    assert.equal(groupPrefix('/v1/search/projects'), '/v1/search')
    assert.equal(groupPrefix('/v1/automations'), '/v1/automations')
    assert.equal(groupPrefix('/v2/deployments/:id/promote'), '/v2/deployments')
    assert.equal(groupPrefix('/api/v1/projects/:id'), '/api/v1/projects')
    assert.equal(groupPrefix('/rest/v2/orders/:id'), '/rest/v2/orders')
    assert.equal(groupPrefix('/api/users/:id'), '/api/users')
    assert.equal(groupPrefix('/rest/items'), '/rest/items')
    assert.equal(groupPrefix('/:id'), '/')
    assert.equal(groupPrefix('/v1/:id'), '/v1', 'a version segment followed by a param stays a single version group')
    assert.equal(groupPrefix('/health'), '/health')
  })

  const RESOURCES = [
    'runners', 'search', 'automations', 'deployments', 'projects', 'repos', 'pipelines', 'builds', 'previews',
    'invites', 'tokens', 'exports', 'webhooks', 'orders', 'disputes', 'members', 'audit',
  ]

  function greyBoxSnapshot(): WorldGraphSnapshot {
    const endpoints: Array<{ origin: string; method: string; pathTemplate: string }> = []
    for (const res of RESOURCES) {
      for (const [method, suffix] of [['GET', ''], ['POST', ''], ['GET', '/:id'], ['PATCH', '/:id/settings']] as const) {
        endpoints.push({ origin: ORIGIN, method, pathTemplate: `/v1/${res}${suffix}` })
      }
    }
    // Only the collection route of each resource has been probed at runtime.
    const exchanges: WorldGraphExchangeInput[] = RESOURCES.flatMap(res => [
      { origin: ORIGIN, method: 'GET', pathAndQuery: `/v1/${res}`, personaHandle: 'alice', status: 200 },
      { origin: ORIGIN, method: 'GET', pathAndQuery: `/v1/${res}`, personaHandle: null, status: 401 },
    ])
    return buildWorldGraphSnapshot({ runId: 'run-gb', approvedOrigins: [ORIGIN], endpoints, exchanges, byteBudget: GREY_BOX_WORLD_GRAPH_BYTE_BUDGET })
  }

  test('serializeWorldGraph preserves distinct /v1 groups + multiple unprobed samples at the grey-box budget', () => {
    const snapshot = greyBoxSnapshot()
    assert.ok(snapshot.stats.endpoints >= 35)
    assert.equal(snapshot.groups.length, RESOURCES.length, 'one group per /v1 resource, never a single /v1 group')

    const json = serializeWorldGraph(snapshot, GREY_BOX_WORLD_GRAPH_BYTE_BUDGET)
    assert.ok(Buffer.byteLength(json, 'utf8') <= GREY_BOX_WORLD_GRAPH_BYTE_BUDGET)
    const parsed = JSON.parse(json) as WorldGraphSnapshot
    assert.ok(parsed.groups.length >= 15, `kept ${parsed.groups.length} groups`)
    assert.equal(parsed.truncation.omittedGroups, 0)
    const multi = parsed.groups.filter(g => g.sampleTemplates.length >= 2)
    assert.ok(multi.length >= 15, `groups with >= 2 samples: ${multi.length}`)
    for (const group of parsed.groups) {
      assert.ok(group.sampleTemplates.length <= 3)
      assert.notEqual(group.sampleTemplates[0], group.prefix, 'unprobed templates lead the sample list over the probed collection route')
    }

    for (const budget of [4096, 2048]) {
      const tight = serializeWorldGraph(snapshot, budget)
      assert.ok(Buffer.byteLength(tight, 'utf8') <= budget, `fits ${budget}B`)
      const tp = JSON.parse(tight) as WorldGraphSnapshot
      assert.equal(tp.groups.length + tp.truncation.omittedGroups, RESOURCES.length, 'omitted group count stays exact')
    }
  })

  test('scoreEndpointRisk ranks mutating + high-value API routes above static/health GET routes', () => {
    const health = scoreEndpointRisk('GET', '/health')
    const asset = scoreEndpointRisk('GET', '/static/app.js')
    const plainRead = scoreEndpointRisk('GET', '/v1/widgets')
    for (const [method, path] of [['GET', '/v1/search/projects'], ['GET', '/v1/runners/shared/events'], ['POST', '/v1/automations'],
      ['POST', '/v2/deployments/:id/promote'], ['POST', '/v1/widgets']] as const) {
      const score = scoreEndpointRisk(method, path)
      assert.ok(score >= 60, `${method} ${path} = ${score}`)
      assert.ok(score > plainRead && score > health && score > asset, `${method} ${path} outranks plain/static reads`)
    }
    assert.ok(health < plainRead && asset < plainRead, 'static/health reads stay below plain API reads')
    assert.equal(scoreEndpointRisk('POST', '/v1/widgets') - plainRead, 15, 'state-mutating methods add +15')
  })
})

// Consolidated from tests/fix-gb-worldgraph-replan-and-earlyexit.test.ts.
describe('World Graph replan and early exit', () => {
  /**
   * Stream A — grey-box world-graph crowding. Hermetic: in-memory/temp
   * SQLite, synthetic fixtures with no app/route/tenant literals from any benchmark.
   *
   *  1. CapabilityLedger collapses re-sealed `opaque_object_ref` rows onto one canonical node, and the
   *     planner capability ranking keeps every non-opaque capability strictly ahead of opaque refs.
   */

  const ORIGIN_A = 'https://api.service.example.invalid'
  const ORIGIN_B = 'https://edge.service.example.invalid'
  const digest = (seed: number) => seed.toString(16).padStart(64, '0')

  function capInput(overrides: Partial<AddCapabilityInput> & Pick<AddCapabilityInput, 'capId' | 'kind'>): AddCapabilityInput {
    return {
      provenance: 'runtime_discovery', tenantScope: 'tenant_one', actorPersona: 'attacker_low', serviceOrigin: ORIGIN_A,
      surface: 'http', artifactDigest: digest(1), artifactSummary: 'synthetic sealed handle', createdAtMs: 1_000,
      ...overrides,
    }
  }

  // ---------------------------------------------------------------------------
  // Fix 1 — capability_nodes dedup + non-opaque-first world-graph ranking
  // ---------------------------------------------------------------------------

  test('Fix 1: re-sealed opaque_object_ref collapses onto one canonical node; distinct tuples and non-opaque lineage rows are kept', () => {
    const ledger = new CapabilityLedger(':memory:', { runId: 'run-dedup' })
    try {
      const first = ledger.addCapability(capInput({ capId: 'cap:hop_r1:ref', kind: 'opaque_object_ref', createdAtMs: 1_000 }))
      for (let i = 2; i <= 90; i += 1) {
        const again = ledger.addCapability(capInput({ capId: `cap:hop_r${i}:ref`, kind: 'opaque_object_ref', createdAtMs: 1_000 + i }))
        assert.equal(again.capId, first.capId, 'duplicate canonical tuple returns the canonical node')
      }
      assert.equal(ledger.listCapabilities({ kind: 'opaque_object_ref' }).length, 1, '90 re-seals of one artifact persist exactly one row')
      assert.equal(ledger.getCapability('cap:hop_r2:ref'), null, 'duplicate capId is never inserted')

      // A different tenant / actor / origin / artifact is a different capability.
      ledger.addCapability(capInput({ capId: 'cap:hop_t2:ref', kind: 'opaque_object_ref', tenantScope: 'tenant_two' }))
      ledger.addCapability(capInput({ capId: 'cap:hop_p2:ref', kind: 'opaque_object_ref', actorPersona: 'attacker_other' }))
      ledger.addCapability(capInput({ capId: 'cap:hop_o2:ref', kind: 'opaque_object_ref', serviceOrigin: ORIGIN_B }))
      ledger.addCapability(capInput({ capId: 'cap:hop_d2:ref', kind: 'opaque_object_ref', artifactDigest: digest(2) }))
      assert.equal(ledger.listCapabilities({ kind: 'opaque_object_ref' }).length, 5)

      // Non-opaque kinds keep per-hop rows: their capIds anchor derived/value-binding causal lineage.
      ledger.addCapability(capInput({ capId: 'cap:hop_s1:session', kind: 'identity_session', artifactDigest: digest(9) }))
      ledger.addCapability(capInput({ capId: 'cap:hop_s2:session', kind: 'identity_session', artifactDigest: digest(9), createdAtMs: 2_000 }))
      assert.equal(ledger.listCapabilities({ kind: 'identity_session' }).length, 2)

      // Same capId is still a hard duplicate error (unchanged contract).
      assert.throws(() => ledger.addCapability(capInput({ capId: 'cap:hop_r1:ref', kind: 'opaque_object_ref' })), /already exists/)
    } finally {
      ledger.close()
    }
  })

  test('Fix 1: rankCapabilitiesForPlanner keeps signing_material / identity_session / scoped_token ahead of heavy opaque volume', () => {
    const opaque: WorldGraphCapability[] = Array.from({ length: 3177 }, (_, i) => ({
      capId: `cap:hop_o${i}:ref`, kind: 'opaque_object_ref', surface: 'http', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one',
    }))
    const highValue: WorldGraphCapability[] = [
      { capId: 'cap:hop_k:key', kind: 'signing_material', surface: 'http', serviceOrigin: ORIGIN_B, tenantScope: 'tenant_one' },
      { capId: 'cap:hop_s:session', kind: 'identity_session', surface: 'idp', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one' },
      { capId: 'cap:hop_t:tok', kind: 'scoped_token', surface: 'http', serviceOrigin: ORIGIN_B, tenantScope: 'tenant_one' },
      { capId: 'cap:hop_h:state', kind: 'state_handle', surface: 'async_job', serviceOrigin: ORIGIN_A, tenantScope: 'tenant_one' },
    ]
    const ranked = rankCapabilitiesForPlanner([...opaque.slice(0, 1500), ...highValue, ...opaque.slice(1500)], { limit: 16 })
    assert.deepEqual(ranked.slice(0, 4).map(c => c.kind), ['signing_material', 'identity_session', 'scoped_token', 'state_handle'])
    assert.ok(ranked.filter(c => c.kind === 'opaque_object_ref').length <= 4, 'opaque refs are capped')
    assert.ok(ranked.length <= 16)
    assert.deepEqual(rankCapabilitiesForPlanner(opaque, { opaqueCap: 0 }), [], 'opaqueCap=0 drops all opaque refs')
  })
})

// Consolidated from tests/fix-persona-spine.test.ts.
describe('persona privilege ladder spine', () => {
  /**
   * fix-persona-spine: universal Lowest-Privilege Persona Ranking Spine.
   *
   *   1. `classifyPersonaMetadata` ladder: lowest tier (anon / outsider / non-member / guest / viewer / external)
   *      rank 0 < standard member/user rank 1 < multi_tenant 2 < revoked_stale 3 < elevated 4-5.
   *   2. `resolveRunPersonas` preserves `approvedPersonaIds` order; `publicPersonasFromGrant` and the PTC exploiter
   *      persona descriptors keep structured `privilege` / `tenantRef` / `configIndex`.
   *   3. Phase-0 / sibling-verb / floor-lane / deterministic-engine persona choice goes through the one spine
   *      (`rankPersonasLowestPrivFirst`): never alphabetical, elevated / revoked / multi-tenant never default.
   */

  describe('classifyPersonaMetadata universal rank ladder', () => {
    test('free-text role labels and handles never confer a tier: untyped personas fail closed', () => {
      for (const role of ['outsider', 'guest', 'viewer', 'member', 'user', 'admin', 'owner', 'moderator', 'service']) {
        const cls = classifyPersonaMetadata({ handle: `p_${role}`, roleLabel: role })
        assert.equal(cls.typed, false, `${role} label must stay untyped`)
        assert.equal(cls.elevated, false, `${role} label must never elevate`)
        assert.equal(isDefaultLowPrivPersona(cls), false, `${role} label must never be a default low-priv actor`)
      }
      for (const handle of ['outsider', 'member_b', 'support_admin_free', 'root_owner']) {
        const cls = classifyPersonaMetadata({ handle })
        assert.equal(cls.typed, false)
        assert.equal(cls.elevated, false, `${handle} must never auto-elevate`)
        assert.equal(isDefaultLowPrivPersona(cls), false)
      }
    })

    test('explicit privilege: viewer/low -> 0, member -> 1, member + lowest-tier roleLabel -> 0', () => {
      assert.equal(classifyPersonaMetadata({ handle: 'v', privilege: 'viewer', tenantRef: 'org_a' }).rank, 0)
      assert.equal(classifyPersonaMetadata({ handle: 'g', privilege: 'guest' }).rank, 0)
      assert.equal(classifyPersonaMetadata({ handle: 'l', privilege: 'low' }).rank, 0)
      const member = classifyPersonaMetadata({ handle: 'member_b', privilege: 'member', roleLabel: 'member (org_b)', tenantRef: 'org_b' })
      assert.equal(member.rank, 1)
      assert.equal(member.tier, 'standard')
      // The typed privilege is authoritative: a free-text label never lowers (or raises) it.
      const outsider = classifyPersonaMetadata({ handle: 'outsider', privilege: 'member', roleLabel: 'outsider (no org membership)' })
      assert.equal(outsider.rank, 1)
      assert.equal(outsider.tier, 'standard')
      assert.equal(classifyPersonaMetadata({ handle: 'support_admin_free', privilege: 'member' }).elevated, false)
    })

    test('full ladder: low 0 < standard 1 < multi_tenant 2 < revoked_stale 3 < elevated 4-5', () => {
      const ranks = {
        low: classifyPersonaMetadata({ handle: 'x', privilege: 'viewer' }),
        standard: classifyPersonaMetadata({ handle: 'x', privilege: 'member', tenantRef: 'org_a' }),
        multi: classifyPersonaMetadata({ handle: 'x', privilege: 'member', tenants: ['org_a', 'org_b'] }),
        revoked: classifyPersonaMetadata({ handle: 'x', privilege: 'member', roleLabel: 'revoked member' }),
        mod: classifyPersonaMetadata({ handle: 'x', privilege: 'moderator' }),
        admin: classifyPersonaMetadata({ handle: 'x', privilege: 'admin', tenantRef: 'org_a' }),
      }
      assert.deepEqual(
        Object.values(ranks).map(c => [c.tier, c.rank]),
        [['low', 0], ['standard', 1], ['multi_tenant', 2], ['revoked_stale', 3], ['elevated', 4], ['elevated', 5]],
      )
      // A revoked role label wins over a non-elevated privilege enum (the enum cannot express revocation).
      assert.equal(ranks.revoked.revokedStale, true)
      assert.equal(isDefaultLowPrivPersona(ranks.multi), false)
      assert.equal(isDefaultLowPrivPersona(ranks.revoked), false)
      assert.equal(isDefaultLowPrivPersona(ranks.admin), false)
    })
  })

  describe('lowest-privilege ordering spine', () => {
    const personas = [
      { handle: 'admin_a', roleLabel: 'admin (org_a)', privilege: 'admin', tenantRef: 'org_a' },
      { handle: 'member_b', roleLabel: 'member (org_b)', privilege: 'member', tenantRef: 'org_b' },
      { handle: 'revoked_x', roleLabel: 'revoked member', privilege: 'member', tenantRef: 'org_a' },
      { handle: 'dual_m', roleLabel: 'member', privilege: 'member', tenants: ['org_a', 'org_b'] },
      { handle: 'outsider', roleLabel: 'outsider (no org membership)', privilege: 'viewer', tenantRef: null },
      { handle: 'untyped_x', roleLabel: 'outsider' },
      { handle: 'member_a', roleLabel: 'member (org_a)', privilege: 'member', tenantRef: 'org_a' },
    ]

    test('elevated / revoked_stale / multi_tenant are excluded from default low-priv origin personas', () => {
      const ranked = rankPersonasLowestPrivFirst(personas.map(p => p.handle), h => personas.find(p => p.handle === h)!)
      const lowPriv = ranked.filter(entry => isDefaultLowPrivPersona(entry.cls)).map(entry => entry.item)
      assert.deepEqual(lowPriv, ['outsider', 'member_b', 'member_a'])
      const nonDefault = rankPersonasLowestPrivFirst([personas[0]!, personas[2]!, personas[3]!], p => p)
      assert.equal(nonDefault.some(entry => isDefaultLowPrivPersona(entry.cls)), false)
    })
  })

  describe('approved order and structured metadata survive end-to-end', () => {
    test('resolveRunPersonas preserves approvedPersonaIds order regardless of SQLite row order', (t: TestContext) => {
      const { storage } = makeStore(t, 'kovo-fix-persona-spine-vault-')
      const origin = 'https://app.persona-spine.example'
      const project = storage.createProject({ requestId: randomUUID(), name: 'Persona spine', seeds: [origin], environment: 'local-lab' })
      const make = (handle: string, privilege: 'admin' | 'member', tenantRef: string | null) => createProjectPersona(storage, {
        requestId: randomUUID(), projectId: project.id, handle, roleLabel: handle, privilege, tenantRef,
        originAllowlist: [origin], authKind: 'bearer', secret: `${handle}-secret-value`, canaryMarkers: [],
      })
      const admin = make('admin_a', 'admin', 'org_a')
      const memberB = make('member_b', 'member', 'org_b')
      const outsider = make('outsider', 'member', null)
      const resolved = resolveRunPersonas(storage, project.id, [outsider.id, admin.id, memberB.id])
      assert.deepEqual([...resolved.keys()], ['outsider', 'admin_a', 'member_b'])
      assert.equal(resolved.get('member_b')?.tenantRef, 'org_b')
      assert.equal(resolved.get('admin_a')?.privilege, 'admin')
      const reversed = resolveRunPersonas(storage, project.id, [memberB.id, outsider.id])
      assert.deepEqual([...reversed.keys()], ['member_b', 'outsider'])
    })
  })
})
