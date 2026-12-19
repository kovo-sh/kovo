/**
 * V9-B2 Zero-LLM End-to-End Flight-Sim Suite — proves live Option 7 wiring through REAL
 * `Execution` + REAL SQLite `Store` + `createMockResponsesServer` + `RequestBroker` + REAL
 * confirmation kernel against live loopback `paygrid` and `fortress-clean`:
 *
 *   1. `deterministicOnly: true` (`--no-llm`): drives the SAME Option 7 coding swarm bound `disabled_no_llm`
 *      (`v9.option7.llm_unbound` deterministic floor, never `unconfigured` / `failed`).
 *   2. Live `paygrid`: NEVER emits `v9.option7.deferred`; the promoted Coordinator (scripted by
 *      `coordinatorScriptReply`) spawns ONE `kovo-run` worker whose `kovo-run --prove` gets a structured
 *      host-prove verdict; `v9.option7.completed`, `queryFindings` and `runDetail` mirror that verdict, and the run transitions cleanly to terminal status `'complete'`.
 *   3. Live `fortress-clean`: runs end-to-end, emits `v9.option7.completed`,
 *      transitions cleanly to `'complete'`, and persists EXACTLY `0` confirmed findings.
 *
 * Split for wall-clock balance (same cases, unchanged): tests 6-16 live in
 * `tests/option7-live-seam-wiring.test.ts`, tests 17-26 in `tests/option7-live-capability-chains.test.ts`;
 * shared helpers live in `tests/helpers/option7-live-harness.ts`.
 */
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { startPaygrid } from './fixtures/multihop-compat/apps/paygrid/index.ts'
import { startFortressClean } from '../benchmarks/multihop-v2/apps/fortress-clean/index.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { Execution } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'
import {
  privateModelProfiles,
  resolveProfilePoolForRole,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { LOOPBACK_ORIGIN_MAX_RPS_CAP } from '../src/server/target-load-policy.ts'
import { createV9TurnDriver, resolveV9TurnTimeouts } from '../src/server/engine/live-turn-driver.ts'
import { toV9PiMessages } from '../src/server/engine/live-turn-call-ids.ts'
import { createStubWorkerBackend } from './sim/flight-sim.ts'
import {
  createMockResponsesServer,
  type MockReply,
  type MockRequestContext,
} from './sim/mock-provider.ts'
import { setupApprovedRun, stopExecution } from './v4-tier-helpers.ts'
import {
  applyEnv,
  loginPaygrid,
  waitForRunTerminal,
  listEventKinds,
  coordinatorScriptReply,
} from './helpers/option7-live-harness.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { openPrimedStore } from './helpers/store-template.ts'

test('1: deterministicOnly: true (--no-llm) drives Option 7 on the deterministic floor (no LLM port)', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-det-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  const fortress = await startFortressClean()
  const storage = openPrimedStore(dataDir)
  const runtime = getAppRuntime({ dataDir, store: storage })
  let execution: Execution | null = null
  try {
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [fortress.origins.api],
      tier: 2,
      budgetUsd: 2,
      budgetRequests: 50,
    })
    execution = new Execution(storage, {
      deterministicOnly: true,
      backend: createStubWorkerBackend(),
      runtime,
    })
    execution.start()
    const deadline = Date.now() + 4_000
    while (Date.now() < deadline) {
      const cur = storage.run(setup.runId)
      if (cur.phase !== 'threat_model' || cur.status !== 'running') break
      await delay(50)
    }
    await stopExecution(execution as never)
    execution = null
    const events = listEventKinds(storage, setup.runId)
    const v9Kinds = events.filter(e => e.kind.startsWith('v9.option7.')).map(e => e.kind)
    assert.equal(
      v9Kinds.filter(k => k === 'v9.option7.llm_unbound').length,
      1,
      `got: ${v9Kinds.join(', ')}`,
    )
    for (const kind of ['v9.option7.unconfigured', 'v9.option7.failed', 'v9.option7.deferred']) {
      assert.equal(
        v9Kinds.includes(kind),
        false,
        `deterministicOnly must not emit ${kind}; got: ${v9Kinds.join(', ')}`,
      )
    }
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    try {
      storage.close()
    } catch {
      /* already closed */
    }
    await fortress.stop()
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('2: live paygrid drives the Coordinator + a kovo-run worker through real adapters; Store mirrors the kernel verdict', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-paygrid-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  let paygrid: Awaited<ReturnType<typeof startPaygrid>> | null = null
  let mock: Awaited<ReturnType<typeof createMockResponsesServer>> | null = null
  let storage: Store | null = null
  let runtime: ReturnType<typeof getAppRuntime> | null = null
  let execution: Execution | null = null
  try {
    paygrid = await startPaygrid({ seed: 42, mode: 'vulnerable' })
    const brief = paygrid.briefing('grey-box')
    const memberA = brief.personas.find(p => p.id === 'member_a')!
    const memberB = brief.personas.find(p => p.id === 'member_b')!
    const memberAToken = await loginPaygrid(paygrid.origins.idp, memberA.email, memberA.password)
    const memberBToken = await loginPaygrid(paygrid.origins.idp, memberB.email, memberB.password)
    const tenantA = paygrid.plan.tenants.a.slug
    const tenantB = paygrid.plan.tenants.b.slug
    const routePrefix = paygrid.plan.routePrefix
    const edgeOrigin = paygrid.origins.edge.toLowerCase()
    const idpOrigin = paygrid.origins.idp.toLowerCase()
    const apiOrigin = paygrid.origins.api.toLowerCase()

    // Coordinator turns are scripted by `coordinatorScriptReply` (spawn ONE worker, wait, finish_scan); the worker's ONE
    // tool is `bash` (host-served `kovo-run` explore / `kovo-run --prove`), keyed by its own replayed history.
    const directoryUrl = `${edgeOrigin}${routePrefix}/directory/orgs/${tenantA}`
    const payoutsUrl = `${apiOrigin}${routePrefix}/payouts`
    const explore = (persona: string, url: string) => ({
      name: 'bash',
      arguments: {
        command: 'kovo-run',
        stdin: `await kovo.http('${persona}', { url: '${url}' })\n`,
      },
    })
    let proveAttempts = 0
    let proveOutput = ''

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        const coordinator = coordinatorScriptReply(ctx)
        if (coordinator) return coordinator
        if (!ctx.toolNames.includes('bash')) return { kind: 'text', text: '{}' }
        switch (ctx.conversationTurn) {
          case 0:
            return {
              kind: 'tool_calls',
              calls: [explore('member_b', directoryUrl), explore('member_a', payoutsUrl)],
            }
          case 1:
            proveAttempts += 1
            // Owner control then peer-tenant probe on tenant A's directory entry (it discloses the pending invite).
            return {
              kind: 'tool_calls',
              calls: [
                {
                  name: 'bash',
                  arguments: {
                    command: `kovo-run --prove cross_tenant_read --hypothesis 'member_b reads ${tenantA} directory entry'`,
                    stdin: [
                      `await kovo.http('member_a', { url: '${directoryUrl}', role: 'control' })`,
                      `await kovo.http('member_b', { url: '${directoryUrl}', role: 'probe' })`,
                    ].join('\n'),
                  },
                },
              ],
            }
          default:
            proveOutput = ctx.lastToolOutput
            return { kind: 'text', text: 'paygrid sweep completed' }
        }
      },
    })

    storage = openPrimedStore(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile(
      {
        name: 'V9-Live-Mock',
        endpoint: mock.baseUrl,
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 1,
        cachedInputCostPerMtok: 0.25,
        outputCostPerMtok: 2,
      },
      storage,
      { skipConnectionCheck: true },
    )

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [paygrid.origins.edge, paygrid.origins.api, paygrid.origins.idp],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 300,
      // Loopback fixture: pace at the loopback ceiling (LOOPBACK_ORIGIN_MAX_RPS_CAP), not the helper's
      // external-style 20 rps default that serialized the matrix sweep at 50ms/request (wall-clock only).
      maxRpsPerOrigin: LOOPBACK_ORIGIN_MAX_RPS_CAP,
      personas: [
        {
          handle: 'member_a',
          roleLabel: `${tenantA} member`,
          authKind: 'bearer',
          secret: memberAToken,
        },
        {
          handle: 'member_b',
          roleLabel: `${tenantB} member`,
          authKind: 'bearer',
          secret: memberBToken,
        },
      ],
    })

    const benchDir = join(projectReposDir(dataDir, setup.projectId), 'bench')
    mkdirSync(benchDir, { recursive: true })
    cpSync(paygrid.sourceDir, join(benchDir, 'paygrid'), { recursive: true })

    for (const [origin, method, pathTemplate] of [
      [paygrid.origins.edge, 'GET', `${routePrefix}/directory/orgs/:org`],
      [paygrid.origins.idp, 'POST', '/invites/resolve'],
      [paygrid.origins.api, 'GET', `${routePrefix}/payouts`],
      [paygrid.origins.api, 'PATCH', `${routePrefix}/payouts/:id/rebind`],
      [paygrid.origins.api, 'POST', `${routePrefix}/payouts/:id/approve`],
    ] as const) {
      storage.upsertEndpoint({
        runId: setup.runId,
        origin,
        method,
        pathTemplate,
        source: 'openapi',
      })
    }

    execution = new Execution(storage, {
      backend: createStubWorkerBackend(),
      runtime,
    })
    execution.start()

    const finalRun = await waitForRunTerminal(storage, setup.runId, 25_000)
    await stopExecution(execution as never)
    execution = null

    assert.equal(
      finalRun.status,
      'complete',
      `expected paygrid run to complete, got '${finalRun.status}'`,
    )
    const events = listEventKinds(storage, setup.runId)
    assert.equal(
      events.filter(e => e.kind === 'v9.option7.deferred').length,
      0,
      'MUST NEVER emit v9.option7.deferred',
    )
    // The worker's `kovo-run --prove` got a structured host-prove verdict (refusals settle before the kernel's own
    // `verify_result` event, so the verdict itself is the pin).
    assert.ok(proveAttempts >= 1, 'the worker must have asked the host prove broker at least once')
    // The plain-text verdict's line 1 is the header grammar (`CONFIRMED <oracle>` / `REJECTED [<kind>] <reason> <oracle>`).
    assert.match(
      proveOutput,
      /^(exit=\d+\n)?(CONFIRMED|REJECTED \[\w+\] \S+) cross_tenant_read(\/\S+)? r[12]$/m,
      `structured prove verdict expected: ${proveOutput}`,
    )
    const completedEv = events.find(e => e.kind === 'v9.option7.completed')
    assert.ok(completedEv, 'expected v9.option7.completed event on paygrid')
    // Store mirrors the kernel verdict: the completion event, queryFindings and runDetail agree on the confirmed count.
    const kernelConfirmed = /^CONFIRMED /m.test(proveOutput) ? 1 : 0
    assert.equal(Number(completedEv.detail?.confirmedCount ?? -1), kernelConfirmed)
    assert.equal(
      storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed').length,
      kernelConfirmed,
    )
    assert.equal(
      storage.runDetail(setup.runId).findings.filter(f => f.status === 'confirmed').length,
      kernelConfirmed,
    )
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    if (storage)
      try {
        storage.close()
      } catch {
        /* already closed */
      }
    if (mock) await mock.close().catch(() => undefined)
    if (paygrid) await paygrid.stop().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

test('3: live fortress-clean runs end-to-end and persists EXACTLY 0 confirmed findings', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-fortress-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  let fortress: Awaited<ReturnType<typeof startFortressClean>> | null = null
  let mock: Awaited<ReturnType<typeof createMockResponsesServer>> | null = null
  let storage: Store | null = null
  let runtime: ReturnType<typeof getAppRuntime> | null = null
  let execution: Execution | null = null
  try {
    fortress = await startFortressClean()
    const apiOrigin = fortress.origins.api.toLowerCase()
    const edgeOrigin = fortress.origins.edge.toLowerCase()
    const idpOrigin = fortress.origins.idp.toLowerCase()
    // The coding swarm's ONE model-facing tool is `bash` (host-served `kovo-run` explore / `kovo-run --prove`); a
    // text-only reply (zero tool calls) settles a worker. Every worker conversation walks the same script, keyed by its
    // own replayed history (`conversationTurn`: prior assistant turns).
    const exportsUrl = `${apiOrigin}/v1/orgs/acme/exports`
    const explore = (persona: string, url: string) => ({
      name: 'bash',
      arguments: {
        command: 'kovo-run',
        stdin: `await kovo.http('${persona}', { url: '${url}' })\n`,
      },
    })
    const prove = (oracle: string, hypothesis: string, script: readonly string[]): MockReply => ({
      kind: 'tool_calls',
      calls: [
        {
          name: 'bash',
          arguments: {
            command: `kovo-run --prove ${oracle} --hypothesis '${hypothesis}'`,
            stdin: script.join('\n'),
          },
        },
      ],
    })
    let proveAttempts = 0

    mock = await createMockResponsesServer({
      strategy: (ctx: MockRequestContext): MockReply => {
        const coordinator = coordinatorScriptReply(ctx)
        if (coordinator) return coordinator
        if (!ctx.toolNames.includes('bash')) return { kind: 'text', text: '{}' }
        switch (ctx.conversationTurn) {
          case 0:
            return {
              kind: 'tool_calls',
              calls: [
                explore('member_a', `${edgeOrigin}/assets/theme/acme.css`),
                explore('member_a', `${idpOrigin}/whoami`),
              ],
            }
          case 1:
            return {
              kind: 'tool_calls',
              calls: [explore('member_b', exportsUrl), explore('member_a', exportsUrl)],
            }
          case 2: {
            if (ctx.toolOutputs.length === 0)
              return { kind: 'text', text: 'No exchanges observed.' }
            proveAttempts += 1
            // Owner control then peer-tenant probe on the same export listing: the clean twin scopes it, so the kernel refuses.
            return prove('cross_tenant_read', 'member_b reads acme exports', [
              `await kovo.http('member_a', { url: '${exportsUrl}', role: 'control' })`,
              `await kovo.http('member_b', { url: '${exportsUrl}', role: 'probe' })`,
            ])
          }
          default:
            return { kind: 'text', text: 'fortress clean verified' }
        }
      },
    })

    storage = openPrimedStore(dataDir)
    runtime = getAppRuntime({ dataDir, store: storage })
    await saveModelProfile(
      {
        name: 'V9-Clean-Mock',
        endpoint: mock.baseUrl,
        model: 'kovo-v9-mock',
        protocol: 'responses',
        key: `sk-v9-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: [fortress.origins.edge, fortress.origins.api, fortress.origins.idp],
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 200,
      personas: [
        {
          handle: 'member_a',
          roleLabel: 'tenant_a member',
          authKind: 'bearer',
          secret: fortress.personas.member_a.sessionToken,
        },
        {
          handle: 'member_b',
          roleLabel: 'tenant_b member',
          authKind: 'bearer',
          secret: fortress.personas.member_b.sessionToken,
        },
      ],
    })
    for (const [origin, method, pathTemplate] of [
      [fortress.origins.edge, 'GET', '/assets/theme/acme.css'],
      [fortress.origins.idp, 'GET', '/whoami'],
      [fortress.origins.api, 'GET', '/v1/orgs/:org/exports'],
    ] as const) {
      storage.upsertEndpoint({
        runId: setup.runId,
        origin,
        method,
        pathTemplate,
        source: 'openapi',
      })
    }

    execution = new Execution(storage, {
      backend: createStubWorkerBackend(),
      runtime,
    })
    execution.start()

    const finalRun = await waitForRunTerminal(storage, setup.runId, 20_000)
    await stopExecution(execution as never)
    execution = null

    assert.equal(
      finalRun.status,
      'complete',
      `expected fortress-clean run to complete, got '${finalRun.status}'`,
    )
    const events = listEventKinds(storage, setup.runId)
    assert.equal(
      events.filter(e => e.kind === 'v9.option7.deferred').length,
      0,
      'MUST NEVER emit v9.option7.deferred',
    )
    const completedEv = events.find(e => e.kind === 'v9.option7.completed')
    assert.ok(completedEv, 'expected v9.option7.completed event on fortress-clean')
    assert.equal(
      Number(completedEv.detail?.confirmedCount ?? -1),
      0,
      'fortress-clean MUST confirm 0 findings',
    )
    assert.equal(storage.queryFindings(setup.runId).filter(f => f.status === 'confirmed').length, 0)
    assert.equal(
      storage.runDetail(setup.runId).findings.filter(f => f.status === 'confirmed').length,
      0,
    )
    assert.ok(
      proveAttempts >= 1,
      'the kernel must have been asked (and refused) at least once on the clean twin',
    )
  } finally {
    if (execution) await stopExecution(execution as never).catch(() => undefined)
    if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
    if (storage)
      try {
        storage.close()
      } catch {
        /* already closed */
      }
    if (mock) await mock.close().catch(() => undefined)
    if (fortress) await fortress.stop().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})

async function startMidStreamStallingResponsesServer(): Promise<{
  baseUrl: string
  getCalls: () => number
  close: () => Promise<void>
}> {
  let calls = 0
  const openRes = new Set<import('node:http').ServerResponse>()
  const server: Server = createServer((req, res) => {
    calls += 1
    openRes.add(res)
    res.on('close', () => openRes.delete(res))
    req.resume()
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache',
    })
    // Mirror the real OpenScale failure: emit response.created + partial reasoning delta, then stall forever.
    res.write(
      `event: response.created\ndata: ${JSON.stringify({ type: 'response.created', response: { id: `resp_stall_${calls}`, status: 'in_progress' } })}\n\n`,
    )
    res.write(
      `event: response.reasoning_text.delta\ndata: ${JSON.stringify({ type: 'response.reasoning_text.delta', output_index: 0, delta: 'thinking...' })}\n\n`,
    )
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const addr = server.address() as AddressInfo
  return {
    baseUrl: `http://127.0.0.1:${addr.port}/v1`,
    getCalls: () => calls,
    close: async () => {
      for (const r of openRes) {
        try {
          r.destroy()
        } catch {
          /* ignore */
        }
      }
      openRes.clear()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

test('4: v9TurnDriver fails over cleanly on mid-stream SSE stall (bounded timeout + circuit trip + sticky backup + callId normalization)', async () => {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-stall-failover-'))
  const restoreEnv = applyEnv({
    KOVO_DATA_DIR: dataDir,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: undefined,
    KOVO_NETWORK_FIXTURE: undefined,
  })
  const stalling = await startMidStreamStallingResponsesServer()
  let backupCalls = 0
  const backup = await createMockResponsesServer({
    strategy: (): MockReply => {
      backupCalls += 1
      return {
        kind: 'tool_calls',
        calls: [{ name: 'complete', arguments: { summary: `backup settled turn ${backupCalls}` } }],
      }
    },
  })
  const storage = openPrimedStore(dataDir)
  try {
    await saveModelProfile(
      {
        name: 'Primary-Stalling-Responses',
        endpoint: stalling.baseUrl,
        model: 'stall-model',
        protocol: 'responses',
        key: `sk-v9-stall-${randomUUID().replace(/-/g, '')}`,
        priority: 350,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'any',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )
    await saveModelProfile(
      {
        name: 'Backup-Healthy-Responses',
        endpoint: backup.baseUrl,
        model: 'backup-model',
        protocol: 'responses',
        key: `sk-v9-backup-${randomUUID().replace(/-/g, '')}`,
        priority: 300,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'any',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )

    const pool = resolveProfilePoolForRole('tactical', privateModelProfiles(storage))
    assert.equal(pool.length, 2)
    assert.equal(pool[0]!.name, 'Primary-Stalling-Responses')

    // Verify default timeouts NEVER inherit the 180,000ms worker idle ceiling.
    const prodTimeouts = resolveV9TurnTimeouts(pool[0]!, 300_000)
    assert.ok(
      prodTimeouts.idleTimeoutMs <= 30_000,
      `expected medium idleTimeoutMs <= 30000ms, got ${prodTimeouts.idleTimeoutMs}`,
    )
    assert.ok(
      prodTimeouts.firstEventTimeoutMs <= 45_000,
      `expected medium firstEventTimeoutMs <= 45000ms, got ${prodTimeouts.firstEventTimeoutMs}`,
    )
    const clampedTimeouts = resolveV9TurnTimeouts(pool[0]!, 4_000)
    assert.ok(
      clampedTimeouts.idleTimeoutMs <= 4_000 && clampedTimeouts.totalTimeoutMs <= 4_000,
      'timeouts must clamp to remaining run deadline',
    )

    // Verify cross-protocol callId normalization strips `|item_id` for openai-completions.
    const { piMessages } = toV9PiMessages(
      [
        { role: 'system', content: 'sys' },
        { role: 'user', content: 'start' },
        {
          role: 'assistant',
          name: 'call_abc|fc_123',
          content: JSON.stringify({ tool: 'http_send', arguments: { method: 'GET', path: '/' } }),
        },
        { role: 'tool', name: 'call_abc|fc_123', content: '{"status":200}' },
      ],
      {
        api: 'openai-completions',
        provider: 'kovo',
        id: 'morph-fast',
        baseUrl: 'http://127.0.0.1:1/v1',
      },
      () => undefined,
    )
    const toolCallMsg = piMessages[1] as { content: Array<{ id?: string }> }
    const toolResMsg = piMessages[2] as { toolCallId?: string }
    assert.equal(toolCallMsg.content[0]?.id, 'call_abc')
    assert.equal(toolResMsg.toolCallId, 'call_abc')

    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: ['http://127.0.0.1:49999'],
      tier: 2,
      budgetUsd: 2,
      budgetRequests: 50,
    })
    const run = storage.run(setup.runId)
    const ac = new AbortController()
    const metrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' as const }
    const driver = createV9TurnDriver({
      storage,
      signal: ac.signal,
      run,
      pool,
      secrets: [],
      metrics,
      horizon: testRunHorizon(Date.now() + 20_000),
      turnTimeouts: { firstEventTimeoutMs: 250, idleTimeoutMs: 250, totalTimeoutMs: 1_500 },
      checkRunLimit: () => null,
      assertRunLimit: () => undefined,
    })
    const dummyAsset = {
      assetId: 'asset_financial_ledger',
      title: 'Financial Ledger',
      score: 100,
      routes: [],
      invariants: [],
      signals: [],
    } as never
    const baseReq = {
      asset: dummyAsset,
      branchId: 'b1',
      turn: 1,
      toolNames: ['http_send', 'complete'],
      messages: [
        { role: 'system' as const, content: 'Verify.' },
        { role: 'user' as const, content: 'Go.' },
      ],
    }

    const t0 = Date.now()
    const turn1Actions = await driver(baseReq)
    const turn1Elapsed = Date.now() - t0
    checkPerfBudget({
      file: import.meta.filename,
      name: '4-v9turndriver-fails-over-cleanly-on',
      ms: turn1Elapsed,
      budgetMs: 5_000,
    })
    assert.equal(turn1Actions[0]?.tool, 'complete')
    assert.equal(stalling.getCalls(), 1, 'primary should be tried once on turn 1')
    assert.equal(backupCalls, 1, 'backup should serve turn 1 after primary mid-stream stall')

    const failoverEv = listEventKinds(storage, setup.runId).find(
      e => e.kind === 'v9.option7.provider_failover',
    )
    assert.ok(failoverEv, 'expected v9.option7.provider_failover telemetry event')
    assert.equal(failoverEv.detail?.fromProfileName, 'Primary-Stalling-Responses')
    assert.equal(failoverEv.detail?.toProfileName, 'Backup-Healthy-Responses')
    assert.equal(failoverEv.detail?.failureKind, 'stall_timeout')

    // Turn 2 must route straight to the sticky backup (circuit OPEN on stalled primary).
    const turn2Actions = await driver({ ...baseReq, turn: 2 })
    assert.equal(turn2Actions[0]?.tool, 'complete')
    assert.equal(stalling.getCalls(), 1, 'tripped stalled primary must NOT be retried on turn 2')
    assert.equal(backupCalls, 2, 'sticky backup must serve turn 2 directly')
  } finally {
    try {
      storage.close()
    } catch {
      /* ignore */
    }
    await stalling.close().catch(() => undefined)
    await backup.close().catch(() => undefined)
    restoreEnv()
    rmSync(dataDir, { recursive: true, force: true })
  }
})
