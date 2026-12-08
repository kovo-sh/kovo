import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeSurfaceSnapshot,
  RuntimeTranscriptTurn,
  RuntimeWireTemplate,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  AREA_FAMILIES,
  CODING_SWARM_ACCELERATED_ID,
  codingSwarmAcceleratedEngine,
  partitionSurface,
  runAreaWorkers,
  seedSurface,
} from '../src/server/experiments/coding-swarm-accelerated/index.ts'
import type {
  AcceleratedLlmMessage,
  AcceleratedLlmPort,
  AcceleratedLlmRequest,
  AcceleratedLlmResponse,
  AcceleratedWorkerRuntime,
  SurfaceOp,
  SurfacePersona,
} from '../src/server/experiments/coding-swarm-accelerated/index.ts'
import { resolveExperimentEngine } from '../src/server/experiments/registry.ts'

async function startLoopbackApp(): Promise<{
  readonly origin: string
  readonly close: () => Promise<void>
}> {
  const largePayload = JSON.stringify({
    items: Array.from({ length: 240 }, (_, i) => ({
      id: i + 1,
      label: `contract-verification-record-${String(i).padStart(4, '0')}`,
      payload: 'x'.repeat(40),
    })),
  })
  const server = createServer((req, res) => {
    const pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
    if (pathname === '/api/large-report') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(largePayload)
      return
    }
    if (pathname.startsWith('/api/orders/')) {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true, path: pathname }))
      return
    }
    if (pathname === '/api/search' || pathname === '/graphql' || pathname === '/api/export') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true, endpoint: pathname }))
      return
    }
    res.writeHead(404, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: false }))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const addr = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => server.close(err => (err ? reject(err) : resolve()))),
  }
}

interface MockRuntimeControls {
  readonly rt: AcceleratedWorkerRuntime
  readonly counters: Map<string, number>
  readonly transcriptTurns: RuntimeTranscriptTurn[]
  readonly getFlushes: () => number
}

function createMockRuntime(opts: {
  readonly target: string
  readonly llm: AcceleratedLlmPort | null
  readonly repoDir?: string | null
  readonly surfaceDir?: string | null
  readonly surfaceSnapshot?: RuntimeSurfaceSnapshot | null
  readonly vaultTemplates?: readonly RuntimeWireTemplate[]
  readonly personas?: readonly SurfacePersona[]
  readonly oracles?: readonly string[]
  readonly profileContextWindow?: number
  readonly workDir?: string
  readonly signal?: AbortSignal
  readonly onRunProofScript?: (input: ProofScriptInput) => Promise<ProofScriptOutcome>
  readonly spendRef?: { usd: number }
}): MockRuntimeControls {
  const counters = new Map<string, number>()
  const transcriptTurns: RuntimeTranscriptTurn[] = []
  let flushes = 0
  let factCount = 0
  const spendRef = opts.spendRef ?? { usd: 0 }
  const oracles = opts.oracles ?? [
    'tenancy_canary',
    'intra_tenant_rbac',
    'query_differential',
    'compute_expr',
    'oob_custody',
    'file_boundary',
    'auth_state_machine',
  ]

  const rt: AcceleratedWorkerRuntime = {
    allowedOrigins: [new URL(opts.target).origin],
    personas: opts.personas ?? [
      { id: 'anonymous', tenant: null, role: null, authenticated: false },
      { id: 'user-a', tenant: 'tenant-a', role: 'member', authenticated: true },
      { id: 'admin-a', tenant: 'tenant-a', role: 'admin', authenticated: true },
    ],
    llm: opts.llm,
    profile: opts.profileContextWindow ? { contextWindow: opts.profileContextWindow } : null,
    workDir: opts.workDir ?? null,
    surfaceDir: opts.surfaceDir ?? null,
    signal: opts.signal,
    sleepMs: async (_ms, signal) => {
      if (signal?.aborted) {
        const err = new Error('aborted')
        err.name = 'AbortError'
        throw err
      }
    },
    broker: {
      async send(_persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> {
        factCount += 1
        const res = await fetch(req.url, {
          method: req.method,
          headers: req.headers,
          ...(req.body !== undefined ? { body: req.body } : {}),
        })
        const headers: Record<string, string> = {}
        res.headers.forEach((v, k) => {
          headers[k] = v
        })
        return { status: res.status, headers, body: await res.text() }
      },
      factLogCount: () => factCount,
    },
    kernel: {
      listOracles: () => oracles,
      async prove(input) {
        return {
          confirmed: false,
          oracle: input.oracle,
          reasonCode: 'mock_prove_unconfirmed',
        }
      },
      async runProofScript(input) {
        if (opts.onRunProofScript) return opts.onRunProofScript(input)
        return {
          confirmed: false,
          oracle: input.oracle,
          round: 1,
          failedStage: 'control_parity',
          reasonCode: 'missing_control_baseline',
          hint: 'Include baseline control request',
        }
      },
    },
    vault: {
      listTemplates: () => opts.vaultTemplates ?? [],
      roleDenialCount: () => opts.surfaceSnapshot?.roleDenials.length ?? 0,
    },
    browser: {
      async navigate(_persona: string, _url: string) {
        return { status: 200, title: 'Loopback QA App' }
      },
    },
    surface: {
      read: () => opts.surfaceSnapshot ?? null,
    },
    repo: opts.repoDir
      ? {
          rootDir: opts.repoDir,
          async readSlice(relPath: string, startLine: number, endLine: number) {
            const raw = await readFile(join(opts.repoDir!, relPath), 'utf8')
            const lines = raw.split('\n')
            return lines.slice(Math.max(0, startLine - 1), endLine).join('\n')
          },
          async listFiles() {
            return ['src/routes/orders.ts', 'src/routes/invoices.ts']
          },
        }
      : null,
    sandbox: {
      async execBash(req) {
        return { exitCode: 0, stdout: `ran:${req.command}`, stderr: '', durationMs: 2 }
      },
    },
    transcript: {
      recordTurn(turn) {
        transcriptTurns.push(turn)
      },
      async flush() {
        flushes += 1
      },
    },
    telemetry: {
      recordCounter(name: string, delta = 1) {
        counters.set(name, (counters.get(name) ?? 0) + delta)
      },
      spendUsd: () => spendRef.usd,
      elapsedSec: () => 0.1,
    },
  }

  return { rt, counters, transcriptTurns, getFlushes: () => flushes }
}

function areaFromRequest(req: AcceleratedLlmRequest): string {
  const sys = req.messages[0]?.content ?? ''
  const match = /Area focus:\s*([a-z_]+)/.exec(sys)
  return match?.[1] ?? 'unknown'
}

test('surface seeding folds multi-protocol advisory sources + git hints into disjoint non-starved area packets', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'kovo-c38-accel-seed-'))
  try {
    const surfaceDir = join(dir, 'surface')
    const repoDir = join(dir, 'repo')
    await mkdir(surfaceDir, { recursive: true })
    await mkdir(join(repoDir, 'src', 'routes'), { recursive: true })

    // Create a tiny real git repo with a release diff and fix-commit sibling so buildGitPrioritySurface succeeds.
    const git = (args: string[]) =>
      execFileSync('git', args, {
        cwd: repoDir,
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: 'QA Bot',
          GIT_AUTHOR_EMAIL: 'qa@example.test',
          GIT_COMMITTER_NAME: 'QA Bot',
          GIT_COMMITTER_EMAIL: 'qa@example.test',
        },
      })
    git(['init', '-q'])
    await writeFile(
      join(repoDir, 'src', 'routes', 'orders.ts'),
      'export function getOrder(id: string) { return id }\n',
      'utf8',
    )
    await writeFile(
      join(repoDir, 'src', 'routes', 'invoices.ts'),
      'export function getInvoice(id: string) { return id }\n',
      'utf8',
    )
    git(['add', '.'])
    git(['commit', '-q', '-m', 'chore: initial baseline'])
    git(['tag', 'v1.0.0'])
    await writeFile(
      join(repoDir, 'src', 'routes', 'orders.ts'),
      'export function getOrder(id: string, tenant: string) { return `${tenant}:${id}` }\n',
      'utf8',
    )
    git(['add', '.'])
    git(['commit', '-q', '-m', 'fix(authz): enforce tenant scoping on orders (CVE-2026-0001)'])

    await writeFile(
      join(surfaceDir, 'openapi.json'),
      JSON.stringify({
        operations: [
          { method: 'GET', path: '/api/orders/123', parameters: ['id'] },
          { method: 'GET', path: '/api/search', parameters: ['q', 'filter'] },
          { method: 'POST', path: '/api/export', parameters: ['url'] },
        ],
      }),
      'utf8',
    )
    await writeFile(
      join(surfaceDir, 'graphql-schema.json'),
      JSON.stringify({ endpoint: '/graphql', operations: ['listProjects', 'updateBilling'] }),
      'utf8',
    )
    await writeFile(
      join(surfaceDir, 'graphql-metadata.json'),
      JSON.stringify({ endpoint: '/metadata', tables: [{ name: 'audit_logs' }] }),
      'utf8',
    )
    await writeFile(
      join(surfaceDir, 'js-routes.json'),
      JSON.stringify({
        routes: ['/api/trpc/reports.fetch'],
        nextActions: [{ hash: 'deadbeef1234', path: '/settings' }],
      }),
      'utf8',
    )
    await writeFile(
      join(surfaceDir, 'ui-templates.json'),
      JSON.stringify({
        templates: [
          { method: 'POST', pathTemplate: '/api/session/login', persona: 'anonymous' },
          { method: 'GET', pathTemplate: '/api/orders/:id', persona: 'user-a' },
          { method: 'GET', pathTemplate: '/api/orders/:id', persona: 'admin-a' },
        ],
        roleDenialPairs: [
          {
            key: 'GET /api/orders/:id',
            allowedPersona: 'admin-a',
            deniedPersona: 'user-a',
            deniedStatus: 403,
          },
        ],
      }),
      'utf8',
    )
    await writeFile(
      join(surfaceDir, 'personas.json'),
      JSON.stringify({
        personas: [{ id: 'billing-a', tenant: 'tenant-a', role: 'billing', authenticated: true }],
      }),
      'utf8',
    )

    const { rt } = createMockRuntime({
      target: 'http://127.0.0.1:4000',
      llm: null,
      repoDir,
      surfaceDir,
      vaultTemplates: [{ method: 'POST', pathTemplate: '/actions', opId: 'next-action:abc999' }],
      surfaceSnapshot: {
        templates: [
          {
            method: 'DELETE',
            pathTemplate: '/api/projects/:id',
            sources: ['captured'],
            personas2xx: ['admin-a'],
          },
        ],
        roleDenials: [
          {
            method: 'DELETE',
            path: '/api/projects/42',
            allowedPersona: 'admin-a',
            deniedPersona: 'user-a',
            deniedStatus: 403,
          },
        ],
        testRoutes: [],
        miningCoverage: null,
      },
    })

    const seeded = await seedSurface(rt)
    assert.equal(seeded.mode, 'white_box')
    assert.equal(seeded.packets.length, AREA_FAMILIES.length)
    assert.ok(seeded.git !== null && seeded.git.ok, 'white-box git priority surface should load')
    assert.ok(
      seeded.personas.some(p => p.id === 'billing-a'),
      'personas.json should merge cleanly',
    )

    // Verify strict disjointness and complete coverage across all 4 packets.
    const seenOps = new Set<string>()
    for (const pkt of seeded.packets) {
      assert.ok(pkt.ops.length > 0, `packet ${pkt.area} must not be starved`)
      assert.ok(pkt.focusOracles.length > 0, `packet ${pkt.area} must receive focus oracles`)
      for (const op of pkt.ops) {
        assert.equal(seenOps.has(op.opId), false, `duplicate op ${op.opId} across packets`)
        seenOps.add(op.opId)
      }
    }
    assert.equal(seenOps.size, seeded.ops.length)

    // Verify starvation repair specifically when all ops heavily skew toward authz_tenancy.
    const skewedOps: SurfaceOp[] = [1, 2, 3, 4, 5].map(i => ({
      opId: `GET /api/items${i}/:id`,
      method: 'GET',
      pathTemplate: `/api/items${i}/:id`,
      protocol: 'rest',
      params: [],
      sources: ['openapi'],
      personas: ['user-a', 'admin-a'],
      roleDenials: [{ allowedPersona: 'admin-a', deniedPersona: 'user-a', deniedStatus: 403 }],
    }))
    const repaired = partitionSurface(skewedOps, [], [], new Set(['anonymous']))
    assert.equal(
      repaired.every(p => p.ops.length > 0),
      true,
      'starvation repair must give every area live ops',
    )
    assert.equal(
      repaired.reduce((sum, p) => sum + p.ops.length, 0),
      skewedOps.length,
      'starvation repair must preserve exact disjoint op count',
    )
    assert.ok(
      repaired.some(p => p.rebalancedIn > 0),
      'rebalancedIn should track moved ops',
    )
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('black-box repo:null parity, append-only KV prefix, zero maxOutputTokens cap, exact reasonCode self-correction, and durable transcript', async () => {
  const app = await startLoopbackApp()
  const dir = await mkdtemp(join(tmpdir(), 'kovo-c38-accel-e2e-'))
  try {
    const surfaceDir = join(dir, 'surface')
    await mkdir(surfaceDir, { recursive: true })
    await writeFile(
      join(surfaceDir, 'openapi.json'),
      JSON.stringify({
        operations: [
          { method: 'GET', path: '/api/orders/101', parameters: ['id'] },
          { method: 'GET', path: '/api/search', parameters: ['q'] },
          { method: 'POST', path: '/api/export', parameters: ['dest'] },
          { method: 'POST', path: '/api/session/reset', parameters: ['token'] },
        ],
      }),
      'utf8',
    )

    const capturedByArea = new Map<string, AcceleratedLlmRequest[]>()
    const areaTurns = new Map<string, number>()

    const mockLlm: AcceleratedLlmPort = {
      model: 'mock-qa-coder',
      calls: () => [...capturedByArea.values()].reduce((n, list) => n + list.length, 0),
      spendUsd: () => 0.04,
      async complete(req: AcceleratedLlmRequest): Promise<AcceleratedLlmResponse> {
        // Verify ZERO maxOutputTokens cap on every request.
        assert.equal(
          'maxOutputTokens' in (req as unknown as Record<string, unknown>),
          false,
          'LLM request must never set maxOutputTokens',
        )
        const area = areaFromRequest(req)
        const list = capturedByArea.get(area) ?? []
        list.push(structuredClone(req))
        capturedByArea.set(area, list)

        const turn = (areaTurns.get(area) ?? 0) + 1
        areaTurns.set(area, turn)

        if (area === 'authz_tenancy') {
          if (turn === 1) {
            return {
              text: 'Checking black-box repo availability and probing orders endpoint.',
              toolCalls: [
                {
                  id: 'tc-bb-repo',
                  type: 'function',
                  function: {
                    name: 'read_repo_slice',
                    arguments: JSON.stringify({
                      relPath: 'src/index.ts',
                      startLine: 1,
                      endLine: 10,
                    }),
                  },
                },
                {
                  id: 'tc-authz-http',
                  type: 'function',
                  function: {
                    name: 'http_request',
                    arguments: JSON.stringify({
                      persona: 'user-a',
                      method: 'GET',
                      url: '/api/orders/101',
                    }),
                  },
                },
              ],
              finishReason: 'tool_calls',
              usage: { inputTokens: 120, cachedInputTokens: 0, outputTokens: 30, costUsd: 0.005 },
              model: 'mock-qa-coder',
            }
          }
          if (turn === 2) {
            // Confirm black-box repo guard returned cleanly before submitting proof attempt #1.
            const repoToolMsg = req.messages.find(
              m => m.role === 'tool' && m.name === 'read_repo_slice',
            )
            assert.ok(repoToolMsg?.content?.includes('black_box_no_repo'))
            return {
              text: 'Submitting initial tenancy_canary proof script.',
              toolCalls: [
                {
                  id: 'tc-authz-proof-1',
                  type: 'function',
                  function: {
                    name: 'run_proof_script',
                    arguments: JSON.stringify({
                      oracle: 'tenancy_canary',
                      opId: 'GET /api/orders/:id',
                      script: 'return { variant: "initial" }',
                    }),
                  },
                },
              ],
              finishReason: 'tool_calls',
              usage: { inputTokens: 210, cachedInputTokens: 120, outputTokens: 35, costUsd: 0.005 },
              model: 'mock-qa-coder',
            }
          }
          if (turn === 3) {
            // Verify exact failedStage, reasonCode, and hint were fed back to the worker for 1-turn self-correction!
            const lastTool = req.messages[req.messages.length - 1]
            assert.equal(lastTool?.role, 'tool')
            const feedback = JSON.parse(lastTool?.content ?? '{}') as Record<string, unknown>
            assert.equal(feedback.confirmed, false)
            assert.equal(feedback.failedStage, 'control_parity')
            assert.equal(feedback.reasonCode, 'missing_anon_control')
            assert.equal(
              feedback.hint,
              'Include anonymous baseline request before cross-tenant read',
            )
            return {
              text: 'Self-correcting proof script with anonymous baseline control.',
              toolCalls: [
                {
                  id: 'tc-authz-proof-2',
                  type: 'function',
                  function: {
                    name: 'run_proof_script',
                    arguments: JSON.stringify({
                      oracle: 'tenancy_canary',
                      opId: 'GET /api/orders/:id',
                      script: 'return { variant: "with_anon_control" }',
                    }),
                  },
                },
              ],
              finishReason: 'tool_calls',
              usage: { inputTokens: 300, cachedInputTokens: 210, outputTokens: 35, costUsd: 0.005 },
              model: 'mock-qa-coder',
            }
          }
          return {
            text: 'AuthZ area verification complete.',
            toolCalls: [],
            finishReason: 'stop',
            usage: { inputTokens: 350, cachedInputTokens: 300, outputTokens: 15, costUsd: 0.002 },
            model: 'mock-qa-coder',
          }
        }

        if (area === 'query_and_expr') {
          if (turn === 1) {
            return {
              text: 'Probing search endpoint and confirming non-AuthZ differential oracle.',
              toolCalls: [
                {
                  id: 'tc-q-http',
                  type: 'function',
                  function: {
                    name: 'http_request',
                    arguments: JSON.stringify({
                      persona: 'user-a',
                      method: 'GET',
                      url: '/api/search?q=ok',
                    }),
                  },
                },
                {
                  id: 'tc-q-proof',
                  type: 'function',
                  function: {
                    name: 'run_proof_script',
                    arguments: JSON.stringify({
                      oracle: 'query_differential',
                      opId: 'GET /api/search',
                      script: 'return { variant: "confirmed_non_authz" }',
                    }),
                  },
                },
              ],
              finishReason: 'tool_calls',
              usage: { inputTokens: 140, cachedInputTokens: 0, outputTokens: 40, costUsd: 0.005 },
              model: 'mock-qa-coder',
            }
          }
          return {
            text: 'Query area verification complete.',
            toolCalls: [],
            finishReason: 'stop',
            usage: { inputTokens: 210, cachedInputTokens: 140, outputTokens: 10, costUsd: 0.002 },
            model: 'mock-qa-coder',
          }
        }

        return {
          text: `Area ${area} verification complete.`,
          toolCalls: [],
          finishReason: 'stop',
          usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0.002 },
          model: 'mock-qa-coder',
        }
      },
    }

    const customDynamicOracles = [
      'tenancy_canary',
      'query_differential',
      'oob_custody',
      'auth_state_machine',
      'custom_dynamic_contract_oracle',
    ]

    const { rt, transcriptTurns, getFlushes } = createMockRuntime({
      target: app.origin,
      llm: mockLlm,
      repoDir: null, // Black-box mode!
      surfaceDir,
      oracles: customDynamicOracles,
      workDir: join(dir, 'work'),
      onRunProofScript: async input => {
        if (input.oracle === 'tenancy_canary' && !input.script.includes('with_anon_control')) {
          return {
            confirmed: false,
            oracle: input.oracle,
            round: 1,
            failedStage: 'control_parity',
            reasonCode: 'missing_anon_control',
            hint: 'Include anonymous baseline request before cross-tenant read',
          }
        }
        return {
          confirmed: true,
          oracle: input.oracle,
          round: 2,
          pathTemplate: input.opId,
          receipt: { receiptId: `rcpt-${input.oracle}` },
        }
      },
    })

    // Confirm experiment registration on import.
    assert.equal(
      resolveExperimentEngine(CODING_SWARM_ACCELERATED_ID).engine,
      codingSwarmAcceleratedEngine,
    )

    const result = await codingSwarmAcceleratedEngine.run(rt, {
      target: app.origin,
      budgetUsd: 1.0,
    })

    assert.equal(result.engineId, CODING_SWARM_ACCELERATED_ID)
    assert.equal(result.confirmedCount, 2)
    assert.equal(result.nonAuthzConfirmedCount, 1)
    assert.deepEqual(result.confirmedByOracle, {
      tenancy_canary: 1,
      query_differential: 1,
    })
    assert.equal(result.distinct2xxOps, 2)
    assert.equal(result.twoXxRate, 1)
    assert.ok(result.turnsUsed >= 8)

    // Verify dynamic oracle catalog appeared in every worker's system prompt.
    for (const area of AREA_FAMILIES) {
      const reqs = capturedByArea.get(area)
      assert.ok(reqs && reqs.length >= 1, `area ${area} must run`)
      assert.ok(
        reqs[0]!.messages[0]?.content?.includes('custom_dynamic_contract_oracle'),
        `dynamic oracle catalog must be surfaced in ${area} kickoff prompt`,
      )
      // Verify 100% byte-identical append-only KV-cache prefix across turns!
      for (let i = 1; i < reqs.length; i++) {
        const prev: readonly AcceleratedLlmMessage[] = reqs[i - 1]!.messages
        const currPrefix: readonly AcceleratedLlmMessage[] = reqs[i]!.messages.slice(0, prev.length)
        assert.equal(
          JSON.stringify(currPrefix),
          JSON.stringify(prev),
          `area ${area} turn ${i + 1} mutated prior KV-cache prefix`,
        )
      }
    }

    // Verify durable transcript recording & flushing.
    assert.ok(
      transcriptTurns.length >= 16,
      'every system/user/assistant/tool turn must be recorded durably',
    )
    assert.ok(getFlushes() >= AREA_FAMILIES.length, 'each worker must flush its durable transcript')
  } finally {
    await app.close()
    await rm(dir, { recursive: true, force: true })
  }
})

test('write-time disk spill writes full tool output to outputs/turn-<N>.txt and returns compact preview', async () => {
  const app = await startLoopbackApp()
  const dir = await mkdtemp(join(tmpdir(), 'kovo-c38-accel-spill-'))
  try {
    const seenSpill: { path: string | null } = { path: null }
    const turns = new Map<string, number>()
    const llm: AcceleratedLlmPort = {
      model: 'mock-spill',
      calls: () => 2,
      spendUsd: () => 0.01,
      async complete(req) {
        const area = areaFromRequest(req)
        const t = (turns.get(area) ?? 0) + 1
        turns.set(area, t)
        if (area === 'query_and_expr' && t === 1) {
          return {
            text: 'Fetching large endpoint response.',
            toolCalls: [
              {
                id: 'tc-large',
                type: 'function',
                function: {
                  name: 'http_request',
                  arguments: JSON.stringify({
                    persona: 'user-a',
                    method: 'GET',
                    url: '/api/large-report',
                  }),
                },
              },
            ],
            finishReason: 'tool_calls',
            usage: { inputTokens: 80, cachedInputTokens: 0, outputTokens: 20, costUsd: 0.001 },
            model: 'mock-spill',
          }
        }
        if (area === 'query_and_expr' && t === 2) {
          const toolMsg = req.messages[req.messages.length - 1]!
          const parsed = JSON.parse(toolMsg.content ?? '{}') as Record<string, unknown>
          assert.equal(parsed.spilled, true)
          assert.equal(parsed.relativePath, 'outputs/turn-1.txt')
          assert.equal(typeof parsed.path, 'string')
          assert.ok(typeof parsed.totalBytes === 'number' && parsed.totalBytes > 5000)
          seenSpill.path = parsed.path as string
        }
        return {
          text: 'done',
          toolCalls: [],
          finishReason: 'stop',
          usage: { inputTokens: 100, cachedInputTokens: 80, outputTokens: 10, costUsd: 0.001 },
          model: 'mock-spill',
        }
      },
    }

    const { rt, counters } = createMockRuntime({
      target: app.origin,
      llm,
      repoDir: null,
      workDir: dir,
    })
    const seeded = await seedSurface(rt)
    const agg = await runAreaWorkers(rt, seeded, {
      target: app.origin,
      budgetUsd: 1.0,
      spillDir: dir,
      spillInlineBytes: 1024,
    })

    assert.ok(seenSpill.path !== null, 'large output must spill to disk')
    assert.ok(seenSpill.path.endsWith(join('query_and_expr', 'outputs', 'turn-1.txt')))
    const spilledRaw = await readFile(seenSpill.path, 'utf8')
    assert.ok(
      spilledRaw.includes('contract-verification-record-0239'),
      'spilled file must hold complete payload',
    )
    assert.equal(counters.get('coding_swarm_accelerated.worker.output_spilled'), 1)
    const qWorker = agg.workers.find(w => w.area === 'query_and_expr')!
    assert.deepEqual(qWorker.spilledFiles, [seenSpill.path])
  } finally {
    await app.close()
    await rm(dir, { recursive: true, force: true })
  }
})

test('physical overflow checkpoint triggers ONLY at 80% of profile.contextWindow (zero arbitrary 256k cap)', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'kovo-c38-accel-ckpt-'))
  try {
    // Part A: 500k contextWindow with 320k reported tokens (> 256k, < 400k = 80% of 500k) => ZERO checkpoint!
    {
      const turns = new Map<string, number>()
      const llm: AcceleratedLlmPort = {
        model: 'mock-500k',
        calls: () => 2,
        spendUsd: () => 0.01,
        async complete(req) {
          const area = areaFromRequest(req)
          const t = (turns.get(area) ?? 0) + 1
          turns.set(area, t)
          if (area === 'authz_tenancy' && t === 1) {
            return {
              text: 'turn 1',
              toolCalls: [
                {
                  id: 'tc-1',
                  type: 'function',
                  function: { name: 'list_oracles', arguments: '{}' },
                },
              ],
              finishReason: 'tool_calls',
              usage: {
                inputTokens: 300_000,
                cachedInputTokens: 0,
                outputTokens: 20_000,
                costUsd: 0.01,
              },
              model: 'mock-500k',
            }
          }
          return {
            text: 'done',
            toolCalls: [],
            finishReason: 'stop',
            usage: {
              inputTokens: 325_000,
              cachedInputTokens: 300_000,
              outputTokens: 100,
              costUsd: 0.01,
            },
            model: 'mock-500k',
          }
        },
      }
      const { rt, counters } = createMockRuntime({
        target: 'http://127.0.0.1:4001',
        llm,
        profileContextWindow: 500_000,
        workDir: join(dir, 'large-window'),
      })
      const seeded = await seedSurface(rt)
      const agg = await runAreaWorkers(rt, seeded, {
        target: 'http://127.0.0.1:4001',
        budgetUsd: 1.0,
        spillDir: join(dir, 'large-window'),
      })
      const w = agg.workers.find(x => x.area === 'authz_tenancy')!
      assert.equal(
        w.checkpoints,
        0,
        '320k tokens on a 500k window must NOT trigger any arbitrary 256k cap',
      )
      assert.equal(counters.get('coding_swarm_accelerated.worker.overflow_checkpoint') ?? 0, 0)
    }

    // Part B: 1,000 contextWindow with 850 reported tokens (>= 800 = 80%) => physical checkpoint triggers!
    {
      const turns = new Map<string, number>()
      const reqLengths: number[] = []
      let sawCheckpointMsg = false
      const llm: AcceleratedLlmPort = {
        model: 'mock-1k',
        calls: () => 3,
        spendUsd: () => 0.01,
        async complete(req) {
          const area = areaFromRequest(req)
          const t = (turns.get(area) ?? 0) + 1
          turns.set(area, t)
          if (area === 'authz_tenancy') {
            reqLengths.push(req.messages.length)
            if (t === 1) {
              return {
                text: 'turn 1',
                toolCalls: [
                  {
                    id: 'tc-1',
                    type: 'function',
                    function: { name: 'list_oracles', arguments: '{}' },
                  },
                ],
                finishReason: 'tool_calls',
                usage: { inputTokens: 700, cachedInputTokens: 0, outputTokens: 150, costUsd: 0.01 },
                model: 'mock-1k',
              }
            }
            if (t === 2) {
              sawCheckpointMsg = Boolean(
                req.messages[1]?.content?.includes('resume_after_physical_overflow_checkpoint'),
              )
              return {
                text: 'turn 2 after checkpoint',
                toolCalls: [],
                finishReason: 'stop',
                usage: { inputTokens: 300, cachedInputTokens: 0, outputTokens: 20, costUsd: 0.01 },
                model: 'mock-1k',
              }
            }
          }
          return {
            text: 'done',
            toolCalls: [],
            finishReason: 'stop',
            usage: { inputTokens: 50, cachedInputTokens: 0, outputTokens: 10, costUsd: 0.001 },
            model: 'mock-1k',
          }
        },
      }
      const { rt, counters } = createMockRuntime({
        target: 'http://127.0.0.1:4001',
        llm,
        profileContextWindow: 1_000,
        workDir: join(dir, 'small-window'),
      })
      const seeded = await seedSurface(rt)
      const agg = await runAreaWorkers(rt, seeded, {
        target: 'http://127.0.0.1:4001',
        budgetUsd: 1.0,
        spillDir: join(dir, 'small-window'),
      })
      const w = agg.workers.find(x => x.area === 'authz_tenancy')!
      assert.equal(
        w.checkpoints,
        1,
        '850 tokens on a 1000-token window must trigger 80% overflow checkpoint',
      )
      assert.equal(sawCheckpointMsg, true)
      assert.deepEqual(
        reqLengths,
        [2, 2],
        'checkpoint resets segment to [system, checkpointSummary]',
      )
      assert.equal(counters.get('coding_swarm_accelerated.worker.overflow_checkpoint'), 1)
    }
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

test('automatic retry recovers from transient TimeoutError, 429, and 503 while honoring caller AbortSignal', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'kovo-c38-accel-retry-'))
  try {
    // Part A: transient TimeoutError -> 429 -> 503 -> success on 4th attempt
    let authzAttempts = 0
    const retryLlm: AcceleratedLlmPort = {
      model: 'mock-retry',
      calls: () => authzAttempts,
      spendUsd: () => 0.01,
      async complete(req) {
        const area = areaFromRequest(req)
        if (area === 'authz_tenancy') {
          authzAttempts += 1
          if (authzAttempts === 1) {
            const err = new Error('request timed out')
            err.name = 'TimeoutError'
            throw err
          }
          if (authzAttempts === 2) {
            const err = Object.assign(new Error('rate limited'), { status: 429 })
            throw err
          }
          if (authzAttempts === 3) {
            const err = Object.assign(new Error('upstream unavailable'), { status: 503 })
            throw err
          }
        }
        return {
          text: 'recovered',
          toolCalls: [],
          finishReason: 'stop',
          usage: { inputTokens: 80, cachedInputTokens: 0, outputTokens: 10, costUsd: 0.001 },
          model: 'mock-retry',
        }
      },
    }

    const { rt, counters } = createMockRuntime({
      target: 'http://127.0.0.1:4002',
      llm: retryLlm,
      workDir: dir,
    })
    const seeded = await seedSurface(rt)
    const agg = await runAreaWorkers(rt, seeded, {
      target: 'http://127.0.0.1:4002',
      budgetUsd: 1.0,
      spillDir: dir,
    })
    const authzWorker = agg.workers.find(w => w.area === 'authz_tenancy')!
    assert.equal(authzWorker.stopReason, 'completed')
    assert.equal(authzWorker.retries, 3)
    assert.equal(authzAttempts, 4)
    assert.equal(counters.get('coding_swarm_accelerated.worker.llm_retry'), 3)

    // Part B: caller AbortSignal halts immediately without retrying
    const ac = new AbortController()
    let abortCalls = 0
    const abortLlm: AcceleratedLlmPort = {
      model: 'mock-abort',
      calls: () => abortCalls,
      spendUsd: () => 0,
      async complete() {
        abortCalls += 1
        ac.abort(new Error('operator cancelled'))
        const err = new Error('aborted')
        err.name = 'AbortError'
        throw err
      },
    }
    const { rt: rtAbort } = createMockRuntime({
      target: 'http://127.0.0.1:4002',
      llm: abortLlm,
      signal: ac.signal,
      workDir: dir,
    })
    const aggAbort = await runAreaWorkers(rtAbort, seeded, {
      target: 'http://127.0.0.1:4002',
      budgetUsd: 1.0,
      signal: ac.signal,
      spillDir: dir,
    })
    for (const w of aggAbort.workers) {
      assert.equal(w.stopReason, 'aborted')
      assert.equal(w.retries, 0, 'caller abort must never trigger retries')
    }
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})
