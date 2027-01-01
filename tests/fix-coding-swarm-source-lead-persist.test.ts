/**
 * CHMONAPP-AUTOPSY-BUGS #3 Rung-1 gate (< 5s): coding-swarm worker source leads persist at EMISSION time.
 *
 *   - Scripted run over the REAL engine (`codingSwarmEngine`): a child posts `kovo-board lead` and then its
 *     final text reply; both reach `postSourceLead` before the Root's first `finish_scan` (which the host holds until
 *     the child's report was pushed). After the engine completes (pool and board disposed) the kernel
 *     port's `postSourceLead` holds BOTH records.
 *   - Seam kernel port: `postSourceLead` delegates to `swarmRuntime.persistSwarmLead` (counted), and a seam without a
 *     swarm runtime or a refused write is counted + evented, never thrown into the worker.
 *   - Live-adapter binding: `bindSwarmLeadPersistence` writes ONE `board_messages` row with run secrets scrubbed.
 *   - Markup excerpts: leads quoting `<form>` / `<a>` / `<script>` are encoded as inert text by the persistence binding
 *     and persist through the real `Store` (no `persist_failed`), while a raw-HTML `postBoardMessage` still rejects.
 *   - Redaction order: the binding redacts RAW worker text before encoding, so quoted unregistered credential shapes
 *     (JSON key, double- / single-quoted assignment) are scrubbed, not hidden from the heuristic layer by entities.
 */
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { RuntimeSourceLead } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { SourceLeadEmitter } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { Store } from '../src/server/store.ts'
import { hostOnlyPlaneOf } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const ORIGIN = 'http://127.0.0.1:9'
const STORE_ORIGIN = 'https://source-lead-persist.example'
const LEAD_TEXT = 'tenant check gap on GET /orders/:id'
const FINAL_TEXT = 'audit summary: orders handler reads by id without a tenant filter'

let seq = 0
function reply(text: string, calls: readonly [string, unknown][] = []): SwarmLlmResponse {
  return {
    text,
    toolCalls: calls.map(([name, args]) => ({
      id: `c${++seq}`,
      type: 'function' as const,
      function: { name, arguments: JSON.stringify(args) },
    })),
    finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
    usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0.001 },
    model: 'mock',
  }
}
const bash = (command: string, stdin?: string): [string, unknown] => [
  'bash',
  stdin === undefined ? { command } : { command, stdin },
]

/** A real on-disk `Store` with one run (closed + removed after the test). */
function storeWithRun(t: TestContext): { store: Store; runId: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-source-lead-persist-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(dir)
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Source lead persistence',
    seeds: [STORE_ORIGIN],
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Persist worker source leads.',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 200,
    maxRpsPerOrigin: 30,
    workerConcurrency: 2,
    workerMaxTurns: 20,
  })
  return { store, runId }
}

describe('coding-swarm source leads persist at emission time', () => {
  it('a child board lead + final reply reach postSourceLead before finish_scan; both survive disposal', async () => {
    const leads: RuntimeSourceLead[] = []
    let finalPersisted = (): void => {}
    const w1Done = new Promise<void>(r => (finalPersisted = r))
    const counters = new Map<string, number>()
    const llm = endsByTask({
      model: 'mock',
      contextWindow: 200_000,
      calls: () => 0,
      spendUsd: () => 0,
      async complete(req) {
        const { id, turn } = req.conversation!
        await new Promise(r => setImmediate(r))
        if (id === 'w1') {
          if (turn === 0) {
            return reply('', [
              bash(`kovo-board lead src/orders --route 'GET /orders/:id' "${LEAD_TEXT}"`),
            ])
          }
          return reply(FINAL_TEXT)
        }
        if (id !== 'coordinator') return reply('left open') // the prover the host starts on that lead
        if (turn === 0) {
          return reply('', [
            ['spawn_worker', { duty: 'prover', area: 'src/api', brief: 'read handlers' }],
          ])
        }
        // The Root asks to finish as soon as the child's final reply was emitted (persisted before any collection);
        // finish_scan is held until the child's report was pushed.
        if (turn === 1) {
          await w1Done
          assert.equal(leads.length, 2, 'both leads persist at emission, before the Root collects')
        }
        return reply('', [['finish_scan', { disposition: 'inconclusive', summary: 'done' }]])
      },
    })
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      runId: 'run-source-lead-persist',
      allowedOrigins: [ORIGIN],
      llm,
      personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
      broker: {
        send: async () => ({ status: 200, headers: {}, body: '{}' }),
        factLogCount: () => 0,
      },
      kernel: {
        drainProofs: noOpenRounds,
        observedForkBootMs: noForkBoot,
        listOracles: () => [],
        runProofScript: async () => assert.fail('no proof round expected'),
        runExploreScript: async () => assert.fail('this child never explores'),
        queryRbacPremise: unwiredPremiseQuery,
        postSourceLead: lead => {
          if (lead.workerId !== 'w1') return
          leads.push(lead)
          if (lead.source === 'final_reply') finalPersisted()
        },
      },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      surface: { read: () => null },
      repo: sourceRepoPort(),
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: {
        recordEvent: () => undefined,
        recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
        spendUsd: () => 0,
        mainPartMoney: () => moneyLeft(50, 0),
        elapsedSec: () => 1,
      },
      runScratchDir: null,
    }
    await codingSwarmEngine.run(rt, {
      target: `${ORIGIN}/`,
      budgetUsd: 50,
      concurrencyTopology: { explicitOverride: 2 },
      deadlineMs: undefined,
      signal: undefined,
    })
    assert.deepEqual(
      leads.map(l => ({ ...l })),
      [
        {
          workerId: 'w1',
          mode: 'child',
          area: 'src/api',
          targetArea: 'src/orders',
          text: LEAD_TEXT,
          origin: null,
          route: 'GET /orders/:id',
          routePath: '/orders/:id',
          oracle: null,
          source: 'board_lead',
          boardSeq: 2, // #1 is its own spawn event
          attachedFrom: null,
        },
        {
          workerId: 'w1',
          mode: 'child',
          area: 'src/api',
          targetArea: null,
          text: FINAL_TEXT,
          origin: null,
          route: null,
          routePath: null,
          oracle: null,
          source: 'final_reply',
        },
      ],
    )
  })

  it('the seam kernel port delegates to persistSwarmLead; absent runtime / refused writes are counted + evented', () => {
    const lead: RuntimeSourceLead = {
      workerId: 'w1',
      mode: 'child',
      area: 'src/api',
      targetArea: 'src/orders',
      text: LEAD_TEXT,
      route: null,
      origin: null,
      routePath: null,
      oracle: null,
      source: 'board_lead',
      boardSeq: 1,
      attachedFrom: null,
    }
    const harness = (swarmRuntime: V9Option7ExecutionSeam['swarmRuntime']) => {
      const bumps: string[] = []
      const events: string[] = []
      const seam = createTestExecutionSeam({
        storage: {
          event: (_r, kind) => void events.push(kind),
          recordProofAttempt: () => {},
          run: () => assert.fail('no run read'),
        },
        ...(swarmRuntime ? { swarmRuntime } : {}),
      })
      const port = createSeamKernelPort(
        { runId: 'run-1', seam, counters: new Map(), bump: name => void bumps.push(name) },
        async () => assert.fail('no send expected'),
        [ORIGIN],
        [],
      )
      port.postSourceLead(lead)
      return { bumps, events }
    }
    const persisted: RuntimeSourceLead[] = []
    const bound = harness({ persistSwarmLead: l => void persisted.push(l) })
    assert.deepEqual(persisted, [lead])
    assert.ok(bound.bumps.includes('coding_swarm.source_lead.persisted'))
    const unbound = harness(undefined)
    assert.ok(unbound.bumps.includes('coding_swarm.source_lead.unbound'))
    assert.deepEqual(unbound.events, ['coding_swarm.source_lead.unbound'])
    const refused = harness({
      persistSwarmLead: () => {
        throw new Error('Board messages cannot contain raw HTML or markup.')
      },
    })
    assert.ok(refused.bumps.includes('coding_swarm.source_lead.persist_failed'))
    assert.deepEqual(refused.events, ['coding_swarm.source_lead.persist_failed'])
  })

  it('leads quoting <form>/<a>/<script> excerpts persist through the real Store; raw-HTML board posts still reject', t => {
    const { store, runId } = storeWithRun(t)
    const bumps: string[] = []
    const seam = createTestExecutionSeam({
      storage: {
        event: () => {},
        recordProofAttempt: () => {},
        run: () => assert.fail('no run read'),
      },
      swarmRuntime: { persistSwarmLead: bindSwarmLeadPersistence(store, store.run(runId), []) },
    })
    const kernel = createSeamKernelPort(
      { runId, seam, counters: new Map(), bump: name => void bumps.push(name) },
      async () => assert.fail('no send expected'),
      [ORIGIN],
      [],
    )
    const board = new SwarmBoard()
    const emitter = new SourceLeadEmitter({
      rt: { kernel } as unknown as MinimalSwarmRuntime,
      board,
      workerId: 'w1',
      area: 'src/views',
      role: { kind: 'subworker', duty: 'prover', brief: 'read templates' },
      plane: hostOnlyPlaneOf(tmpdir()),
      ledger: { sourceRoutes: new SourceRouteSink() },
    })
    const leadText =
      'settings view renders <form action="/settings"> with no CSRF field & <a href="/x">'
    const finalText = 'audit summary: template echoes <script>render(user)</script> unescaped'
    const argv = ['lead', 'src/<form>', '--route', 'POST /settings', leadText]
    assert.equal(emitter.runBoardCommand(argv, undefined).exitCode, 0)
    emitter.finalReply(finalText)
    const persistFailed = bumps.filter(b => b === 'coding_swarm.source_lead.persist_failed')
    assert.equal(persistFailed.length, 0)
    assert.equal(bumps.filter(b => b === 'coding_swarm.source_lead.persisted').length, 2)
    const bodies = store
      .listBoardMessages(runId, {})
      .filter(r => r.kind === 'lead')
      .map(r => r.body)
    assert.equal(bodies.length, 2)
    const [lead, final] = bodies as [string, string]
    assert.ok(lead.includes('-> src/&lt;form&gt;'))
    assert.ok(
      lead.includes(
        '&lt;form action=&quot;/settings&quot;&gt; with no CSRF field &amp; &lt;a href=',
      ),
    )
    assert.ok(final.includes('&lt;script&gt;render(user)&lt;/script&gt;'))
    for (const body of bodies) assert.ok(!/<\s*\/?\s*(?:form|a|script)\b/i.test(body), body)
    assert.throws(
      () =>
        store.postBoardMessage(
          store.run(runId),
          {
            authorHandle: 'system',
            authorRole: 'system',
            kind: 'lead',
            mentions: [],
            body: leadText,
          },
          [],
        ),
      /Board messages cannot contain raw HTML or markup/,
    )
  })

  it('the live-adapter binding persists one board_messages row with run secrets scrubbed', t => {
    const { store, runId } = storeWithRun(t)
    const synthetic = 'synthetic-canary-value-7f3a'
    const persist = bindSwarmLeadPersistence(store, store.run(runId), [
      { value: synthetic, placeholder: '[persona:a:token]' },
    ])
    const before = store.listBoardMessages(runId, {}).length
    persist({
      workerId: 'w1',
      mode: 'child',
      area: 'src/api',
      targetArea: 'src/orders',
      text: `${LEAD_TEXT} (fixture token ${synthetic}) @w9`,
      route: null,
      origin: null,
      routePath: null,
      oracle: null,
      source: 'board_lead',
      boardSeq: 1,
      attachedFrom: null,
    })
    const rows = store.listBoardMessages(runId, {})
    assert.equal(rows.length, before + 1)
    const row = rows.at(-1)!
    assert.equal(row.kind, 'lead')
    assert.ok(row.body.includes(LEAD_TEXT))
    assert.ok(row.body.includes('[board_lead w1 (child) @ src/api -> src/orders]'))
    assert.ok(!row.body.includes(synthetic), 'run secret scrubbed before the row is written')
    assert.ok(row.body.includes('[persona:a:token]'))
  })

  it('a lead quoting several HTTP header lines persists its board row and Tier 3 twin, still redacted', t => {
    const { store, runId } = storeWithRun(t)
    const synthetic = 'synthetic-canary-value-7f3a'
    const persist = bindSwarmLeadPersistence(store, store.run(runId), [
      { value: synthetic, placeholder: '[persona:a:token]' },
    ])
    const headers = `Host: app.test\nX-Tenant-Id: 42\nX-Trace: ${synthetic}\nContent-Type: application/json`
    persist({
      workerId: 'w1',
      mode: 'child',
      area: 'src/api',
      targetArea: null,
      text: `tenant is read from the request:\n${headers}`,
      route: 'GET /orders/:id',
      origin: null,
      routePath: null,
      oracle: null,
      source: 'board_lead',
      boardSeq: 1,
      attachedFrom: null,
    })
    const [lead, ...rest] = store.listBoardLeads(runId)
    assert.deepEqual(rest, [])
    const row = store.listBoardMessages(runId, {}).at(-1)!
    for (const text of [lead?.text ?? '', row.body]) {
      assert.ok(text.includes('Host: app.test\nX-Tenant-Id: 42\nX-Trace: [persona:a:token]'), text)
      assert.ok(!text.includes(synthetic))
    }
  })

  it('a routed board lead persists its structured columns: raw markup kept, secrets scrubbed, no display cap', t => {
    const { store, runId } = storeWithRun(t)
    const synthetic = 'synthetic-canary-value-7f3a'
    const persist = bindSwarmLeadPersistence(store, store.run(runId), [
      { value: synthetic, placeholder: '[persona:a:token]' },
    ])
    const text = `renders <form action="/settings"> & uses ${synthetic} ${'handler detail '.repeat(100)}end`
    const base = { workerId: 'w1', mode: 'child', area: 'src/api', targetArea: null } as const
    const anchor = { route: 'POST /settings', origin: null, routePath: null, oracle: 'csrf' }
    persist({ ...base, ...anchor, text, source: 'board_lead', boardSeq: 1, attachedFrom: null })
    persist({
      ...{ ...base, route: null, origin: null, routePath: null, oracle: null },
      ...{ text: 'final words', source: 'final_reply' },
    })
    persist({ ...base, ...anchor, text: 'wire anomaly', source: 'wire_fact' })
    const [lead, ...rest] = store.listBoardLeads(runId)
    assert.deepEqual(rest, [], 'only kovo-board leads are Tier 3 intake')
    assert.deepEqual([lead!.area, lead!.route, lead!.oracle], ['src/api', 'POST /settings', 'csrf'])
    assert.ok(lead!.text.startsWith('renders <form action="/settings"> & uses [persona:a:token]'))
    assert.ok(lead!.text.endsWith('end'))
  })
})

describe('source-lead inert encoding keeps heuristic credential redaction custody', () => {
  it('quoted unregistered credential shapes in an emitted lead are redacted before markup encoding', t => {
    const { store, runId } = storeWithRun(t)
    const seam = createTestExecutionSeam({
      storage: {
        event: () => {},
        recordProofAttempt: () => {},
        run: () => assert.fail('no run read'),
      },
      swarmRuntime: { persistSwarmLead: bindSwarmLeadPersistence(store, store.run(runId), []) },
    })
    const kernel = createSeamKernelPort(
      { runId, seam, counters: new Map(), bump: () => {} },
      async () => assert.fail('no send expected'),
      [ORIGIN],
      [],
    )
    const emitter = new SourceLeadEmitter({
      rt: { kernel } as unknown as MinimalSwarmRuntime,
      board: new SwarmBoard(),
      workerId: 'w1',
      area: 'src/views',
      role: { kind: 'subworker', duty: 'prover', brief: 'read config' },
      plane: hostOnlyPlaneOf(tmpdir()),
      ledger: { sourceRoutes: new SourceRouteSink() },
    })
    const json = 'fixturejsonvalueQ1'
    const dq = 'fixturedqvalueQ2'
    const sq = 'fixturesqvalueQ3'
    emitter.finalReply(
      `response leaked {"api_key": "${json}"} and password="${dq}" and secret='${sq}' near <form>`,
    )
    const bodies = store
      .listBoardMessages(runId, {})
      .filter(r => r.kind === 'lead')
      .map(r => r.body)
    assert.equal(bodies.length, 1)
    const body = bodies[0]!
    for (const value of [json, dq, sq])
      assert.ok(!body.includes(value), `${value} persisted: ${body}`)
    assert.ok(body.includes('[redacted]'), body)
    assert.ok(body.includes('&lt;form&gt;'), 'markup excerpt still encoded as inert text')
  })
})
