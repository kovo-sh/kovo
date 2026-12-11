/**
 * v8 verify-RPC end-to-end, SDK RPC, and phase-A overlap suites.
 *
 * Consolidated domain suite (test-suite v2): each `describe` block below is one former
 * `tests/<name>.test.ts` file, carried over verbatim with its module-scope helpers, constants, and
 * fixtures scoped inside the block so the merged suites share no symbols.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { dirname, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
} from '../src/server/composite-receipt.ts'
import { Execution } from '../src/server/execution.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import type { WorkerBackend, WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { Run } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('v8-fix-rpc-e2e-bugs', async () => {
  /**
   * Regression suite for the 3 engine bugs uncovered by full-stack RPC E2E verification:
   *  1. `verify-rpc.ts` (`handleCompositeVerify`): `chainId` and `route` scrubbed before
   *     `recordCompositeVerification` so `TranscriptStore` record and returned `claim` match
   *     under `evaluateClaim` even when `chainId`/`route` embeds a sealed value or persona secret.
   *  2. `composite-receipt.ts` (`dispatchDefaultV8Oracle` for `cross_surface_pivot`):
   *     source hops receive outgoing `async_pivot_binding` / `state_transition_binding`
   *     correlation tokens so default dispatch (without explicit `oracleInput`) passes.
   *  3. `redact.ts`: camelCase secret JSON keys (`vaultToken`, `downloadToken`, `signingKey`,
   *     `accessToken`, etc.) are redacted while preserving valid JSON and benign fields
   *     (`tokenType`, `tokenCount`, `secretCount`, `maxTokens`, `csrf`, `null`, nested objects).
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const MEMBER_A_BEARER = 'member_a_fixture_bearer_99887766'
  const VAULT_TOKEN = 'vault_tok_camel_445566778899'
  const DOWNLOAD_TOKEN = 'download_tok_camel_1122334455'
  const SIGNING_KEY = 'signing_key_camel_aabbccddeeff'
  const ACCESS_TOKEN = 'access_tok_camel_556677889900'
  const SEALED_ORDER_ID = 'ord_sealed_778899aabb'

  function jsonRes(res: ServerResponse, status: number, value: unknown): void {
    const body = JSON.stringify(value)
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
    res.end(body)
  }

  const fixture = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const auth = typeof req.headers.authorization === 'string' ? req.headers.authorization : ''

    if (url.pathname === '/v1/camel-secrets' && req.method === 'GET') {
      return jsonRes(res, 200, {
        vaultToken: VAULT_TOKEN,
        downloadToken: DOWNLOAD_TOKEN,
        signingKey: SIGNING_KEY,
        accessToken: ACCESS_TOKEN,
        tokenType: 'Bearer',
        tokenCount: 4,
        secretCount: 2,
        maxTokens: 4096,
        csrf: 'public-csrf-marker',
        nullableToken: null,
        nested: { token: { type: 'string' } },
      })
    }

    if (url.pathname === '/v1/orders' && req.method === 'POST') {
      if (auth !== `Bearer ${MEMBER_A_BEARER}`) return jsonRes(res, 401, { error: 'auth required' })
      return jsonRes(res, 201, { orderId: SEALED_ORDER_ID, owner: 'org_a' })
    }

    if (url.pathname === `/v1/orders/${SEALED_ORDER_ID}/export` && req.method === 'GET') {
      if (req.headers['x-vault-token'] === VAULT_TOKEN) {
        return jsonRes(res, 200, { tenant: 'org_b', orderId: SEALED_ORDER_ID, exportedData: 'foreign-tenant-ledger-row' })
      }
      return jsonRes(res, 403, { error: 'forbidden' })
    }

    if (url.pathname === '/v1/signed-ping' && req.method === 'GET') {
      // Accepts only the real HMAC over 'hello-world' under SIGNING_KEY (proves the sealed key is the raw secret).
      const expected = createHmac('sha256', SIGNING_KEY).update('hello-world').digest('hex')
      if (req.headers['x-signature'] === expected) return jsonRes(res, 200, { ok: true })
      return jsonRes(res, 403, { error: 'bad signature' })
    }

    return jsonRes(res, 404, { error: 'not_found' })
  })

  const port = await new Promise<number>((resolvePort, reject) => {
    fixture.once('error', reject)
    fixture.listen(0, '127.0.0.1', () => {
      const addr = fixture.address()
      if (!addr || typeof addr === 'string') reject(new Error('no port'))
      else resolvePort(addr.port)
    })
  })
  const origin = `http://127.0.0.1:${port}`
  test.after(() => new Promise<void>(r => { fixture.closeAllConnections(); fixture.close(() => r()) }))

  // ============================================================================
  // 2. Bug 2: Default cross_surface_pivot dispatch with async_pivot & state_transition
  // ============================================================================

  const ORACLE_SIGNING_KEY = 'fix-rpc-e2e-composite-signing-key-0123456789'

  function makeStep(overrides: Partial<ImpactStep> & { id: string }): ImpactStep {
    return {
      arm: 'probe',
      method: 'POST',
      route: '/v1/step',
      pathAndQuery: '/v1/step',
      status: 200,
      actor: { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: 'lax' },
      body: JSON.stringify({ ok: true, tenant: 'org_b', data: 'cross-tenant-record' }),
      json: { ok: true, tenant: 'org_b', data: 'cross-tenant-record' },
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      durationMs: 4,
      ...overrides,
    }
  }

  function makeSignedTranscript(entries: HostTranscriptEntry[], asyncPollRecords?: HostSignedTranscript['asyncPollRecords']): HostSignedTranscript {
    return {
      entries: entries.map(e => ({ ...e, hostSignature: signHostRecord(e, ORACLE_SIGNING_KEY) })),
      ...(asyncPollRecords ? { asyncPollRecords: asyncPollRecords.map(p => ({ ...p, hostSignature: signHostRecord(p, ORACLE_SIGNING_KEY) })) } : {}),
    }
  }

  test('Bug 2a: default cross_surface_pivot dispatch succeeds for 4-hop chain with async_pivot_binding without explicit oracleInput', () => {
    const corrId = 'job_pivot_7741'
    const capSign = 'cap:hop_1:sign_key'
    const capDl = 'cap:hop_3:dl_tok'
    const dlDigest = sha256Hex('dl-artifact-7741')

    const exCtrl: HostTranscriptEntry = {
      exchangeId: 'gx-ctrl-term',
      timestampMs: 900,
      actorPersona: 'member_a',
      cleanSession: true,
      step: makeStep({
        id: 'gx-ctrl-term', arm: 'control', method: 'GET', route: '/v1/storage/export', pathAndQuery: '/v1/storage/export',
        status: 403, body: '{"error":"forbidden"}', json: { error: 'forbidden' },
      }),
    }
    const ex1: HostTranscriptEntry = {
      exchangeId: 'gx-hop-1',
      timestampMs: 1000,
      actorPersona: 'member_a',
      emittedCapabilities: [capSign],
      step: makeStep({
        id: 'gx-hop-1', method: 'GET', route: '/v1/keys', pathAndQuery: '/v1/keys',
        body: '{"key":"[redacted]"}', json: { key: '[redacted]' },
      }),
    }
    const ex2: HostTranscriptEntry = {
      exchangeId: 'gx-hop-2',
      timestampMs: 1100,
      actorPersona: 'member_a',
      correlationIds: [corrId],
      cryptoAttestations: [{ derivedFromCapabilityId: capSign, alg: 'HS256', artifactDigest: sha256Hex('sig-2'), timestampMs: 1100 }],
      step: makeStep({
        id: 'gx-hop-2', method: 'POST', route: '/v1/webhooks/dispatch', pathAndQuery: '/v1/webhooks/dispatch',
        status: 202, body: JSON.stringify({ accepted: true, jobId: corrId }), json: { accepted: true, jobId: corrId },
      }),
    }
    const ex3: HostTranscriptEntry = {
      exchangeId: 'gx-hop-3',
      timestampMs: 1300,
      actorPersona: 'member_a',
      correlationIds: [corrId],
      emittedCapabilities: [capDl],
      observedResponseDigests: [dlDigest],
      step: makeStep({
        id: 'gx-hop-3', method: 'GET', route: `/v1/jobs/${corrId}`, pathAndQuery: `/v1/jobs/${corrId}`,
        status: 200, body: JSON.stringify({ status: 'ready', jobId: corrId, downloadToken: '[redacted]' }),
        json: { status: 'ready', jobId: corrId, downloadToken: '[redacted]' },
      }),
    }
    const ex4: HostTranscriptEntry = {
      exchangeId: 'gx-hop-4',
      timestampMs: 1400,
      actorPersona: 'member_a',
      consumedCapabilities: [capDl],
      step: makeStep({
        id: 'gx-hop-4', method: 'GET', route: '/v1/storage/export', pathAndQuery: '/v1/storage/export',
        status: 200, body: JSON.stringify({ tenant: 'org_b', records: [{ id: 'rec-1', secret: 'victim-row' }] }),
        json: { tenant: 'org_b', records: [{ id: 'rec-1', secret: 'victim-row' }] },
      }),
    }

    const transcript = makeSignedTranscript([exCtrl, ex1, ex2, ex3, ex4], [{
      id: 'poll-1',
      triggerExchangeId: 'gx-hop-2',
      tTriggerMs: 1100,
      tObservedMs: 1300,
      converged: true,
      correlationIds: [corrId],
      emittedCapabilities: [capDl],
    }])

    const receipt: CompositeProofReceipt = {
      chainId: 'chain-cross-surface-async',
      terminalVulnClass: 'cross_surface_pivot',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin, method: 'GET', pathAndQuery: '/v1/keys' }, exchangeIds: ['gx-hop-1'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [capSign], consumedCapabilities: [], claimedDelta: 'Obtained signing key' },
        { hopId: 'hop_2', surface: 'webhook', target: { origin, method: 'POST', pathAndQuery: '/v1/webhooks/dispatch' }, exchangeIds: ['gx-hop-2'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [], consumedCapabilities: [], claimedDelta: 'Triggered signed webhook job' },
        { hopId: 'hop_3', surface: 'async_job', target: { origin, method: 'GET', pathAndQuery: `/v1/jobs/${corrId}` }, exchangeIds: ['gx-hop-3'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [capDl], consumedCapabilities: [], claimedDelta: 'Polled async job completion' },
        { hopId: 'hop_4', surface: 'storage', target: { origin, method: 'GET', pathAndQuery: '/v1/storage/export' }, exchangeIds: ['gx-hop-4'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [], consumedCapabilities: [capDl], claimedDelta: 'Exfiltrated foreign tenant storage export' },
      ],
      causalEdges: [
        { kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: capSign, alg: 'HS256' },
        { kind: 'async_pivot_binding', fromHopId: 'hop_2', toHopId: 'hop_3', correlationId: corrId, channel: 'poll_convergence', pollRecordId: 'poll-1' },
        { kind: 'value_binding', fromHopId: 'hop_3', toHopId: 'hop_4', capabilityHandle: capDl },
      ],
      terminalImpact: {
        terminalHopId: 'hop_4',
        terminalExchangeId: 'gx-hop-4',
        claimedImpact: 'Cross-surface async pivot exposed foreign tenant storage export records',
        summary: 'Cross-surface async pivot exposed foreign tenant storage export records',
        preChainControlExchangeIds: ['gx-ctrl-term'],
        postChainReadbackExchangeIds: [],
        // Deliberately omit oracleInput to exercise dispatchDefaultV8Oracle!
      },
      replayMode: 'fresh_clean_replay',
    }

    const verdict = verifyCompositeReceipt(receipt, transcript, { signingKey: ORACLE_SIGNING_KEY })
    assert.equal(verdict.confirmed, true, `expected default cross_surface_pivot dispatch to pass, got: ${verdict.reason}`)
    assert.equal(verdict.terminalOracleFamily, 'cross_surface_pivot')
  })

  test('Bug 2b: default cross_surface_pivot dispatch rejects label-only same-origin state_transition_binding chain without explicit oracleInput', () => {
    const entityId = 'ent_pivot_505'
    const exAbl: HostTranscriptEntry = {
      exchangeId: 'gx-abl-ctrl',
      timestampMs: 900,
      actorPersona: 'member_a',
      cleanSession: true,
      replayAttempt: 'ablation_control',
      entityId,
      step: makeStep({
        id: 'gx-abl-ctrl', arm: 'control', method: 'GET', route: `/v1/storage/${entityId}`, pathAndQuery: `/v1/storage/${entityId}`,
        status: 403, body: '{"error":"forbidden"}', json: { error: 'forbidden' },
      }),
    }
    const ex1: HostTranscriptEntry = {
      exchangeId: 'gx-st-1',
      timestampMs: 1000,
      actorPersona: 'member_a',
      entityId,
      step: makeStep({
        id: 'gx-st-1', method: 'POST', route: `/v1/acl/${entityId}`, pathAndQuery: `/v1/acl/${entityId}`,
        status: 200, body: JSON.stringify({ updated: true, entityId }), json: { updated: true, entityId },
      }),
    }
    const ex2: HostTranscriptEntry = {
      exchangeId: 'gx-st-2',
      timestampMs: 1200,
      actorPersona: 'member_a',
      entityId,
      step: makeStep({
        id: 'gx-st-2', method: 'GET', route: `/v1/storage/${entityId}`, pathAndQuery: `/v1/storage/${entityId}`,
        status: 200, body: JSON.stringify({ tenant: 'org_b', entityId, content: 'cross-tenant-blob' }),
        json: { tenant: 'org_b', entityId, content: 'cross-tenant-blob' },
      }),
    }

    const transcript = makeSignedTranscript([exAbl, ex1, ex2])
    const receipt: CompositeProofReceipt = {
      chainId: 'chain-cross-surface-state',
      terminalVulnClass: 'cross_surface_pivot',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin, method: 'POST', pathAndQuery: `/v1/acl/${entityId}` }, exchangeIds: ['gx-st-1'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [], consumedCapabilities: [], entityId, claimedDelta: 'Mutated ACL state for entity' },
        { hopId: 'hop_2', surface: 'storage', target: { origin, method: 'GET', pathAndQuery: `/v1/storage/${entityId}` }, exchangeIds: ['gx-st-2'], oobEventIds: [], browserTraceIds: [], producedCapabilities: [], consumedCapabilities: [], entityId, claimedDelta: 'Read foreign tenant storage blob after ACL mutation' },
      ],
      causalEdges: [
        { kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId, ablationExchangeIds: ['gx-abl-ctrl'] },
      ],
      terminalImpact: {
        terminalHopId: 'hop_2',
        terminalExchangeId: 'gx-st-2',
        claimedImpact: 'Cross-surface state transition exposed foreign tenant storage entity',
        summary: 'Cross-surface state transition exposed foreign tenant storage entity',
        preChainControlExchangeIds: ['gx-abl-ctrl'],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }

    const verdict = verifyCompositeReceipt(receipt, transcript, { signingKey: ORACLE_SIGNING_KEY })
    // R3-05 review (Verdict-flip): both hops are plain same-origin HTTP; the `storage` label is worker-declared with
    // no host-evidenced distinct surface, so the cross_surface_pivot DAG alias must fail closed.
    assert.equal(verdict.confirmed, false, `expected label-only cross_surface_pivot to fail closed, got: ${verdict.reason}`)
    assert.match(verdict.reason, /single_host_surface_not_cross_surface_pivot/)
  })
})

describe('no-llm-sole-matrix-sweep-path', async () => {
  /**
   * DEL-LEGACY-VERIFY-52K W0B: `--no-llm` drives the SAME coding-swarm verifier as agentic runs, bound
   * `disabled_no_llm` (the deterministic `coding-prove` floor). Proves (zero Docker, real SQLite `Store`, real
   * `Execution` scheduler tick): a `deterministicOnly` run in `investigation` is routed to that floor regardless of
   * the retired `KOVO_V10_MATRIX_SWEEP` flag, runs to `complete`, and never emits legacy `deterministic_engine.*`
   * lane events or the retired `v10.matrix_sweep.*` stage.
   */

  const ORIGIN_API = 'http://api.nollm-route.test:8081'

  function stubBackend(): WorkerBackend {
    return {
      async run() { return { exitCode: 0, stdout: '{}', stderr: '', outputs: {} } },
      async openSession(): Promise<WorkerSession> {
        return {
          stage: async name => `/evidence/${name}`,
          exec: async () => ({ exitCode: 0, stdout: '', stderr: '', outputs: {} }),
          runScript: async req => ({ runtime: req.runtime, exitCode: 0, stdout: '', stderr: '', durationMs: 1, timedOut: false }),
          verifyStaticAst: async req => ({ verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }),
          close: async () => undefined,
        }
      },
      async verifyStaticAst(_aid, req) {
        return { verified: false, engine: req.engine, repo: req.repo, file: req.file, startLine: req.startLine, endLine: req.endLine, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
      },
    }
  }

  test('--no-llm investigation runs the unified coding-prove floor even with KOVO_V10_MATRIX_SWEEP=0 (no legacy sweep)', async (t) => {
    await withEnv({ KOVO_V10_MATRIX_SWEEP: '0' }, async () => {
      const { storage } = makeStore(t)
      const { runId } = await setupApprovedRun(storage, { seeds: [ORIGIN_API], tier: 2 })
      storage.updateRun(runId, { phase: 'investigation', status: 'running' })

      const fastBroker = new RequestBroker({
        resolve: async () => [{ address: '127.0.0.1', family: 4 }],
        transport: async () => ({ status: 404, headers: { 'content-type': 'application/json' }, body: '{}' }),
      })
      const noLlmExec = new Execution(storage, { deterministicOnly: true, backend: stubBackend(), broker: fastBroker })
      t.after(() => noLlmExec.stop())
      // The routing decision is under test, not Phase-0 discovery: skip the live crawl.
      const planner = (noLlmExec as unknown as { reconPlanner: { prepareRunForV9: (run: Run, task: unknown) => Promise<Run> } }).reconPlanner
      planner.prepareRunForV9 = async run => storage.run(run.id)

      noLlmExec.wake()
      const deadline = Date.now() + 15_000
      while (storage.run(runId).status === 'running') {
        if (Date.now() > deadline) throw new Error('--no-llm run did not settle')
        await delay(20)
      }

      assert.equal(storage.run(runId).status, 'complete', '--no-llm must complete through the coding-prove floor')
      assert.ok(
        storage.workerList(runId).some(w => w.title === 'Kovo Swarm deterministic floor (--no-llm)' && w.status === 'complete'),
        '--no-llm must claim the coding-prove floor worker even when KOVO_V10_MATRIX_SWEEP=0',
      )
      const kinds = storage.eventsAfter(runId, 0).map(e => e.kind)
      assert.equal(kinds.filter(k => k === 'v9.option7.llm_unbound').length, 1, '--no-llm binds no seam LLM port')
      assert.equal(kinds.filter(k => k.startsWith('v10.matrix_sweep.')).length, 0, 'the retired $0 sweep never runs')
      assert.equal(kinds.filter(k => k.startsWith('deterministic_engine.')).length, 0, 'legacy floor-lane events must never fire')
      assert.equal(kinds.filter(k => k === 'threat_model.failed').length, 0)
    })
  })
})
