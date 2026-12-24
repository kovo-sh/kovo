/**
 * `kovo-run --prove ... --parent-receipt <id[,id]>` host-validated lineage (C82 W1-E):
 *   1. the CLI grammar parses distinct trimmed ids into the REQUIRED `parentReceiptIds` (`[]` when absent) and fails
 *      closed on an empty list entry or on an explore run;
 *   2. the seam escalation port refuses a proof citing a receipt this run never confirmed BEFORE any round
 *      (`invalid_parent_receipt`, `preflightRefused`, rendered exit 2); a confirmed parent passes and counts
 *      `finding.chain_promoted`;
 *   3. the real FindingSink resolves parents against THIS run's confirmed findings: a valid floor parent persists
 *      `parentFindingIds` + `chain_from_floor`; a forged or cross-run id throws `invalid_parent_receipt` and persists
 *      nothing (lineage never reaches the confirmation kernel).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { eq } from 'drizzle-orm'
import type {
  ExploreScriptOutcome,
  KernelExploreInput,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  kovoRunRouteUsageError,
  parseKovoRunArgv,
  renderProveRun,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { createConfirmedEscalation } from '../src/server/engine/coding-swarm/seam-confirmed-escalation.ts'
import * as tables from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { proveReq } from './helpers/prove-render-req.ts'

const ORIGIN = 'http://127.0.0.1:4482'

test('grammar: --parent-receipt parses distinct trimmed ids; absent = []; empty entry / explore fail closed', () => {
  const parsed = parseKovoRunArgv(['--prove', 'bola', '--parent-receipt', 'f-1, f-2,f-1'])
  assert.equal(typeof parsed, 'object')
  assert.deepEqual((parsed as { parentReceiptIds: readonly string[] }).parentReceiptIds, [
    'f-1',
    'f-2',
  ])
  const bare = parseKovoRunArgv(['--prove', 'bola'])
  assert.deepEqual((bare as { parentReceiptIds: readonly string[] }).parentReceiptIds, [])
  const empty = parseKovoRunArgv(['--prove', 'bola', '--parent-receipt', 'f-1,,f-2'])
  assert.equal(typeof empty, 'string')
  assert.equal(JSON.parse(empty as string).error, 'usage_error')
  assert.match(String(empty), /--parent-receipt needs comma-separated receipt ids/)
  // A flagless call defers its proof-only flags to the route its script takes: an explore script refuses them.
  const explore = parseKovoRunArgv(['--parent-receipt', 'f-1'])
  assert.equal(typeof explore, 'object')
  const why = kovoRunRouteUsageError(explore as Exclude<typeof explore, string>, 'explore')
  assert.match(String(why), /--parent-receipt is only valid in proof mode \(--oracle <o>/)
  assert.equal(
    kovoRunRouteUsageError(explore as Exclude<typeof explore, string>, 'prove_inline'),
    null,
  )
})

const confirmedOutcome = (receiptId: string): ProofScriptOutcome => ({
  confirmed: true,
  oracle: 'bola',
  round: 2,
  pathTemplate: '/v1/items/:id',
  receiptId,
})

function escalationPort() {
  const counters = new Map<string, number>()
  const calls: ProofScriptInput[] = []
  const queue: ProofScriptOutcome[] = []
  const explores: ExploreScriptOutcome[] = []
  const port = createConfirmedEscalation({
    bump: name => counters.set(name, (counters.get(name) ?? 0) + 1),
    roleDenials: () => [],
    obligations: () => [],
    runway: () => ({ spendUsd: 0, budgetUsd: null, elapsedSec: 0, remainingSec: null }),
    responseBodyOf: () => null,
  })
  const kernel = port.observeKernel({
    prove: async () => ({ confirmed: false, oracle: 'bola', reasonCode: 'kernel_rejected' }),
    runProofScript: async (input: ProofScriptInput) => {
      calls.push(input)
      return queue.shift()!
    },
    runExploreScript: async (_i: KernelExploreInput) => explores.shift()!,
  })
  return { kernel, counters, calls, queue, explores, dispose: () => port.dispose() }
}

test('seam preflight: a never-confirmed parent is refused before any round (exit 2); a confirmed one chains', async () => {
  const p = escalationPort()
  const forged = await p.kernel.runProofScript({
    oracle: 'bola',
    script: 's',
    parentReceiptIds: ['forged-id'],
  })
  assert.equal(p.calls.length, 0, 'no round ran: zero requests')
  assert.equal(forged.confirmed, false)
  assert.equal(forged.reasonCode, 'invalid_parent_receipt')
  assert.equal(forged.preflightRefused, true)
  const rendered = renderProveRun(proveReq('bola'), forged, new KovoRunRecipeCards())
  assert.equal(rendered.exitCode, 2)
  assert.equal(rendered.confirmed, false)

  p.queue.push(confirmedOutcome('finding-parent'))
  const parent = await p.kernel.runProofScript({ oracle: 'bola', script: 's' })
  assert.equal(parent.confirmed, true)
  assert.equal(p.counters.get('finding.chain_promoted'), undefined)

  p.queue.push(confirmedOutcome('finding-child'))
  const child = await p.kernel.runProofScript({
    oracle: 'bola',
    script: 's',
    parentReceiptIds: ['finding-parent'],
  })
  assert.equal(p.calls.length, 2)
  assert.deepEqual(
    p.calls[1]!.parentReceiptIds,
    ['finding-parent'],
    'lineage reaches the kernel port verbatim',
  )
  assert.equal(child.confirmed, true)
  assert.equal(child.escalation?.siblingReceipts, 1)
  assert.equal(p.counters.get('finding.chain_promoted'), 1)
  assert.equal(p.counters.get('kernel.invalid_parent_receipt'), 1)
  p.dispose()
  const afterClose = await p.kernel.runProofScript({
    oracle: 'bola',
    script: 's',
    parentReceiptIds: ['finding-parent'],
  })
  assert.equal(afterClose.reasonCode, 'invalid_parent_receipt', 'per-run memory released at close')
})

test('seam preflight: host-side confirmations (explore auto-matrix, auto refused-then-done) are valid parents', async () => {
  const p = escalationPort()
  p.explores.push({
    ok: true,
    exitCode: 0,
    consoleLines: [],
    notes: [],
    exchanges: [],
    browserExchanges: 0,
    autoSettle: { kind: 'none' },
    autoMatrix: [
      {
        owner: 'alice',
        replay: { trigger: 'canary_bytes', headers: {} },
        url: `${ORIGIN}/v1/items/1`,
        endpoint: `GET ${ORIGIN}/v1/items/{id}`,
        verdict: { kind: 'confirmed', oracle: 'tenancy_canary', receiptId: 'finding-auto' },
      },
    ],
  })
  await p.kernel.runExploreScript({
    script: 's',
    autoMatrix: { kind: 'ungated', reason: 'no_engine_stop_gate' },
  })
  p.queue.push({
    confirmed: false,
    oracle: 'bola',
    round: 1,
    reasonCode: 'kernel_rejected',
    autoRefusedThenDone: [
      {
        endpoint: `POST ${ORIGIN}/v1/items`,
        actor: 'bob',
        readbackPersona: 'carol',
        verdict: { kind: 'persisted', findingId: 'finding-rtd', oracle: 'intra_tenant_rbac' },
      },
    ],
  })
  await p.kernel.runProofScript({ oracle: 'bola', script: 's' })
  p.queue.push(confirmedOutcome('finding-child'))
  const child = await p.kernel.runProofScript({
    oracle: 'bola',
    script: 's',
    parentReceiptIds: ['finding-auto', 'finding-rtd'],
  })
  assert.equal(child.preflightRefused, undefined, 'host-side receipts are confirmed parents')
  assert.equal(child.confirmed, true)
  assert.equal(child.escalation?.siblingReceipts, 2)
  assert.equal(p.counters.get('finding.chain_promoted'), 1)
  assert.equal(p.counters.get('kernel.invalid_parent_receipt'), undefined)
})

async function approvedRun(storage: Store) {
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'lineage', 'test')
  return { run, assignment }
}

function kernelOutcome(
  path: string,
  cwe: string,
  parentReceiptIds?: readonly string[],
): ConfirmedOutcome {
  const receipt = {
    receipt: {
      vulnClass: 'bola',
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: path },
      exchangeIds: ['ex_1'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: '200',
    },
    verification: {
      confirmed: true,
      vulnClass: 'bola',
      rule: 'tenancy_canary',
      reason: 'confirmed',
      observed: '200',
      expected: '404',
    },
  } as unknown as ConfirmedOutcome['receipt']
  return {
    kind: 'kernel',
    origin: ORIGIN,
    method: 'GET',
    path,
    vulnClass: 'bola',
    sourceOrigins: [ORIGIN],
    receipt,
    artifact: { title: `kernel · GET ${path}`, payload: { path } },
    replaySpec: {
      version: 1,
      kind: 'http_chain',
      origin: ORIGIN,
      title: 'replay',
      category: 'broken-access-control',
      cwe,
      severity: 'medium',
      severityRationale: 'r',
      impact: 'r',
      remediation: 'r',
      recheckInstructions: 'r',
      assertionsJq: '.status == 200',
      spaCatchallControl: false,
      steps: [
        {
          id: 'probe-1',
          role: 'probe',
          description: 'terminal',
          request: { origin: ORIGIN, method: 'GET', pathAndQuery: path, followRedirects: false },
        },
      ],
    } as unknown as ConfirmedOutcome['replaySpec'],
    ...(parentReceiptIds ? { parentReceiptIds } : {}),
    finding: {
      title: `Cross-tenant read on ${path}`,
      status: 'confirmed',
      severity: 'medium',
      reason: 'r',
      remediation: 'r',
      impact: 'r',
      recheck: 'r',
      category: 'broken-access-control',
      cwe,
      confidence: 'high',
      verification: 'v',
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
    },
  }
}

test('FindingSink: floor parent -> parentFindingIds + chain_from_floor; forged / cross-run -> invalid_parent_receipt', async t => {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-c82-lineage-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const a = await approvedRun(storage)
  const b = await approvedRun(storage)
  const sinkA = createRecordingFindingSink({ storage, run: a.run, assignment: a.assignment }).sink
  const sinkB = createRecordingFindingSink({ storage, run: b.run, assignment: b.assignment }).sink
  const rowOf = (id: string) =>
    storage.db.select().from(tables.findings).where(eq(tables.findings.id, id)).get()!

  const parent = sinkA.confirm(kernelOutcome('/v1/alpha/items', 'CWE-639'))
  // The deterministic floor's own confirmation: provenance `floor` (the sink itself never mints it).
  storage.db
    .update(tables.findings)
    .set({ provenance: 'floor' })
    .where(eq(tables.findings.id, parent.findingId))
    .run()
  const child = sinkA.confirm(kernelOutcome('/v1/bravo/export', 'CWE-284', [parent.findingId]))
  assert.equal(child.created, true)
  assert.deepEqual(rowOf(child.findingId).parentFindingIds, [parent.findingId])
  assert.equal(rowOf(child.findingId).provenance, 'chain_from_floor')

  const foreign = sinkB.confirm(kernelOutcome('/v1/charlie/items', 'CWE-639'))
  const before = storage.queryFindings(a.run.id).length
  for (const bad of [
    ['forged-receipt'],
    [foreign.findingId],
    [parent.findingId, 'forged-receipt'],
  ]) {
    assert.throws(
      () => sinkA.confirm(kernelOutcome('/v1/delta/items', 'CWE-285', bad)),
      (err: Error & { code?: string }) => err.code === 'invalid_parent_receipt',
    )
  }
  assert.equal(storage.queryFindings(a.run.id).length, before, 'a refused lineage persists nothing')
  const plain = sinkA.confirm(kernelOutcome('/v1/echo/items', 'CWE-285'))
  assert.equal(rowOf(plain.findingId).parentFindingIds, null)
  assert.equal(rowOf(plain.findingId).provenance, 'agent_only')
})
