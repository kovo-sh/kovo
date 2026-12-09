/**
 * C45-S07 Rung-1: a legacy host-persisted `agentScript` replay envelope is a pre-C42 record. Its fix retest settles
 * `inconclusive` (never `fixed`, never `reproduced`) without touching the broker or the worker backend; only a
 * persisted coding-prove artifact (`retestPersistedProveArtifact`, Gate-6) can re-execute. Also pins the decoupling
 * of the golden kernel corpus and the exec-verify ledger helpers from the legacy compiler / RPC / script trees.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { retestReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4498'
const LEGACY_REASON_RE = /legacy_record_without_prove_artifact/

function agentScriptSpec(): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin: ORIGIN,
    title: 'Legacy agent script proof',
    category: 'bola',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'Legacy agent-script record rationale.',
    impact: 'Cross-tenant object read',
    remediation: 'Scope the lookup to the caller tenant',
    recheckInstructions: 'Re-run the persisted proof',
    assertionsJq: '{ controlPassed: true, confirmed: true, observed: "ok", expected: "ok" }',
    steps: [
      {
        id: 'c',
        role: 'control',
        description: 'c',
        request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/x', followRedirects: false },
      },
      {
        id: 'p',
        role: 'probe',
        description: 'p',
        request: { origin: ORIGIN, method: 'GET', pathAndQuery: '/x', followRedirects: false },
      },
    ],
    agentScript: {
      kind: 'agent_script',
      runtime: 'ts',
      script: 'export default async () => ({ ok: true })',
      scriptSha256: 'a'.repeat(64),
      verdict: 'confirmed',
      exchangeIds: [],
      transcriptDigests: [],
      confirmedAt: Date.now(),
    },
  } as unknown as DeclarativeReplaySpec
}

function harness() {
  const counts = { requests: 0, backend: 0 }
  const broker = new RequestBroker({
    transport: async () => {
      counts.requests += 1
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
  })
  const backend = new Proxy({} as WorkerBackend, {
    get: () => {
      counts.backend += 1
      throw new Error('legacy agent-script retest must never reach the worker backend')
    },
  })
  return {
    counts,
    broker,
    backend,
    grant: makeLabGrant(ORIGIN, { tier: 3 }),
    signal: AbortSignal.timeout(5_000),
  }
}

test('host-persisted legacy agent_script envelope retests inconclusive (never fixed) with zero egress', async () => {
  const h = harness()
  const res = await retestReplaySpec({
    ...h,
    spec: agentScriptSpec(),
    envelopeTrust: 'host_persisted',
  })
  assert.equal(res.verdict, 'inconclusive')
  assert.notEqual(res.verdict, 'fixed')
  assert.equal(res.replay.verdict, 'inconclusive')
  assert.match(res.replay.outcome.reason ?? '', LEGACY_REASON_RE)
  assert.equal(res.replay.evidencePayload.retired, true)
  assert.deepEqual(res.replay.exchanges, [])
  assert.deepEqual(h.counts, { requests: 0, backend: 0 })
})

test('untrusted legacy agent_script envelope is still denied before settling inconclusive', async () => {
  const h = harness()
  const res = await retestReplaySpec({ ...h, spec: agentScriptSpec() })
  assert.equal(res.verdict, 'inconclusive')
  assert.match(res.replay.outcome.reason ?? '', /Untrusted model-supplied agentScript/i)
  assert.deepEqual(h.counts, { requests: 0, backend: 0 })
})

test('decoupled modules import nothing from verify/compiler, verify/rpc or verify/script (parsed import graph)', () => {
  const config = loadResolverConfig(process.cwd())
  const legacy = [
    'src/server/verify/compiler/',
    'src/server/verify/rpc/',
    'src/server/verify/script/',
    'src/server/trace-proof-compiler.ts',
  ]
  for (const rel of [
    'scripts/lib/golden-kernel-corpus.ts',
    'src/server/verify/inline/exec-verify-ledger-sync.ts',
    'src/server/verify/inline/exec-verify-ledger-support.ts',
  ]) {
    const edges = extractResolvedImports(rel, config)
    assert.ok(edges.length > 0, `${rel}: parsed import graph`)
    const hits = edges.filter(
      e => e.resolved !== null && legacy.some(prefix => e.resolved!.startsWith(prefix)),
    )
    assert.deepEqual(
      hits.map(e => `${e.line}:${e.resolved}`),
      [],
      `${rel} must not depend on the legacy compiler / rpc / script trees`,
    )
  }
})
