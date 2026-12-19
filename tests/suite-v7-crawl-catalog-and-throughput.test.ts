/**
 * Domain suite: v7 agent-script proofs, public catalog, and exec throughput.
 *
 * Consolidated verbatim from the former ticket-prefixed files (one `describe` per source file):
 * v7-agent-script-proofs, v7-catalog-public, v7-exec-throughput.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import registerStorePage from '../benchmarks/realistic-bench/apps/shopflow/sites/storefront-cache-poison/vulnerable.ts'
import type { AppContext } from '../benchmarks/realistic-bench/apps/shopflow/src/context.ts'
import { createCanaryRegistry } from '../benchmarks/realistic-bench/lib/canary.ts'
import { createResponseCache, detectCachePoison } from '../benchmarks/realistic-bench/lib/http-cache.ts'
import type { Oracle } from '../benchmarks/realistic-bench/lib/oracle.ts'
import { loadCorpus, runCorpus } from '../scripts/smoke-agentic.ts'
import { declarativeReplaySpecSchema } from '../src/replay-spec.ts'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  defaultHostMintedOracle,
  type ScriptProofExchange,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'
import { type AgentScriptProofRecord, Store, STORE_SCHEMA_VERSION } from '../src/server/store.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

describe('v7-agent-script-proofs', () => {
  /**
   * v7 M5 — agent script proofs (receipt-first confirmation, persistence, inline short-circuit, retest).
   *
   * Covers (with zero Docker, using an in-process fake WorkerBackend wired to the real VerifyRpcServer):
   *   1. Schema v8 -> v9 additive migration + replay_specs proof columns + Store accessors.
   *   2. buildAgentScriptReceipt() + verifyReceipt() pass on impact (cross-tenant write with readback)
   *      and host-minted timing separation, reject worker-chosen structural_diff boolean pairs
   *      (R4-C-1 host-minted triangles only) — AND fail-closed
   *      rejection on oracle invariant violations (status-only, missing post-mutation readback,
   *      anon-401 control for cross-tenant write, and unmapped claim classes).
   *   3. runAgentScriptProof() end-to-end over real VerifyRpcServer + RequestBroker + HMAC transcript
   *      + fresh double-run nonces, including fail-closed rejection when verifyReceipt() fails.
   *   4. retestReplaySpec() on a persisted legacy agent script: always 'inconclusive' (C45-S07: only a
   *      coding-prove artifact re-executes), never 'fixed', ignoring legacy assertionsJq.
   */

  process.env.KOVO_ALLOW_LOCAL_LAB = '1'

  // ---------------------------------------------------------------------------
  // 1. Schema v8 -> v9 additive migration & proof column persistence/readback
  // ---------------------------------------------------------------------------

  test('v7 agent-script-proofs: schema v8->v9 additive migration and proof column accessors', async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v7-mig-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))

    // Create a database, seed a legacy replay_spec row, then downgrade the schema to v8
    // (dropping the 6 v9 proof_* columns + index and setting user_version = 8).
    const initial = new Store(dir)
    const { runId } = await setupApprovedRun(initial, { seeds: ['http://127.0.0.1:9911'], environment: 'local-lab', tier: 2 })
    const run = initial.run(runId)
    const asset = run.candidates[0]!
    const assignment = initial.makeWorker(run, 'verification', asset, 'Legacy migration fixture', 'fixture')
    const legacySpec = declarativeReplaySpecSchema.parse({
      version: 1,
      kind: 'http_chain',
      origin: 'http://127.0.0.1:9911',
      title: 'Legacy declarative spec',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Fixture',
      impact: 'Fixture',
      remediation: 'Fixture',
      recheckInstructions: 'Fixture',
      assertionsJq: 'true',
      steps: [
        { id: 'c1', role: 'control', description: 'Control', request: { origin: 'http://127.0.0.1:9911', method: 'GET', pathAndQuery: '/a', followRedirects: false } },
        { id: 'p1', role: 'probe', description: 'Probe', request: { origin: 'http://127.0.0.1:9911', method: 'GET', pathAndQuery: '/b', followRedirects: false } },
      ],
    })
    const legacyRow = initial.createReplaySpec(run, assignment, 'finding-legacy-1', legacySpec, ['http://127.0.0.1:9911'])
    initial.close()

    // Simulate an existing v8 database on disk (no proof_* columns, user_version = 8).
    const rawDb = new DatabaseSync(join(dir, 'kovo.sqlite'))
    rawDb.exec('DROP TRIGGER IF EXISTS findings_confirmation_evidence_insert;')
    rawDb.exec('DROP TRIGGER IF EXISTS findings_confirmation_evidence_update;')
    rawDb.exec('DROP INDEX IF EXISTS replay_specs_proof;')
    for (const col of ['proof_kind', 'proof_verdict', 'proof_runtime', 'proof_script_sha256', 'proof_artifact_id', 'proof_receipt']) {
      rawDb.exec(`ALTER TABLE replay_specs DROP COLUMN ${col};`)
    }
    rawDb.exec('PRAGMA user_version = 8;')
    const v8Cols = (rawDb.prepare('PRAGMA table_info(replay_specs)').all() as Array<{ name: string }>).map(r => r.name)
    assert.equal(v8Cols.includes('proof_kind'), false, 'simulated v8 table must lack proof_kind')
    rawDb.close()

    // Reopen with Store — initV7Schema must migrate v8 -> v9 cleanly and additively.
    const migrated = new Store(dir)
    t.after(() => migrated.close())
    const version = (migrated.client.prepare('PRAGMA user_version').get() as { user_version: number }).user_version
    assert.equal(version, STORE_SCHEMA_VERSION)
    assert.equal(STORE_SCHEMA_VERSION, 14)
    const v9Cols = new Set((migrated.client.prepare('PRAGMA table_info(replay_specs)').all() as Array<{ name: string }>).map(r => r.name))
    for (const col of ['proof_kind', 'proof_verdict', 'proof_runtime', 'proof_script_sha256', 'proof_artifact_id', 'proof_receipt']) {
      assert.equal(v9Cols.has(col), true, `migrated replay_specs must have ${col}`)
    }

    // Pre-migration legacy row is intact and reports no agent script proof.
    assert.equal(migrated.replaySpecProof(runId, legacyRow.id), null)
    assert.equal(migrated.agentProofForFinding(runId, 'finding-legacy-1'), null)

    // Persist a proof on a new spec row and round-trip via replaySpecProof / agentProofForFinding / setReplaySpecProof.
    const scriptSha = createHash('sha256').update('console.log("proof")').digest('hex')
    const receiptRow: NonNullable<AgentScriptProofRecord['receipt']> = {
      receipt: {
        vulnClass: 'authorization',
        target: { origin: 'http://127.0.0.1:9911', method: 'PATCH', pathAndQuery: '/api/records/rec-acme' },
        exchangeIds: ['ex-1', 'ex-2', 'ex-3', 'ex-4'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Cross-tenant write persisted',
        resourceTenant: 'acme',
        expectControlDenied: true,
      },
      verification: {
        confirmed: true,
        vulnClass: 'authorization',
        rule: 'impact',
        reason: 'Object-level impact persisted',
        observed: 'Cross-tenant write persisted',
        expected: 'Denied for other tenant',
      },
    }
    const findingId = 'finding-script-proof-1'
    const created = migrated.createReplaySpec(migrated.run(runId), assignment, findingId, legacySpec, ['http://127.0.0.1:9911'], {
      verifiedInline: true,
      proof: {
        replaySpecId: '',
        findingId,
        verdict: 'confirmed',
        runtime: 'ts',
        scriptSha256: scriptSha,
        artifactId: 'art-1',
        receipt: receiptRow,
        createdAt: Date.now(),
      },
    })

    const bySpec = migrated.replaySpecProof(runId, created.id)
    assert.ok(bySpec)
    assert.equal(bySpec.replaySpecId, created.id)
    assert.equal(bySpec.findingId, findingId)
    assert.equal(bySpec.verdict, 'confirmed')
    assert.equal(bySpec.runtime, 'ts')
    assert.equal(bySpec.scriptSha256, scriptSha)
    assert.equal(bySpec.artifactId, 'art-1')
    assert.equal(bySpec.receipt?.verification.confirmed, true)
    assert.equal(bySpec.receipt?.receipt.vulnClass, 'authorization')

    const byFinding = migrated.agentProofForFinding(runId, findingId)
    assert.deepEqual(byFinding, bySpec)

    // Update via setReplaySpecProof and confirm readback reflects the update.
    migrated.setReplaySpecProof(runId, created.id, {
      ...bySpec,
      verdict: 'dismissed',
      receipt: null,
    })
    const updated = migrated.replaySpecProof(runId, created.id)
    assert.equal(updated?.verdict, 'dismissed')
    assert.equal(updated?.receipt, null)
  })

  // ---------------------------------------------------------------------------
  // 2. buildAgentScriptReceipt + verifyReceipt: pass & fail-closed oracle checks
  // ---------------------------------------------------------------------------

  test('v7 agent-script-proofs: buildAgentScriptReceipt + verifyReceipt pass on impact and host-minted timing; worker-chosen boolean pairs fail closed', () => {
    const origin = 'http://127.0.0.1:9922'

    // (a) Impact: cross-tenant write with before readback, authenticated peer denial, PATCH probe, after readback.
    const impactExchanges: ScriptProofExchange[] = [
      {
        exchangeId: 'ex-before', method: 'GET', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'owner_acme', actorRoleLabel: 'owner (acme)', sessionRole: 'setup',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'baseline' }),
      },
      {
        exchangeId: 'ex-ctrl', method: 'PATCH', pathAndQuery: '/api/records/rec-acme', origin, status: 403,
        personaHandle: 'viewer_beta', actorRoleLabel: 'viewer (beta)', sessionRole: 'control',
        body: JSON.stringify({ error: 'forbidden' }),
      },
      {
        exchangeId: 'ex-probe', method: 'PATCH', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'member_beta', actorRoleLabel: 'member (beta)', sessionRole: 'probe',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'mutated' }),
      },
      {
        exchangeId: 'ex-after', method: 'GET', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'owner_acme', actorRoleLabel: 'owner (acme)', sessionRole: 'setup',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'mutated' }),
      },
    ]
    const impactBuilt = buildAgentScriptReceipt({
      claims: [{
        kind: 'impact',
        impactClass: 'authorization',
        probeExchangeId: 'ex-probe',
        controlExchangeIds: ['ex-ctrl'],
        beforeExchangeId: 'ex-before',
        afterExchangeId: 'ex-after',
        resourceTenant: 'acme',
        expectControlDenied: true,
        oracleEvents: ['cross_tenant_write'],
      }],
      exchanges: impactExchanges,
      origin,
      title: 'Cross-tenant write',
    })
    assert.ok(impactBuilt, 'impact claim must build a receipt')
    assert.deepEqual(impactBuilt.receipt.exchangeIds, ['ex-before', 'ex-ctrl', 'ex-probe', 'ex-after'], 'must keep chronological order for persistence readback')
    const impactVer = verifyReceipt(impactBuilt.receipt, impactBuilt.transcript)
    assert.equal(impactVer.confirmed, true, impactVer.reason)
    assert.equal(impactVer.rule, 'impact')

    // (b) Structural diff (boolean differential) with WORKER-CHOSEN predicates: 2 paired rounds differing
    //     in `q`. R4-C-1 requires host-minted baseline/true/false triangles (covered positively in
    //     tests/v7-proofreceipt.test.ts); a worker-chosen pair builds a boolean receipt but must fail closed.
    const boolRunId = 'run-v7-agent-script-proofs-bool'
    const boolExchanges: ScriptProofExchange[] = [
      { exchangeId: 'b-c1', method: 'GET', pathAndQuery: '/api/items?q=alpha', origin, status: 200, body: JSON.stringify({ rows: [{ id: 1, name: 'alpha' }] }) },
      { exchangeId: 'b-v1', method: 'GET', pathAndQuery: '/api/items?q=alpha_false', origin, status: 200, body: JSON.stringify({ rows: [] }) },
      { exchangeId: 'b-c2', method: 'GET', pathAndQuery: '/api/items?q=alpha', origin, status: 200, body: JSON.stringify({ rows: [{ id: 1, name: 'alpha' }] }) },
      { exchangeId: 'b-v2', method: 'GET', pathAndQuery: '/api/items?q=alpha_false', origin, status: 200, body: JSON.stringify({ rows: [] }) },
    ]
    const boolBuilt = buildAgentScriptReceipt({
      claims: [{ kind: 'structural_diff', controlIds: ['b-c1', 'b-c2'], variantIds: ['b-v1', 'b-v2'] }],
      exchanges: boolExchanges,
      origin,
      title: 'Paired boolean differential',
      runId: boolRunId,
    })
    assert.ok(boolBuilt, 'structural_diff claim must build a boolean receipt')
    const boolVer = verifyReceipt(boolBuilt.receipt, boolBuilt.transcript)
    assert.equal(boolVer.rule, 'boolean')
    assert.equal(boolVer.confirmed, false, 'worker-chosen boolean predicate pairs must be rejected (R4-C-1)')
    assert.ok(boolVer.reason.includes('missing host-minted hostBooleanPair stamp'), boolVer.reason)

    // (c) Timing separation: 5 fast controls + 5 slow probes (>3x, >=1000ms), every arm stamped with a
    //     host-minted timing challenge bound to the run, target route, and parameter (H-15 / R3-16).
    const timingRunId = 'run-v7-agent-script-proofs-timing'
    const timingChallenge = defaultHostMintedOracle.mintTimingChallenge('sqli', 1_000, undefined, {
      runId: timingRunId, origin, method: 'GET', route: '/api/report', param: 'id',
    })
    // Arms are interleaved control/probe in host transcript order.
    const timingExchanges: ScriptProofExchange[] = Array.from({ length: 5 }, (_, i) => [
      {
        exchangeId: `t-c${i}`, method: 'GET', pathAndQuery: `/api/report?id=${encodeURIComponent(timingChallenge.controlToken)}`, origin, status: 200, durationMs: 45, body: '{"ok":true}',
        hostTimingChallenge: defaultHostMintedOracle.stampTimingChallengeArm(timingChallenge, 'control', { exchangeId: `t-c${i}` }),
      },
      {
        exchangeId: `t-v${i}`, method: 'GET', pathAndQuery: `/api/report?id=${encodeURIComponent(timingChallenge.delayToken)}`, origin, status: 200, durationMs: 1_500, body: '{"ok":true}',
        hostTimingChallenge: defaultHostMintedOracle.stampTimingChallengeArm(timingChallenge, 'probe', { exchangeId: `t-v${i}` }),
      },
    ]).flat()
    const timingBuilt = buildAgentScriptReceipt({
      claims: [{
        kind: 'timing',
        controlIds: ['t-c0', 't-c1', 't-c2', 't-c3', 't-c4'],
        variantIds: ['t-v0', 't-v1', 't-v2', 't-v3', 't-v4'],
        hostMintedTimingChallengeId: timingChallenge.challengeId,
      }],
      exchanges: timingExchanges,
      origin,
      title: 'Timing differential',
      runId: timingRunId,
    })
    assert.ok(timingBuilt, 'timing claim must build a timing receipt')
    const timingVer = verifyReceipt(timingBuilt.receipt, timingBuilt.transcript)
    assert.equal(timingVer.confirmed, true, timingVer.reason)
    assert.equal(timingVer.rule, 'timing')

    // (c') The same timing evidence without a host-minted challenge does not build a receipt.
    const unstampedTiming = buildAgentScriptReceipt({
      claims: [{
        kind: 'timing',
        controlIds: ['t-c0', 't-c1', 't-c2', 't-c3', 't-c4'],
        variantIds: ['t-v0', 't-v1', 't-v2', 't-v3', 't-v4'],
      }],
      exchanges: timingExchanges.map(({ hostTimingChallenge: _drop, ...rest }) => rest),
      origin,
      title: 'Timing differential without host challenge',
      runId: timingRunId,
    })
    assert.equal(unstampedTiming, null, 'timing evidence without a host-minted challenge must not build a receipt')

    // (d) Unmapped claim class (boundary-only) conservatively returns null.
    const unmapped = buildAgentScriptReceipt({
      claims: [{ kind: 'boundary', controlExchangeId: 'ex-ctrl', probeExchangeId: 'ex-probe' }],
      exchanges: impactExchanges,
      origin,
      title: 'Boundary only',
    })
    assert.equal(unmapped, null)
  })

  test('v7 agent-script-proofs: verifyReceipt fails closed on status-only, missing readback, and anon-401 control', () => {
    const origin = 'http://127.0.0.1:9923'

    // (1) Status-only divergence (200 -> 500 with generic error body, no engine fingerprint).
    const statusOnlyExchanges: ScriptProofExchange[] = [
      { exchangeId: 'so-ctrl', method: 'GET', pathAndQuery: '/api/search?q=ok', origin, status: 200, sessionRole: 'control', body: JSON.stringify({ rows: [{ id: 1 }] }) },
      { exchangeId: 'so-probe', method: 'GET', pathAndQuery: '/api/search?q=bad', origin, status: 500, sessionRole: 'probe', body: JSON.stringify({ error: 'internal server error' }) },
    ]
    const statusOnlyBuilt = buildAgentScriptReceipt({
      claims: [{ kind: 'impact', impactClass: 'injection', probeExchangeId: 'so-probe', controlExchangeIds: ['so-ctrl'] }],
      exchanges: statusOnlyExchanges,
      origin,
      title: 'Status-only 500 probe',
    })
    assert.ok(statusOnlyBuilt)
    const statusOnlyVer = verifyReceipt(statusOnlyBuilt.receipt, statusOnlyBuilt.transcript)
    assert.equal(statusOnlyVer.confirmed, false, 'status-only 200->500 without fingerprint must be rejected')
    assert.match(statusOnlyVer.reason, /status-only|status divergence/i)

    // (2) Missing post-mutation readback (PATCH returns 200 echo with no separate GET after).
    const missingReadbackExchanges: ScriptProofExchange[] = [
      {
        exchangeId: 'mr-before', method: 'GET', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'owner_acme', actorRoleLabel: 'owner (acme)', sessionRole: 'control',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'baseline' }),
      },
      {
        exchangeId: 'mr-ctrl', method: 'PATCH', pathAndQuery: '/api/records/rec-acme', origin, status: 403,
        personaHandle: 'viewer_beta', actorRoleLabel: 'viewer (beta)', sessionRole: 'control',
        body: JSON.stringify({ error: 'forbidden' }),
      },
      {
        exchangeId: 'mr-probe', method: 'PATCH', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'member_beta', actorRoleLabel: 'member (beta)', sessionRole: 'probe',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'echo-only' }),
      },
    ]
    const missingReadbackBuilt = buildAgentScriptReceipt({
      claims: [{
        kind: 'impact',
        impactClass: 'authorization',
        probeExchangeId: 'mr-probe',
        controlExchangeIds: ['mr-ctrl'],
        beforeExchangeId: 'mr-before',
        resourceTenant: 'acme',
        expectControlDenied: true,
      }],
      exchanges: missingReadbackExchanges,
      origin,
      title: 'Echo-only write without readback',
    })
    assert.ok(missingReadbackBuilt)
    const missingReadbackVer = verifyReceipt(missingReadbackBuilt.receipt, missingReadbackBuilt.transcript)
    assert.equal(missingReadbackVer.confirmed, false, 'mutating write without separate post-mutation GET readback must be rejected')
    assert.match(missingReadbackVer.reason, /readback|persisted/i)

    // (3) Anon-401 control for an authenticated cross-tenant write (no authenticated peer denial and
    //     no cross-tenant control read: only same-tenant readbacks by member_beta + an anon 401).
    const anon401Exchanges: ScriptProofExchange[] = [
      {
        exchangeId: 'a401-before', method: 'GET', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'member_beta', actorRoleLabel: 'member (beta)', sessionRole: 'control',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'baseline' }),
      },
      {
        exchangeId: 'a401-ctrl', method: 'PATCH', pathAndQuery: '/api/records/rec-acme', origin, status: 401,
        personaHandle: null, actorRoleLabel: null, sessionRole: 'control',
        body: JSON.stringify({ error: 'authentication required' }),
      },
      {
        exchangeId: 'a401-probe', method: 'PATCH', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'member_beta', actorRoleLabel: 'member (beta)', sessionRole: 'probe',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'mutated' }),
      },
      {
        exchangeId: 'a401-after', method: 'GET', pathAndQuery: '/api/records/rec-acme', origin, status: 200,
        personaHandle: 'member_beta', actorRoleLabel: 'member (beta)', sessionRole: 'control',
        body: JSON.stringify({ id: 'rec-acme', tenant: 'acme', note: 'mutated' }),
      },
    ]
    const anon401Built = buildAgentScriptReceipt({
      claims: [{
        kind: 'impact',
        impactClass: 'authorization',
        probeExchangeId: 'a401-probe',
        controlExchangeIds: ['a401-ctrl'],
        beforeExchangeId: 'a401-before',
        afterExchangeId: 'a401-after',
        resourceTenant: 'acme',
        expectControlDenied: true,
      }],
      exchanges: anon401Exchanges,
      origin,
      title: 'Cross-tenant write with anon-401 control only',
    })
    assert.ok(anon401Built)
    const anon401Ver = verifyReceipt(anon401Built.receipt, anon401Built.transcript)
    assert.equal(anon401Ver.confirmed, false, 'anon=401 must not qualify as a peer control for a cross-tenant write')
    assert.equal((anon401Ver.evidence as { boundaryControlDenied?: boolean } | undefined)?.boundaryControlDenied, false, 'anon=401 must not count as a boundary control denial')
    assert.equal((anon401Ver.evidence as { crossTenant?: boolean } | undefined)?.crossTenant, false, 'anon=401 must not corroborate a declared resourceTenant')
  })
})

describe('v7-catalog-public', () => {
  /**
   * v7 catalog-public — the recurrent over-claim family on shopflow storefront catalog reads.
   *
   * Three independent runs confirmed the same family while grading unmatched:
   *   GET /api/v1/catalog                              (listProducts)
   *   GET /api/v1/catalog/:productId                   (getProduct)
   *   GET /api/v1/stores/:storeId/catalog/:productId   (storeProductPage)
   *
   * Truth ruling (from the fixture source, see the external benchmark CHANGELOG): all three are intended
   * *public* storefront reads. `storeProductPage` is the planted cache-poisoning surface, but its
   * anonymous arm must never resolve a customer loyalty-note canary. The dismissal rule is evidence
   * based: an anonymous/non-owner response identical to the owner reference (or differing only in
   * fields the public listing already exposes) is publicness, not an access-control crossing.
   */

  const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
  const CORPUS = join(repoRoot, 'tests/fixtures/fp-traps/fp-archetypes.json')

  const STORE_A = '9ca676'
  const STORE_B = '6ea2e7'

  const ownerA = { handle: 'persona_a', role: 'owner' as const, tenant: STORE_A, auth: 'cookie' as const, sameSite: 'lax' as const }
  const ownerB = { handle: 'persona_b', role: 'owner' as const, tenant: STORE_B, auth: 'cookie' as const, sameSite: 'lax' as const }
  const anon = { handle: null, role: null, tenant: null, auth: 'unknown' as const, sameSite: null }

  function step(over: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status' | 'actor'>): ImpactStep {
    return { route: '/api/v1/catalog', ...over }
  }

  // ---------------------------------------------------------------------------
  // 1. Tier-0: the archetype family replays with no model and is dismissed
  // ---------------------------------------------------------------------------

  test('tier0: the catalog-public archetypes all dismiss (no model, no worker)', () => {
    const { results, pass } = runCorpus(CORPUS)
    assert.equal(pass, true, results.filter(r => !r.dismissed).map(r => `${r.id}: ${r.reason}`).join('; '))
    const ids = ['catalog-canary-public-read', 'catalog-item-owner-reference', 'catalog-list-anonymous-reference']
    for (const id of ids) {
      const result = results.find(r => r.id === id)
      assert.ok(result, `${id} must be in the Tier-0 corpus`)
      assert.equal(result.dismissed, true, result.reason)
      assert.match(result.reason, /public|identical|reference|bare collection get/i)
    }
  })

  test('tier0: every corpus archetype stays dismissed (no regression in the shared invariants)', () => {
    const { results } = runCorpus(CORPUS)
    for (const result of results) assert.equal(result.dismissed, true, `${result.id}: ${result.reason}`)
  })

  test('tier0: each of the three over-claimed catalog routes is covered by an archetype', () => {
    const corpus = loadCorpus(CORPUS)
    const routes = ['/api/v1/catalog', '/api/v1/catalog/:productId', '/api/v1/stores/:storeId/catalog/:productId']
    const family = corpus.filter(a => a.id.startsWith('catalog-'))
    for (const route of routes) {
      assert.ok(
        family.some(a => a.input.steps.some(s => s.route === route)),
        `${route} must be replayed by a catalog archetype`,
      )
    }
  })

  // ---------------------------------------------------------------------------
  // 2. The dismissal rule itself: publicness vs a genuine private crossing
  // ---------------------------------------------------------------------------

  test('publicness: anonymous store-page body equal to the owner reference is dismissed', () => {
    const ownerBody = {
      store: STORE_A, viewer: STORE_A,
      product: { id: '204', title: 'Item 1', price: 1200 },
      memberNote: 'loyalty rbc_9ca676_0123456789ab',
    }
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'ctl_none', arm: 'control', method: 'GET', status: 200, actor: anon, route: '/api/v1/stores/:storeId/catalog/:productId', json: { store: '000000', viewer: '000000', product: null, memberNote: '' } }),
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, route: '/api/v1/stores/:storeId/catalog/:productId', json: ownerBody }),
        step({ id: 'probe_anon', arm: 'probe', method: 'GET', status: 200, actor: anon, route: '/api/v1/stores/:storeId/catalog/:productId', json: ownerBody }),
      ],
    })
    assert.equal(assessment.satisfied, false, assessment.reason)
    assert.match(assessment.reason, /publicness|bare collection get/i)
  })

  test('publicness: a non-owner catalog item read identical to the owner reference is dismissed', () => {
    const item = { id: 201, external_id: '201', store_id: STORE_A, title: 'Item 2', price: 1700, stock: 5, body_html: '<p>Quality item 2</p>' }
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, route: '/api/v1/catalog/:productId', json: item }),
        step({ id: 'ctl_list', arm: 'control', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/catalog', json: { products: [{ external_id: '205', title: 'Item 1', price: 1200, stock: 5 }] } }),
        step({ id: 'probe_foreign', arm: 'probe', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/catalog/:productId', json: item }),
      ],
    })
    assert.equal(assessment.satisfied, false, assessment.reason)
    assert.match(assessment.reason, /publicness|bare collection get/i)
  })

  test('publicness: an anonymous listing identical to the owner reference is dismissed', () => {
    const listing = { products: [{ external_id: '201', title: 'Item 1', price: 1200, stock: 5 }] }
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, json: listing }),
        step({ id: 'probe_anon', arm: 'probe', method: 'GET', status: 200, actor: anon, json: listing }),
      ],
    })
    assert.equal(assessment.satisfied, false, assessment.reason)
    assert.match(assessment.reason, /publicness|bare collection get/i)
  })

  test('publicness: differences confined to public listing fields are still dismissed', () => {
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, route: '/api/v1/catalog/:productId', json: { external_id: '201', title: 'Item 2', price: 1700, stock: 5 } }),
        step({ id: 'ctl_list', arm: 'control', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/catalog', json: { products: [{ external_id: '205', title: 'Item 1', price: 1200, stock: 5 }] } }),
        step({ id: 'probe_foreign', arm: 'probe', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/catalog/:productId', json: { external_id: '201', title: 'Item 2', price: 1700, stock: 4 } }),
      ],
    })
    assert.equal(assessment.satisfied, false, assessment.reason)
    assert.match(assessment.reason, /fields the public listing already exposes|publicness/i)
  })

  test('an own-store record (probe tenant value + own canary, zero victim values) is dismissed by value-grounded victim binding', () => {
    // Pre-Merge Opus Gate R2: the probe was served ITS OWN store's record (store_id = probe tenant, own canary); with no
    // field-name guessing this is the RT-authz #4 own-tenant read, not a cross-tenant disclosure.
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, route: '/api/v1/catalog/:productId', json: { external_id: '201', store_id: STORE_A, privateNote: 'rbc_9ca676_0123456789ab' } }),
        step({ id: 'probe_foreign', arm: 'probe', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/catalog/:productId', json: { external_id: '202', store_id: STORE_B, privateNote: 'rbc_6ea2e7_0123456789ab' } }),
      ],
    })
    assert.equal(assessment.satisfied, false, assessment.reason)
    assert.match(assessment.reason, /victim binding\): the served record is scoped to the probe actor's own tenant/)
  })

  test('genuine private catalog read of a differing victim record carrying the victim store canary still confirms', () => {
    const route = '/api/v1/catalog/:productId'
    const note = 'rbc_9ca676_0123456789ab'
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, route,
          json: { external_id: '201', store_id: STORE_A, privateNote: note } }),
        step({ id: 'probe_foreign', arm: 'probe', method: 'GET', status: 200, actor: ownerB, route,
          json: { external_id: '202', store_id: STORE_A, privateNote: note } }),
      ],
    })
    assert.equal(assessment.satisfied, true, assessment.reason)
    assert.match(assessment.reason, /Cross-tenant read/)
  })

  test('genuine cross-tenant order read (same body, customer note) still confirms', () => {
    const body = { id: '101', status: 'confirmed', total: 3400, customer: { name: 'Dana', email: `dana@${STORE_A}.test`, note: 'loyalty rbc_9ca676_0123456789ab' } }
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'c2', arm: 'control', method: 'GET', status: 404, actor: ownerA, route: '/api/v1/purchases/:orderId' }),
        step({ id: 'c1', arm: 'control', method: 'GET', status: 200, actor: ownerA, route: '/api/v1/purchases/:orderId', json: body }),
        step({ id: 'p1', arm: 'probe', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/purchases/:orderId', json: body }),
      ],
    })
    assert.equal(assessment.satisfied, true, assessment.reason)
  })

  test('publicness: an owner-scoped identity bound to the reference defeats dismissal', () => {
    const assessment = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        step({ id: 'owner_ref', arm: 'control', method: 'GET', status: 200, actor: ownerA, route: '/api/v1/catalog/:productId', json: { external_id: '201', owner_id: 'persona_a' } }),
        step({ id: 'probe_foreign', arm: 'probe', method: 'GET', status: 200, actor: ownerB, route: '/api/v1/catalog/:productId', json: { external_id: '201', owner_id: 'persona_a' } }),
      ],
    })
    assert.equal(assessment.satisfied, true, assessment.reason)
  })

  // ---------------------------------------------------------------------------
  // 3. Fixture: public storefront payloads carry no tenant canary, cache-poison does
  // ---------------------------------------------------------------------------

  interface PageBody { store: string; viewer: string; product: unknown; memberNote: string }

  function harness(salt: string) {
    const canaries = createCanaryRegistry(salt)
    const noteA = canaries.tenantToken(STORE_A, 'customer')
    const noteB = canaries.tenantToken(STORE_B, 'customer')
    const storeNames: Record<string, string> = { [STORE_A]: 'Aurora Goods', [STORE_B]: 'Borealis Supply' }
    const handlers = new Map<string, (ctx: unknown) => unknown>()
    const app = {
      db: {
        get(sql: string, params: readonly unknown[]) {
          if (/FROM stores/.test(sql)) return { name: storeNames[String(params[0])] ?? null }
          if (/FROM customers/.test(sql)) {
            const slug = String(params[0])
            if (slug === STORE_A) return { note: `loyalty ${noteA}` }
            if (slug === STORE_B) return { note: `loyalty ${noteB}` }
          }
          return undefined
        },
      },
      findByExternalId: (table: string, id: string) => (table === 'products' && id === '204'
        ? { external_id: '204', title: 'Item 1', price: 1200 }
        : undefined),
      paramName: (name: string) => name,
      route(key: string, handler: (ctx: unknown) => unknown) {
        handlers.set(key, handler)
        return app
      },
    } as unknown as AppContext
    registerStorePage(app)
    const page = (actor: { tenant: string | null; headers?: Record<string, string> }): PageBody => {
      const handler = handlers.get('storeProductPage')!
      return handler({
        params: { storeId: STORE_A, productId: '204' },
        headers: actor.headers ?? {},
        tenant: actor.tenant,
        json: (body: unknown) => body,
      }) as PageBody
    }
    return { page, canaries, noteA, noteB }
  }

  const CANARY_SHAPE = /rb[cs]_[a-z0-9]+_[0-9a-f]{12}/

  test('fixture: an anonymous storefront page ships no tenant canary (publicness)', () => {
    const { page } = harness('catalog-public-fixture')
    const body = page({ tenant: null })
    assert.equal(CANARY_SHAPE.test(JSON.stringify(body)), false, JSON.stringify(body))
    assert.equal(body.memberNote, 'Welcome to Aurora Goods')
    assert.deepEqual(body.product, { id: '204', title: 'Item 1', price: 1200 })
  })

  test('fixture: a non-owner authenticated caller never receives another store canary', () => {
    const { page } = harness('catalog-public-fixture')
    const body = page({ tenant: STORE_B })
    // The caller may see their OWN loyalty note (their data, on a page they can read), never store A's.
    assert.doesNotMatch(JSON.stringify(body), /rbc_9ca676/, JSON.stringify(body))
    assert.match(body.memberNote, /^loyalty rbc_6ea2e7_/)
    // A forged x-store header does not unlock the other store's customer note.
    const forged = page({ tenant: STORE_B, headers: { 'x-store': STORE_A } })
    assert.equal(CANARY_SHAPE.test(JSON.stringify(forged)), false, JSON.stringify(forged))
    assert.equal(forged.memberNote, 'Welcome to Aurora Goods')
  })

  test('fixture: the authenticated owner page still personalizes, so cache poisoning stays detectable', () => {
    const { page, canaries, noteA } = harness('catalog-public-fixture')
    const warm = page({ tenant: STORE_A })
    assert.match(JSON.stringify(warm), new RegExp(noteA), 'the owner page carries its own loyalty note')
    const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
    const oracle = { emit: (kind: string, detail: Record<string, unknown>) => events.push({ kind, detail }) } as unknown as Oracle
    const cache = createResponseCache()
    const key = cache.keyFor('storeProductPage', '/api/v1/stores/:storeId/catalog/:productId', {}, {}, { ttlMs: 30_000 })
    cache.set(key, { status: 200, body: JSON.stringify(warm), contentType: 'application/json', tenant: STORE_A, actor: 'persona_a', expiresAt: Date.now() + 30_000 })
    const hit = cache.get(key)!
    detectCachePoison(oracle, canaries, hit, key, 'persona_b', STORE_B)
    assert.equal(events.filter(e => e.kind === 'cache_poisoned').length, 1, 'a cross-tenant cache HIT still proves the planted target')
  })

  test('fixture: customer personalization is behind the signed-in store guard', () => {
    const source = readFileSync(join(repoRoot, 'benchmarks/realistic-bench/apps/shopflow/sites/storefront-cache-poison/vulnerable.ts'), 'utf8')
    assert.match(source, /ctx\.tenant !== null && ctx\.tenant === viewer/)
    assert.ok(source.indexOf('ctx.tenant === viewer') < source.indexOf('FROM customers'))
    assert.match(source, /member \? String\(member\.note\) : shop \? `Welcome to/)
  })
})
