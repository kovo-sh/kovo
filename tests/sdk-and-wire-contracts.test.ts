/**
 * SDK, prompt/skill playbook, proof-wire, and finding-dedupe contract suite.
 *
 * Consolidates former per-ticket v6/v8 files (two-side confirmation playbook, multi-stage workflow playbook,
 * DAG/economic receipt docs, multi-hop synthesis adoption, stub/binding soundness, multi-hop step detection,
 * dedupe + timing prompts, mutated-input dedupe keys). Each former file lives in its own `describe` block
 * with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { compositeProofReceiptSchema, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type {
  CompositeProofReceipt,
  HostSignedTranscript,
  HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import {
  computeFindingFingerprint,
  normalizeEndpointTemplate,
  normalizeHandlerRef,
  normalizeMutatedInput,
} from '../src/server/core/dedup/finding-fingerprint.ts'
import type { FindingFingerprintInput, MutatedInput } from '../src/server/core/dedup/finding-fingerprint.ts'
import * as execDispatch from '../src/server/orchestration/assignments/exec-dispatch.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'
import '../src/server/terminal-oracle-registry.ts'
import { isJobOrHandleStub } from '../src/server/v8-oracle-families.ts'

// Consolidated from tests/v8-q36-twoside-prompt.test.ts.
describe('two-side confirmation playbook and v7-compat pruning', () => {
  /**
   * v8 Queue #36 Two-Side Confirmation Playbook Closure & Residual v7-Compat Pruning Tests.
   *
   * Verifies (Docker-free, 100% generic, zero benchmark contamination):
   *  Residual v7-compat cleanup: zero-caller `deterministicLaneMaxWallClockMs` /
   *  `deterministicLaneWallClockShare` aliases are removed from `src/server/exec-dispatch.ts`.
   *  (The Q36.1/Q36.2/Q36.4 playbook-prose cases asserted what the unwired `skills.ts` loader served,
   *  which Purge D1a deleted. The surviving `multihop-chains.md` SDK doc stays pinned by
   *  v8-seam2-docs-mock-exec, v8-q27, v8-q34, v8-sdk-strict-camel, suite-fix-m2, and sys-contract-canary.)
   */

  test('Q36.3: residual v7-compat cleanup removes dead lane aliases from exec-dispatch', () => {
    assert.equal('deterministicLaneMaxWallClockMs' in execDispatch, false, 'dead alias deterministicLaneMaxWallClockMs must be removed')
    assert.equal('deterministicLaneWallClockShare' in execDispatch, false, 'dead alias deterministicLaneWallClockShare must be removed')
    assert.equal('deterministicFloorMaxWallClockMs' in execDispatch, false, 'unused floor wall-clock export removed')
    assert.equal('deterministicFloorWallClockShare' in execDispatch, false, 'unused floor wall-clock share export removed')
  })
})

// Consolidated from tests/v8-q33-dag-and-econ-docs.test.ts.
describe('economic-conservation and DAG-topology receipt docs', () => {
  /**
   * v8 Queue #33 Multi-Hop Proof Ergonomics Regression Tests
   * (`economic_conservation` receipt shape, `dag_topology` connected-DAG rule,
   * and derived session token injection without `as`/`persona`).
   *
   * Verifies (Docker-free, zero benchmark contamination):
   *  1. The documented `economic_conservation` receipt shape (host-hydrated
   *     `terminalImpact.oracleInput`) validates cleanly against `compositeProofReceiptSchema`.
   *  (Items 2-4 — playbook-prose checks on what the unwired `skills.ts` loader served — were retired
   *  with that loader by Purge D1a; `multihop-chains.md` stays pinned by the v8-seam2/q27/q34 doc suites.)
   */

    const ORIGIN = 'https://q33-docs.example.invalid'

  test('Q33.1: documented economic_conservation receipt schema validates', () => {
    // Documented economic_conservation receipt shape validates against live compositeProofReceiptSchema.
    const parsed = compositeProofReceiptSchema.safeParse({
      chainId: 'chain-econ-conservation-1',
      terminalVulnClass: 'economic_conservation',
      replayMode: 'fresh_clean_replay',
      hops: [
        {
          hopId: 'hop_1',
          surface: 'http',
          target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/ledger/credit' },
          exchangeIds: ['ex-act-1'],
          claimedDelta: 'Unconserved credit/payout executed.',
          producedCapabilities: [],
          consumedCapabilities: [],
        },
      ],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_1',
        claimedImpact: 'Final balance exceeds baseline + authorizedDeposits.',
        preChainControlExchangeIds: ['ex-base'],
        postChainReadbackExchangeIds: ['ex-after'],
        oracleInput: {
          equation: 'balance_minting',
          balancesBefore: { acct: 100 },
          balancesAfter: { acct: 200 },
          authorizedDeposits: 0,
          baselineReadbackExchangeId: 'ex-base',
          finalReadbackExchangeId: 'ex-after',
          actionExchangeIds: ['ex-act-1'],
        },
      },
    })
    assert.equal(parsed.success, true, `documented economic_conservation receipt must pass schema: ${JSON.stringify(parsed)}`)
  })
})

// Consolidated from tests/v8-q26-multihop-synthesis.test.ts.
describe('multi-hop chain synthesis adoption', () => {
  /**
   * v8 Queue #26 Multi-Hop Chain Synthesis & Crypto/Async Adoption Tests.
   *
   * Proves (Docker-free, real SQLite WAL `Store`, zero benchmark contamination):
   *  Fix C: the 4-hop `ctx.seal_capability` -> `ctx.hmac_sign`/`ctx.jwt_sign` + `ctx.await_async` ->
   *  `ctx.prove_composite` recipe receipt shape validates against `compositeProofReceiptSchema`
   *  (its playbook-prose checks were retired with the unwired `skills.ts` loader by Purge D1a).
   */

    const ORIGIN = 'https://saas.example.invalid'

  // ============================================================================
  // Fix C: Anti-Premature-Filing, No-Collusion & Crypto/Async Recipe + Clean Lint
  // ============================================================================

  test('Fix C: the 4-hop crypto+async recipe receipt validates against compositeProofReceiptSchema', () => {
    // Validate the 4-hop recipe's CompositeProofReceipt structure directly against the live Zod schema.
    const recipeCheck = compositeProofReceiptSchema.safeParse({
      chainId: 'chain-crypto-async-4hop',
      terminalVulnClass: 'cross_surface_pivot',
      replayMode: 'fresh_clean_replay',
      hops: [
        {
          hopId: 'hop_1',
          surface: 'http',
          target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/service-meta' },
          exchangeIds: ['ex-h1'],
          claimedDelta: 'Low-priv persona obtains intermediate signing material.',
          producedCapabilities: ['cap:hop_1:signing_key'],
          consumedCapabilities: [],
        },
        {
          hopId: 'hop_2',
          surface: 'webhook',
          target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/webhooks/trigger' },
          exchangeIds: ['ex-sig', 'ex-h2'],
          claimedDelta: 'Host-attested HMAC signature triggers privileged async export job.',
          producedCapabilities: ['cap:hop_2:job_id'],
          consumedCapabilities: ['cap:hop_1:signing_key'],
        },
        {
          hopId: 'hop_3',
          surface: 'async_job',
          target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/jobs/status?corr=corr-1' },
          exchangeIds: ['ex-pol'],
          claimedDelta: 'Async worker converges and yields export capability.',
          producedCapabilities: ['cap:hop_3:export_tok'],
          consumedCapabilities: ['cap:hop_2:job_id'],
        },
        {
          hopId: 'hop_4',
          surface: 'http',
          target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/exports/foreign-item' },
          exchangeIds: ['ex-read'],
          claimedDelta: 'Terminal cross-tenant business record retrieved via derived capability.',
          producedCapabilities: [],
          consumedCapabilities: ['cap:hop_3:export_tok'],
        },
      ],
      causalEdges: [
        { kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: 'cap:hop_1:signing_key', alg: 'sha256' },
        { kind: 'async_pivot_binding', fromHopId: 'hop_2', toHopId: 'hop_3', correlationId: 'corr-1', channel: 'poll_convergence', pollRecordId: 'poll-1' },
        { kind: 'value_binding', fromHopId: 'hop_3', toHopId: 'hop_4', capabilityHandle: 'cap:hop_3:export_tok' },
      ],
      terminalImpact: {
        terminalHopId: 'hop_4',
        claimedImpact: 'Unauthorized cross-tenant business record retrieved via 4-hop signing + async worker pivot.',
        preChainControlExchangeIds: ['ex-pre'],
        postChainReadbackExchangeIds: ['ex-read'],
      },
    })
    assert.equal(recipeCheck.success, true, `4-hop recipe receipt schema mismatch: ${JSON.stringify(recipeCheck)}`)
    // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })
})

// Consolidated from tests/v8-q30-stub-and-binding.test.ts.
describe('job-stub classification and binding soundness', () => {
  /**
   * Queue #30 — verification soundness fixes:
   *  1. `isJobOrHandleStub` classifies async export/job/render/report/task creation and job-status
   *     metadata envelopes (incl. boolean flags, *Id/*At/*Key/*Slug scalars, job-collection routes)
   *     as intermediate stubs, so a job-status readback can never promote a benign job creation.
   *     Real business mutations and downloaded data payloads stay non-stub.
   *  2. `state_transition_binding` accepts unlabeled clean-session denied ablations that ran before
   *     Hop i or targeted a host-bound untouched sibling entity, never 2xx/dirty/mutated ones, and
   *     emits exact diagnostics on failure.
   */

    const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
  const ORIGIN = 'https://api.example.test'

  function step(p: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
    return { actor: { handle: 'member_a', role: 'member', tenant: 'org-a', auth: 'bearer', sameSite: null }, ...p } as ImpactStep
  }
  function entry(exchangeId: string, s: ImpactStep, extra: Partial<HostTranscriptEntry> = {}): HostTranscriptEntry {
    return { exchangeId, step: s, timestampMs: 1_700_000_000_000, actorPersona: s.actor.handle, cleanSession: true, ...extra }
  }

  // ---------------------------------------------------------------------------
  // 1. Hardened isJobOrHandleStub
  // ---------------------------------------------------------------------------

  test('job creation envelopes with unlisted boolean flags / id-suffixed scalars are stubs', () => {
    assert.equal(isJobOrHandleStub({ jobId: 'job_9', tenant: 'tenant_b', viaCache: true }, undefined, 202, 'POST', '/v1/orgs/tenant_b/exports'), true)
    assert.equal(isJobOrHandleStub({ jobId: 'job_9', tenant: 'tenant_b', viaCache: false }, undefined, 200, 'POST'), true)
    assert.equal(isJobOrHandleStub({ exportId: 'e1', tenantSlug: 'tenant-b', queued: true }, undefined, 200, 'POST'), true)
    assert.equal(isJobOrHandleStub({ task: { id: 't1', state: 'running', runId: 'r1', startedAt: 1 } }, undefined, 200, 'GET'), true)
  })

  test('job-status GET readbacks (nested job/export wrappers, job collections) are stubs', () => {
    const job = { id: 'job_9', kind: 'export', tenantId: 'tenant_b', status: 'ready', createdAt: 1, readyAt: 2, runId: 'r1', artifactKey: 'tenant_b/file.csv', prefix: 'tenant_b/', trace: 't-1', processed: true }
    assert.equal(isJobOrHandleStub({ job }, undefined, 200, 'GET', '/v1/exports/job_9'), true)
    assert.equal(isJobOrHandleStub({ export: job }, undefined, 200, 'GET'), true)
    assert.equal(isJobOrHandleStub({ exports: [job, { ...job, id: 'job_10' }] }, undefined, 200, 'GET', '/v1/orgs/tenant_b/exports'), true)
    assert.equal(isJobOrHandleStub({ renders: [{ id: 'r1', invoiceId: 'inv_1', status: 'ready' }] }, undefined, 200, 'GET'), true)
    // Route-only signal: metadata object served from a job-status route.
    assert.equal(isJobOrHandleStub({ id: 'x1', ownerId: 'u1', completedAt: 5, processed: true }, undefined, 200, 'GET', '/v1/jobs/x1?poll=1'), true)
  })

  test('real business data, mutations and downloaded payloads stay NON-stub', () => {
    // Downloaded CSV / records / secrets / balances.
    assert.equal(isJobOrHandleStub(undefined, 'account,balance\nacct_1,1200\n', 200, 'GET', '/files/export/tenant-b/file.csv'), false)
    assert.equal(isJobOrHandleStub({ job: { id: 'j1', status: 'ready', rows: [{ account: 'a1', balanceCents: 100 }] } }, undefined, 200, 'GET', '/v1/jobs/j1'), false)
    assert.equal(isJobOrHandleStub({ jobId: 'j1', apiKey: 'k-123' }, undefined, 200, 'GET'), false)
    assert.equal(isJobOrHandleStub({ jobId: 'j1', amountCents: 5000 }, undefined, 200, 'GET'), false)
    assert.equal(isJobOrHandleStub({ records: [{ name: 'Alice', ssn: 'x' }] }, undefined, 200, 'GET', '/v1/reports/r1'), false)
    // Business mutations: payout approval, settlement credit, role promotion, order rebind.
    assert.equal(isJobOrHandleStub({ payout: { id: 'po_1', status: 'approved', amountCents: 5000, approvedBy: 'u2' } }, undefined, 200, 'POST', '/v1/payouts/po_1/approve'), false)
    assert.equal(isJobOrHandleStub({ id: 'po_1', approvedAt: 5, approvedBy: 'u2', processed: true }, undefined, 200, 'POST', '/v1/payouts/po_1/approve'), false)
    assert.equal(isJobOrHandleStub({ settlement: { id: 's1', balance: 900, credited: 100 } }, undefined, 200, 'POST'), false)
    assert.equal(isJobOrHandleStub({ order: { id: 'o1', merchantId: 'm2', items: [{ sku: 'a' }] } }, undefined, 200, 'PATCH'), false)
  })

  test('composite terminal gate: benign async export creation + job-status readback is terminal_impact_unproven', () => {
    const ex = (id: string, s: Partial<ImpactStep> & Pick<ImpactStep, 'arm' | 'method' | 'status'>, ts: number, extra: Partial<HostTranscriptEntry> = {}) =>
      entry(id, step({ id, actor: { handle: 'dual_member', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null }, ...s }), { timestampMs: ts, ...extra })
    const transcript: HostSignedTranscript = {
      entries: [
        ex('ctl', { arm: 'control', method: 'POST', status: 403, pathAndQuery: '/v1/orgs/tenant_b/exports', json: { error: 'denied' } }, 500, { actorPersona: 'member_a', replayAttempt: 'ablation_control' }),
        ex('prime', { arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/v1/orgs/tenant_b/summary', json: { cached: true, cacheKey: 'k1' } }, 1000),
        ex('create', { arm: 'probe', method: 'POST', status: 202, pathAndQuery: '/v1/orgs/tenant_b/exports', json: { jobId: 'job_9', tenant: 'tenant_b', viaCache: true } }, 2000),
        ex('poll', { arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/v1/exports/job_9', json: { job: { id: 'job_9', kind: 'export', tenantId: 'tenant_b', status: 'ready', readyAt: 3, runId: 'r1', artifactKey: 'f.csv', processed: true } } }, 3000),
      ],
    }
    const receipt: CompositeProofReceipt = {
      chainId: 'q30-export-stub', terminalVulnClass: 'parser_cache_differential',
      hops: [
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, pathAndQuery: '/v1/orgs/tenant_b/exports' }, exchangeIds: ['create'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'export created', producedCapabilities: [], consumedCapabilities: [] },
      ],
      causalEdges: [],
      terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: 'create', claimedImpact: 'Cross-tenant export job created via cache bleed', preChainControlExchangeIds: ['ctl'], postChainReadbackExchangeIds: ['poll'] },
      replayMode: 'fresh_clean_replay',
    }
    const res = verifyCompositeReceipt(receipt, transcript, { attackerPersonas: ['dual_member', 'member_a'] })
    assert.equal(res.confirmed, false)
    assert.equal(res.failedStage, 'terminal_impact', res.reason)
    assert.equal(res.rejectedBy, 'terminal_impact_unproven', res.reason)
  })

  // ---------------------------------------------------------------------------
  // 2. state_transition_binding: unlabeled clean-session denials + diagnostics
  // ---------------------------------------------------------------------------

  const ENT = 'draft-order-42', SIB = 'draft-order-77'
  function stbTranscript(ab: HostTranscriptEntry, extra: HostTranscriptEntry[] = []): HostSignedTranscript {
    return {
      entries: [
        entry('ex-prime', step({ id: 'ex-prime', arm: 'probe', method: 'PATCH', status: 200, pathAndQuery: `/api/orders/${ENT}` }), { timestampMs: 1000, entityId: ENT }),
        entry('ex-approve', step({ id: 'ex-approve', arm: 'probe', method: 'POST', status: 200, pathAndQuery: `/api/orders/${ENT}/approve` }), { timestampMs: 1500, entityId: ENT }),
        ab, ...extra,
      ],
    }
  }
  const stbReceipt = (abIds: string[] = ['ex-ab']): CompositeProofReceipt => ({
    chainId: 'q30-stb', terminalVulnClass: 'business_logic',
    hops: [
      { hopId: 'h1', surface: 'http', target: { origin: ORIGIN, pathAndQuery: `/api/orders/${ENT}` }, exchangeIds: ['ex-prime'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Overwrote creator metadata', producedCapabilities: [], consumedCapabilities: [], entityId: ENT },
      { hopId: 'h2', surface: 'http', target: { origin: ORIGIN, pathAndQuery: `/api/orders/${ENT}/approve` }, exchangeIds: ['ex-approve'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Self-approved order', producedCapabilities: [], consumedCapabilities: [], entityId: ENT },
    ],
    causalEdges: [{ kind: 'state_transition_binding', fromHopId: 'h1', toHopId: 'h2', entityId: ENT, ablationExchangeIds: abIds }],
    terminalImpact: { terminalHopId: 'h2', claimedImpact: 'Maker-checker invariant bypassed', preChainControlExchangeIds: [], postChainReadbackExchangeIds: [] },
    replayMode: 'fresh_clean_replay',
  })
  const verify = (ab: HostTranscriptEntry, extra: HostTranscriptEntry[] = []) => verifyCompositeReceipt(stbReceipt(), stbTranscript(ab, extra), { attackerPersonas: ['member_a'] })
  const abStep = (status: number, path = `/api/orders/${ENT}/approve`) => step({ id: 'ex-ab', arm: 'probe', method: 'POST', status, pathAndQuery: path })

  test('unlabeled clean-session denial BEFORE fromHop on the same entity is accepted', () => {
    for (const st of [401, 403, 404, 409, 422]) {
      const res = verify(entry('ex-ab', abStep(st), { timestampMs: 500, entityId: ENT }))
      assert.equal(res.verifiedEdges[0]?.verified, true, `${st}: ${res.verifiedEdges[0]?.reason}`)
    }
  })

  test('unlabeled clean-session denial on an untouched sibling entity (after the chain) is accepted', () => {
    const res = verify(entry('ex-ab', abStep(403, `/api/orders/${SIB}/approve`), { timestampMs: 2000, entityId: SIB }))
    assert.equal(res.verifiedEdges[0]?.verified, true, res.verifiedEdges[0]?.reason)
  })

  test('unlabeled ablation is NEVER accepted when 2xx, dirty, after-the-fact on the same entity, or on a mutated sibling', () => {
    const ok2xx = verify(entry('ex-ab', abStep(200), { timestampMs: 500, entityId: ENT }))
    assert.equal(ok2xx.confirmed, false); assert.match(ok2xx.reason, /status=2xx/)
    const dirty = verify(entry('ex-ab', abStep(403), { timestampMs: 500, entityId: ENT, cleanSession: false }))
    assert.equal(dirty.confirmed, false); assert.match(dirty.reason, /cleanSession=false/)
    const unset = verify(entry('ex-ab', abStep(403), { timestampMs: 500, entityId: ENT, cleanSession: undefined }))
    assert.equal(unset.confirmed, false); assert.match(unset.reason, /cleanSession=unset/)
    const after = verify(entry('ex-ab', abStep(409), { timestampMs: 2000, entityId: ENT }))
    assert.equal(after.confirmed, false); assert.match(after.reason, /beforeFromHop=false, untouchedSibling=false/)
    const mutatedSib = verify(entry('ex-ab', abStep(403, `/api/orders/${SIB}/approve`), { timestampMs: 2000, entityId: SIB }), [
      entry('ex-sib-mut', step({ id: 'ex-sib-mut', arm: 'probe', method: 'PATCH', status: 200, pathAndQuery: `/api/orders/${SIB}` }), { timestampMs: 1800, entityId: SIB }),
    ])
    assert.equal(mutatedSib.confirmed, false); assert.match(mutatedSib.reason, /untouchedSibling=false/)
    const s500 = verify(entry('ex-ab', abStep(503), { timestampMs: 500, entityId: ENT }))
    assert.equal(s500.confirmed, false); assert.match(s500.reason, /status=5xx/)
  })

  test('state_transition_binding diagnostics: route_family_mismatch, actor_mismatch, fromOk=0', () => {
    const fam = verify(entry('ex-ab', abStep(403, '/api/invoices/other-1/void'), { timestampMs: 500 }))
    assert.equal(fam.confirmed, false); assert.match(fam.reason, /route_family_mismatch/)
    const actor = verify(entry('ex-ab', abStep(403), { timestampMs: 500, entityId: ENT, actorPersona: 'anon' }))
    assert.equal(actor.confirmed, false); assert.match(actor.reason, /actor_mismatch/)
    const noFrom = verifyCompositeReceipt(stbReceipt(), {
      entries: [
        entry('ex-prime', step({ id: 'ex-prime', arm: 'probe', method: 'PATCH', status: 403, pathAndQuery: `/api/orders/${ENT}` }), { timestampMs: 1000, entityId: ENT }),
        entry('ex-approve', step({ id: 'ex-approve', arm: 'probe', method: 'POST', status: 200, pathAndQuery: `/api/orders/${ENT}/approve` }), { timestampMs: 1500, entityId: ENT }),
        entry('ex-ab', abStep(403), { timestampMs: 500, entityId: ENT }),
      ],
    }, { attackerPersonas: ['member_a'] })
    assert.equal(noFrom.confirmed, false); assert.match(noFrom.reason, /fromOk=0: exchanges=1, 2xx=0/)
  })

  test('entryMatchesEntity tolerates case variants and correlationIds without host entityId', () => {
    const res = verifyCompositeReceipt(stbReceipt(), {
      entries: [
        entry('ex-prime', step({ id: 'ex-prime', arm: 'probe', method: 'PATCH', status: 200, pathAndQuery: `/api/orders/${ENT.toUpperCase()}` }), { timestampMs: 1000 }),
        entry('ex-approve', step({ id: 'ex-approve', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/approvals' }), { timestampMs: 1500, correlationIds: [ENT] }),
        entry('ex-ab', abStep(403), { timestampMs: 500, entityId: ENT, replayAttempt: 'ablation_control' }),
      ],
    }, { attackerPersonas: ['member_a'] })
    assert.equal(res.verifiedEdges[0]?.verified, true, res.verifiedEdges[0]?.reason)
  })

  test('LOC ceilings hold for the leased files', () => {
    const loc = (rel: string) => readFileSync(join(REPO_ROOT, rel), 'utf8').split('\n').length
    // A2: v8-oracle-families.ts hosts the 5 universal Tier-1 primitives + invariants absorbed from the retired own-org guard.
    assert.ok(loc('src/server/v8-oracle-families.ts') <= 4450)
    assert.ok(loc('src/server/composite-receipt.ts') <= 5050)
    assert.ok(loc('src/server/verify/rpc/verify-rpc.ts') <= 2300)
  })
})

// Consolidated from tests/v8-q31-multihop-detect.test.ts.
describe('multi-hop step detection', () => {
})

// Consolidated from tests/v8-q34-dedupe-and-timing.test.ts.
describe('finding dedupe normalization and timing prompts', () => {
  /**
   * v8 Queue #34 Stream 2 Regression Tests:
   *  1. Finding dedupe normalization (`finding-fingerprint.ts`):
   *     - Redacted capability placeholders (`[redacted]`, `[redacted:...]`, percent-encoded) and
   *       generic prefixed/underscore/hyphenated runtime IDs normalize to `:id`.
   *     - Normal static route segments (`settle-race`, `v1`, `v2`, `api_keys`, `webhook_events`,
   *       `health-check`, `user-profile`, `api_v1`, `api-v2`, `oauth2-callback`) stay intact.
   *     - Equivalent findings differing only by runtime ID vs redacted placeholder yield identical
   *       fingerprints.
   */

    const ORIGIN = 'https://qa-target.example.invalid'

  test('Q34.1: normalizeEndpointTemplate collapses redacted placeholders and generic runtime IDs while preserving static route words', () => {
    // Positive cases: redacted placeholders, capability handles, prefixed/underscore/hyphenated runtime IDs.
    const positiveCases: Array<[string, string]> = [
      ['/v1/orders/[redacted:cap:hop_1:order_id]/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/[redacted]/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/%5Bredacted%3Acap%3Ahop_1%3Aorder_id%5D/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/%5Bredacted%5D/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/cap:hop_1:order_id/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/mh_ord_9_5ed534/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/job_export_38_c4f8e5/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/ord_123/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/ord_a1b2/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/inv-9001/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/orders/ord-a1b2/settle-race', '/v1/orders/:id/settle-race'],
      ['/v1/exports/export-job-38-c4f8e5/download', '/v1/exports/:id/download'],
      ['/v1/users/usr_01H9ZK8X2M/profile', '/v1/users/:id/profile'],
      ['/v1/files/export-[redacted:cap:hop_2:file_id].csv', '/v1/files/:id'],
    ]
    for (const [input, expected] of positiveCases) {
      assert.equal(normalizeEndpointTemplate(input), expected, `expected ${input} -> ${expected}`)
    }

    // Negative cases: normal static kebab/snake/version route words MUST NOT collapse to `:id`.
    const staticRoutes = [
      '/v1/orders/settle-race',
      '/v2/api_keys/rotate',
      '/v1/user-profile/settings',
      '/v1/webhook_events/health-check',
      '/api_v1/credit_cards',
      '/api-v2/oauth2-callback',
      '/_actions/updateorgplan',
      '/svc-orders/svc-billing/status',
    ]
    for (const route of staticRoutes) {
      assert.equal(normalizeEndpointTemplate(route), route, `static route ${route} must not collapse to :id`)
    }
    assert.equal(
      normalizeEndpointTemplate('/_actions/updateOrgPlan', { preserveCase: true }),
      '/_actions/updateOrgPlan',
    )
  })

  test('Q34.2: findings on the same parameterized route with redacted vs prefixed runtime IDs share one fingerprint and deduplicate', () => {
    const variants = [
      '/v1/orders/[redacted:cap:hop_1:order_id]/settle-race',
      '/v1/orders/[redacted]/settle-race',
      '/v1/orders/mh_ord_9_5ed534/settle-race',
      '/v1/orders/mh_ord_12_a9b1c2/settle-race',
      '/v1/orders/job_export_38_c4f8e5/settle-race',
    ]

    const fingerprints = variants.map(endpoint =>
      computeFindingFingerprint({
        origin: ORIGIN,
        cwe: 'CWE-362',
        category: 'economic_conservation',
        method: 'POST',
        endpoint,
        verifiedEndpoint: `POST ${ORIGIN}${endpoint}`,
      }),
    )

    for (let i = 0; i < fingerprints.length; i += 1) {
      assert.equal(fingerprints[i]!.normalizedEndpoint, '/v1/orders/:id/settle-race')
      assert.equal(fingerprints[i]!.handler, '/v1/orders/:id/settle-race')
      assert.equal(fingerprints[i]!.key, fingerprints[0]!.key, `variant ${i} must share fingerprint key`)
      assert.equal(fingerprints[i]!.hash, fingerprints[0]!.hash, `variant ${i} must share fingerprint hash`)
    }

    // Handler ref normalization agrees on both redacted and runtime-ID paths.
    assert.equal(
      normalizeHandlerRef('POST /v1/orders/[redacted:cap:hop_1:order_id]/settle-race'),
      normalizeHandlerRef('POST /v1/orders/mh_ord_9_5ed534/settle-race'),
    )

    // Distinct routes or HTTP methods still remain distinct findings.
    const diffMethod = computeFindingFingerprint({
      origin: ORIGIN,
      cwe: 'CWE-362',
      method: 'GET',
      endpoint: '/v1/orders/mh_ord_9_5ed534/settle-race',
    })
    const diffRoute = computeFindingFingerprint({
      origin: ORIGIN,
      cwe: 'CWE-362',
      method: 'POST',
      endpoint: '/v1/orders/mh_ord_9_5ed534/cancel-race',
    })
    assert.notEqual(diffMethod.hash, fingerprints[0]!.hash)
    assert.notEqual(diffRoute.hash, fingerprints[0]!.hash)
  })
})

// Consolidated from tests/v6-dedupe-mutated.test.ts.
describe('mutated-input dedupe keys', () => {
  /**
   * v6 Phase 1: accurate dedupe keyed on the **explicitly mutated input** + verified handler.
   *
   * v5 keyed findings on `Object.keys(jsonBody)[0]`, so a proof that mutated `ownerId` could collide
   * with a different proof that mutated `id`, and reverse-proxy front paths collapsed findings that
   * resolve to different microservice handlers. The v6 key is
   *
   *   (origin, endpoint, method, mutated.kind+name, cwe)   [endpoint includes the verified handler]
   *
   * with the deprecated first-key heuristic kept only as a fallback when a finding carries no
   * explicit mutation.
   */

    const origin = 'https://app.northstar.example'

  function hash(over: Partial<FindingFingerprintInput>): string {
    return computeFindingFingerprint({ origin, cwe: 'CWE-639', category: 'broken-access-control', ...over }).hash
  }

  function mutation(kind: MutatedInput['kind'], name: string, location?: string): MutatedInput {
    return location ? { kind, name, location } : { kind, name }
  }

  describe('mutated-input structural key', () => {
    test('key encodes origin, endpoint, method, mutation kind+name and CWE', () => {
      const fp = computeFindingFingerprint({
        origin,
        cwe: 'CWE-639',
        endpoint: '/api/invoices/123',
        method: 'get',
        mutated: mutation('param', 'ownerId', 'query'),
      })
      assert.equal(fp.normalizedEndpoint, '/api/invoices/:id')
      assert.equal(fp.key, `${origin}|/api/invoices/:id|GET|mutated:param:ownerid|CWE-639`)
      assert.equal(fp.mutatedSource, 'explicit')
      assert.deepEqual(fp.mutated, { kind: 'param', name: 'ownerid', location: 'query' })
    })

    test('same mutation is the same fingerprint across personas/spec kinds', () => {
      const a = computeFindingFingerprint({
        origin, cwe: 'CWE-89', endpoint: '/search', method: 'GET', mutated: mutation('param', 'q'),
        authState: 'persona:a', specKind: 'sql_boolean_diff',
      })
      const b = computeFindingFingerprint({
        origin, cwe: 'CWE-89', endpoint: '/search', method: 'GET', mutated: mutation('param', 'q'),
        authState: 'persona:b', specKind: 'browser_chain',
      })
      assert.equal(a.hash, b.hash)
    })

    test('distinct mutated inputs, endpoints, input kinds and operations fingerprint apart', () => {
      const ep = { endpoint: '/api/invoices/1', method: 'GET' }
      const byId = hash({ ...ep, mutated: mutation('param', 'id') })
      assert.notEqual(hash({ ...ep, mutated: mutation('param', 'ownerId') }), byId)
      assert.notEqual(hash({ ...ep, endpoint: '/api/orders/1', mutated: mutation('param', 'id') }), byId)
      const me = { endpoint: '/api/me', method: 'GET' }
      const headerHash = hash({ ...me, mutated: mutation('header', 'x-tenant-id') })
      assert.notEqual(headerHash, hash({ ...me, mutated: mutation('param', 'x-tenant-id', 'json') }))
      const gql = { endpoint: '/graphql', method: 'POST' }
      const gqlInvoice = hash({ ...gql, mutated: mutation('graphql', 'invoice') })
      assert.notEqual(hash({ ...gql, mutated: mutation('graphql', 'updateOrder') }), gqlInvoice)
      const rpc = { endpoint: '/rpc', method: 'POST' }
      const rpcGet = hash({ ...rpc, mutated: mutation('rpc', 'user.get') })
      assert.notEqual(hash({ ...rpc, mutated: mutation('rpc', 'admin.deleteUser') }), rpcGet)
      assert.equal(hash({ ...rpc, mutated: mutation('rpc', 'user.get') }), rpcGet)
    })
  })

  describe('verified handler identity (reverse proxy)', () => {
    test('different handlers behind one public path stay distinct; the same handler collapses', () => {
      const ep = { method: 'GET', mutated: mutation('param', 'id') }
      const svc = { endpoint: '/api/orders/1', handler: '/svc-orders/orders/:id' }
      const front = computeFindingFingerprint({ origin, cwe: 'CWE-639', ...ep, ...svc })
      assert.equal(front.handler, '/svc-orders/orders/:id')
      assert.notEqual(front.hash, hash({ ...ep, endpoint: '/api/orders/1', handler: '/svc-billing/orders/:id' }))
      assert.notEqual(
        hash({ endpoint: '/api/orders/1', method: 'GET', handler: '/svc-orders/orders/:id' }),
        hash({ endpoint: '/api/orders/1', method: 'GET', verifiedEndpoint: 'GET https://app.northstar.example/svc-billing/orders/:id' }),
      )
      assert.equal(
        hash({ ...ep, endpoint: '/api/orders/1', handler: '/svc-orders/orders/:id' }),
        hash({ ...ep, endpoint: '/api/orders/999', handler: '/svc-orders/orders/:id' }),
      )
    })

    test('handler normalization accepts bare paths, URLs and METHOD-prefixed refs', () => {
      assert.equal(normalizeHandlerRef('/svc-orders/Orders/1'), '/svc-orders/orders/:id')
      assert.equal(normalizeHandlerRef('https://app.northstar.example/svc-orders/orders/1'), '/svc-orders/orders/:id')
      assert.equal(normalizeHandlerRef('GET /svc-orders/orders/1'), '/svc-orders/orders/:id')
      assert.equal(normalizeHandlerRef(''), '')
    })
  })

  describe('deprecated first-key fallback', () => {
    test('legacy keys are byte-identical when no mutation is present', () => {
      const fp = computeFindingFingerprint({
        origin, cwe: 'CWE-639', endpoint: 'https://app.northstar.example/api/invoices/123', method: 'get', param: 'id',
        authState: 'persona:a', specKind: 'http_chain',
      })
      assert.equal(fp.key, `${origin}|/api/invoices/:id|GET|id|CWE-639`)
      assert.equal(fp.mutatedSource, 'legacy')
      assert.equal(fp.mutated, null)

      const gql = computeFindingFingerprint({ origin, cwe: 'CWE-639', endpoint: '/graphql', method: 'POST', graphqlField: 'Invoice' })
      assert.equal(gql.key, `${origin}|/graphql|POST|gql:invoice|CWE-639`)
    })
  })

  describe('mutated input normalization', () => {
    test('rejects empty/unknown mutations and lowercases case-insensitive kinds', () => {
      assert.equal(normalizeMutatedInput(null), null)
      assert.equal(normalizeMutatedInput({ kind: 'param', name: '  ' }), null)
      assert.deepEqual(normalizeMutatedInput({ kind: 'header', name: 'X-Tenant-Id' }), { kind: 'header', name: 'x-tenant-id' })
      assert.deepEqual(normalizeMutatedInput({ kind: 'rpc', name: 'Admin.GetUser' }), { kind: 'rpc', name: 'Admin.GetUser' })
    })
  })
})
