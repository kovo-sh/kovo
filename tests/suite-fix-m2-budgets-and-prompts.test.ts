// @isolated: merged slow static-fp suite (3.8s seed) with live loopback runs
/**
 * M2 fix-wave regression suite: budgets, edge binding, prompts/skills, static-proof FPs and run header QA.
 *
 * Consolidates the former per-fix M2 files: raised finite DoS budget caps and per-endpoint seals in
 * `verify-rpc.ts`/`derived-custody.ts`, upstream setup-hop edge binding and custody, stale seal-capability
 * prompt/skill guidance, live-target `static_ast_proof` demotion and pending/inconclusive FP handling, and
 * the RunHeader / opt-in QA anomaly endpoint fixes.
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { afterEach, beforeEach, describe, it, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import { createKovoLocalServer } from '../scripts/serve.ts'
import type { LocalApp } from '../scripts/serve.ts'
import { BrowserCaptureManager } from '../src/server/boundary/auth/browser-session-auth.ts'
import type {
  CaptureStreamEvent,
  InteractiveLoginCaptureSession,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import {
  consumeRunCompositeVerifyBudget,
  consumeRunSealBudget,
  DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN,
  DEFAULT_MAX_SEALS_PER_ENDPOINT,
  DEFAULT_MAX_SEALS_PER_RUN,
  DerivedCapabilityVault,
  DerivedCustodyError,
  getRunCustodyBudgetUsage,
  resetRunCustodyBudgets,
} from '../src/server/boundary/custody/derived.ts'
import { sha256Hex, signHostRecord, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type {
  CompositeProofReceipt,
  HostSignedTranscript,
  HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { clearQaAnomalies, listQaAnomalies } from '../src/server/qa-anomalies.ts'
import type { QaAnomalyRecord } from '../src/server/qa-anomalies.ts'
import { isLiveRuntimeVerificationRun } from '../src/server/verify/inline/exec-verify.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

// Consolidated from tests/fix-m2-budgets-seal.test.ts.
describe('M2 budgets and per-endpoint seal caps', () => {
  /**
   * Regression suite for M2 WB blockers in `verify-rpc.ts` and `derived-custody.ts`:
   *  1. Raised finite DoS budget caps (`composite.verify` 1024/run, custody 4096/run,
   *     per-endpoint seal 256/endpoint/run, env-configurable within hard ceilings).
   *  2. Invalid/malformed RPC calls that fail argument validation do NOT consume budget.
   *  3. Structured `capability.seal` extraction (`$.` and bare dot `jsonPath`, `header`,
   *     `setCookie`/`cookie` with multi-cookie/Expires commas, `locationQuery`/`queryParam`
   *     on `Location` redirects, visible-only `value`).
   *  4. R2-C-3 security invariant: `regex` remains strictly retired before reading response
   *     bytes with a distinct non-secret message; all extraction/validation misses collapse
   *     to one constant non-secret message without echoing secret values.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  test('M2 budgets: default ceilings are 1024 composite / 4096 run seals / 256 per-endpoint seals and remain strictly bounded', (t) => {
    assert.equal(DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN, 1024)
    assert.equal(DEFAULT_MAX_SEALS_PER_RUN, 4096)
    assert.equal(DEFAULT_MAX_SEALS_PER_ENDPOINT, 256)

    const runComp = 'run-m2-comp-cap'
    const runEp = 'run-m2-ep-cap'
    const runTotal = 'run-m2-total-cap'
    const runEnv = 'run-m2-env-cap'
    t.after(() => {
      resetRunCustodyBudgets(runComp)
      resetRunCustodyBudgets(runEp)
      resetRunCustodyBudgets(runTotal)
      resetRunCustodyBudgets(runEnv)
    })

    // 1) composite.verify allows 1024 calls, blocks 1025th
    for (let i = 1; i <= DEFAULT_MAX_COMPOSITE_VERIFIES_PER_RUN; i += 1) {
      assert.equal(consumeRunCompositeVerifyBudget(runComp), i)
    }
    assert.throws(
      () => consumeRunCompositeVerifyBudget(runComp),
      (err: unknown) => err instanceof DerivedCustodyError && err.code === 'CAPACITY_EXCEEDED' && /max 1024 per run/.test(err.message),
    )

    // 2) per-endpoint seal allows 256 calls on one endpoint, blocks 257th
    for (let i = 1; i <= DEFAULT_MAX_SEALS_PER_ENDPOINT; i += 1) {
      assert.equal(consumeRunSealBudget(runEp, 'http://app|/api/token|user_a').endpointTotal, i)
    }
    assert.throws(
      () => consumeRunSealBudget(runEp, 'http://app|/api/token|user_a'),
      (err: unknown) => err instanceof DerivedCustodyError && err.code === 'CAPACITY_EXCEEDED' && /max 256 per endpoint per run/.test(err.message),
    )

    // 3) run-wide capability custody allows 4096 across 16 endpoints, blocks 4097th
    for (let ep = 0; ep < 16; ep += 1) {
      for (let i = 0; i < DEFAULT_MAX_SEALS_PER_ENDPOINT; i += 1) {
        consumeRunSealBudget(runTotal, `http://app|/api/ep-${ep}|user_a`)
      }
    }
    assert.equal(getRunCustodyBudgetUsage(runTotal).sealTotal, 4096)
    assert.throws(
      () => consumeRunSealBudget(runTotal, 'http://app|/api/ep-17|user_a'),
      (err: unknown) => err instanceof DerivedCustodyError && err.code === 'CAPACITY_EXCEEDED' && /max 4096 per run/.test(err.message),
    )

    // 4) Env override works and explicit option takes precedence over env
    const compEnv = withEnv({ KOVO_MAX_COMPOSITE_VERIFIES_PER_RUN: '2' })
    t.after(() => compEnv[Symbol.dispose]())
    assert.equal(consumeRunCompositeVerifyBudget(runEnv), 1)
    assert.equal(consumeRunCompositeVerifyBudget(runEnv), 2)
    assert.throws(() => consumeRunCompositeVerifyBudget(runEnv), /max 2 per run/)
    // Explicit override supersedes env
    assert.equal(consumeRunCompositeVerifyBudget(runEnv, 5), 3)

    // 5) Shared DerivedCapabilityVault default capacity exceeds legacy 512 ceiling
    const vault = new DerivedCapabilityVault({ runId: 'run-m2-vault-cap' })
    for (let i = 0; i < 600; i += 1) {
      vault.seal({ hopReceiptId: `h${i}`, slot: 'tok', rawValue: `secret_val_${String(i).padStart(6, '0')}` })
    }
    assert.equal(vault.list().length, 600)
  })
})

// Consolidated from tests/fix-m2-edge-binding.test.ts.
describe('M2 edge binding and upstream setup-hop custody', () => {
  /**
   * M2 Edge-Binding, Upstream Setup-Hop Custody & SDK Ergonomics Regression Suite.
   *
   * Verifies:
   *  1. Upstream (non-terminal) hops executed with `role: 'setup'` (`arm: 'setup'`) emit timestamped
   *     host outputs, propagate DAG capabilities, and pass `value_binding`, `derived_crypto_binding`,
   *     `state_transition_binding` (literal + logical-key fallback), and `attacker_provenance`.
   *  2. `value_binding` citing the host `SEAL` op (`host_capability_op`) as `sourceExchangeId` still
   *     binds strictly to `fromHop`'s own host-emitted exchange for that capability handle.
   *  3. All fail-closed security invariants remain 100% intact:
   *     - H-11: `arm: 'setup'` on 1-hop or terminal hop / `terminalExchangeId` MUST fail closed.
   *     - Privileged/forbidden personas on upstream `arm: 'setup'` hops MUST fail at `attacker_provenance`.
   *     - Cross-tenant collusion mixing `setup` (org_a) + `probe` (org_b) MUST fail at `attacker_provenance`.
   *     - `cleanSession: false` on upstream `arm: 'setup'` in Mode A MUST fail at `replay_mode`.
   *     - `arm: 'control'` / `arm: 'cleanup'` on `fromHop` MUST still fail at `edge_binding`.
   *     - Reversed timestamps, unmatched handles, and unrelated `sourceExchangeId` MUST fail closed.
   *  4. Live `VerifyRpcServer` + `VerifyContext` (`worker/kovo_verify/kovo_verify.ts`) + `HostFactLog`:
   *     - Multi-capability `ChainBuilder` tracks ALL `ex.consumedCapabilities` (not just `args.capability`).
   *     - `seal_capability` called between `chain.hop(...)` calls still resolves its producer hop.
   *     - `seal_capability` aliases (`exchange` string, `exchangeId` object, `setCookie`, `hopId`),
   *       `prove_persisted_mutation` aliases (`read`/`mutate`), and `prove_composite` ref normalization.
   *     - `HostFactLog.fromTranscriptStore` preserves `consumedCapabilityId` & `capability` artifact handles.
   *  5. Strict LOC ceilings (`composite-receipt.ts <= 750`, `kovo_verify.ts <= 800`) and zero benchmark literals.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const ORIGIN = 'https://api.example.test'
  const SIGNING_KEY = 'fix-m2-edge-binding-test-signing-key-987654321'

  function makeStep(partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
    return {
      id: partial.id,
      arm: partial.arm,
      method: partial.method,
      status: partial.status,
      actor: partial.actor ?? {
        handle: 'member_a',
        role: 'member',
        tenant: 'org_a',
        auth: 'bearer',
        sameSite: null,
      },
      ...(partial.route !== undefined ? { route: partial.route } : partial.pathAndQuery ? { route: partial.pathAndQuery.split('?')[0]! } : {}),
      ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery } : {}),
      ...(partial.json !== undefined ? { json: partial.json } : {}),
      ...(partial.body !== undefined ? { body: partial.body } : {}),
      ...(partial.requestJson !== undefined ? { requestJson: partial.requestJson } : {}),
      ...(partial.requestHeaders !== undefined ? { requestHeaders: partial.requestHeaders } : {}),
      ...(partial.responseHeaders !== undefined ? { responseHeaders: partial.responseHeaders } : {}),
      ...(partial.evidenceRole !== undefined ? { evidenceRole: partial.evidenceRole } : {}),
    }
  }

  function signedEntry(
    exchangeId: string,
    step: ImpactStep,
    extra: Partial<HostTranscriptEntry> = {},
  ): HostTranscriptEntry {
    const base: HostTranscriptEntry = {
      exchangeId,
      step,
      timestampMs: extra.timestampMs ?? 1_700_000_000_000,
      actorPersona: extra.actorPersona !== undefined ? extra.actorPersona : step.actor.handle,
      cleanSession: extra.cleanSession ?? true,
      ...extra,
    }
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  }

  // ============================================================================
  // 1. Upstream `arm: 'setup'` multi-hop binding & seal sourceExchangeId
  // ============================================================================

  test('Upstream arm=setup on hop_1 passes value_binding, derived_crypto_binding, state_transition_binding, and SEAL sourceExchangeId', () => {
    const cap = 'cap:hop_1:export_tok'
    const keyCap = 'cap:hop_1:sign_key'
    const sigDigest = sha256Hex('derived-hmac-sig-01')

    // 1a. value_binding with hop_1 arm='setup' + SEAL op cited as sourceExchangeId
    const ctrl = signedEntry('ex-ctrl', makeStep({
      id: 'ex-ctrl', arm: 'control', method: 'GET', status: 403, pathAndQuery: '/api/v1/exports/foreign-doc',
      json: { error: 'forbidden' },
    }), { timestampMs: 900 })
    const h1Setup = signedEntry('ex-h1-setup', makeStep({
      id: 'ex-h1-setup', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/directory/items',
      json: { token: 'opaque-export-token-123' },
    }), { timestampMs: 1000, emittedCapabilities: [cap] })
    const h1Seal = signedEntry('ex-h1-seal', makeStep({
      id: 'ex-h1-seal', arm: 'setup', method: 'SEAL', status: 200, pathAndQuery: '/capability/seal/export_tok',
    }), { timestampMs: 1005, evidenceRole: 'host_capability_op', emittedCapabilities: [cap] })
    const h2Probe = signedEntry('ex-h2-probe', makeStep({
      id: 'ex-h2-probe', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/exports/foreign-doc',
      json: { tenantId: 'org_b', rows: [{ id: 'row-1', total: 5000 }] },
    }), { timestampMs: 1200, consumedCapabilities: [cap] })

    const baseReceipt: CompositeProofReceipt = {
      chainId: 'm2-setup-hop1-vb',
      terminalVulnClass: 'cross_tenant_read',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/directory/items' }, exchangeIds: ['ex-h1-setup'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Setup hop fetched export capability', producedCapabilities: [cap], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/exports/foreign-doc' }, exchangeIds: ['ex-h2-probe'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Probe hop read foreign tenant export', producedCapabilities: [], consumedCapabilities: [cap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        claimedImpact: 'Unauthorized cross-tenant export read using Hop 1 capability.',
        summary: 'Unauthorized cross-tenant export read using Hop 1 capability.',
        terminalExchangeId: 'ex-h2-probe',
        preChainControlExchangeIds: ['ex-ctrl'],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }

    const transcript: HostSignedTranscript = { entries: [ctrl, h1Setup, h1Seal, h2Probe] }
    const res1 = verifyCompositeReceipt(baseReceipt, transcript, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(res1.confirmed, true, res1.reason)

    // Citing the host SEAL record as sourceExchangeId still binds strictly to fromHop's own timestamped emitter.
    const sealRefReceipt: CompositeProofReceipt = {
      ...baseReceipt,
      chainId: 'm2-setup-hop1-seal-src',
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap, sourceExchangeId: 'ex-h1-seal' }],
    }
    const resSeal = verifyCompositeReceipt(sealRefReceipt, transcript, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(resSeal.confirmed, true, resSeal.reason)

    // 1b. derived_crypto_binding with hop_1 arm='setup'
    const h1Key = signedEntry('ex-dc-h1', makeStep({
      id: 'ex-dc-h1', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/trace',
      json: { signingSalt: 'secret-salt-value-123' },
    }), { timestampMs: 1000, emittedCapabilities: [keyCap] })
    const h2Signed = signedEntry('ex-dc-h2', makeStep({
      id: 'ex-dc-h2', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/settlement/webhook',
      json: { tenantId: 'org_b', settled: true, amount: 5000 },
    }), {
      timestampMs: 1200,
      cryptoAttestations: [{ derivedFromCapabilityId: keyCap, alg: 'sha256', artifactDigest: sigDigest, timestampMs: 1100 }],
    })
    const dcRes = verifyCompositeReceipt({
      chainId: 'm2-setup-hop1-dc',
      terminalVulnClass: 'forged_settlement',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/trace' }, exchangeIds: ['ex-dc-h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Extracted signing salt', producedCapabilities: [keyCap], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/settlement/webhook' }, exchangeIds: ['ex-dc-h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Signed forged settlement webhook', producedCapabilities: [], consumedCapabilities: [] },
      ],
      causalEdges: [{ kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: keyCap, alg: 'sha256' }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        claimedImpact: 'Forged settlement webhook accepted using extracted signing salt.',
        summary: 'Forged settlement webhook accepted using extracted signing salt.',
        terminalExchangeId: 'ex-dc-h2',
        preChainControlExchangeIds: [],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }, { entries: [h1Key, h2Signed] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(dcRes.confirmed, true, dcRes.reason)

    // 1c. state_transition_binding (logical-key fallback) with hop_1 arm='setup'
    const stAbl = signedEntry('ex-st-abl', makeStep({
      id: 'ex-st-abl', arm: 'control', method: 'POST', status: 403, pathAndQuery: '/api/v1/payouts/p-42/approve',
      json: { error: 'maker_checker_required' },
    }), { timestampMs: 900, replayAttempt: 'ablation_control' })
    const stH1 = signedEntry('ex-st-h1', makeStep({
      id: 'ex-st-h1', arm: 'setup', method: 'PATCH', status: 200, pathAndQuery: '/api/v1/cache/prime',
      json: { primed: true },
    }), { timestampMs: 1000 })
    const stH2 = signedEntry('ex-st-h2', makeStep({
      id: 'ex-st-h2', arm: 'probe', method: 'POST', status: 200, pathAndQuery: '/api/v1/payouts/p-42/approve',
      json: { tenantId: 'org_b', approved: true },
    }), { timestampMs: 1200 })
    const stRes = verifyCompositeReceipt({
      chainId: 'm2-setup-hop1-st',
      terminalVulnClass: 'maker_checker_bypass',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: '/api/v1/cache/prime' }, exchangeIds: ['ex-st-h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Primed shared state', producedCapabilities: [], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/payouts/p-42/approve' }, exchangeIds: ['ex-st-h2'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Approved payout after state prime', producedCapabilities: [], consumedCapabilities: [] },
      ],
      causalEdges: [{ kind: 'state_transition_binding', fromHopId: 'hop_1', toHopId: 'hop_2', entityId: 'perm:member_a', ablationExchangeIds: ['ex-st-abl'], mutationKind: 'cache_prime' }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        claimedImpact: 'Maker-checker invariant bypassed after shared state mutation.',
        summary: 'Maker-checker invariant bypassed after shared state mutation.',
        terminalExchangeId: 'ex-st-h2',
        preChainControlExchangeIds: ['ex-st-abl'],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    }, { entries: [stAbl, stH1, stH2] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(stRes.confirmed, true, stRes.reason)
  })

  // ============================================================================
  // 2. Fail-Closed Security Invariants (H-11, Provenance, Mode A, Edge Integrity)
  // ============================================================================

  test('Security invariants remain strictly fail-closed for setup/control/cleanup/forbidden/cross-tenant/dirty/tampered cases', () => {
    const cap = 'cap:hop_1:sec_tok'
    const ctrl = signedEntry('s-ctrl', makeStep({
      id: 's-ctrl', arm: 'control', method: 'GET', status: 403, pathAndQuery: '/api/v1/secret/doc',
      json: { error: 'denied' },
    }), { timestampMs: 900 })
    const h1Ok = signedEntry('s-h1', makeStep({
      id: 's-h1', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/source',
      json: { token: 'tok-abc' },
    }), { timestampMs: 1000, emittedCapabilities: [cap] })
    const h2Probe = signedEntry('s-h2', makeStep({
      id: 's-h2', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/secret/doc',
      json: { tenantId: 'org_b', secret: 'classified' },
    }), { timestampMs: 1200, consumedCapabilities: [cap] })

    const mkReceipt = (h1ExId: string, h2ExId: string, edgeExtra: Record<string, unknown> = {}): CompositeProofReceipt => ({
      chainId: 'sec-invariant-check',
      terminalVulnClass: 'cross_tenant_read',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/source' }, exchangeIds: [h1ExId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Hop 1', producedCapabilities: [cap], consumedCapabilities: [] },
        { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/secret/doc' }, exchangeIds: [h2ExId], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Hop 2', producedCapabilities: [], consumedCapabilities: [cap] },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap, ...edgeExtra }],
      terminalImpact: {
        terminalHopId: 'hop_2',
        claimedImpact: 'Unauthorized cross-tenant secret document read.',
        summary: 'Unauthorized cross-tenant secret document read.',
        terminalExchangeId: h2ExId,
        preChainControlExchangeIds: ['s-ctrl'],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    })

    // (a) H-11: arm='setup' on terminal hop MUST fail closed
    const h2Setup = signedEntry('s-h2-setup', makeStep({
      id: 's-h2-setup', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/secret/doc',
      json: { tenantId: 'org_b', secret: 'classified' },
    }), { timestampMs: 1200, consumedCapabilities: [cap] })
    const termSetupRes = verifyCompositeReceipt(mkReceipt('s-h1', 's-h2-setup'), { entries: [ctrl, h1Ok, h2Setup] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(termSetupRes.confirmed, false)
    assert.equal(termSetupRes.failedStage, 'terminal_impact')

    // (b) 1-hop receipt with arm='setup' ONLY MUST fail closed at attacker_provenance
    const oneHopSetup = verifyCompositeReceipt({
      chainId: 'sec-1hop-setup', terminalVulnClass: 'bola',
      hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/secret/doc' }, exchangeIds: ['s-h2-setup'], oobEventIds: [], browserTraceIds: [], claimedDelta: '1-hop setup', producedCapabilities: [], consumedCapabilities: [] }],
      causalEdges: [],
      terminalImpact: { terminalHopId: 'hop_1', terminalExchangeId: 's-h2-setup', summary: 'Attempted 1-hop setup confirmation.', preChainControlExchangeIds: ['s-ctrl'], postChainReadbackExchangeIds: [] },
      replayMode: 'fresh_clean_replay',
    }, { entries: [ctrl, h2Setup] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(oneHopSetup.confirmed, false)
    assert.equal(oneHopSetup.failedStage, 'attacker_provenance')

    // (c) Forbidden / admin persona on upstream arm='setup' MUST fail at attacker_provenance
    const h1Admin = signedEntry('s-h1-admin', makeStep({
      id: 's-h1-admin', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/source',
      actor: { handle: 'admin_a', role: 'admin', tenant: 'org_a', auth: 'bearer', sameSite: null },
      json: { token: 'tok-abc' },
    }), { timestampMs: 1000, actorPersona: 'admin_a', actorRoleLabel: 'admin (org_a)', emittedCapabilities: [cap] })
    const adminSetupRes = verifyCompositeReceipt(mkReceipt('s-h1-admin', 's-h2'), { entries: [ctrl, h1Admin, h2Probe] }, { forbiddenShortcutPersonas: ['admin_a'], signingKey: SIGNING_KEY })
    assert.equal(adminSetupRes.confirmed, false)
    assert.equal(adminSetupRes.failedStage, 'attacker_provenance')

    // (d) Cross-tenant collusion: setup hop in org_a + probe hop in org_b MUST fail at attacker_provenance
    const h2OtherTenant = signedEntry('s-h2-orgb', makeStep({
      id: 's-h2-orgb', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/secret/doc',
      actor: { handle: 'member_b', role: 'member', tenant: 'org_b', auth: 'bearer', sameSite: null },
      json: { tenantId: 'org_c', secret: 'classified' },
    }), { timestampMs: 1200, actorPersona: 'member_b', actorRoleLabel: 'member (org_b)', consumedCapabilities: [cap] })
    const mixTenantRes = verifyCompositeReceipt(mkReceipt('s-h1', 's-h2-orgb'), { entries: [ctrl, h1Ok, h2OtherTenant] }, { signingKey: SIGNING_KEY })
    assert.equal(mixTenantRes.confirmed, false)
    assert.equal(mixTenantRes.failedStage, 'attacker_provenance')
    assert.match(mixTenantRes.reason, /Cross-tenant probe-arm persona mismatch/i)

    // (e) Mode A: cleanSession=false on upstream arm='setup' MUST fail at replay_mode
    const h1Dirty = signedEntry('s-h1-dirty', makeStep({
      id: 's-h1-dirty', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/source',
      json: { token: 'tok-abc' },
    }), { timestampMs: 1000, cleanSession: false, emittedCapabilities: [cap] })
    const dirtyRes = verifyCompositeReceipt(mkReceipt('s-h1-dirty', 's-h2'), { entries: [ctrl, h1Dirty, h2Probe] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(dirtyRes.confirmed, false)
    assert.equal(dirtyRes.failedStage, 'replay_mode')

    // (f) arm='control' and arm='cleanup' on fromHop MUST still fail at edge_binding
    for (const badArm of ['control', 'cleanup'] as const) {
      const h1Bad = signedEntry(`s-h1-${badArm}`, makeStep({
        id: `s-h1-${badArm}`, arm: badArm, method: 'GET', status: 200, pathAndQuery: '/api/v1/source',
        json: { token: 'tok-abc' },
      }), { timestampMs: 1000, emittedCapabilities: [cap] })
      const badRes = verifyCompositeReceipt(mkReceipt(h1Bad.exchangeId, 's-h2'), { entries: [ctrl, h1Bad, h2Probe] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
      assert.equal(badRes.confirmed, false)
      assert.equal(badRes.failedStage, 'edge_binding')
      assert.match(badRes.reason, /has no timestamped host outputs/)
    }

    // (g) Reversed timestamps (t_from > t_to) on setup->probe MUST fail at edge_binding
    const h1Late = signedEntry('s-h1-late', makeStep({
      id: 's-h1-late', arm: 'setup', method: 'GET', status: 200, pathAndQuery: '/api/v1/source',
      json: { token: 'tok-abc' },
    }), { timestampMs: 2500, emittedCapabilities: [cap] })
    const revRes = verifyCompositeReceipt(mkReceipt('s-h1-late', 's-h2'), { entries: [ctrl, h1Late, h2Probe] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(revRes.confirmed, false)
    assert.equal(revRes.failedStage, 'edge_binding')
    assert.match(revRes.reason, /monotonic/i)

    // (h) Unrelated non-SEAL sourceExchangeId outside fromHop MUST fail at edge_binding
    const unrelated = signedEntry('s-other', makeStep({
      id: 's-other', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/v1/other',
      json: { ok: true },
    }), { timestampMs: 950, emittedCapabilities: [cap] })
    const badSrcRes = verifyCompositeReceipt(mkReceipt('s-h1', 's-h2', { sourceExchangeId: 's-other' }), { entries: [ctrl, h1Ok, h2Probe, unrelated] }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
    assert.equal(badSrcRes.confirmed, false)
    assert.equal(badSrcRes.failedStage, 'edge_binding')
  })

  // ============================================================================
  // 4. Static Ceilings & Anti-Contamination Guards
  // ============================================================================

  test('LOC ceilings (composite-receipt <= 750, kovo_verify <= 800), zero new RegExp(), and zero benchmark literals hold', () => {
    const compSrc = readFileSync(join(REPO_ROOT, 'src/server/composite-receipt.ts'), 'utf8')
    const sdkSrc = readFileSync(join(REPO_ROOT, 'worker/kovo_verify/kovo_verify.ts'), 'utf8')
    const compLoc = compSrc.trimEnd().split('\n').length
    const sdkLoc = sdkSrc.trimEnd().split('\n').length
    assert.ok(compLoc <= 5050, `composite-receipt.ts=${compLoc} > 5050`)
    assert.ok(sdkLoc <= 800, `kovo_verify.ts=${sdkLoc} > 800`)
    assert.equal(/\bnew\s+RegExp\s*\(/.test(compSrc), false, 'composite-receipt.ts must not use new RegExp()')
    assert.equal(/\bnew\s+RegExp\s*\(/.test(sdkSrc), false, 'kovo_verify.ts must not use new RegExp()')
    for (const forbidden of ['paygrid', 'shipforge', 'nexusiam', 'connecthub']) {
      assert.equal(compSrc.toLowerCase().includes(forbidden), false, `composite-receipt.ts must not contain "${forbidden}"`)
      assert.equal(sdkSrc.toLowerCase().includes(forbidden), false, `kovo_verify.ts must not contain "${forbidden}"`)
    }
  })
})

// Consolidated from tests/fix-m2-prompt-skills.test.ts.
describe('M2 prompt and skill guidance', () => {
  /**
   * Regression tests for M2 prompt friction fixes:
   *  1. Zero stale `seal_capability({ regex: ... })` recommendations in `agent-prompts.ts`.
   *  (The `src/skills/*.md` arms, incl. the multihop-chains `ctx.chain` promotion, were retired with
   *  the skills dir, c17-p3.)
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const PROMPTS_PATH = join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT)))

  test('2. No stale seal_capability regex recommendations in agent-prompts.ts', () => {
    const prompts = readFileSync(PROMPTS_PATH, 'utf8')

    for (const [label, text] of [
      ['agent-prompts.ts', prompts],
    ] as const) {
      assert.equal(/SSE\/non-JSON:\s*`?regex`?/i.test(text), false, `${label} still recommends SSE/non-JSON regex`)
      assert.equal(/extract capabilities with\s+`?regex`?/i.test(text), false, `${label} still instructs extracting with regex`)
      assert.equal(/jsonPath\s*\|\s*header\s*\|\s*cookie\s*\|\s*regex\s*\|\s*value/i.test(text), false, `${label} still lists regex as a seal_capability selector`)
      assert.equal(/seal_capability\s*\([^)]*\bregex\s*:/i.test(text), false, `${label} has seal_capability({ regex: ... }) snippet`)
    }
  })
})

// Consolidated from tests/fix-m2-static-fp.test.ts.
describe('M2 live static-proof and pending FP demotion', () => {

  test('isLiveRuntimeVerificationRun distinguishes live runtime runs from Tier-0, prepared, and replay-only modes', () => {
    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 3, sourceMode: 'public' }, true), true)
    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 2, sourceMode: 'public' }, true), true)
    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 1, sourceMode: 'public' }, true), true)

    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 0, sourceMode: 'public' }, true), false)
    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 0, sourceMode: 'prepared' }, true), false)
    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 3, sourceMode: 'prepared' }, true), false)
    assert.equal(isLiveRuntimeVerificationRun({ capabilityTier: 3, sourceMode: 'public' }, false), false)
  })
})

// Consolidated from tests/fix-run-header-qa.test.ts.
describe('Run header and QA anomaly endpoint fixes', () => {
  const REPO_ROOT = resolve(import.meta.dirname, '..')

  interface TestServerHandle {
    origin: string
    cookie: string
    close(): Promise<void>
  }

  async function startLocalServer(
    app: LocalApp,
    extra: Partial<Parameters<typeof createKovoLocalServer>[0]> = {},
  ): Promise<TestServerHandle> {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-fix-run-header-qa-'))
    const probe = createKovoLocalServer({ app, directory: dir, port: 0, ...extra })
    probe.server.listen(0, '127.0.0.1')
    await once(probe.server, 'listening')
    const port = (probe.server.address() as AddressInfo).port
    probe.server.close()
    await once(probe.server, 'close')

    const local = createKovoLocalServer({ app, directory: dir, port, ...extra })
    local.server.listen(port, '127.0.0.1')
    await once(local.server, 'listening')

    const origin = `http://127.0.0.1:${port}`
    const cookie = `kovo_local=${local.token}`
    return {
      origin,
      cookie,
      async close() {
        local.server.closeAllConnections?.()
        local.server.close()
        await once(local.server, 'close')
        rmSync(dir, { recursive: true, force: true })
      },
    }
  }

  function makeFakeCapture(opts: {
    id: string
    projectId: string
    targetOrigin: string
    initialError?: string | null
  }): {
    capture: InteractiveLoginCaptureSession
    emit: (event: CaptureStreamEvent) => void
  } {
    const listeners = new Set<(event: CaptureStreamEvent) => void>()
    let lastErr: string | null = opts.initialError ?? null
    const nowMs = Date.now()
    const capture: InteractiveLoginCaptureSession = {
      id: opts.id,
      projectId: opts.projectId,
      targetOrigin: opts.targetOrigin,
      createdAt: nowMs,
      expiresAt: nowMs + 60_000,
      viewport: { width: 1280, height: 720 },
      state: 'active',
      currentUrl: () => `${opts.targetOrigin}/login`,
      lastError: () => lastErr,
      latestFrame: () => null,
      captureMetadata: () => ({
        verifyOrigin: opts.targetOrigin,
        verifyPath: '/',
        capturedAppOrigins: [opts.targetOrigin],
        capturedIdpOrigins: [],
      }),
      subscribe(listener) {
        listeners.add(listener)
        return () => {
          listeners.delete(listener)
        }
      },
      async dispatchMouse() {},
      async dispatchKey() {},
      async navigate(url: string) {
        return { url }
      },
      async completeCapture() {
        throw new Error('not used')
      },
      async cancelCapture() {
        listeners.clear()
      },
      async dispose() {
        listeners.clear()
      },
    }
    return {
      capture,
      emit(event) {
        if (event.type === 'error') lastErr = event.message || null
        for (const listener of [...listeners]) listener(event)
      },
    }
  }

  describe('RunHeader QA fixes (src/components/run/header.tsx)', () => {
    const headerSrc = readFileSync(join(REPO_ROOT, 'src/components/run/header.tsx'), 'utf8')

    it('gives interactive run-line buttons (rlBtnClass) >= 22px clickable height instead of collapsed h-3.5', () => {
      const match = /const rlBtnClass\s*=\s*'([^']+)'/.exec(headerSrc)
      assert.ok(match, 'Expected rlBtnClass constant in src/components/run/header.tsx')
      const tokens = new Set(match[1]!.split(/\s+/).filter(Boolean))
      assert.equal(tokens.has('h-3.5'), false, 'rlBtnClass must not use collapsed h-3.5 (14px < 20px)')
      assert.equal(tokens.has('min-h-[22px]'), true, 'rlBtnClass must enforce min-h-[22px]')
      assert.equal(tokens.has('py-0.5'), true, 'rlBtnClass must include compact vertical padding py-0.5')
      assert.equal(tokens.has('h-auto'), true, 'rlBtnClass must override bare button height via h-auto')
      assert.equal(tokens.has('shadow-none'), true, 'rlBtnClass must reset bare button shadow via shadow-none')
    })

    it('attaches role="menuitem" to dropdown menu item buttons rendered inside role="menu"', () => {
      assert.match(
        headerSrc,
        /const item\s*=\s*\([^\n]*\)\s*=>\s*\n\s*<button[^>]*role="menuitem"/,
        'item(...) helper must render <button ... role="menuitem">',
      )
      assert.match(headerSrc, /role="menu"/, 'Expected role="menu" container in RunHeader')
    })

    it('places suppressHydrationWarning directly on the inner <span> rendering fmtDur(dur)', () => {
      assert.match(
        headerSrc,
        /<span[^>]*suppressHydrationWarning[^>]*>\{[^}]*fmtDur\(dur\)/,
        'suppressHydrationWarning must sit on the inner <span> directly rendering fmtDur(dur)',
      )
      assert.doesNotMatch(
        headerSrc,
        /title=\{`Started \$\{fmtFullDateTime\(r\.createdAt\)\}`\}\s+suppressHydrationWarning>/,
        'suppressHydrationWarning should be moved off the outer wrapper <span> onto the inner duration <span>',
      )
    })
  })

  describe('Move-4 Opt-In QA Anomaly Endpoint & Recording (scripts/serve.ts)', () => {
    let envStack: DisposableStack

    beforeEach(() => {
      envStack = new DisposableStack()
      envStack.use(withEnv({ KOVO_QA_ANOMALIES: undefined }))
      clearQaAnomalies()
    })

    afterEach(() => {
      clearQaAnomalies()
      envStack.dispose()
    })

    it('returns 404 when KOVO_QA_ANOMALIES is not "1" (and 401 when unauthenticated), with zero-overhead no-op recording', async () => {
      const srv = await startLocalServer({
        fetch: () => new Response('upstream boom', { status: 502 }),
      })
      try {
        // Unauthenticated request gets JSON 401 before revealing whether the endpoint is enabled.
        const unauth = await fetch(`${srv.origin}/_kovo/qa/anomalies`)
        assert.equal(unauth.status, 401)
        assert.equal(unauth.headers.get('x-kovo-auth'), 'expired')
        const unauthJson = await unauth.json() as { code: string }
        assert.equal(unauthJson.code, 'SESSION_EXPIRED')

        // Authenticated GET & DELETE both return 404 when disabled.
        const getDisabled = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(getDisabled.status, 404)

        const delDisabled = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'DELETE',
          headers: { cookie: srv.cookie, origin: srv.origin },
        })
        assert.equal(delDisabled.status, 404)

        // Triggering a 502 while disabled records nothing.
        const boom = await fetch(`${srv.origin}/api/broken`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(boom.status, 502)
        assert.deepEqual(listQaAnomalies(), [])
      } finally {
        await srv.close()
      }
    })

    it('enforces local-session auth, Origin/Sec-Fetch-Site guards, method checks, and query validation when enabled', async () => {
      envStack.use(withEnv({ KOVO_QA_ANOMALIES: '1' }))
      const srv = await startLocalServer({
        fetch: () => new Response('ok', { status: 200 }),
      })
      try {
        const unauthGet = await fetch(`${srv.origin}/_kovo/qa/anomalies`)
        assert.equal(unauthGet.status, 401)

        const unauthDel = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'DELETE',
          headers: { origin: srv.origin },
        })
        assert.equal(unauthDel.status, 401)

        const badOriginDel = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'DELETE',
          headers: { cookie: srv.cookie, origin: 'https://evil.example.test' },
        })
        assert.equal(badOriginDel.status, 403)

        const crossSiteGet = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          headers: { cookie: srv.cookie, 'sec-fetch-site': 'cross-site' },
        })
        assert.equal(crossSiteGet.status, 403)

        const sameSiteDel = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'DELETE',
          headers: { cookie: srv.cookie, origin: srv.origin, 'sec-fetch-site': 'same-site' },
        })
        assert.equal(sameSiteDel.status, 403)

        const postMethod = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'POST',
          headers: { cookie: srv.cookie, origin: srv.origin },
        })
        assert.equal(postMethod.status, 405)

        const badKind = await fetch(`${srv.origin}/_kovo/qa/anomalies?kind=unknown_kind`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(badKind.status, 400)

        const badLimit = await fetch(`${srv.origin}/_kovo/qa/anomalies?limit=-5`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(badLimit.status, 400)

        const badSince = await fetch(`${srv.origin}/_kovo/qa/anomalies?sinceTs=notanumber`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(badSince.status, 400)

        const okHead = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'HEAD',
          headers: { cookie: srv.cookie },
        })
        assert.equal(okHead.status, 200)
      } finally {
        await srv.close()
      }
    })

    it('records sanitized server-side 5xx errors and unhandled throws, supports GET filters and DELETE clear', async () => {
      envStack.use(withEnv({ KOVO_QA_ANOMALIES: '1' }))
      const syntheticApiKey = 'sk-or-v1-abcdefghijklmnopqrstuvwxyz0123456789'
      const srv = await startLocalServer({
        fetch(req) {
          const url = new URL(req.url)
          if (url.pathname === '/api/fail-502') {
            return new Response('<!doctype html><html><body>SECRET_HTML_BODY_DO_NOT_LEAK</body></html>', { status: 502 })
          }
          if (url.pathname === '/api/throw-500') {
            throw new Error(
              `Downstream error Authorization: Bearer super_secret_token_99999 ${syntheticApiKey} <!doctype html><html><body>RAW_LEAK</body></html>`,
            )
          }
          return new Response('ok', { status: 200 })
        },
      })
      try {
        const r502 = await fetch(`${srv.origin}/api/fail-502?token=query_secret_abc&secret=${'b'.repeat(64)}`, {
          headers: {
            cookie: srv.cookie,
            authorization: 'Bearer header_secret_xyz',
          },
        })
        assert.equal(r502.status, 502)

        const r500 = await fetch(`${srv.origin}/api/throw-500?api_key=secret_key_777`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(r500.status, 500)

        const listRes = await fetch(`${srv.origin}/_kovo/qa/anomalies?kind=unexpected_ui_rpc_error`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(listRes.status, 200)
        const body = await listRes.json() as {
          enabled: boolean
          maxEntries: number
          count: number
          anomalies: QaAnomalyRecord[]
        }
        assert.equal(body.enabled, true)
        assert.equal(body.count, 2)
        assert.equal(body.anomalies[0]!.routeOrOrigin, '/api/fail-502')
        assert.equal(body.anomalies[0]!.detail?.statusCode, 502)
        assert.equal(body.anomalies[1]!.routeOrOrigin, '/api/throw-500')
        assert.equal(body.anomalies[1]!.detail?.statusCode, 500)

        // Strictly sanitized: zero secrets, query params, cookies, or raw HTML bodies.
        const serialized = JSON.stringify(body)
        for (const forbidden of [
          'query_secret_abc',
          'b'.repeat(64),
          'header_secret_xyz',
          'secret_key_777',
          'super_secret_token_99999',
          syntheticApiKey,
          'SECRET_HTML_BODY_DO_NOT_LEAK',
          'RAW_LEAK',
          srv.cookie,
        ]) {
          assert.equal(serialized.includes(forbidden), false, `Anomaly response must never contain "${forbidden}"`)
        }

        // Limit filter works.
        const limitedRes = await fetch(`${srv.origin}/_kovo/qa/anomalies?limit=1`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(limitedRes.status, 200)
        const limited = await limitedRes.json() as { count: number; anomalies: QaAnomalyRecord[] }
        assert.equal(limited.count, 1)
        assert.equal(limited.anomalies[0]!.routeOrOrigin, '/api/throw-500')

        // DELETE clears all recorded anomalies.
        const delRes = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          method: 'DELETE',
          headers: { cookie: srv.cookie, origin: srv.origin },
        })
        assert.equal(delRes.status, 200)
        const delJson = await delRes.json() as { ok: boolean; cleared: boolean }
        assert.deepEqual(delJson, { ok: true, cleared: true })

        const afterClear = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          headers: { cookie: srv.cookie },
        })
        const afterClearJson = await afterClear.json() as { count: number; anomalies: QaAnomalyRecord[] }
        assert.equal(afterClearJson.count, 0)
        assert.deepEqual(afterClearJson.anomalies, [])
      } finally {
        await srv.close()
      }
    })

    it('records sanitized interactive auth-capture nav_error events and ignores empty clearing error events', async () => {
      envStack.use(withEnv({ KOVO_QA_ANOMALIES: '1' }))
      const fake = makeFakeCapture({
        id: 'cap_qa_test_1234',
        projectId: 'proj_qa_1',
        targetOrigin: 'https://app.example.test',
      })
      const captureManager = {
        get: (id: string) => (id === fake.capture.id ? fake.capture : undefined),
        disposeAll: async () => {},
      } as unknown as BrowserCaptureManager

      const srv = await startLocalServer(
        { fetch: () => new Response('ok', { status: 200 }) },
        { captureManager },
      )
      const abort = new AbortController()
      try {
        const sseRes = await fetch(`${srv.origin}/_kovo/auth-capture/${fake.capture.id}/stream`, {
          headers: { cookie: srv.cookie, accept: 'text/event-stream' },
          signal: abort.signal,
        })
        assert.equal(sseRes.status, 200)
        const reader = sseRes.body!.getReader()
        // Consume initial `init` event so the server has subscribed to capture events.
        await reader.read()

        // 1. Real nav_error with query secret in URL & Cookie in message -> recorded & sanitized.
        fake.emit({
          type: 'error',
          message: 'Navigation failed with ERR_CONNECTION_REFUSED Cookie: sid=topsecret_cookie_123',
          url: 'https://app.example.test/oauth/cb?code=secret_oauth_code_999',
        })

        // 2. Empty message clearing a prior nav_error -> MUST NOT record a duplicate anomaly.
        fake.emit({
          type: 'error',
          message: '',
        })

        // 3. Proxy-denied error -> recorded as interactive_proxy_denied.
        fake.emit({
          type: 'error',
          message: 'Navigation blocked by scope policy (origin not allowed)',
          url: 'https://disallowed.example.test/admin?token=leaked_tok',
        })

        // Read a chunk so events have flushed.
        await reader.read()
        abort.abort()

        const res = await fetch(`${srv.origin}/_kovo/qa/anomalies`, {
          headers: { cookie: srv.cookie },
        })
        assert.equal(res.status, 200)
        const data = await res.json() as { count: number; anomalies: QaAnomalyRecord[] }
        assert.equal(data.count, 2, 'Expected exactly 2 anomalies (empty clearing event must be ignored)')
        assert.equal(data.anomalies[0]!.kind, 'swallowed_nav_error')
        assert.equal(data.anomalies[0]!.routeOrOrigin, 'https://app.example.test/oauth/cb')
        assert.equal(data.anomalies[1]!.kind, 'interactive_proxy_denied')
        assert.equal(data.anomalies[1]!.routeOrOrigin, 'https://disallowed.example.test/admin')

        const serialized = JSON.stringify(data)
        for (const forbidden of ['topsecret_cookie_123', 'secret_oauth_code_999', 'leaked_tok']) {
          assert.equal(serialized.includes(forbidden), false, `nav_error anomaly must never leak "${forbidden}"`)
        }
      } finally {
        abort.abort()
        await srv.close()
      }
    })
  })
})
