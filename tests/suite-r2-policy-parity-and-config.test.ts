/**
 * Retest truth, effective-config, and composite parity-gate policy suite.
 *
 * Consolidates former per-ticket r2 files (retest-health truthfulness across the three retest engines,
 * engine-emitted effective_config with the Store write guard and worker identity, and the composite-terminal
 * parity resolver plus mandatory Parity-case gate). Each former file lives in its own `describe` block with
 * its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_WORKER_IMAGE, inspectDockerWorkerImage, resolveWorkerImageRef } from '../scripts/benchmark-backend.ts'
import { checkGitRepo, evaluateContractChange, evaluateParityGate } from '../scripts/check-contract-change.ts'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { deriveSignedTerminalOrigin, signHostRecord } from '../src/server/composite-receipt.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { resolveCompositeTerminalExchange } from '../src/server/composite-terminal.ts'
import { conventionalWordlistEnabled } from '../src/server/discovery/detectors/deterministic-engine.ts'
import { assessRetestHealth, isFixedEligibleFailureReason } from '../src/server/retest-health.ts'
import type { RetestFailureReason } from '../src/server/retest-health.ts'
import { InvariantError } from '../src/server/storage/store-session.ts'
import {
  resolveCompositeTerminalExchange as execResolveCompositeTerminalExchange,
  inspectCompositeHostOrigin,
} from '../src/server/verify/inline/exec-verify.ts'
import type { HostRecordedExchangeView } from '../src/server/verify/inline/exec-verify.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/r2-04-retest-truth.test.ts.
describe('retest truthfulness across floor, replay, and agent-script engines', () => {

  test('R2-04: assessRetestHealth enforces strict reason allowlist', () => {
    assert.equal(isFixedEligibleFailureReason('claim_not_reproduced'), true)
    const forbiddenReasons: readonly RetestFailureReason[] = [
      'receipt_unbuildable',
      'composite_stage_rejected',
      'session_drifted',
      'probe_unhealthy',
      'baseline_unhealthy',
    ]
    for (const reason of forbiddenReasons) {
      assert.equal(isFixedEligibleFailureReason(reason), false, `${reason} must never be eligible for fixed`)
      const res = assessRetestHealth(
        { controlArms: [{ role: 'entitled', status: 200, authenticated: true }] },
        { arms: [{ role: 'probe', status: 403, authenticated: true }] },
        { failureReason: reason },
      )
      assert.equal(res.healthy, false, `assessRetestHealth must mark ${reason} unhealthy`)
      assert.equal(res.failureReason, reason)
    }

    // Healthy baseline + definitively denied probe + claim_not_reproduced -> healthy
    const clean = assessRetestHealth(
      {
        controlArms: [
          { role: 'entitled_read', status: 200, authenticated: true },
          { role: 'denied_control', status: 403, authenticated: true, expectDenied: true },
        ],
        accessBoundary: true,
        entitledControlPresent: true,
        entitledControlStatus: 200,
      },
      {
        arms: [{ role: 'probe_request', status: 403, authenticated: true }],
        requireDefinitiveDenial: true,
      },
      { failureReason: 'claim_not_reproduced' },
    )
    assert.equal(clean.healthy, true)
    assert.equal(clean.code, 'healthy')
    assert.equal(clean.failureReason, 'claim_not_reproduced')
  })

  test('R2-04: assessRetestHealth rejects 5xx/429/302 probes and authenticated 401 on setup/control/probe', () => {
    // Setup 401 -> session_drifted
    const setupDrift = assessRetestHealth(
      {
        setupArms: [{ role: 'setup_auth', status: 401, authenticated: true }],
        controlArms: [{ role: 'ctl', status: 200, authenticated: true }],
      },
      { arms: [{ role: 'prb', status: 403, authenticated: true }] },
      {},
    )
    assert.equal(setupDrift.healthy, false)
    assert.equal(setupDrift.failureReason, 'session_drifted')

    // Control 401 -> session_drifted
    const ctlDrift = assessRetestHealth(
      { controlArms: [{ role: 'ctl', status: 401, authenticated: true, allowDenied: true }] },
      { arms: [{ role: 'prb', status: 403, authenticated: true }] },
      {},
    )
    assert.equal(ctlDrift.healthy, false)
    assert.equal(ctlDrift.failureReason, 'session_drifted')

    // Probe 500, 429, 302 -> probe_unhealthy
    for (const status of [500, 503, 429, 408, 302, 0] as const) {
      const res = assessRetestHealth(
        { controlArms: [{ role: 'ctl', status: 200, authenticated: true }] },
        { arms: [{ role: 'prb', status, authenticated: true }] },
        {},
      )
      assert.equal(res.healthy, false, `probe HTTP ${status} must be unhealthy`)
      assert.equal(res.failureReason, 'probe_unhealthy')
    }
  })
})

// Consolidated from tests/r2-06-effective-cfg.test.ts.
describe('effective_config emission, wordlist default, and Store write guard', () => {
  /**
   * R2-06 vertical slice tests:
   *  1. `conventionalWordlistEnabled()` defaults OFF (`false`) and requires explicit opt-in.
   *  2. `Execution` emits ONE structured `run.effective_config` event near run start (with R2-23
   *     floor duration & request cap policy), and `computeEffectiveConfig` reads it and FAILS
   *     closed (`EffectiveConfigMismatchError`) whenever a caller-declared literal disagrees.
   *  3. Store refuses harness-built `verifiedInline` / `runtime_confirmed` without a verifier-issued
   *     receipt or authorized host `backingKind`.
   *  4. (retired) the `certify-v8` / `certify-phase1` provenance refusals were removed with the
   *     legacy standalone certifiers in Benchmarks v2 (Phase 1a / `b2-p2-retire-certify-v8`).
   *  5. `verify-rpc.ts` + `kovo_verify.ts` align on `kovo_verify/v8` and enforce the `hello` / header
   *     handshake (rejecting stale `v6-mvp` or mismatched versions, accepting matching `kovo_verify/v8`).
   *  6. `scripts/benchmark-backend.ts` resolves `KOVO_WORKER_IMAGE` identically to `LinuxWorkerBackend`
   *     and parses `kovo.worker.source_hash` / `kovo.worker.sdk_version` LABELs (matching `worker/Dockerfile`).
   *  7. `scripts/hillclimb-loop.sh` exits non-zero when the agentic leg is skipped (no Docker socket).
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')

  function makeSimpleSpec(origin: string, path = '/api/items/1'): DeclarativeReplaySpec {
    return {
      version: 1,
      kind: 'http_chain',
      origin,
      title: 'Synthetic differential verification fixture',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Synthetic test fixture.',
      impact: 'Cross-account data read.',
      remediation: 'Enforce ownership check.',
      recheckInstructions: 'Replay control and probe.',
      assertionsJq: '{ controlPassed: true, confirmed: true, observed: "200", expected: "403" }',
      spaCatchallControl: false,
      steps: [
        { id: 'c1', role: 'control', description: 'Control', request: { origin, method: 'GET', pathAndQuery: path, followRedirects: false }, expectedStatus: 403 },
        { id: 'p1', role: 'probe', description: 'Probe', request: { origin, method: 'GET', pathAndQuery: path, followRedirects: false }, expectedStatus: 200 },
      ],
    }
  }

  function makeConfirmedFinding(id: string, origin: string, scopeRevision: number, replaySpecId: string): Finding {
    return {
      id,
      origin,
      title: 'Synthetic access boundary finding',
      status: 'confirmed',
      severity: 'high',
      reason: 'Control denied; probe succeeded.',
      remediation: 'Check ownership.',
      evidenceIds: [],
      scopeRevision,
      category: 'broken-access-control',
      cwe: 'CWE-639',
      confidence: 'high',
      verification: 'Synthetic verification fixture.',
      verificationTier: 'runtime_confirmed',
      findingKind: 'multi_step_chain',
      replaySpecId,
    }
  }

  describe('R2-06: wordlist default OFF, effective_config event, Store guard, worker identity & hillclimb', () => {
    test('1. conventionalWordlistEnabled() defaults OFF and requires explicit opt-in', () => {
      assert.equal(conventionalWordlistEnabled({}), false)
      assert.equal(conventionalWordlistEnabled({ KOVO_CONVENTIONAL_WORDLIST: '' }), false)
      assert.equal(conventionalWordlistEnabled({ KOVO_CONVENTIONAL_WORDLIST: '0' }), false)
      assert.equal(conventionalWordlistEnabled({ KOVO_CONVENTIONAL_WORDLIST: 'false' }), false)
      assert.equal(conventionalWordlistEnabled({ KOVO_CONVENTIONAL_WORDLIST: '1' }), true)
      assert.equal(conventionalWordlistEnabled({ KOVO_CONVENTIONAL_WORDLIST: 'true' }), true)
      assert.equal(conventionalWordlistEnabled({ KOVO_CONVENTIONAL_WORDLIST: 'on' }), true)
    })

    test('3. Store refuses harness-built verifiedInline & runtime_confirmed without receipt or authorized backingKind', async t => {
      const { storage } = makeStore(t, 'r2-06-store-guard-')
      const { runId } = await setupApprovedRun(storage, { budgetRequests: 300 })
      const run = storage.run(runId)
      const asset = run.candidates[0]!
      const origin = asset.origin
      const worker = storage.makeWorker(run, 'investigation', asset, 'Harness', 'Test harness guard')

      // (a) verifiedInline: true with no diff, no receipt, no backingKind -> MUST throw
      assert.throws(
        () => storage.createReplaySpec(run, worker, randomUUID(), makeSimpleSpec(origin), [origin], {
          verifiedInline: true,
        }),
        (err: unknown) => err instanceof InvariantError && err.code === 'invariant.unbacked_verified_inline',
      )

      // (b) verifiedInline: true tagged harness_assisted -> MUST throw
      assert.throws(
        () => storage.createReplaySpec(run, worker, randomUUID(), makeSimpleSpec(origin), [origin], {
          verifiedInline: true,
          backingKind: 'harness_assisted',
          lastVerificationDiff: { verdict: 'confirmed', controlPassed: true, stepStatuses: [], retriesRemaining: 0 },
        }),
        (err: unknown) => err instanceof InvariantError && err.code === 'invariant.harness_assisted_confirmation',
      )

      // (c) verifiedInline: true with requireReceiptOrBackingKind and bare self-built diff -> MUST throw
      assert.throws(
        () => storage.createReplaySpec(run, worker, randomUUID(), makeSimpleSpec(origin), [origin], {
          verifiedInline: true,
          requireReceiptOrBackingKind: true,
          lastVerificationDiff: { verdict: 'confirmed', controlPassed: true, stepStatuses: [], retriesRemaining: 0 },
        }),
        (err: unknown) => err instanceof InvariantError && err.code === 'invariant.unbacked_verified_inline',
      )

      // (d) upsertChainFinding with harness_assisted or requireReceiptOrBackingKind without receipt -> MUST throw
      const fid = randomUUID()
      const spec = storage.createReplaySpec(run, worker, fid, makeSimpleSpec(origin), [origin], {
        verifiedInline: true,
        backingKind: 'inline_verifier',
        lastVerificationDiff: { verdict: 'confirmed', controlPassed: true, stepStatuses: [], retriesRemaining: 0 },
      })
      assert.throws(
        () => storage.upsertChainFinding(run, asset.id, makeConfirmedFinding(fid, origin, run.scopeRevision, spec.id), spec.id, [origin], {
          backingKind: 'harness_assisted',
        }),
        (err: unknown) => err instanceof InvariantError && err.code === 'invariant.harness_assisted_confirmation',
      )
      assert.throws(
        () => storage.upsertChainFinding(run, asset.id, makeConfirmedFinding(fid, origin, run.scopeRevision, spec.id), spec.id, [origin], {
          requireReceiptOrBackingKind: true,
        }),
        (err: unknown) => err instanceof InvariantError && err.code === 'invariant.confirmation_evidence',
      )

      // (e) Verifier-issued confirmed ProofReceipt succeeds cleanly even under requireReceiptOrBackingKind
      const receiptFid = randomUUID()
      const receiptSpec = storage.createReplaySpec(run, worker, receiptFid, makeSimpleSpec(origin, '/api/items/9'), [origin], {
        verifiedInline: true,
        requireReceiptOrBackingKind: true,
        proof: {
          replaySpecId: '',
          findingId: receiptFid,
          verdict: 'confirmed',
          runtime: 'ts',
          scriptSha256: 'c'.repeat(64),
          artifactId: null,
          receipt: {
            receipt: {
              vulnClass: 'idor',
              target: { origin, method: 'GET', pathAndQuery: '/api/items/9' },
              exchangeIds: ['ex-1'],
              oobEventIds: [],
              browserTraceIds: [],
              claimedDelta: 'Cross-account read verified.',
            },
            verification: {
              confirmed: true,
              vulnClass: 'idor',
              rule: 'idor',
              reason: 'Verified.',
              observed: '200',
              expected: '403',
            },
          },
          createdAt: Date.now(),
        },
      })
      const saved = storage.upsertChainFinding(
        run, asset.id, makeConfirmedFinding(receiptFid, origin, run.scopeRevision, receiptSpec.id), receiptSpec.id, [origin],
        { requireReceiptOrBackingKind: true },
      )
      assert.equal(saved.status, 'confirmed')
    })

    test('6. benchmark-backend resolves KOVO_WORKER_IMAGE and inspects LABELs matching worker/Dockerfile', async () => {
      assert.equal(resolveWorkerImageRef({}), DEFAULT_WORKER_IMAGE)
      assert.equal(resolveWorkerImageRef({ KOVO_WORKER_IMAGE: 'kovo-worker:custom-sha' }), 'kovo-worker:custom-sha')
      const inspected = await inspectDockerWorkerImage('kovo-worker:custom-sha', async (_file, args) => {
        if (args[0] === 'info') return { code: 0, stdout: '27.0.0\n', stderr: '' }
        assert.equal(args[args.length - 1], 'kovo-worker:custom-sha')
        return { code: 0, stdout: 'sha256:deadbeef0123\tabcdef123456\tkovo_verify/v8\n', stderr: '' }
      })
      assert.deepEqual(inspected, {
        imageRef: 'kovo-worker:custom-sha',
        imageId: 'sha256:deadbeef0123',
        sourceHash: 'abcdef123456',
        sdkVersion: 'kovo_verify/v8',
      })
      const dockerfile = readFileSync(join(REPO_ROOT, 'worker/Dockerfile'), 'utf8')
      assert.match(dockerfile, /ARG\s+KOVO_WORKER_SOURCE_HASH/)
      assert.match(dockerfile, /LABEL\s+[^\n]*kovo\.worker\.source_hash=/)
      assert.match(dockerfile, /kovo\.worker\.sdk_version=/)
    })

    test('7. hillclimb-loop.sh fails (never skips) the agentic leg when docker is unreachable', t => {
      const tmp = mkdtempSync(join(tmpdir(), 'r2-06-hillclimb-'))
      t.after(() => rmSync(tmp, { recursive: true, force: true }))
      const fakeBin = join(tmp, 'bin')
      const outDir = join(tmp, 'out')
      writeFileSync(join(tmp, 'dummy'), '')
      // Create stub `docker` returning rc 1 and stub `npm` returning rc 0 so check leg is instant.
      spawnSync('mkdir', ['-p', fakeBin])
      const fakeDocker = join(fakeBin, 'docker')
      writeFileSync(fakeDocker, '#!/usr/bin/env bash\nexit 1\n')
      chmodSync(fakeDocker, 0o755)
      const fakeNpm = join(fakeBin, 'npm')
      writeFileSync(fakeNpm, '#!/usr/bin/env bash\necho ok\nexit 0\n')
      chmodSync(fakeNpm, 0o755)

      const res = spawnSync('bash', [join(REPO_ROOT, 'scripts/hillclimb-loop.sh'), '--smoke'], {
        cwd: REPO_ROOT,
        env: {
          ...process.env,
          PATH: `${fakeBin}:${process.env.PATH ?? ''}`,
          HILLCLIMB_SKIP_REALISTIC: '1',
          HILLCLIMB_OUT: outDir,
        },
        encoding: 'utf8',
      })
      assert.notEqual(res.status, 0, `expected non-zero exit when the agentic leg cannot run; stdout=${res.stdout}`)
      const agenticRc = readFileSync(join(outDir, 'agentic.rc'), 'utf8').trim()
      assert.notEqual(agenticRc, '0')
      assert.match(readFileSync(join(outDir, 'agentic.log'), 'utf8'), /FAILED \(docker socket unavailable/)
    })
  })
})

// Consolidated from tests/r2-11-parity-gate.test.ts.
describe('composite-terminal parity resolver and mandatory Parity-case gate', () => {
  /**
   * R2-11 regression tests (`plans/claude_quality_2.md` §11):
   *  1. Canonical `src/server/composite-terminal.ts` resolver parity across `composite-receipt.ts`
   *     (`deriveSignedTerminalOrigin`) and `exec-verify.ts` (`resolveCompositeTerminalExchange` /
   *     `inspectCompositeHostOrigin`), including receipts omitting `terminalExchangeId`.
   *  2. Mandatory `Parity-case:` rule in `scripts/check-contract-change.ts` on confirmation-kernel
   *     diffs (unit tests + real temp git repo CLI tests).
   */

  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const CHECK_CONTRACT_TS = join(REPO_ROOT, 'scripts/check-contract-change.ts')
  const SIGNING_KEY = 'r2-11-unit-test-signing-key-123456'

  function makeTempGitRepo(t: { after: (fn: () => void) => void }, prefix: string): {
    repo: string
    git: (...args: string[]) => string
  } {
    const repo = mkdtempSync(join(tmpdir(), prefix))
    t.after(() => rmSync(repo, { recursive: true, force: true }))
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
    git('init', '-b', 'main')
    git('config', 'user.email', 'r211-test@example.invalid')
    git('config', 'user.name', 'R211 Tester')
    return { repo, git }
  }

  function makeTranscriptEntry(
    exchangeId: string,
    arm: 'control' | 'probe' | 'setup',
    status: number,
    origin?: string,
  ): HostTranscriptEntry {
    const base: HostTranscriptEntry = {
      exchangeId,
      ...(origin !== undefined ? { origin } : {}),
      timestampMs: 1_700_000_000_000,
      actorPersona: 'member_a',
      cleanSession: true,
      step: {
        id: exchangeId,
        arm,
        method: 'GET',
        route: '/v1/exports/download',
        pathAndQuery: '/v1/exports/download',
        status,
        actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null },
        body: '{"ok":true}',
        responseHeaders: { 'content-type': 'application/json' },
      },
    }
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  }

  function toView(e: HostTranscriptEntry): HostRecordedExchangeView {
    return {
      exchangeId: e.exchangeId,
      origin: e.origin ?? '',
      method: e.step.method,
      pathAndQuery: e.step.pathAndQuery ?? e.step.route ?? '',
      status: e.step.status,
      sessionRole: e.step.arm,
    }
  }

  // ============================================================================
  // 1. Canonical src/server/composite-terminal.ts resolver & cross-module parity
  // ============================================================================

  test('composite-terminal: deterministic precedence and exact parity between composite-receipt.ts and exec-verify.ts', () => {
    const originA = 'http://127.0.0.1:4510'
    const originB = 'http://127.0.0.1:4511'

    const ctrl = makeTranscriptEntry('ex_ctrl', 'control', 403, originA)
    const prbFail = makeTranscriptEntry('ex_prb_500', 'probe', 500, originA)
    const prbOk1 = makeTranscriptEntry('ex_prb_200_a', 'probe', 200, originA)
    const prbOk2 = makeTranscriptEntry('ex_prb_200_b', 'probe', 201, originB)
    const ctrlNoOrigin = makeTranscriptEntry('ex_ctrl_noorig', 'control', 200, '')
    const setupWithOrigin = makeTranscriptEntry('ex_setup_orig', 'setup', 200, originA)

    const makeReceipt = (exchangeIds: string[], terminalExchangeId?: string, declaredOrigin = originB): CompositeProofReceipt => ({
      chainId: 'r2-11-term-test',
      terminalVulnClass: 'bola',
      hops: [
        {
          hopId: 'hop_term',
          surface: 'http',
          target: { origin: declaredOrigin, method: 'GET', pathAndQuery: '/v1/exports/download' },
          exchangeIds,
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'Terminal exchange resolution test.',
          producedCapabilities: [],
          consumedCapabilities: [],
        },
      ],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_term',
        ...(terminalExchangeId ? { terminalExchangeId } : {}),
        claimedImpact: 'Terminal exchange resolution test.',
        summary: 'Terminal exchange resolution test.',
        preChainControlExchangeIds: [],
        postChainReadbackExchangeIds: [],
      },
      replayMode: 'fresh_clean_replay',
    })

    const allEntries = [ctrl, prbFail, prbOk1, prbOk2, ctrlNoOrigin, setupWithOrigin]
    const viewMap = new Map(allEntries.map(e => [e.exchangeId, toView(e)]))

    // 1) Explicit terminalExchangeId wins over later probe 2xx.
    const explicitRec = makeReceipt(['ex_ctrl', 'ex_prb_200_a', 'ex_prb_200_b'], 'ex_prb_200_a', originA)
    assert.equal(resolveCompositeTerminalExchange(explicitRec, allEntries)?.exchangeId, 'ex_prb_200_a')
    assert.equal(execResolveCompositeTerminalExchange(explicitRec, viewMap)?.exchangeId, 'ex_prb_200_a')
    assert.equal(deriveSignedTerminalOrigin(explicitRec, allEntries), originA)

    // 2) Omitted terminalExchangeId selects the LAST 2xx probe exchange.
    const omittedRec = makeReceipt(['ex_ctrl', 'ex_prb_200_a', 'ex_prb_200_b', 'ex_prb_500'], undefined, originB)
    assert.equal(resolveCompositeTerminalExchange(omittedRec, allEntries)?.exchangeId, 'ex_prb_200_b')
    assert.equal(execResolveCompositeTerminalExchange(omittedRec, viewMap)?.exchangeId, 'ex_prb_200_b')
    assert.equal(deriveSignedTerminalOrigin(omittedRec, allEntries), originB)
    const inspected = inspectCompositeHostOrigin(omittedRec, viewMap)
    assert.equal(inspected.ok, true)
    if (inspected.ok) {
      assert.equal(inspected.origin, originB)
      assert.equal(inspected.terminalExchange.exchangeId, 'ex_prb_200_b')
    }

    // 3) No 2xx probe -> selects last probe exchange.
    const non2xxProbeRec = makeReceipt(['ex_ctrl', 'ex_prb_500'], undefined, originA)
    assert.equal(resolveCompositeTerminalExchange(non2xxProbeRec, allEntries)?.exchangeId, 'ex_prb_500')
    assert.equal(execResolveCompositeTerminalExchange(non2xxProbeRec, viewMap)?.exchangeId, 'ex_prb_500')

    // 4) No probe exchange -> selects last exchange with non-empty signed origin (resolving the old divergence!).
    const noProbeRec = makeReceipt(['ex_setup_orig', 'ex_ctrl_noorig'], undefined, originA)
    assert.equal(resolveCompositeTerminalExchange(noProbeRec, allEntries)?.exchangeId, 'ex_setup_orig')
    assert.equal(execResolveCompositeTerminalExchange(noProbeRec, viewMap)?.exchangeId, 'ex_setup_orig')
    assert.equal(deriveSignedTerminalOrigin(noProbeRec, allEntries), originA)
    const inspectedNoProbe = inspectCompositeHostOrigin(noProbeRec, viewMap)
    assert.equal(inspectedNoProbe.ok, true)
    if (inspectedNoProbe.ok) {
      assert.equal(inspectedNoProbe.origin, originA)
      assert.equal(inspectedNoProbe.terminalExchange.exchangeId, 'ex_setup_orig')
    }

    // 5) No exchange has origin -> returns last exchange deterministically and origin resolves to null.
    const emptyOriginRec = makeReceipt(['ex_ctrl_noorig'], undefined, originA)
    assert.equal(resolveCompositeTerminalExchange(emptyOriginRec, allEntries)?.exchangeId, 'ex_ctrl_noorig')
    assert.equal(deriveSignedTerminalOrigin(emptyOriginRec, allEntries), null)
    assert.equal(inspectCompositeHostOrigin(emptyOriginRec, viewMap).ok, false)
  })

  test('evaluateParityGate / evaluateContractChange enforce corpus touch or valid existing Parity-case: <id> on kernel diffs', () => {
    const knownIds = new Set(['cross-tenant-bola-tp', 'composite-no-terminal-id-tp'])
    const kernelOnlyDiff = [
      'diff --git a/src/server/proof-receipt.ts b/src/server/proof-receipt.ts',
      '--- a/src/server/proof-receipt.ts',
      '+++ b/src/server/proof-receipt.ts',
      '@@ -100,3 +100,3 @@',
      '-  return false',
      '+  return true',
    ].join('\n')

    // 1) Missing corpus touch and missing Parity-case trailer -> FAIL in strict, WARN in warn mode.
    const failStrict = evaluateContractChange({
      diffText: kernelOnlyDiff,
      commitMessages: 'fix(receipt): tighten check\n',
      mode: 'strict',
      sourceLabel: 'test',
      knownParityCaseIds: knownIds,
    })
    assert.equal(failStrict.ok, false)
    assert.equal(failStrict.parity?.required, true)
    assert.equal(failStrict.parity?.ok, false)

    const warnDirty = evaluateParityGate({
      diffText: kernelOnlyDiff,
      commitMessages: '',
      mode: 'warn',
      knownParityCaseIds: knownIds,
    })
    assert.equal(warnDirty.ok, true)
    assert.equal(warnDirty.warned, true)

    // 2) Fabricated / nonexistent Parity-case ID -> FAIL closed!
    const invalidId = evaluateContractChange({
      diffText: kernelOnlyDiff,
      commitMessages: 'fix(receipt): tighten check\n\nParity-case: does-not-exist-in-corpus\n',
      mode: 'strict',
      sourceLabel: 'test',
      knownParityCaseIds: knownIds,
    })
    assert.equal(invalidId.ok, false)
    assert.deepEqual(invalidId.parity?.invalidParityCaseIds, ['does-not-exist-in-corpus'])

    // 3) Valid existing Parity-case ID -> PASS!
    const validId = evaluateContractChange({
      diffText: kernelOnlyDiff,
      commitMessages: 'fix(receipt): tighten check\n\nParity-case: composite-no-terminal-id-tp\n',
      mode: 'strict',
      sourceLabel: 'test',
      knownParityCaseIds: knownIds,
    })
    assert.equal(validId.ok, true)
    assert.deepEqual(validId.parity?.validParityCaseIds, ['composite-no-terminal-id-tp'])

    // 4) Diff touching tests/parity/corpus/*.json -> PASS without Parity-case trailer!
    const kernelPlusCorpusDiff = [
      kernelOnlyDiff,
      'diff --git a/tests/parity/corpus/new-case-tp.json b/tests/parity/corpus/new-case-tp.json',
      '--- /dev/null',
      '+++ b/tests/parity/corpus/new-case-tp.json',
      '@@ -0,0 +1,1 @@',
      '+{"id":"new-case-tp"}',
    ].join('\n')
    const corpusPass = evaluateContractChange({
      diffText: kernelPlusCorpusDiff,
      commitMessages: 'fix(receipt): add corpus case\n',
      mode: 'strict',
      sourceLabel: 'test',
      knownParityCaseIds: knownIds,
    })
    assert.equal(corpusPass.ok, true)
    assert.deepEqual(corpusPass.parity?.corpusFilesTouched, ['tests/parity/corpus/new-case-tp.json'])

    // 5) Deleting a corpus file must NOT satisfy the parity rule!
    const deletedCorpusDiff = [
      kernelOnlyDiff,
      'diff --git a/tests/parity/corpus/old-case.json b/tests/parity/corpus/old-case.json',
      '--- a/tests/parity/corpus/old-case.json',
      '+++ /dev/null',
      '@@ -1,1 +0,0 @@',
      '-{"id":"old-case"}',
    ].join('\n')
    const deletedFail = evaluateParityGate({
      diffText: deletedCorpusDiff,
      commitMessages: 'delete corpus case\n',
      mode: 'strict',
      knownParityCaseIds: knownIds,
    })
    assert.equal(deletedFail.ok, false)
  })

  test('check-contract-change CLI enforces Parity-case: <id> on real temp git repo kernel commits', (t) => {
    const { repo, git } = makeTempGitRepo(t, 'r211-parity-cli-')
    mkdirSync(join(repo, 'src/server'), { recursive: true })
    mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })

    writeFileSync(join(repo, 'src/server/composite-terminal.ts'), 'export const v = 1\n')
    writeFileSync(
      join(repo, 'tests/parity/corpus/sample-case-tp.json'),
      JSON.stringify({ id: 'sample-case-tp' }) + '\n',
    )
    git('add', '.')
    git('commit', '-m', 'init')

    // Edit confirmation-kernel file without touching corpus and without Parity-case trailer -> CLI FAIL!
    writeFileSync(join(repo, 'src/server/composite-terminal.ts'), 'export const v = 2\n')
    git('add', 'src/server/composite-terminal.ts')
    git('commit', '-m', 'edit kernel without parity reference')

    const failNoTrailer = spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', 'HEAD~1'], { encoding: 'utf8' })
    assert.equal(failNoTrailer.status, 1, 'kernel commit without corpus diff or Parity-case must fail')
    assert.ok(failNoTrailer.stderr.includes('Parity-case:'))

    // Amend with nonexistent Parity-case ID -> CLI FAIL!
    git('commit', '--amend', '-m', 'edit kernel\n\nParity-case: fabricated-id-999')
    const failBadId = spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', 'HEAD~1'], { encoding: 'utf8' })
    assert.equal(failBadId.status, 1, 'nonexistent Parity-case ID must fail')
    assert.ok(failBadId.stderr.includes('fabricated-id-999'))

    // Amend with existing Parity-case ID -> CLI PASS!
    git('commit', '--amend', '-m', 'edit kernel\n\nParity-case: sample-case-tp')
    const passValidId = spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', 'HEAD~1'], { encoding: 'utf8' })
    assert.equal(passValidId.status, 0, `valid Parity-case ID must pass: ${passValidId.stderr}`)
    assert.ok(passValidId.stdout.includes('parity-gate'))
    assert.equal(checkGitRepo({ rootDir: repo, baseRef: 'HEAD~1' }).ok, true)
  })
})
