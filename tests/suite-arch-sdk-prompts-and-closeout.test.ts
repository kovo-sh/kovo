/**
 * Architecture worker SDK, prompt contract & patch gate-6 suite.
 *
 * Consolidates the former per-proposal arch suites for the thin-client worker SDK (differential probes
 * against a local loopback fixture), the single-source prompt contract and stateful `ChainBuilder` SDK,
 * the patch gate-6 unblock (envelopeTrust, strict syntax/AST, rollback consistency, sensitive repo
 * entries). The finished W4-D0 shim-retirement codemod is retired; tests/arch-w4d-closeout.test.ts
 * keeps the permanent no-shim-on-disk and kernel-purity ratchets.
 * Each former file lives in its own `describe` block with its original cases and assertions unchanged.
 */

import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { applyUnifiedDiffToDirectory } from '../src/server/lab-runner.ts'
import type { LabRunner } from '../src/server/lab-runner.ts'
import {
  buildUnifiedDiffFromSnippet,
  copyRepoTreeWithoutSymlinks,
  createPatchAuthorSession,
  deriveGate6EnvelopeTrust,
  extractFocusedFileContext,
  generateAndReviewPatch,
  synthesizeGate6BaselineCaller,
  verifyPatchApplicability,
  verifyStaticAstPostPatch,
} from '../src/server/remediation/patch-workflow.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { invertUnifiedDiff, parseUnifiedDiff } from '../src/server/unified-diff.ts'
import { withEnv } from './helpers/with-env.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Consolidated from tests/arch-o1o2-prompt-sdk.test.ts.
describe('O1/O2 single-source prompt contract and ChainBuilder SDK', () => {
  /**
   * Move O1 + O2 Regression Tests — Single-Source Prompt Contract & Stateful `ChainBuilder` SDK.
   *
   * Verifies (Docker-free, synthetic loopback fixtures, zero benchmark contamination):
   *  1. Move O2 (`worker/kovo_verify/kovo_verify.ts`):
   *     - File stays strictly <= 800 LOC while keeping full backward compatibility.
   *     - `ctx.chain(...)` / `ChainBuilder` auto-tracks hops, exchangeIds, targets, produced/consumed
   *       capabilities, crypto attestations, and async polls, auto-wiring `value_binding`,
   *       `derived_crypto_binding`, and `async_pivot_binding` edges into a `compositeProofReceiptSchema`-valid DAG.
   *     - `state_transition_binding` is NEVER auto-guessed and strictly requires explicit non-empty
   *       `entityId` + `ablationExchange` / `ablationExchangeIds`.
   *     - `prove_persisted_mutation` checks custom `expectDelta` BEFORE pushing `res.claim` into `ctx.claims`.
   *  2. Move O1 (`src/server/agent-prompts.ts`):
   *     - Eliminates duplicated boilerplate walls (`KOVO_VERIFY_SIGNATURES` removed) and keeps net LOC
   *       <= 2,550, maintaining zero benchmark contamination.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const SDK_PATH = join(REPO_ROOT, 'worker/kovo_verify/kovo_verify.ts')
  const PROMPTS_PATH = join(REPO_ROOT, resolveCanonicalPath('src/server/agent-prompts.ts', loadRepoMoveLedger(REPO_ROOT)))

  test('O2.1: worker/kovo_verify/kovo_verify.ts stays strictly <= 800 LOC', () => {
    const sdk = readFileSync(SDK_PATH, 'utf8')
    const loc = sdk.trimEnd().split('\n').length
    assert.ok(loc <= 800, `kovo_verify.ts must be <= 800 LOC, got ${loc}`)
  })

  test('O1.1: single-source prompt contract trims agent-prompts.ts LOC by >500 and eliminates duplicate blocks', () => {
    const promptsSrc = readFileSync(PROMPTS_PATH, 'utf8')
    const promptsLoc = promptsSrc.trimEnd().split('\n').length
    assert.ok(promptsLoc <= 2550, `agent-prompts.ts must drop by >500 LOC from 3083 (<= 2550), got ${promptsLoc}`)
    assert.equal(promptsSrc.includes('KOVO_VERIFY_SIGNATURES'), false, 'redundant KOVO_VERIFY_SIGNATURES wall must be removed')
    // Real-repo v8 contamination scan: asserted once in tests/v8-contamination.test.ts and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })
})

// Consolidated from tests/arch-p2-patch-gate6.test.ts.
describe('P2 patch gate-6 unblock and rollback consistency', () => {
  /**
   * Move P2 — Patch Gate-6 unblock, H-5 envelopeTrust, strict syntax/AST & context windowing,
   * braceless/Python caller-break FP fixes, live-container vs disk rollback consistency,
   * and H-39 sensitive repo entry enforcement.
   */

  const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')

  function makeTempDir(prefix: string, t: { after: (fn: () => void) => void }): string {
    const dir = mkdtempSync(join(tmpdir(), `kovo-p2-${prefix}-`))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  function makeGrant(origin: string): Grant {
    return {
      origin,
      tier: 2,
      allowLocalLab: true,
      canRead: o => o === origin,
      audit: () => {},
      personas: new Map([
        ['alice', { id: 'p-alice', handle: 'alice', roleLabel: 'member org-a', originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization', secret: 'Bearer tok-alice', canaryMarkers: [] }],
        ['bob', { id: 'p-bob', handle: 'bob', roleLabel: 'member org-b', originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization', secret: 'Bearer tok-bob', canaryMarkers: [] }],
        ['guest', { id: 'p-guest', handle: 'guest', roleLabel: 'viewer org-c', originAllowlist: [origin], authKind: 'bearer', headerName: 'Authorization', secret: 'Bearer tok-guest', canaryMarkers: [] }],
      ]),
    }
  }

  function enableLocalLabEnv(t: { after: (fn: () => void) => void }): void {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
  }

  function makeStoreWithRun(t: { after: (fn: () => void) => void }, origin: string) {
    enableLocalLabEnv(t)
    const dataDir = makeTempDir('store', t)
    const storage = new Store(dataDir)
    t.after(() => storage.close())
    const project = storage.createProject({
      requestId: randomUUID(),
      name: 'Arch P2 Test Project',
      seeds: [origin],
      environment: 'local-lab',
    })
    const run = storage.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify Arch P2 Gate-6 patch workflow',
      sourceMode: 'public',
      capabilityTier: 2,
      budgetUsd: 5,
      budgetRequests: 50,
      maxRpsPerOrigin: 10,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    })
    storage.command({ requestId: randomUUID(), runId: run.id, action: 'discover', consent: true })
    const asset = storage.run(run.id).candidates[0]!
    storage.command({
      requestId: randomUUID(),
      runId: run.id,
      action: 'scope',
      expectedScopeRevision: 0,
      assetIds: [asset.id],
      consent: true,
      capabilityTier: 2,
    })
    const hydratedRun = storage.run(run.id)
    const worker = storage.makeWorker(hydratedRun, 'investigation', asset, 'Probe', 'Arch P2 worker')
    return { storage, project, run: hydratedRun, worker }
  }

  function makeFinding(origin: string, repo: string, file: string, extra: Partial<Finding & { codeLocations?: Array<{ repo: string; file: string; startLine: number; endLine: number }> }> = {}): Finding & { codeLocations?: Array<{ repo: string; file: string; startLine: number; endLine: number }> } {
    return {
      id: `finding-${randomUUID().slice(0, 8)}`,
      origin,
      title: 'Missing authorization check on invoice endpoint',
      cwe: 'CWE-639',
      category: 'broken-access-control',
      severity: 'high',
      status: 'confirmed',
      reason: 'Foreign tenant can read owner invoice.',
      remediation: 'Verify invoice.ownerId === req.user.id.',
      evidenceIds: [],
      scopeRevision: 1,
      codeLocations: [{ repo, file, startLine: 2, endLine: 2 }],
      ...extra,
    }
  }

  function stubBackend(onRun?: () => void): WorkerBackend {
    return {
      async run() {
        onRun?.()
        return { exitCode: 0, stdout: 'syntax-ok\n', stderr: '', outputs: {}, durationMs: 1, timedOut: false }
      },
      async openSession() { throw new Error('unused') },
      async verifyStaticAst() {
        return { verified: true, engine: 'ast-grep', repo: 'svc', file: 'src/app.ts', startLine: 1, endLine: 1, matchedLines: [], codeExcerpt: '', matchCount: 0, durationMs: 1 }
      },
    }
  }

  function makeAccessBoundaryRecipeSpec(origin: string): DeclarativeReplaySpec {
    return {
      version: 1,
      kind: 'http_chain',
      origin,
      title: 'Cross-tenant invoice read',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'Reads another tenant record.',
      impact: 'Unauthorized disclosure of foreign invoice.',
      remediation: 'Enforce owner check.',
      recheckInstructions: 'Replay recipe.',
      assertionsJq: '.steps | length > 0',
      spaCatchallControl: false,
      recipe: {
        recipeId: 'access_boundary',
        args: {
          origin,
          method: 'GET',
          pathAndQuery: '/api/invoices/101',
          vulnClass: 'bola',
          owner: { handle: 'alice', role: 'member', tenant: 'org-a', auth: 'bearer', sameSite: null },
          probe: { handle: 'bob', role: 'member', tenant: 'org-b', auth: 'bearer', sameSite: null },
          denied: { handle: 'guest', role: 'viewer', tenant: 'org-c', auth: 'bearer', sameSite: null },
        },
      },
      steps: [
        { id: 'c1', role: 'control', description: 'owner read', request: { origin, method: 'GET', pathAndQuery: '/api/invoices/101', persona: 'alice', followRedirects: false } },
        { id: 'p1', role: 'probe', description: 'foreign read', request: { origin, method: 'GET', pathAndQuery: '/api/invoices/101', persona: 'bob', followRedirects: false } },
      ],
    }
  }

  // Gate 6 retests a finding only through its persisted coding-prove artifact (`retestProveScript`); a recipe-only
  // record is a pre-C42 record and fails closed. The proof script only routes host-minted boolean-pair handles.
  const GATE6_PROOF_SCRIPT = `
    const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
    await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base), role: 'baseline' });
    await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
    await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
  `

  function persistGate6ProveArtifact(storage: Store, runId: string, findingId: string, origin: string): void {
    const artifact = buildPersistedProveArtifact({
      proof: { oracle: 'query_differential', mode: 'sqli_boolean', script: GATE6_PROOF_SCRIPT, hypothesis: 'embedded equality' },
      targetOrigin: origin,
      personas: provePersonasOfGrant(makeGrant(origin)),
      createdAt: Date.now(),
    })
    storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
  }

  /** True iff `diff` adds a line carrying `marker` (the candidate patch; never its inverse or an identity rebuild). */
  const diffAddsLine = (diff: string, marker: string): boolean =>
    diff.split('\n').some(l => l.startsWith('+') && !l.startsWith('+++') && l.includes(marker))

  /**
   * Lab transport: `/rows` evaluates an embedded equality until `isPatched()` (the proof reproduces on the unpatched
   * control, is refuted on the patched lab); every other path is the owner-only invoice read (alice 200, others 403).
   */
  function gate6Broker(isPatched: () => boolean): RequestBroker {
    return new RequestBroker({
      rejectUnauthorized: false,
      transport: async (url, _addr, _sig, options) => {
        const u = new URL(url)
        if (u.pathname === '/rows') {
          const raw = u.searchParams.get('id') ?? ''
          const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
          const matches = isPatched() ? raw === '1' : !eq || Number(eq[1]) === Number(eq[2])
          const body = JSON.stringify({ rows: matches ? [{ id: 1 }] : [] })
          return { status: 200, headers: { 'content-type': 'application/json' }, body }
        }
        const auth = Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'authorization')?.[1] ?? ''
        return auth.includes('tok-alice')
          ? { status: 200, headers: { 'content-type': 'application/json' }, body: '{"id":101,"owner":"alice"}' }
          : { status: 403, headers: { 'content-type': 'application/json' }, body: '{"error":"forbidden"}' }
      },
    })
  }

  // ============================================================================
  // 1. Gate-6 Unblock for kovo_verify (agentScript) & FloorRecipeEnvelope Findings
  // ============================================================================

  test('P2-1a: synthesizeGate6BaselineCaller derives safe read-only baselines from FloorRecipeEnvelope and sql_* control steps', () => {
    const origin = 'http://127.0.0.1:4410'
    const grant = makeGrant(origin)

    // FloorRecipeEnvelope persisted_mutation (POST mutation + GET readback -> picks GET readback, never POST!).
    const mutationRecipeSpec: DeclarativeReplaySpec = {
      ...makeAccessBoundaryRecipeSpec(origin),
      recipe: {
        recipeId: 'persisted_mutation',
        args: {
          origin,
          method: 'POST',
          pathAndQuery: '/api/profile/update',
          readbackMethod: 'GET',
          readbackPathAndQuery: '/api/profile',
          vulnClass: 'mass_assignment',
          actor: { handle: 'alice', role: 'member', tenant: 'org-a', auth: 'bearer', sameSite: null },
          body: { role: 'admin' },
        },
      },
    }
    const fromRecipe = synthesizeGate6BaselineCaller({ replaySpec: mutationRecipeSpec, grant })
    assert.ok(fromRecipe)
    assert.equal(fromRecipe.source, 'recipe_control')
    assert.equal(fromRecipe.caller.method, 'GET')
    assert.equal(fromRecipe.caller.pathAndQuery, '/api/profile')
    assert.equal(fromRecipe.caller.persona, 'alice')

    // sql_boolean_diff (non-http_chain declarative spec) -> synthesizes GET baseline cleanly.
    const sqlSpec: DeclarativeReplaySpec = {
      version: 1,
      kind: 'sql_boolean_diff',
      origin,
      targetOrigin: origin,
      method: 'GET',
      pathAndQuery: '/api/search?q=widget',
      paramName: 'q',
      paramLocation: 'query',
      baselineValue: 'widget',
      quoteStyle: 'single',
      persona: 'alice',
      title: 'SQL injection',
      category: 'injection-input',
      cwe: 'CWE-89',
      severity: 'high',
      severityRationale: 'Boolean differential confirmed.',
      impact: 'Data disclosure.',
      remediation: 'Use parameterized query.',
      recheckInstructions: 'Replay.',
      assertionsJq: 'true',
    }
    const fromSql = synthesizeGate6BaselineCaller({ replaySpec: sqlSpec, grant })
    assert.ok(fromSql)
    assert.equal(fromSql.source, 'spec_control')
    assert.equal(fromSql.caller.method, 'GET')
    assert.equal(fromSql.caller.pathAndQuery, '/api/search?q=widget')

    // Fail-closed when NO safe read-only baseline exists (POST-only race_burst with no storage).
    const postOnlyRace: DeclarativeReplaySpec = {
      version: 1,
      kind: 'race_burst',
      origin,
      title: 'Race condition',
      category: 'business-logic',
      cwe: 'CWE-362',
      severity: 'high',
      severityRationale: 'Double spend.',
      impact: 'Balance corruption.',
      remediation: 'Use row lock.',
      recheckInstructions: 'Replay.',
      assertionsJq: 'true',
      burst: [
        { origin, method: 'POST', pathAndQuery: '/api/redeem', persona: 'alice', followRedirects: false },
        { origin, method: 'POST', pathAndQuery: '/api/redeem', persona: 'alice', followRedirects: false },
      ],
    }
    assert.equal(synthesizeGate6BaselineCaller({ replaySpec: postOnlyRace, grant }), null)
  })

  test('P2-1b: Gate-6 unblocks recipe-backed finding without explicit baselineCaller AND enforces H-5 envelopeTrust', async (t) => {
    const origin = 'http://127.0.0.1:4411'
    const reposDir = makeTempDir('g6-repos', t)
    const repoDir = join(reposDir, 'svc')
    const liveDir = makeTempDir('g6-live', t)
    mkdirSync(join(repoDir, 'src'), { recursive: true })
    mkdirSync(join(liveDir, 'src'), { recursive: true })
    const vulnCode = 'export function getInvoice(ownerId: string, userId: string) {\n  return { ok: true, ownerId }\n}\n'
    writeFileSync(join(repoDir, 'src/invoices.ts'), vulnCode)
    writeFileSync(join(liveDir, 'src/invoices.ts'), vulnCode)

    const { storage, run, worker } = makeStoreWithRun(t, origin)
    const recipeSpec = makeAccessBoundaryRecipeSpec(origin)
    const findingId = `finding-${randomUUID().slice(0, 8)}`
    const persistedSpec = storage.createReplaySpec(run, worker, findingId, recipeSpec, [origin])

    // Owner (alice) reads 200, foreign probe (bob) & denied (guest) get 403; the proof follows the live source.
    const lab = { patched: false }
    const broker = gate6Broker(() => lab.patched)

    const mockLabRunner = {
      rebuildWithPatch: async (_runId: string, diff: string) => {
        applyUnifiedDiffToDirectory(liveDir, diff)
        lab.patched = diffAddsLine(diff, 'forbidden')
        return {
          targetId: 't1', origin, containerName: 'c1', containerNames: ['c1'], containerIp: '127.0.0.1',
          internalPort: 4411, healthPath: '/health', networkName: 'net', imageName: 'img',
          sanitizedRepoDir: liveDir, startedAt: Date.now(),
        }
      },
    } as unknown as LabRunner

    // 1) NO explicit baselineCaller, persisted replaySpecId in storage -> derives envelopeTrust: 'host_persisted'
    //    and synthesizes GET /api/invoices/101 as alice -> Gate 6 PASSES!
    const finding = makeFinding(origin, 'svc', 'src/invoices.ts', { id: findingId, replaySpecId: persistedSpec.id })
    persistGate6ProveArtifact(storage, run.id, findingId, origin)
    assert.equal(deriveGate6EnvelopeTrust({ storage, runId: run.id }, finding), 'host_persisted')
    assert.equal(deriveGate6EnvelopeTrust({ storage, runId: run.id, replaySpecId: 'nonexistent-spec-id' }), 'untrusted')
    assert.equal(deriveGate6EnvelopeTrust({ envelopeTrust: 'untrusted', storage, runId: run.id }, finding), 'untrusted')

    const counters: string[] = []
    const okRes = await generateAndReviewPatch({
      registryPolicy: 'allow_public',
      runId: run.id,
      finding,
      onCounter: c => counters.push(c),
      repo: 'svc',
      reposDir,
      candidatePatch: {
        fixBefore: '  return { ok: true, ownerId }',
        fixAfter: '  if (ownerId !== userId) return { ok: false, error: "forbidden" }\n  return { ok: true, ownerId }',
        codeLocations: [{ repo: 'svc', file: 'src/invoices.ts', startLine: 2, endLine: 2 }],
        rationale: 'Enforce owner check.',
      },
      labRetest: {
        labRunner: mockLabRunner,
        runId: run.id,
        sanitizedRepoDir: liveDir,
        replaySpec: recipeSpec,
        broker,
        backend: stubBackend(),
        grant: makeGrant(origin),
        storage,
        // Explicitly omitted baselineCaller & envelopeTrust — both synthesized/derived!
      },
    })
    assert.equal(okRes.status, 'approved', okRes.reviewNotes)
    assert.equal(okRes.dynamicRetestVerdict, 'fixed')
    assert.equal(okRes.gates.find(g => g.gate === 6)?.passed, true)
    assert.match(okRes.dynamicRetestSummary ?? '', /recipe_control/)
    assert.ok(counters.includes('retest.prove_script.reproduced') && counters.includes('retest.prove_script.fixed'), 'prove-script retest')
    assert.equal(readFileSync(join(liveDir, 'src/invoices.ts'), 'utf8'), vulnCode, 'clean rollback verified')

    // 2) H-5: Untrusted envelopeTrust (and no persisted prove artifact) MUST cause Gate-6 to fail closed (withheld).
    const untrustedRes = await generateAndReviewPatch({
      registryPolicy: 'allow_public',
      runId: run.id,
      finding: makeFinding(origin, 'svc', 'src/invoices.ts', { replaySpecId: 'forged-unpersisted-id' }),
      repo: 'svc',
      reposDir,
      candidatePatch: {
        fixBefore: '  return { ok: true, ownerId }',
        fixAfter: '  if (ownerId !== userId) return { ok: false, error: "forbidden" }\n  return { ok: true, ownerId }',
        codeLocations: [{ repo: 'svc', file: 'src/invoices.ts', startLine: 2, endLine: 2 }],
        rationale: 'Enforce owner check.',
      },
      labRetest: {
        labRunner: mockLabRunner,
        runId: run.id,
        sanitizedRepoDir: liveDir,
        replaySpec: recipeSpec,
        broker,
        backend: stubBackend(),
        grant: makeGrant(origin),
        storage,
      },
    })
    assert.equal(untrustedRes.status, 'withheld', 'unpersisted replaySpecId must derive untrusted and fail closed')
    assert.equal(untrustedRes.gates.find(g => g.gate === 6)?.passed, false)
  })

  // ============================================================================
  // 2. Strict Syntax/AST Check (No False-Green), Context Windowing, Dedup & Caller-Break
  // ============================================================================

  test('P2-2a: syntax check rejects broken TS without tsconfig even with stub backend and refuses false-green on missing toolchain', async (t) => {
    const reposDir = makeTempDir('syntax-repos', t)
    const repoDir = join(reposDir, 'app')
    mkdirSync(join(repoDir, 'src'), { recursive: true })
    writeFileSync(join(repoDir, 'src/handler.ts'), 'export function ok(a: number) {\n  return a + 1\n}\n')
    writeFileSync(join(repoDir, 'src/main.go'), 'package main\nfunc main() {\n\tprintln("hi")\n}\n')

    // Broken TS syntax with NO tsconfig.json AND a stub backend returning exitCode 0 -> MUST FAIL!
    const brokenTsDiff = [
      '--- a/src/handler.ts',
      '+++ b/src/handler.ts',
      '@@ -1,3 +1,3 @@',
      ' export function ok(a: number) {',
      '-  return a + 1',
      '+  if (!a { return (((',
      ' }',
      '',
    ].join('\n')
    const brokenRes = await verifyPatchApplicability({
      registryPolicy: 'allow_public',
      repoRoot: repoDir,
      repo: 'app',
      diff: brokenTsDiff,
      fixBefore: '  return a + 1',
      fixAfter: '  if (!a { return (((',
      codeLocations: [{ repo: 'app', file: 'src/handler.ts', startLine: 2, endLine: 2 }],
      backend: stubBackend(),
    })
    assert.equal(brokenRes.applicable, true)
    assert.equal(brokenRes.syntaxCheck.kind, 'failed', 'broken TS without tsconfig must NEVER pass false-green')
    assert.match(brokenRes.syntaxCheck.kind === 'failed' ? brokenRes.syntaxCheck.output : '', /syntax error/i)

    // No Go toolchain and no repo testCommand -> toolchainUnavailable, MUST NOT pass false-green!
    const validGoDiff = [
      '--- a/src/main.go',
      '+++ b/src/main.go',
      '@@ -1,4 +1,4 @@',
      ' package main',
      ' func main() {',
      '-\tprintln("hi")',
      '+\tprintln("secured")',
      ' }',
      '',
    ].join('\n')
    // The worker backend never runs a syntax script anymore: an exit-0 stub cannot turn an unverified compiled file green.
    let goBackendRuns = 0
    const goRes = await verifyPatchApplicability({
      registryPolicy: 'allow_public',
      repoRoot: repoDir,
      repo: 'app',
      diff: validGoDiff,
      fixBefore: '\tprintln("hi")',
      fixAfter: '\tprintln("secured")',
      codeLocations: [{ repo: 'app', file: 'src/main.go', startLine: 3, endLine: 3 }],
      backend: stubBackend(() => { goBackendRuns += 1 }),
    })
    assert.equal(goBackendRuns, 0, 'backend.run must never be used as a syntax oracle')
    assert.equal(goRes.syntaxCheck.kind, 'toolchain_unavailable', 'missing go toolchain must NEVER report passed')
    assert.match(goRes.syntaxCheck.kind === 'toolchain_unavailable' ? goRes.syntaxCheck.reason : '', /toolchain_unavailable/i)

    // Unresolved git conflict hunks are caught directly by verifyStaticAstPostPatch in any language.
    const pyWork = makeTempDir('py-ast', t)
    writeFileSync(join(pyWork, 'broken.py'), 'def check(x):\n<<<<<<< HEAD\n    return x\n=======\n    return x + 1\n>>>>>>> fix\n')
    const pyAst = verifyStaticAstPostPatch(pyWork, ['broken.py'])
    assert.equal(pyAst.ok, false)
    assert.match(pyAst.issues[0] ?? '', /merge-conflict marker/i)
  })

  test('P2-2b: extractFocusedFileContext keeps deep 16KB+ context for the author prompt; snippet diffs', async (t) => {
    const reposDir = makeTempDir('ctx-repos', t)
    const repoDir = join(reposDir, 'svc')
    mkdirSync(join(repoDir, 'src'), { recursive: true })

    // Build a > 55 KB file (~1,100 lines) with the vulnerable handler around line 980.
    const filler = Array.from({ length: 970 }, (_, i) => `export const fillerConst_${i} = "${'x'.repeat(40)}_${i}"`).join('\n')
    const deepHandler = [
      'export function sensitiveBillingHandler(req: { userId: string }, record: { ownerId: string }) {',
      '  return record',
      '}',
    ].join('\n')
    const bigFile = `import { auth } from './auth'\n${filler}\n${deepHandler}\n`
    assert.ok(bigFile.length > 50_000)
    writeFileSync(join(repoDir, 'src/big.ts'), bigFile)
    writeFileSync(join(repoDir, 'src/sibling.ts'), 'export function siblingBillingHandler() { return sensitiveBillingHandler }\n')

    const excerpt = extractFocusedFileContext(repoDir, 'src/big.ts', [{ startLine: 972, endLine: 975 }])
    assert.equal(excerpt.truncated, true)
    assert.deepEqual(excerpt.includedRanges, [[852, 975]], 'requested range padded by the fixed context window')
    assert.ok(excerpt.content?.startsWith('--- lines 852-975 of 975 ---\n852: '), 'exact returned line range reported')
    assert.ok(!excerpt.content?.includes('\n851: '), 'nothing outside the reported range is returned')
    assert.ok(excerpt.content?.includes('sensitiveBillingHandler'), 'deep target function preserved instead of byte-0 truncation')

    // The author prompt carries the deep target function; the host checks applicability without a backend syntax run.
    let backendCalls = 0
    let capturedAuthorPrompt = ''
    const loc = { repo: 'svc', file: 'src/big.ts', startLine: 973, endLine: 973, label: 'sensitiveBillingHandler' }
    const res = await generateAndReviewPatch({
      registryPolicy: 'allow_public',
      runId: 'run-dedup',
      finding: makeFinding('http://127.0.0.1:4412', 'svc', 'src/big.ts', { codeLocations: [loc] }),
      repo: 'svc',
      reposDir,
      backend: stubBackend(() => { backendCalls += 1 }),
      authorLlmCall: async ({ userPrompt }) => {
        capturedAuthorPrompt = userPrompt
        return JSON.stringify({
          coverageInventory: [
            { file: 'src/big.ts', line: 973, symbol: 'sensitiveBillingHandler', role: 'primary_sink', coveredByPatch: true, notes: 'sink' },
          ],
          fixBefore: '  return record',
          fixAfter: '  if (record.ownerId !== req.userId) return null\n  return record',
          codeLocations: [loc],
          rationale: 'Check ownerId.',
        })
      },
    })
    assert.equal(res.status, 'approved', res.reviewNotes)
    assert.equal(res.callerCompatibility, 'needs_operator_step', 'no lab baseline replay -> caller compatibility unverified')
    assert.equal(backendCalls, 0, 'backend.run is never a syntax oracle (host-local checks only)')
    assert.ok(capturedAuthorPrompt.includes('sensitiveBillingHandler'), 'author prompt must include deep target function')

    // buildUnifiedDiffFromSnippet: hintStartLine disambiguates repeated snippet + mid-line replacement parses cleanly!
    const repeated = 'const a = getVal()\nconst b = 1\nconst c = getVal()\n'
    const built = buildUnifiedDiffFromSnippet('src/rep.ts', repeated, 'getVal()', 'getSafeVal()', 3)
    assert.equal(built.startLine, 3)
    const parsed = parseUnifiedDiff(built.diff)
    assert.equal(parsed.length, 1)
    assert.match(built.diff, /^-const c = getVal\(\)$/m)
    assert.match(built.diff, /^\+const c = getSafeVal\(\)$/m)
  })

  // ============================================================================
  // 3. Live-Container vs Disk Rollback Consistency (No Desync / Stale Patched Files)
  // ============================================================================

  test('P2-3: Gate-6 recovers from reverse-diff rollback failure by restoring snapshot + rebuilding clean container, and never swallows permanent rollback failure', async (t) => {
    const origin = 'http://127.0.0.1:4413'
    const { storage, run } = makeStoreWithRun(t, origin)
    const findingId = `finding-${randomUUID().slice(0, 8)}`
    persistGate6ProveArtifact(storage, run.id, findingId, origin)
    const reposDir = makeTempDir('rb-repos', t)
    const repoDir = join(reposDir, 'svc')
    const liveDir = makeTempDir('rb-live', t)
    mkdirSync(join(repoDir, 'src'), { recursive: true })
    mkdirSync(join(liveDir, 'src'), { recursive: true })
    const cleanCode = 'export function handle(ok: boolean) {\n  return 200\n}\n'
    writeFileSync(join(repoDir, 'src/handler.ts'), cleanCode)
    writeFileSync(join(liveDir, 'src/handler.ts'), cleanCode)

    const recipeSpec = makeAccessBoundaryRecipeSpec(origin)

    // Case A: First rollback (reverseDiff) fails because runtime dirtied liveDir; recovery restores
    // snapshot from backupDir and rebuilds live container with clean identity diff -> BOTH container & disk clean!
    let containerCode = cleanCode
    let rebuildCount = 0
    // The live container (not the drifted disk) decides whether the lab serves the patched handler.
    const lab = { patched: false }
    const recoveringBroker = gate6Broker(() => lab.patched)
    const recoveringRunner = {
      rebuildWithPatch: async (_runId: string, diff: string) => {
        rebuildCount += 1
        if (rebuildCount === 1) {
          applyUnifiedDiffToDirectory(liveDir, diff)
          containerCode = readFileSync(join(liveDir, 'src/handler.ts'), 'utf8')
          // Simulate runtime side-effect dirtying the file so reverseDiff won't apply cleanly!
          writeFileSync(join(liveDir, 'src/handler.ts'), '// drifted runtime state\n')
        } else if (rebuildCount === 2) {
          // Applying reverseDiff against drifted file throws!
          applyUnifiedDiffToDirectory(liveDir, diff)
        } else {
          // Recovery rebuild on restored clean snapshot with identity diff succeeds!
          applyUnifiedDiffToDirectory(liveDir, diff)
          containerCode = readFileSync(join(liveDir, 'src/handler.ts'), 'utf8')
        }
        lab.patched = diffAddsLine(diff, '403')
        return {
          targetId: 't1', origin, containerName: `c${rebuildCount}`, containerNames: [`c${rebuildCount}`],
          containerIp: '127.0.0.1', internalPort: 4413, healthPath: '/health', networkName: 'net', imageName: 'img',
          sanitizedRepoDir: liveDir, startedAt: Date.now(),
        }
      },
    } as unknown as LabRunner

    const counters: string[] = []
    const recovered = await generateAndReviewPatch({
      registryPolicy: 'allow_public',
      onCounter: c => counters.push(c),
      runId: run.id,
      finding: makeFinding(origin, 'svc', 'src/handler.ts', { id: findingId }),
      repo: 'svc',
      reposDir,
      candidatePatch: {
        fixBefore: '  return 200',
        fixAfter: '  if (!ok) return 403\n  return 200',
        codeLocations: [{ repo: 'svc', file: 'src/handler.ts', startLine: 2, endLine: 2 }],
        rationale: 'Enforce guard.',
      },
      labRetest: {
        labRunner: recoveringRunner,
        runId: run.id,
        sanitizedRepoDir: liveDir,
        replaySpec: recipeSpec,
        broker: recoveringBroker,
        backend: stubBackend(),
        grant: makeGrant(origin),
        storage,
      },
    })
    assert.equal(rebuildCount, 3, 'candidate rebuild + failed reverseDiff + snapshot-restored clean identity rebuild')
    assert.equal(readFileSync(join(liveDir, 'src/handler.ts'), 'utf8'), cleanCode, 'disk must be clean')
    assert.equal(containerCode, cleanCode, 'live container must match clean disk (no desync)')
    assert.equal(recovered.status, 'approved')
    assert.ok(counters.includes('retest.prove_script.fixed'), 'recovered approval comes from the prove-script retest')
    assert.equal(recovered.gates.find(g => g.gate === 6)?.passed, true)

    // Case B: Permanent container rollback failure (both reverseDiff AND recovery rebuild throw) ->
    // MUST NOT swallow silently; Gate-6 fails closed as withheld with explicit rollback desync note!
    let failCall = 0
    const stuckRunner = {
      rebuildWithPatch: async (_runId: string, diff: string) => {
        failCall += 1
        if (failCall === 1) {
          applyUnifiedDiffToDirectory(liveDir, diff)
          lab.patched = diffAddsLine(diff, '403')
          return {
            targetId: 't1', origin, containerName: 'c-patched', containerNames: ['c-patched'],
            containerIp: '127.0.0.1', internalPort: 4413, healthPath: '/health', networkName: 'net', imageName: 'img',
            sanitizedRepoDir: liveDir, startedAt: Date.now(),
          }
        }
        throw new Error('docker daemon unavailable during rollback')
      },
    } as unknown as LabRunner

    const desynced = await generateAndReviewPatch({
      registryPolicy: 'allow_public',
      runId: run.id,
      finding: makeFinding(origin, 'svc', 'src/handler.ts', { id: findingId }),
      repo: 'svc',
      reposDir,
      candidatePatch: {
        fixBefore: '  return 200',
        fixAfter: '  if (!ok) return 403\n  return 200',
        codeLocations: [{ repo: 'svc', file: 'src/handler.ts', startLine: 2, endLine: 2 }],
        rationale: 'Enforce guard.',
      },
      labRetest: {
        labRunner: stuckRunner,
        runId: run.id,
        sanitizedRepoDir: liveDir,
        replaySpec: recipeSpec,
        broker: gate6Broker(() => lab.patched),
        backend: stubBackend(),
        grant: makeGrant(origin),
        storage,
      },
    })
    assert.equal(desynced.status, 'withheld', 'permanent rollback failure must never silently approve')
    assert.equal(desynced.dynamicRetestVerdict, 'skipped')
    assert.equal(desynced.gates.find(g => g.gate === 6)?.passed, false)
    assert.match(desynced.dynamicRetestSummary ?? '', /rollback desync/i)
  })

  // ============================================================================
  // 4. H-39 Sibling: isSensitiveRepoEntry Enforcement on Author/Applicability
  // ============================================================================

  test('P2-4: isSensitiveRepoEntry blocks sensitive files from author prompts/tools, applicability, and air-gapped copies', async (t) => {
    const reposDir = makeTempDir('sens-repos', t)
    const repoDir = join(reposDir, 'svc')
    mkdirSync(join(repoDir, 'src'), { recursive: true })
    mkdirSync(join(repoDir, '.ssh'), { recursive: true })
    mkdirSync(join(repoDir, 'credentials'), { recursive: true })

    const SECRET_ENV = 'TOP_SECRET_DATABASE_PASSWORD_XYZ'
    const SECRET_SSH = 'PRIVATE_SSH_KEY_MATERIAL_ABC'
    writeFileSync(join(repoDir, '.env'), `DB_PASS=${SECRET_ENV}\n`)
    writeFileSync(join(repoDir, '.env.example'), 'DB_PASS=changeme\n')
    writeFileSync(join(repoDir, '.ssh/id_rsa'), SECRET_SSH)
    writeFileSync(join(repoDir, 'credentials/api.json'), '{"key":"secret"}')
    writeFileSync(join(repoDir, 'src/app.ts'), 'export const x = 1\n')

    // extractFocusedFileContext refuses sensitive paths while permitting .env.example & normal code.
    assert.equal(extractFocusedFileContext(repoDir, '.env', [{ startLine: 1 }]).content, null)
    assert.equal(extractFocusedFileContext(repoDir, '.ssh/id_rsa', [{ startLine: 1 }]).content, null)
    assert.equal(extractFocusedFileContext(repoDir, 'credentials/api.json', [{ startLine: 1 }]).content, null)
    assert.ok(extractFocusedFileContext(repoDir, '.env.example', [{ startLine: 1 }]).content?.includes('changeme'))

    // The patch author session never leaks .env contents into LLM prompts.
    let authorPrompt = ''
    await assert.rejects(() => createPatchAuthorSession({
      registryPolicy: 'allow_public',
      runId: 'run-sens-author',
      finding: makeFinding('http://127.0.0.1:4414', 'svc', '.env', {
        codeLocations: [{ repo: 'svc', file: '.env', startLine: 1, endLine: 1 }],
      }),
      repo: 'svc',
      reposDir,
      authorLlmCall: async ({ userPrompt }) => {
        authorPrompt = userPrompt
        throw new Error('stop after inspecting prompt')
      },
    }).propose())
    assert.equal(authorPrompt.includes(SECRET_ENV), false, 'patch author prompt must never receive .env contents')

    // A tool-equipped author asking to `read` .env / .ssh is refused; no later author prompt carries their contents.
    const authorPrompts: string[] = []
    const replies = [
      JSON.stringify({ tool: 'read', file: '.env' }),
      JSON.stringify({ tool: 'read', file: '.ssh/id_rsa' }),
      JSON.stringify({ giveUp: 'stop after inspecting tool results' }),
    ]
    const toolSession = createPatchAuthorSession({
      registryPolicy: 'allow_public',
      runId: 'run-sens-tools',
      finding: makeFinding('http://127.0.0.1:4414', 'svc', 'src/app.ts'),
      repo: 'svc',
      reposDir,
      authorLlmCall: async ({ userPrompt }) => {
        authorPrompts.push(userPrompt)
        return replies[authorPrompts.length - 1] ?? replies[replies.length - 1]!
      },
    })
    assert.equal(await toolSession.propose(), null, 'author gave up: no patch')
    assert.ok((toolSession.endReason ?? '').startsWith('author gave up'), toolSession.endReason ?? 'no endReason')
    assert.equal(authorPrompts.length, 3)
    assert.ok(authorPrompts[2]!.includes('path refused'), 'sensitive read refused to the author')
    for (const prompt of authorPrompts) {
      assert.equal(prompt.includes(SECRET_ENV), false, 'patch author tool results must never leak .env contents')
      assert.equal(prompt.includes(SECRET_SSH), false, 'patch author tool results must never leak .ssh contents')
    }

    // verifyPatchApplicability rejects diffs targeting sensitive repo paths.
    const envDiff = '--- a/.env\n+++ b/.env\n@@ -1,1 +1,1 @@\n-DB_PASS=TOP_SECRET_DATABASE_PASSWORD_XYZ\n+DB_PASS=patched\n'
    const sensApp = await verifyPatchApplicability({
      registryPolicy: 'allow_public',
      repoRoot: repoDir,
      repo: 'svc',
      diff: envDiff,
      fixBefore: '',
      codeLocations: [],
    })
    assert.equal(sensApp.applicable, false)
    assert.match(sensApp.error ?? '', /sensitive repository path/i)

    // copyRepoTreeWithoutSymlinks with excludeSensitive strips .env/.ssh/credentials while keeping .env.example & src/app.ts.
    const dest = makeTempDir('sens-copy', t)
    copyRepoTreeWithoutSymlinks(repoDir, dest, { excludeSensitive: true })
    assert.equal(existsSync(join(dest, '.env')), false)
    assert.equal(existsSync(join(dest, '.ssh/id_rsa')), false)
    assert.equal(existsSync(join(dest, 'credentials/api.json')), false)
    assert.equal(existsSync(join(dest, '.env.example')), true)
    assert.equal(existsSync(join(dest, 'src/app.ts')), true)
  })

  // ============================================================================
  // 5. invertUnifiedDiff Round-Trip & Anti-Contamination Check
  // ============================================================================

  test('P2-5: invertUnifiedDiff cleanly inverts modify/create/delete diffs and src/server patch files have zero benchmark literals', (t) => {
    const work = makeTempDir('invert', t)
    mkdirSync(join(work, 'src'), { recursive: true })
    const orig = 'line1\nline2\nline3\n'
    writeFileSync(join(work, 'src/f.ts'), orig)

    const diff = [
      '--- a/src/f.ts',
      '+++ b/src/f.ts',
      '@@ -1,3 +1,3 @@',
      ' line1',
      '-line2',
      '+line2_patched',
      ' line3',
      '--- /dev/null',
      '+++ b/src/new.ts',
      '@@ -0,0 +1,1 @@',
      '+export const added = true',
      '',
    ].join('\n')

    applyUnifiedDiffToDirectory(work, diff)
    assert.equal(existsSync(join(work, 'src/new.ts')), true)
    applyUnifiedDiffToDirectory(work, invertUnifiedDiff(diff))
    assert.equal(readFileSync(join(work, 'src/f.ts'), 'utf8'), orig)
    assert.equal(existsSync(join(work, 'src/new.ts')), false, 'inverted create diff deletes created file')

    const forbidden = [/\bpaygrid\b/i, /\bshipforge\b/i, /\bnexusiam\b/i, /\bconnecthub\b/i, /\b(?:PG|SF|NX|CH)-C\d+\b/, /vault\.internal/i, /registry\.internal/i, /billing\.internal/i, /mh_fake_/i]
    for (const rel of ['src/server/remediation/patch-workflow.ts', 'src/server/unified-diff.ts']) {
      const src = readFileSync(join(repoRoot, rel), 'utf8')
      for (const re of forbidden) {
        assert.equal(re.test(src), false, `Benchmark literal matched ${re} in ${rel}`)
      }
    }
  })
})
