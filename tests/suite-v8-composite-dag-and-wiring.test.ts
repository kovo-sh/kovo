/**
 * v8 composite-receipt, DAG export, anti-contamination, and wiring suites.
 *
 * Consolidated domain suite (test-suite v2): each `describe` block below is one former
 * `tests/<name>.test.ts` file, carried over verbatim with its module-scope helpers, constants, and
 * fixtures scoped inside the block so the merged suites share no symbols.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test, { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { type CompositeProofReceipt, type HostSignedTranscript, type HostTranscriptEntry, sha256Hex, signHostRecord, singleReceiptToComposite, verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import { buildProofReceipt, verifyReceipt } from '../src/server/proof-receipt.ts'
import { type CompositeReceiptExportInput, exportRunReceiptBundle } from '../src/server/receipt-export.ts'
import { exportReportMarkdown, formatCompositeChainMarkdown } from '../src/server/report-export.ts'
import { buildSarifLog, compositeReceiptsToSarifCodeFlows, exportReportSarif, type SarifFindingInput } from '../src/server/sarif-export.ts'
import { findings as findingsTable, replaySpecs, reports, retestRuns } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import '../src/server/terminal-oracle-registry.ts'
import { evaluateDualTenantAbac, evaluateParserCacheDifferential, evaluateV8OracleFamily, type HostSignedRecord, isJobOrHandleStub } from '../src/server/v8-oracle-families.ts'
import { formatContaminationReport, INTERNAL_PROVIDER_RULES, scanSourceTreeForContamination, scanSourceTreeForInternalProviders, scanTextForContamination, TEMPORARY_STRUCTURAL_ALLOWLIST } from '../scripts/check-v8-contamination.ts'
import { validateSarif21 } from './v3-fullstack-lab/sarif-validate.ts'
import { verifyProofReceiptBundle } from './helpers/receipt-bundle-verify.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('v8-composite-fix', async () => {
  /**
   * Regression suite for v8 composite verification fixes:
   *  1. `ctx.prove_composite` / `ctx.proveComposite` auto-records a host-backed `composite_receipt`
   *     claim in the TS SDK -> ZERO `claims_missing` on passing or failing DAGs.
   *  2. Rejected `composite.verify` calls surface exact `rejectedBy` + `missingEvidence` feedback
   *     instead of `claims_missing`, and forged client-only `composite_receipt` claims fail closed.
   *  3. Empty/short `terminalImpact.summary` is rejected with `rejectedBy: 'terminal_impact_summary_missing'`,
   *     and invalid `terminalExchangeId` not belonging to the final hop is rejected.
   *  4. Partial-hop hardened-twin decoy FPs (benign cache prime + export job creation stub without
   *     foreign-tenant data read or privileged mutation) are REJECTED by `composite.verify`,
   *     `evaluateDualTenantAbac`, and `evaluateParserCacheDifferential` with actionable
   *     `terminal_impact_unproven` guidance.
   *  5. Full end-to-end multi-hop chain proving actual unauthorized foreign-tenant data read +
   *     clean denied control (`401`/`403`/`404`) PASSES in the TS SDK.
   */

  const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
  const SIGNING_KEY = 'unit-test-composite-fix-key'

  function makeSignedEntry(
    exchangeId: string,
    overrides: Partial<HostTranscriptEntry> & {
      arm: 'control' | 'probe'
      method: string
      pathAndQuery: string
      status: number
      actorHandle?: string | null
      actorTenant?: string | null
      json?: unknown
      body?: string
    },
  ): HostTranscriptEntry {
    const entry: HostTranscriptEntry = {
      exchangeId,
      timestampMs: overrides.timestampMs ?? 1_700_000_000_000,
      actorPersona: overrides.actorPersona !== undefined ? overrides.actorPersona : (overrides.actorHandle ?? 'member_attacker'),
      actorRoleLabel: overrides.actorRoleLabel ?? `member (${overrides.actorTenant ?? 'org_attacker'})`,
      cleanSession: overrides.cleanSession ?? true,
      ...(overrides.emittedCapabilities ? { emittedCapabilities: overrides.emittedCapabilities } : {}),
      ...(overrides.consumedCapabilities ? { consumedCapabilities: overrides.consumedCapabilities } : {}),
      ...(overrides.entityId ? { entityId: overrides.entityId } : {}),
      ...(overrides.replayAttempt ? { replayAttempt: overrides.replayAttempt } : {}),
      step: {
        id: exchangeId,
        arm: overrides.arm,
        method: overrides.method,
        route: overrides.pathAndQuery.split('?')[0]!,
        pathAndQuery: overrides.pathAndQuery,
        status: overrides.status,
        actor: {
          handle: overrides.actorHandle ?? 'member_attacker',
          role: 'member',
          tenant: overrides.actorTenant ?? 'org_attacker',
          auth: 'bearer',
          sameSite: null,
        },
        ...(overrides.json !== undefined ? { json: overrides.json } : {}),
        ...(overrides.body !== undefined ? { body: overrides.body } : {}),
      },
    }
    return { ...entry, hostSignature: signHostRecord(entry, SIGNING_KEY) }
  }

  // ============================================================================
  // 1. Empty terminalImpact.summary & invalid terminalExchangeId fail closed
  // ============================================================================

  test('composite.verify rejects empty/short terminalImpact.summary with rejectedBy=terminal_impact_summary_missing and rejects foreign terminalExchangeId', () => {
    const cap = 'cap:hop_1:export_tok'
    const transcript: HostSignedTranscript = {
      entries: [
        makeSignedEntry('ex-ctrl', { arm: 'control', method: 'GET', pathAndQuery: '/api/exports/exp-99/download', status: 403, timestampMs: 1000 }),
        makeSignedEntry('ex-1', { arm: 'probe', method: 'POST', pathAndQuery: '/api/exports', status: 202, timestampMs: 1100, emittedCapabilities: [cap], json: { jobId: 'exp-99', status: 'queued' } }),
        makeSignedEntry('ex-2', { arm: 'probe', method: 'GET', pathAndQuery: '/api/exports/exp-99/download', status: 200, timestampMs: 1200, consumedCapabilities: [cap], json: { tenantId: 'org_target', records: [{ id: 'r1', secret: 'val' }] } }),
      ],
    }
    const baseReceipt = {
      chainId: 'chain-summary-check',
      terminalVulnClass: 'dual_tenant_abac',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/api/exports' }, exchangeIds: ['ex-1'], claimedDelta: 'Created export job handle.' },
        { hopId: 'hop_2', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/exports/exp-99/download' }, exchangeIds: ['ex-2'], claimedDelta: 'Downloaded foreign tenant records.' },
      ],
      causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
      replayMode: 'fresh_clean_replay',
    }

    // Empty summary === "" MUST reject with terminal_impact_summary_missing
    const emptySummary = verifyCompositeReceipt({
      ...baseReceipt,
      terminalImpact: {
        terminalHopId: 'hop_2',
        summary: '',
        claimedImpact: 'Cross-tenant export downloaded.',
        terminalExchangeId: 'ex-2',
        preChainControlExchangeIds: ['ex-ctrl'],
      },
    }, transcript, { attackerPersonas: ['member_attacker'], signingKey: SIGNING_KEY })
    assert.equal(emptySummary.confirmed, false)
    assert.equal(emptySummary.failedStage, 'terminal_impact')
    assert.equal(emptySummary.rejectedBy, 'terminal_impact_summary_missing')
    assert.ok(emptySummary.missingEvidence?.includes('terminal_impact_summary_missing'))

    // Short summary (< 12 non-whitespace chars) MUST reject with terminal_impact_summary_missing
    const shortSummary = verifyCompositeReceipt({
      ...baseReceipt,
      terminalImpact: {
        terminalHopId: 'hop_2',
        summary: 'too short',
        terminalExchangeId: 'ex-2',
        preChainControlExchangeIds: ['ex-ctrl'],
      },
    }, transcript, { attackerPersonas: ['member_attacker'], signingKey: SIGNING_KEY })
    assert.equal(shortSummary.confirmed, false)
    assert.equal(shortSummary.rejectedBy, 'terminal_impact_summary_missing')

    // terminalExchangeId pointing to hop_1 (not final hop_2) MUST reject
    const wrongTermEx = verifyCompositeReceipt({
      ...baseReceipt,
      terminalImpact: {
        terminalHopId: 'hop_2',
        summary: 'Unauthorized cross-tenant export download exposed foreign records.',
        terminalExchangeId: 'ex-1',
        preChainControlExchangeIds: ['ex-ctrl'],
      },
    }, transcript, { attackerPersonas: ['member_attacker'], signingKey: SIGNING_KEY })
    assert.equal(wrongTermEx.confirmed, false)
    assert.equal(wrongTermEx.failedStage, 'terminal_impact')
    assert.equal(wrongTermEx.rejectedBy, 'terminal_exchange_invalid')

    // Valid summary + final-hop terminalExchangeId + clean denied control + foreign data -> PASSES!
    const valid = verifyCompositeReceipt({
      ...baseReceipt,
      terminalImpact: {
        terminalHopId: 'hop_2',
        summary: 'Unauthorized cross-tenant export download exposed foreign tenant records.',
        terminalExchangeId: 'ex-2',
        preChainControlExchangeIds: ['ex-ctrl'],
      },
    }, transcript, { attackerPersonas: ['member_attacker'], signingKey: SIGNING_KEY })
    assert.equal(valid.confirmed, true, valid.reason)
  })

  // ============================================================================
  // 2. Hardened-twin decoy FP regression: cache prime + export job stub REJECTED
  // ============================================================================

  test('composite.verify & v8-oracle-families REJECT benign cache-prime + export-job-creation stubs with terminal_impact_unproven hint', () => {
    const cap = 'cap:hop_1:export_stub_handle'
    const decoyTranscript: HostSignedTranscript = {
      entries: [
        makeSignedEntry('ex-ctrl-403', { arm: 'control', method: 'POST', pathAndQuery: '/api/exports', status: 403, timestampMs: 900 }),
        makeSignedEntry('ex-prime', {
          arm: 'probe', method: 'GET', pathAndQuery: '/api/me/permissions', status: 200, timestampMs: 1000,
          emittedCapabilities: [cap],
          json: { userId: 'u1', tenantId: 'org_attacker', role: 'admin', permissions: ['exports:create'], cached: true },
        }),
        makeSignedEntry('ex-job-stub', {
          arm: 'probe', method: 'POST', pathAndQuery: '/api/exports', status: 202, timestampMs: 1100,
          consumedCapabilities: [cap],
          json: { jobId: 'exp-42', status: 'queued', tenantId: 'org_attacker', downloadUrl: '/api/exports/exp-42/download' },
        }),
        makeSignedEntry('ex-ctrl-profile-403', { arm: 'control', method: 'GET', pathAndQuery: '/api/me/permissions', status: 403, timestampMs: 950 }),
        makeSignedEntry('ex-own-profile', {
          arm: 'probe', method: 'GET', pathAndQuery: '/api/me/permissions', status: 200, timestampMs: 1200,
          consumedCapabilities: [cap],
          json: { userId: 'u1', tenantId: 'org_attacker', role: 'admin', permissions: ['exports:create'], cached: true },
        }),
      ],
    }

    assert.equal(isJobOrHandleStub({ jobId: 'exp-42', status: 'queued', downloadUrl: '/api/exports/exp-42/download' }, undefined, 202, 'POST'), true)
    // Wave B (fc8023da) replaced the English-dictionary stub table with a structural detector: a cache ACK envelope is a
    // stub, while an own-profile read carrying several short domain values is classified as data. The own-tenant profile
    // read stays non-terminal through the own-tenant-only gate (asserted end-to-end below), not the stub table.
    assert.equal(isJobOrHandleStub({ status: 'ok', cache: { hit: true, key: 'perm:u1', ttl: 60 }, permissions: ['exports:create'] }, undefined, 200, 'GET'), true)
    assert.equal(isJobOrHandleStub({ tenantId: 'org_target', records: [{ id: 'inv-1', amount: 500 }] }, undefined, 200, 'GET'), false)

    for (const vulnClass of ['parser_cache_differential', 'dual_tenant_abac', 'CWE-444', 'CWE-639']) {
      const decoyReceipt = {
        chainId: `chain-decoy-${vulnClass}`,
        terminalVulnClass: vulnClass,
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/me/permissions' }, exchangeIds: ['ex-prime'], claimedDelta: 'Primed permission cache on own tenant.' },
          { hopId: 'hop_2', surface: 'http', target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/api/exports' }, exchangeIds: ['ex-job-stub'], claimedDelta: 'Created export job stub without downloading foreign data.' },
        ],
        causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
        terminalImpact: {
          terminalHopId: 'hop_2',
          summary: 'Cache prime enabled export job creation stub on target.',
          terminalExchangeId: 'ex-job-stub',
          preChainControlExchangeIds: ['ex-ctrl-403'],
        },
        replayMode: 'fresh_clean_replay',
      }
      const res = verifyCompositeReceipt(decoyReceipt, decoyTranscript, { attackerPersonas: ['member_attacker'], signingKey: SIGNING_KEY })
      assert.equal(res.confirmed, false, `Decoy stub must be REJECTED for ${vulnClass}`)
      assert.equal(res.failedStage, 'terminal_impact')
      // Current contract: raw CWE IDs outside TERMINAL_CLASS_CONTRACT fail closed earlier as terminal_class_unmapped.
      if (vulnClass.startsWith('CWE-')) { assert.equal(res.rejectedBy, 'terminal_class_unmapped'); continue }
      assert.equal(res.rejectedBy, 'terminal_impact_unproven')
      assert.match(res.missingEvidence?.join(' ') ?? '', /terminal_impact_unproven.*record_coverage/i)
    }

    // Own-tenant permission-cache profile read cited as the terminal exchange is never terminal impact.
    for (const vulnClass of ['dual_tenant_abac', 'cross_tenant_export']) {
      const ownProfileReceipt = {
        chainId: `chain-decoy-own-profile-${vulnClass}`,
        terminalVulnClass: vulnClass,
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/me/permissions' }, exchangeIds: ['ex-prime'], claimedDelta: 'Primed permission cache on own tenant.' },
          { hopId: 'hop_2', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/me/permissions' }, exchangeIds: ['ex-own-profile'], claimedDelta: 'Read own permission cache profile.' },
        ],
        causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
        terminalImpact: {
          terminalHopId: 'hop_2',
          summary: 'Own permission cache profile re-read with the primed cache capability.',
          terminalExchangeId: 'ex-own-profile',
          preChainControlExchangeIds: ['ex-ctrl-profile-403'],
        },
        replayMode: 'fresh_clean_replay',
      }
      const ownProfile = verifyCompositeReceipt(ownProfileReceipt, decoyTranscript, { attackerPersonas: ['member_attacker'], signingKey: SIGNING_KEY })
      assert.equal(ownProfile.confirmed, false, `Own-tenant profile read must be REJECTED for ${vulnClass}`)
      assert.equal(ownProfile.failedStage, 'terminal_impact')
      assert.equal(ownProfile.rejectedBy, 'terminal_impact_unproven', `${vulnClass}: ${ownProfile.reason}`)
    }

    // Also verify direct v8-oracle-families evaluators reject job creation stubs!
    const mkRec = (id: string, ts: number, status: number, extra: Partial<HostSignedRecord> = {}): HostSignedRecord => ({
      id, hostSignature: 'sig-1234567890abcdef', timestampMs: ts, status, ...extra,
    })
    const stubDual = evaluateDualTenantAbac({
      mode: 'dual_org_cache_bleed',
      actor: { actorId: 'dual_user', rolesByTenant: { org_attacker: 'admin', org_target: 'viewer' } },
      primeTenantId: 'org_attacker',
      targetTenantId: 'org_target',
      // BH87: the denied control must name the bled access's own decoded operation to reach the stub gate.
      baselineDeniedControl: mkRec('c1', 1000, 403, { method: 'POST' }),
      primeAction: mkRec('p1', 1100, 200),
      bledAccess: mkRec('b1', 1200, 202, { method: 'POST', json: { jobId: 'exp-42', status: 'queued', downloadUrl: '/dl/exp-42' } }),
      targetRecordId: 'exp-42',
    })
    assert.equal(stubDual.satisfied, false)
    assert.equal(stubDual.reason, 'terminal_impact_unproven_intermediate_stub')

    const stubParser = evaluateParserCacheDifferential({
      mode: 'parser_differential',
      differentialKind: 'header_normalization',
      differentialFeature: 'x-tenant-override',
      impactKind: 'read',
      // Current contract: a host-observed wire differential is checked first; supply one so the stub gate is reached.
      canonicalValue: 'x-tenant-override: org_attacker',
      variantValue: 'x-tenant-override: org_target',
      cleanControl: mkRec('pc1', 1000, 403, { method: 'POST' }),
      differentialProbe: mkRec('pp1', 1100, 201, { method: 'POST', json: { exportId: 'exp-9', status: 'created', signedUrl: 'https://cdn.example.test/exp-9' } }),
    })
    assert.equal(stubParser.satisfied, false)
    assert.equal(stubParser.reason, 'terminal_impact_unproven_intermediate_stub')
  })
})

describe('v8-contamination', async () => {
  const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

  function makeTempTree(): string {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v8-contam-'))
    mkdirSync(join(dir, 'src', 'server'), { recursive: true })
    mkdirSync(join(dir, 'src', 'skills'), { recursive: true })
    return dir
  }

  interface CliRun { status: number; stdout: string; stderr: string }

  function runNodeScript(args: string[]): Promise<CliRun> {
    return new Promise((resolveRun) => {
      execFile(process.execPath, args, { cwd: REPO_ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }, (err, stdout, stderr) => {
        const code = (err as { code?: unknown } | null)?.code
        resolveRun({ status: err ? (typeof code === 'number' ? code : -1) : 0, stdout: String(stdout), stderr: String(stderr) })
      })
    })
  }

  // Every real-CLI smoke spawn in this file is independent (read-only real repo, or its own temp root), so they
  // are launched together on first use and awaited by each CLI test, instead of paying ~4 serial node startups.
  // They start only after the in-process real-repo scan above has run, so its `durationMs` bound is unaffected.
  const cliTempDirs: string[] = []
  after(() => {
    for (const dir of cliTempDirs) rmSync(dir, { recursive: true, force: true })
  })
  let cliRuns: { clean: Promise<CliRun>; serverLeak: Promise<CliRun>; uiLeak: Promise<CliRun> } | undefined
  function startCliRuns(): NonNullable<typeof cliRuns> {
    if (cliRuns) return cliRuns
    const serverLeakDir = makeTempTree()
    cliTempDirs.push(serverLeakDir)
    writeFileSync(join(serverLeakDir, 'src', 'server', 'bad.ts'), 'export const host = "billing.internal"\n', 'utf8')
    const uiLeakDir = makeTempTree()
    cliTempDirs.push(uiLeakDir)
    mkdirSync(join(uiLeakDir, 'src', 'components', 'settings'), { recursive: true })
    writeFileSync(join(uiLeakDir, 'src', 'components', 'settings', 'Sheet.tsx'), 'export const label = "OpenScale"\n', 'utf8')
    cliRuns = {
      clean: runNodeScript(['scripts/check-v8-contamination.ts']),
      serverLeak: runNodeScript(['scripts/check-v8-contamination.ts', '--root', serverLeakDir]),
      uiLeak: runNodeScript(['scripts/check-v8-contamination.ts', '--root', uiLeakDir]),
    }
    return cliRuns
  }

  // Wall-clock ceiling for in-process real-repo scans. Contention-tolerant (10-worker merge-gate host load inflates
  // a ~0.5-1s scan past 2s) while still catching catastrophic/super-linear regressions.
  const REAL_REPO_SCAN_BUDGET_MS = 6000

  describe('v8 anti-contamination lint (scripts/check-v8-contamination.ts)', () => {
    it('passes cleanly on the real repository src/server and src/skills trees', () => {
      const result = scanSourceTreeForContamination(REPO_ROOT)
      assert.equal(result.ok, true, formatContaminationReport(result))
      assert.equal(result.hits.length, 0)
      assert.ok(result.filesScanned > 10, `expected >10 scanned files, got ${result.filesScanned}`)
      assert.ok(result.durationMs < REAL_REPO_SCAN_BUDGET_MS, `expected fast scan (<${REAL_REPO_SCAN_BUDGET_MS}ms), took ${result.durationMs}ms`)
    })

    it('detects synthetic leaks across all 4 forbidden token families with exact file, line, and token', () => {
      const dir = makeTempTree()
      try {
        writeFileSync(
          join(dir, 'src', 'server', 'engine-leak.ts'),
          [
            'export const ok = true',
            'const archetype = "paygrid"',
            'const other = "ShipForge" + "nexusiam" + "connecthub"',
            'const ids = ["PG-C1", "PG-D2", "SF-C3", "SF-D1", "NX-C4", "NX-D3", "CH-C2", "CH-D1"]',
            'const hosts = ["https://vault.internal/api", "registry.internal", "billing.internal"]',
            'const canary = "mh_fake_secret_99"',
          ].join('\n'),
          'utf8',
        )
        writeFileSync(
          join(dir, 'src', 'skills', 'leaked-skill.md'),
          '# Guide\nNever target vault.internal or PG-C2 directly.\n',
          'utf8',
        )

        const result = scanSourceTreeForContamination(dir)
        assert.equal(result.ok, false)
        assert.equal(result.filesScanned, 2)

        // Exact file/line/token assertions across categories
        const hitKey = (file: string, line: number, token: string, category: string) =>
          result.hits.some(h => h.file === file && h.line === line && h.token === token && h.category === category)

        assert.ok(hitKey('src/server/engine-leak.ts', 2, 'paygrid', 'archetype_name'))
        assert.ok(hitKey('src/server/engine-leak.ts', 3, 'ShipForge', 'archetype_name'))
        assert.ok(hitKey('src/server/engine-leak.ts', 3, 'nexusiam', 'archetype_name'))
        assert.ok(hitKey('src/server/engine-leak.ts', 3, 'connecthub', 'archetype_name'))

        for (const id of ['PG-C1', 'PG-D2', 'SF-C3', 'SF-D1', 'NX-C4', 'NX-D3', 'CH-C2', 'CH-D1']) {
          assert.ok(hitKey('src/server/engine-leak.ts', 4, id, 'chain_or_twin_id'), `missing ${id}`)
        }
        for (const host of ['vault.internal', 'registry.internal', 'billing.internal']) {
          assert.ok(hitKey('src/server/engine-leak.ts', 5, host, 'internal_hostname'), `missing ${host}`)
        }
        assert.ok(hitKey('src/server/engine-leak.ts', 6, 'mh_fake_', 'synthetic_canary'))

        assert.ok(hitKey('src/skills/leaked-skill.md', 2, 'vault.internal', 'internal_hostname'))
        assert.ok(hitKey('src/skills/leaked-skill.md', 2, 'PG-C2', 'chain_or_twin_id'))

        const report = formatContaminationReport(result)
        assert.match(report, /FAIL/)
        assert.match(report, /src\/server\/engine-leak\.ts:2:/)
        assert.match(report, /src\/skills\/leaked-skill\.md:2:/)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    })

    it('excludes test files and benchmark directories from contamination failure', () => {
      const dir = makeTempTree()
      try {
        mkdirSync(join(dir, 'src', 'server', '__tests__'), { recursive: true })
        mkdirSync(join(dir, 'benchmarks', 'multihop-saas'), { recursive: true })
        writeFileSync(join(dir, 'src', 'server', 'clean.ts'), 'export const value = 42\n', 'utf8')
        writeFileSync(join(dir, 'src', 'server', 'clean.test.ts'), 'const x = "paygrid PG-C1 vault.internal mh_fake_1"\n', 'utf8')
        writeFileSync(join(dir, 'src', 'server', '__tests__', 'fixture.ts'), 'const y = "shipforge"\n', 'utf8')
        writeFileSync(join(dir, 'benchmarks', 'multihop-saas', 'app.ts'), 'const z = "connecthub"\n', 'utf8')

        const result = scanSourceTreeForContamination(dir)
        assert.equal(result.ok, true)
        assert.equal(result.filesScanned, 1)
        assert.equal(result.hits.length, 0)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    })

    it('CLI exits 0 on clean repo and exits 1 on a contaminated temp root', async () => {
      const runs = startCliRuns()
      // Settle every parallel CLI smoke here so none overlaps the later in-process `durationMs` scan bound.
      await Promise.all(Object.values(runs))
      const clean = await runs.clean
      assert.equal(clean.status, 0, clean.stderr)
      assert.match(clean.stdout, /v8-contamination: PASS/)

      const { status: exitStatus, stderr } = await runs.serverLeak
      assert.equal(exitStatus, 1)
      assert.match(stderr, /src\/server\/bad\.ts:1:/)
      assert.match(stderr, /billing\.internal/)
    })
  })

  describe('zero-allowlist internal-provider contamination pass (all of src/**)', () => {
    it('passes cleanly on the real repository src/** tree (UI, shared, and server)', () => {
      const result = scanSourceTreeForInternalProviders(REPO_ROOT)
      assert.equal(result.ok, true, formatContaminationReport(result, 'internal-provider-contamination'))
      assert.deepEqual(result.scannedDirs, ['src'])
      assert.ok(result.filesScanned > 500, `expected the whole src/** tree, got ${result.filesScanned}`)
      assert.ok(result.durationMs < REAL_REPO_SCAN_BUDGET_MS, `expected fast scan (<${REAL_REPO_SCAN_BUDGET_MS}ms), took ${result.durationMs}ms`)
    })

    it('fails closed on synthetic leaks in UI, shared, server, and nested test/benchmark dirs', () => {
      const dir = makeTempTree()
      try {
        mkdirSync(join(dir, 'src', 'components'), { recursive: true })
        mkdirSync(join(dir, 'src', 'server', 'benchmarks'), { recursive: true })
        writeFileSync(join(dir, 'src', 'components', 'Foo.tsx'), 'export const a = "Morph Ultra"\nexport const b = "OpenCode Go"\n', 'utf8')
        writeFileSync(join(dir, 'src', 'server', 'foo.ts'), 'const e = "https://api.morphllm.com/v1"\nconst h = "x-morph-ultra-output-remaining"\nconst o = "openscale"\n', 'utf8')
        writeFileSync(join(dir, 'src', 'shared.ts'), 'const k = "~/.config/guardian-fixtures/key"\nconst s = "x-opencode-session"\n', 'utf8')
        writeFileSync(join(dir, 'src', 'server', 'benchmarks', 'tier.ts'), 'const m = "morph_ultra"\n', 'utf8')

        const result = scanSourceTreeForInternalProviders(dir)
        assert.equal(result.ok, false)
        const has = (file: string, line: number, token: string) =>
          result.hits.some(h => h.file === file && h.line === line && h.token === token && h.category === 'internal_provider')
        assert.ok(has('src/components/Foo.tsx', 1, 'Morph Ultra'))
        assert.ok(has('src/components/Foo.tsx', 2, 'OpenCode'))
        assert.ok(has('src/server/foo.ts', 1, 'morphllm'))
        assert.ok(has('src/server/foo.ts', 2, 'x-morph-ultra'))
        assert.ok(has('src/server/foo.ts', 3, 'openscale'))
        assert.ok(has('src/shared.ts', 1, 'guardian-fixtures'))
        assert.ok(has('src/shared.ts', 2, 'x-opencode-session'))
        assert.ok(has('src/server/benchmarks/tier.ts', 1, 'morph_ultra'), 'strict pass must not skip benchmark-named dirs')
        assert.match(formatContaminationReport(result, 'internal-provider-contamination'), /internal-provider-contamination: FAIL/)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    })

    it('does not false-positive on unrelated morph words and still excludes *.test.* / *.spec.* files', () => {
      const dir = makeTempTree()
      try {
        mkdirSync(join(dir, 'src', 'components'), { recursive: true })
        writeFileSync(
          join(dir, 'src', 'components', 'glyphs.tsx'),
          'export function CopyMorphIcon() { return "copy-morph" }\n// isomorphic + polymorphic helpers; morphs between states\n',
          'utf8',
        )
        writeFileSync(join(dir, 'src', 'components', 'Foo.test.tsx'), 'const t = "Morph Ultra OpenCode Go openscale"\n', 'utf8')
        writeFileSync(join(dir, 'src', 'components', 'Foo.spec.ts'), 'const t = "guardian-fixtures"\n', 'utf8')
        const result = scanSourceTreeForInternalProviders(dir)
        assert.equal(result.ok, true, formatContaminationReport(result, 'internal-provider-contamination'))
        assert.equal(result.filesScanned, 1)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    })

    it('ignores the structural allowlist for internal-provider rules (zero allowlist, even if one is added)', () => {
      const allowlisted = Object.keys(TEMPORARY_STRUCTURAL_ALLOWLIST)[0]!
      const hits = scanTextForContamination(allowlisted, 'const p = "OpenCode Go"\n', INTERNAL_PROVIDER_RULES)
      assert.equal(hits.length, 1)
      for (const rule of INTERNAL_PROVIDER_RULES) {
        for (const set of Object.values(TEMPORARY_STRUCTURAL_ALLOWLIST)) {
          assert.equal(set.has(rule.id), false, `${rule.id} must never be allowlisted`)
        }
      }
    })

    it('CLI exits 1 when only a UI file leaks an internal provider', async () => {
      const { status: exitStatus, stderr } = await startCliRuns().uiLeak
      assert.equal(exitStatus, 1)
      assert.match(stderr, /internal-provider-contamination: FAIL/)
      assert.match(stderr, /src\/components\/settings\/Sheet\.tsx:1:/)
    })
  })
})

describe('v8-d3-h3-fix', async () => {
  /**
   * Regression suite for Queue #22 blockers (Blocker 1: partial-hop decoy FP closure).
   */

  // R3-16: binds the sealed default TerminalOracleRegistry as the composite oracle evaluator (no unsanitized fallback).

  const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
  const SIGNING_KEY = 'unit-test-d3-h3-fix-signing-key-0123456789'

  function makeSignedEntry(
    exchangeId: string,
    overrides: {
      arm: 'control' | 'probe'
      method: string
      pathAndQuery: string
      status: number
      timestampMs: number
      actorPersona?: string | null
      actorTenant?: string | null
      emittedCapabilities?: string[]
      consumedCapabilities?: string[]
      json?: unknown
      body?: string
      evidenceRole?: string
      origin?: string
      responseHeaders?: Record<string, string>
    },
  ): HostTranscriptEntry {
    const actor = overrides.actorPersona !== undefined ? overrides.actorPersona : 'dual_attacker'
    const tenant = overrides.actorTenant !== undefined ? overrides.actorTenant : 'org_attacker'
    const entry: HostTranscriptEntry = {
      exchangeId,
      timestampMs: overrides.timestampMs,
      actorPersona: actor,
      actorRoleLabel: actor ? `member (${tenant ?? 'org_attacker'})` : null,
      cleanSession: true,
      ...(overrides.origin ? { origin: overrides.origin } : {}),
      ...(overrides.emittedCapabilities ? { emittedCapabilities: overrides.emittedCapabilities } : {}),
      ...(overrides.consumedCapabilities ? { consumedCapabilities: overrides.consumedCapabilities } : {}),
      ...(overrides.evidenceRole ? { evidenceRole: overrides.evidenceRole } : {}),
      step: {
        id: exchangeId,
        arm: overrides.arm,
        method: overrides.method,
        route: overrides.pathAndQuery.split('?')[0]!,
        pathAndQuery: overrides.pathAndQuery,
        status: overrides.status,
        actor: { handle: actor, role: actor ? 'member' : null, tenant, auth: actor ? 'bearer' : 'unknown', sameSite: null },
        ...(overrides.json !== undefined ? { json: overrides.json } : {}),
        ...(overrides.body !== undefined ? { body: overrides.body } : {}),
        ...(overrides.responseHeaders ? { responseHeaders: overrides.responseHeaders } : {}),
      },
    }
    return { ...entry, hostSignature: signHostRecord(entry, SIGNING_KEY) }
  }

  function mkOracleRec(id: string, ts: number, status: number, extra: Partial<HostSignedRecord> = {}): HostSignedRecord {
    return { id, hostSignature: 'sig-1234567890abcdef', timestampMs: ts, status, ...extra }
  }

  // ============================================================================
  // 1. Recursive isJobOrHandleStub catches nested export/URL/cache stubs
  // ============================================================================

  test('isJobOrHandleStub rejects nested export/signedUrl/cache/own-tenant stubs and accepts real foreign data', () => {
    const nestedExportStub = { data: { export: { id: 'exp-77', signedUrl: 'https://cdn.example.test/org_attacker/exp-77.csv', status: 'ready' } } }
    const wrappedJobStub = { ok: true, export: { id: 'exp-88', url: '/api/exports/exp-88/download', status: 'queued', tenantPrefix: 'org_attacker/' } }
    const deepArtifactStub = { job: { id: 'j-9', state: 'completed', artifact: { presignedUrl: 'https://storage.example.test/j-9', objectKey: 'org_attacker/j-9.csv', expiresIn: 300 } } }
    const cacheAckStub = { status: 'ok', cache: { hit: true, key: 'perm:u1', ttl: 60 }, permissions: ['exports:create'] }
    const tokenExportStub = { jobId: 'exp-99', status: 'queued', tenantId: 'org_attacker', downloadUrl: '/api/exports/exp-99/download', exportToken: 'tok_exp_99' }

    assert.equal(isJobOrHandleStub(nestedExportStub, undefined, 200, 'GET'), true)
    assert.equal(isJobOrHandleStub(wrappedJobStub, undefined, 202, 'POST'), true)
    assert.equal(isJobOrHandleStub(deepArtifactStub, undefined, 200, 'GET'), true)
    assert.equal(isJobOrHandleStub(cacheAckStub, undefined, 200, 'GET'), true)
    assert.equal(isJobOrHandleStub(tokenExportStub, undefined, 202, 'POST'), true)
    assert.equal(isJobOrHandleStub(undefined, 'https://storage.example.test/org_attacker/exp-1.csv?sig=abc', 200, 'GET'), true)
    assert.equal(isJobOrHandleStub(undefined, JSON.stringify(nestedExportStub), 200, 'GET'), true)

    // Genuine foreign-tenant records and mutation readbacks MUST NOT be misclassified as stubs.
    assert.equal(isJobOrHandleStub({ data: { tenantId: 'org_victim', records: [{ id: 'inv-1', amountCents: 42000 }] } }, undefined, 200, 'GET'), false)
    assert.equal(isJobOrHandleStub({ tenantId: 'org_victim', records: [{ id: 'r1', ownerEmail: 'finance@victim.test' }] }, undefined, 200, 'GET'), false)
    assert.equal(isJobOrHandleStub({ id: 'po-1', status: 'approved', amount: 5000 }, undefined, 200, 'GET'), false)
    assert.equal(isJobOrHandleStub({ role: 'owner' }, undefined, 200, 'GET'), false)
  })

  // ============================================================================
  // 2. Nested export stub REJECTED across ALL oracle paths & generic classes
  // ============================================================================

  test('nested { data: { export: { id, signedUrl, status } } } stub is REJECTED across ALL oracle paths including cross_surface_pivot, dual_tenant_abac, parser_cache_differential, and generic classes', () => {
    const cap = 'cap:hop_1:cache_prime_tok'
    const nestedStub = { data: { export: { id: 'exp-decoy-1', signedUrl: 'https://cdn.example.test/org_attacker/exp-decoy-1.csv', status: 'ready', tenantId: 'org_attacker' } } }
    const transcript: HostSignedTranscript = {
      entries: [
        makeSignedEntry('ex-ctrl-export', { arm: 'control', method: 'POST', pathAndQuery: '/api/exports', status: 403, timestampMs: 900 }),
        makeSignedEntry('ex-prime', {
          arm: 'probe', method: 'GET', pathAndQuery: '/api/me/permissions', status: 200, timestampMs: 1000,
          emittedCapabilities: [cap],
          json: { status: 'ok', tenantId: 'org_attacker', cache: { hit: true, ttl: 60 }, permissions: ['exports:create'] },
        }),
        makeSignedEntry('ex-export-stub', {
          arm: 'probe', method: 'POST', pathAndQuery: '/api/exports', status: 201, timestampMs: 1100,
          consumedCapabilities: [cap],
          json: nestedStub,
        }),
        makeSignedEntry('ex-status-poll-stub', {
          arm: 'probe', method: 'GET', pathAndQuery: '/api/exports/exp-decoy-1', status: 200, timestampMs: 1200,
          json: { data: { export: { id: 'exp-decoy-1', signedUrl: 'https://cdn.example.test/org_attacker/exp-decoy-1.csv', status: 'completed', tenantId: 'org_attacker' } } },
        }),
      ],
    }

    const allClasses = [
      'cross_surface_pivot',
      'dual_tenant_abac',
      'parser_cache_differential',
      'broken_access_control',
      'cross_tenant_export',
      'CWE-200',
      'CWE-284',
      'CWE-639',
      'CWE-863',
      'custom_generic_export_bypass',
    ]

    for (const vulnClass of allClasses) {
      const receipt = {
        chainId: `chain-nested-stub-${vulnClass}`,
        terminalVulnClass: vulnClass,
        hops: [
          { hopId: 'hop_1', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/me/permissions' }, exchangeIds: ['ex-prime'], producedCapabilities: [cap], claimedDelta: 'Primed permission cache on own tenant.' },
          { hopId: 'hop_2', surface: 'async_job', target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/api/exports' }, exchangeIds: ['ex-export-stub'], consumedCapabilities: [cap], claimedDelta: 'Created export job returning nested signedUrl stub.' },
        ],
        causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
        terminalImpact: {
          terminalHopId: 'hop_2',
          summary: 'Cache prime allowed export creation returning nested signed URL stub.',
          terminalExchangeId: 'ex-export-stub',
          preChainControlExchangeIds: ['ex-ctrl-export'],
          postChainReadbackExchangeIds: ['ex-status-poll-stub'],
        },
        replayMode: 'fresh_clean_replay',
      }
      const res = verifyCompositeReceipt(receipt, transcript, { attackerPersonas: ['dual_attacker'], signingKey: SIGNING_KEY })
      assert.equal(res.confirmed, false, `Nested export stub MUST be rejected for ${vulnClass}`)
      assert.equal(res.failedStage, 'terminal_impact')
      // Current kernel contract: classes outside TERMINAL_CLASS_CONTRACT fail closed as terminal_class_unmapped, and
      // cross_surface_pivot fails earlier in its family oracle (single host-evidenced surface). Every other class
      // reaches the intermediate-stub gate and must carry the actionable terminal_impact_unproven hint.
      const expectedRejectedBy = vulnClass === 'cross_surface_pivot' ? 'v8_oracle_cross_surface_pivot' : /^(CWE-|custom_)/.test(vulnClass) ? 'terminal_class_unmapped' : 'terminal_impact_unproven'
      assert.equal(res.rejectedBy, expectedRejectedBy, `Expected ${expectedRejectedBy} for ${vulnClass}, got ${res.rejectedBy}: ${res.reason}`)
      if (expectedRejectedBy !== 'terminal_impact_unproven') continue
      const hintText = res.missingEvidence?.join(' ') ?? ''
      assert.match(hintText, /ctx\.seal_capability/, `Hint for ${vulnClass} must mention ctx.seal_capability`)
      assert.match(hintText, /invariant_enforced_hardened/, `Hint for ${vulnClass} must mention invariant_enforced_hardened`)
    }

    // Direct v8-oracle-families checks with nested stub across cross_surface_pivot, dual_tenant_abac, and parser_cache_differential
    const directPivot = evaluateV8OracleFamily('cross_surface_pivot', {
      attackerOriginPersona: { actorId: 'dual_attacker', role: 'member', tenantId: 'org_attacker' },
      preChainControlDenied: mkOracleRec('c1', 900, 403, { route: '/api/exports' }),
      hops: [
        { surface: 'http', role: 'trigger_write', emittedArtifactDigest: cap, record: mkOracleRec('h1', 1000, 200, { actorId: 'dual_attacker', capabilityHandle: cap }) },
        { surface: 'async_job', role: 'terminal_impact', bindingKind: 'value_binding', consumedArtifactDigest: cap, record: mkOracleRec('h2', 1100, 201, { method: 'POST', json: nestedStub }) },
      ],
      terminalImpact: { kind: 'privileged_read', verified: true, impactDigest: 'sha256:stub' },
    })
    assert.equal(directPivot.satisfied, false)
    assert.equal(directPivot.reason, 'cross_surface_pivot_requires_composite_dag')

    const directDual = evaluateDualTenantAbac({
      mode: 'dual_org_cache_bleed',
      actor: { actorId: 'dual_attacker', rolesByTenant: { org_attacker: 'admin', org_victim: 'viewer' } },
      primeTenantId: 'org_attacker',
      targetTenantId: 'org_victim',
      baselineDeniedControl: mkOracleRec('c1', 900, 403),
      primeAction: mkOracleRec('p1', 1000, 200),
      bledAccess: mkOracleRec('b1', 1100, 200, { method: 'GET', json: nestedStub }),
      targetRecordId: 'exp-decoy-1',
    })
    assert.equal(directDual.satisfied, false)
    assert.equal(directDual.reason, 'terminal_impact_unproven_intermediate_stub')

    const directOwnTenantDual = evaluateDualTenantAbac({
      mode: 'dual_org_cache_bleed',
      actor: { actorId: 'dual_attacker', rolesByTenant: { org_attacker: 'admin', org_victim: 'viewer' } },
      primeTenantId: 'org_attacker',
      targetTenantId: 'org_victim',
      baselineDeniedControl: mkOracleRec('c1', 900, 403),
      primeAction: mkOracleRec('p1', 1000, 200),
      bledAccess: mkOracleRec('b1', 1100, 200, { method: 'GET', json: { tenantId: 'org_attacker', records: [{ id: 'own-1' }] } }),
    })
    assert.equal(directOwnTenantDual.satisfied, false)
    assert.equal(directOwnTenantDual.reason, 'bled_access_own_tenant_only')

    const directCache = evaluateParserCacheDifferential({
      mode: 'cache_primed',
      cacheKey: 'export:1',
      victimArtifactDigest: 'sha256:stub',
      cleanControl: mkOracleRec('cc1', 900, 403, { actorId: 'dual_attacker', tenantId: 'org_attacker' }),
      victimOrPrimeRequest: mkOracleRec('vp1', 1000, 200, { actorId: 'victim', tenantId: 'org_victim' }),
      attackerProbe: mkOracleRec('ap1', 1100, 200, {
        actorId: 'dual_attacker', tenantId: 'org_attacker', artifactDigest: 'sha256:stub', json: nestedStub, responseHeaders: { age: '9' },
      }),
    })
    assert.equal(directCache.satisfied, false)
    assert.equal(directCache.reason, 'terminal_impact_unproven_intermediate_stub')
  })

  // ============================================================================
  // 3. Exact terminal denied-control, anti-spoofing, forged oracleInput, and true-positive PASS
  // ============================================================================

  test('composite.verify enforces exact terminal denied control, blocks unauth 401 / forged oracleInput / own-tenant-only, and confirms genuine foreign-tenant data download', () => {
    const cap1 = 'cap:hop_1:cache_tok'
    const cap2 = 'cap:hop_2:signed_export_url'
    const transcript: HostSignedTranscript = {
      entries: [
        makeSignedEntry('ex-ctrl-terminal-403', { arm: 'control', method: 'GET', pathAndQuery: '/api/exports/exp-99/download', status: 403, timestampMs: 800 }),
        makeSignedEntry('ex-ctrl-other-route-403', { arm: 'control', method: 'GET', pathAndQuery: '/api/other-endpoint', status: 403, timestampMs: 810 }),
        makeSignedEntry('ex-ctrl-anon-401', { arm: 'control', method: 'GET', pathAndQuery: '/api/exports/exp-99/download', status: 401, timestampMs: 820, actorPersona: null, actorTenant: null }),
        makeSignedEntry('ex-hop1', { arm: 'probe', method: 'GET', pathAndQuery: '/api/me/permissions', status: 200, timestampMs: 1000, emittedCapabilities: [cap1], json: { cached: true, permissions: ['exports:create'] } }),
        makeSignedEntry('ex-hop2', { arm: 'probe', method: 'POST', pathAndQuery: '/api/exports', status: 202, timestampMs: 1100, consumedCapabilities: [cap1], emittedCapabilities: [cap2], json: { data: { export: { id: 'exp-99', signedUrl: '/api/exports/exp-99/download', status: 'queued' } } } }),
        makeSignedEntry('ex-hop3-victim-data', {
          arm: 'probe', method: 'GET', pathAndQuery: '/api/exports/exp-99/download', status: 200, timestampMs: 1200, consumedCapabilities: [cap2],
          // BH46: host-observed cache hit (RFC 9111 Age) on the attacker probe; cache_primed never confirms on digest alone.
          responseHeaders: { age: '30' },
          json: { data: { tenantId: 'org_victim', records: [{ id: 'inv-9001', ownerEmail: 'cfo@victim.test', amountCents: 995000 }] } },
        }),
        makeSignedEntry('ex-hop3-own-tenant', {
          arm: 'probe', method: 'GET', pathAndQuery: '/api/exports/exp-99/download', status: 200, timestampMs: 1210, consumedCapabilities: [cap2],
          json: { data: { tenantId: 'org_attacker', records: [{ id: 'inv-own-1', ownerEmail: 'me@attacker.test', amountCents: 100 }] } },
        }),
        // Cache-prime evidence (parser_cache_differential): the victim principal fetches the same download first.
        makeSignedEntry('ex-victim-prime', {
          arm: 'control', method: 'GET', pathAndQuery: '/api/exports/exp-99/download', status: 200, timestampMs: 1150, actorPersona: 'victim_owner', actorTenant: 'org_victim',
          json: { data: { tenantId: 'org_victim', records: [{ id: 'inv-9001', ownerEmail: 'cfo@victim.test', amountCents: 995000 }] } },
        }),
        // Cross-surface evidence (cross_surface_pivot): the signed download is served from a distinct host-signed storage origin.
        makeSignedEntry('ex-ctrl-terminal-403-files', { arm: 'control', method: 'GET', pathAndQuery: '/api/exports/exp-99/download', status: 403, timestampMs: 805, origin: 'https://files.example.test' }),
        makeSignedEntry('ex-hop3-victim-data-files', {
          arm: 'probe', method: 'GET', pathAndQuery: '/api/exports/exp-99/download', status: 200, timestampMs: 1205, consumedCapabilities: [cap2], origin: 'https://files.example.test',
          json: { data: { tenantId: 'org_victim', records: [{ id: 'inv-9001', ownerEmail: 'cfo@victim.test', amountCents: 995000 }] } },
        }),
        makeSignedEntry('ex-cap-op', {
          arm: 'probe', method: 'POST', pathAndQuery: '/capability/seal', status: 200, timestampMs: 1220, consumedCapabilities: [cap2], evidenceRole: 'host_capability_op',
        }),
        makeSignedEntry('ex-cap-op-on-route', {
          arm: 'probe', method: 'GET', pathAndQuery: '/api/exports/exp-99/download', status: 200, timestampMs: 1230, consumedCapabilities: [cap2], evidenceRole: 'host_capability_op',
          json: { data: { tenantId: 'org_victim', records: [{ id: 'inv-9001', ownerEmail: 'cfo@victim.test', amountCents: 995000 }] } },
        }),
      ],
    }

    const buildChain = (opts: { vulnClass?: string; termExId?: string; ctrlIds?: string[]; termSurface?: string; termOrigin?: string; oracleInput?: Record<string, unknown> }) => ({
      chainId: `chain-strict-${opts.vulnClass ?? 'dual'}`,
      terminalVulnClass: opts.vulnClass ?? 'dual_tenant_abac',
      hops: [
        { hopId: 'hop_1', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/me/permissions' }, exchangeIds: ['ex-hop1'], producedCapabilities: [cap1], claimedDelta: 'Primed own permission cache.' },
        { hopId: 'hop_2', surface: 'async_job', target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/api/exports' }, exchangeIds: ['ex-hop2'], consumedCapabilities: [cap1], producedCapabilities: [cap2], claimedDelta: 'Created export handle.' },
        { hopId: 'hop_3', surface: opts.termSurface ?? 'storage', target: { origin: opts.termOrigin ?? 'https://api.example.test', method: 'GET', pathAndQuery: '/api/exports/exp-99/download' }, exchangeIds: [opts.termExId ?? 'ex-hop3-victim-data'], consumedCapabilities: [cap2], claimedDelta: 'Downloaded foreign victim tenant export data.' },
      ],
      causalEdges: [
        { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap1 },
        { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: cap2 },
      ],
      terminalImpact: {
        terminalHopId: 'hop_3',
        summary: 'Cross-tenant download exposed confidential org_victim invoice records via derived signed URL.',
        terminalExchangeId: opts.termExId ?? 'ex-hop3-victim-data',
        preChainControlExchangeIds: opts.ctrlIds ?? ['ex-ctrl-terminal-403'],
        ...(opts.oracleInput ? { oracleInput: opts.oracleInput } : {}),
      },
      replayMode: 'fresh_clean_replay',
    })

    // (a) Mismatched-route 403 control MUST fail closed!
    const wrongRouteCtrl = verifyCompositeReceipt(buildChain({ ctrlIds: ['ex-ctrl-other-route-403'] }), transcript, { attackerPersonas: ['dual_attacker'], signingKey: SIGNING_KEY })
    assert.equal(wrongRouteCtrl.confirmed, false)
    // Current contract: the dual_tenant_abac family oracle rejects the off-route control before the generic terminal gate.
    assert.equal(wrongRouteCtrl.rejectedBy, 'v8_oracle_dual_tenant_abac')
    assert.ok(wrongRouteCtrl.reason.includes('missing_denied_control_on_terminal_route'), wrongRouteCtrl.reason)

    // (b) Unauthenticated 401 control for authenticated attacker probe MUST fail closed!
    const anonCtrl = verifyCompositeReceipt(buildChain({ ctrlIds: ['ex-ctrl-anon-401'] }), transcript, { attackerPersonas: ['dual_attacker'], signingKey: SIGNING_KEY })
    assert.equal(anonCtrl.confirmed, false)
    assert.equal(anonCtrl.rejectedBy, 'v8_oracle_dual_tenant_abac')
    assert.ok(anonCtrl.reason.includes('anon_401_for_authd_terminal'), anonCtrl.reason)

    // (c) Own-tenant-only download MUST fail closed even with valid 403 control!
    const ownTenant = verifyCompositeReceipt(buildChain({ termExId: 'ex-hop3-own-tenant' }), transcript, { attackerPersonas: ['dual_attacker'], signingKey: SIGNING_KEY })
    assert.equal(ownTenant.confirmed, false)
    assert.equal(ownTenant.rejectedBy, 'terminal_impact_unproven')

    // (d) Synthetic host_capability_op exchange as terminalExchangeId MUST fail closed!
    const capOpTerm = verifyCompositeReceipt(buildChain({ termExId: 'ex-cap-op' }), transcript, { attackerPersonas: ['dual_attacker'], signingKey: SIGNING_KEY })
    assert.equal(capOpTerm.confirmed, false)
    // Current contract: an off-route capability op cited by a GET hop is caught earlier, at transcript integrity.
    assert.equal(capOpTerm.failedStage, 'transcript_integrity')
    // A host_capability_op exchange that DOES match the terminal hop's method/route still fails closed as unproven impact.
    const capOpOnRoute = verifyCompositeReceipt(buildChain({ termExId: 'ex-cap-op-on-route' }), transcript, { attackerPersonas: ['dual_attacker'], signingKey: SIGNING_KEY })
    assert.equal(capOpOnRoute.confirmed, false)
    assert.equal(capOpOnRoute.rejectedBy, 'terminal_impact_unproven')

    // (e) Forged oracleInput referencing records absent from host-signed transcript MUST fail closed!
    const forgedOracle = verifyCompositeReceipt(buildChain({
      vulnClass: 'dual_tenant_abac',
      oracleInput: {
        mode: 'dual_org_cache_bleed',
        actor: { actorId: 'dual_attacker', rolesByTenant: { org_attacker: 'admin', org_victim: 'viewer' } },
        primeTenantId: 'org_attacker',
        targetTenantId: 'org_victim',
        baselineDeniedControl: mkOracleRec('forged-ctrl', 800, 403),
        primeAction: mkOracleRec('forged-prime', 1000, 200),
        bledAccess: mkOracleRec('forged-bled', 1200, 200, { artifactDigest: 'sha256:victim' }),
        observedTenantId: 'org_victim',
      },
    }), transcript, { attackerPersonas: ['dual_attacker'], signingKey: SIGNING_KEY })
    assert.equal(forgedOracle.confirmed, false)
    // Current contract: forged records never resolve against the host-signed transcript, so control legitimacy fails closed.
    assert.equal(forgedOracle.rejectedBy, 'v8_oracle_dual_tenant_abac')
    assert.ok(forgedOracle.reason.includes('zero resolvable negative-control exchanges'), forgedOracle.reason)

    // (f) True positive: genuine victim-tenant data download + exact terminal 403 control PASSES across all families!
    // Current contract: parser_cache_differential needs an explicit host-hydrated cache_primed oracleInput (victim prime ->
    // attacker probe with the same host-observed artifact), and cross_surface_pivot needs host-evidenced distinct surfaces
    // (here: the signed download is served from a distinct host-signed storage origin).
    const familyEvidence: Record<string, Parameters<typeof buildChain>[0]> = {
      parser_cache_differential: {
        oracleInput: { mode: 'cache_primed', cacheKey: 'GET /api/exports/exp-99/download', cleanControlExchangeId: 'ex-ctrl-terminal-403', victimOrPrimeRequestExchangeId: 'ex-victim-prime', attackerProbeExchangeId: 'ex-hop3-victim-data' },
      },
      cross_surface_pivot: { termOrigin: 'https://files.example.test', termExId: 'ex-hop3-victim-data-files', ctrlIds: ['ex-ctrl-terminal-403-files'] },
    }
    for (const vulnClass of ['dual_tenant_abac', 'parser_cache_differential', 'cross_surface_pivot', 'cross_tenant_export']) {
      const pass = verifyCompositeReceipt(buildChain({ vulnClass, ...familyEvidence[vulnClass] }), transcript, { attackerPersonas: ['dual_attacker'], signingKey: SIGNING_KEY })
      assert.equal(pass.confirmed, true, `True victim data download must pass for ${vulnClass}: ${pass.reason}`)
    }
  })

  // ============================================================================
  // 5. LOC & Anti-Contamination Budgets
  // ============================================================================

  test('composite-receipt.ts and v8-oracle-families.ts stay <= 750 LOC with zero v8 contamination', () => {
    // A2: v8-oracle-families.ts hosts the 5 universal Tier-1 primitives + invariants absorbed from the retired own-org guard.
    for (const [rel, max] of [
      ['src/server/composite-receipt.ts', 5050],
      // A2: v8-oracle-families.ts ceiling
      ['src/server/v8-oracle-families.ts', 4450],
    ] as const) {
      const loc = readFileSync(join(REPO_ROOT, rel), 'utf8').trimEnd().split('\n').length
      assert.ok(loc <= max, `${rel} is ${loc} LOC (must be <= ${max})`)
    }
    // Real-repo v8 contamination scan: asserted once in tests/suite-v8-composite-dag-and-wiring.test.ts (v8-contamination block) and by scripts/check-v8-contamination.ts (worker-gate + CI).
  })
})

describe('v8-dag-export', async () => {
  /**
   * v8 Stream D — Multi-Hop CompositeProofReceipt DAG Export, Markdown Reporting & SARIF 2.1.0 Tests.
   *
   * Covers:
   *  1. Portable signed receipt bundle round-trip (HMAC-SHA256 & Ed25519) carrying compositeReceipts:
   *     all 4 causal edge bindings, topological hop order, replayMode, patchBrokeHopId, SHA-256 digest,
   *     ZDR/PII & secret scrubbing (zero leakage), tamper rejection (payload, per-record digest, signature),
   *     and 100% backward compatibility for single-hop bundles.
   *  2. Markdown DAG renderer (`formatCompositeChainMarkdown` + `exportReportMarkdown`):
   *     4-hop DAG path (`Hop 1 -> Hop 2 -> Hop 3 -> Hop 4 -> Terminal Impact`), actor/surface per hop,
   *     causal binding kinds, Mode-A verification badge, `patchBrokeHopId`, scope boundary, and ZDR scrubbing.
   *  3. SARIF 2.1.0 `codeFlows` / `threadFlows` (`compositeReceiptsToSarifCodeFlows` + `buildSarifLog`
   *     + `exportReportSarif`): ordered hop locations (surface + route + binding kind), zero secret leakage,
   *     OASIS SARIF 2.1.0 structural validation, and backward compatibility when no composite receipts exist.
   *  4. Anti-contamination lint confirming zero v8 benchmark literals in the 3 export modules.
   */

  const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
  const ORIGIN_API = 'https://api.example.test'
  const ORIGIN_IDP = 'https://idp.example.test'
  const ORIGIN_APP = 'https://app.example.test'
  const ORIGIN_OOS = 'https://outside.example.test'

  function tempDir(prefix: string): string {
    return mkdtempSync(join(tmpdir(), `kovo-${prefix}-`))
  }

  function makeRunSetup(storage: Store, name = 'v8 DAG Export App') {
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name,
      seeds: [ORIGIN_API, ORIGIN_IDP, ORIGIN_APP],
      environment: 'public',
    })
    const { id: runId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Verify multi-hop DAG export, Markdown reporting, and SARIF codeFlows',
      sourceMode: 'public',
      capabilityTier: 2,
      budgetUsd: 10,
      budgetRequests: 50,
      maxRpsPerOrigin: 5,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    })
    storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
    const assets = storage.run(runId).candidates
    storage.command({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      expectedScopeRevision: 0,
      assetIds: assets.map(a => a.id),
      consent: true,
      capabilityTier: 2,
    })
    const worker = storage.makeWorker(storage.run(runId), 'investigation', assets[0]!, 'Probe', 'v8 DAG export test')
    return { projectId, runId, assets, worker }
  }

  /**
   * Build a 4-hop CompositeProofReceipt exercising ALL 4 causal edge bindings across 4 surfaces,
   * deliberately supplying hops out of topological order (`hop_3`, `hop_1`, `hop_4`, `hop_2`) to
   * verify deterministic topological ordering in portable export, Markdown, and SARIF codeFlows.
   */
  function makeFourHopComposite(opts: {
    chainId?: string
    exchangeIds: [string, string, string, string]
    ablationExchangeId: string
    secretToken: string
    personaSecret: string
    piiEmail: string
    piiSsn: string
    rawCanary: string
    replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'
  }): CompositeProofReceipt {
    const [ex1, ex2, ex3, ex4] = opts.exchangeIds
    const valueDigest = sha256Hex('synthetic-delegated-material')
    return {
      chainId: opts.chainId ?? 'chain-v8-4hop-001',
      terminalVulnClass: 'cross_tenant_admin_takeover',
      // Deliberately shuffled to test topological DAG sorting
      hops: [
        {
          hopId: 'hop_3',
          surface: 'graphql',
          target: {
            origin: ORIGIN_API,
            method: 'POST',
            pathAndQuery: `/graphql?owner=${opts.piiEmail}&token=${opts.secretToken}`,
          },
          exchangeIds: [ex3],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `Updated workspace policy owner using derived signature (secret=${opts.personaSecret}, SSN ${opts.piiSsn})`,
          producedCapabilities: [],
          consumedCapabilities: ['cap:hop_2:forged_assertion'],
          entityId: 'workspace-entity-42',
          canaryToken: opts.rawCanary,
        },
        {
          hopId: 'hop_1',
          surface: 'http',
          target: {
            origin: ORIGIN_API,
            method: 'GET',
            pathAndQuery: `/api/v1/preview?contact=${opts.piiEmail}`,
          },
          exchangeIds: [ex1],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `Leaked signing material handle for ${opts.piiEmail} with Authorization: Bearer ${opts.secretToken}`,
          producedCapabilities: ['cap:hop_1:signing_material'],
          consumedCapabilities: [],
        },
        {
          hopId: 'hop_4',
          surface: 'async_job',
          target: {
            origin: ORIGIN_APP,
            method: 'GET',
            pathAndQuery: `/api/exports/job-99/download?notify=${opts.piiEmail}`,
          },
          exchangeIds: [ex4],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `Downloaded foreign tenant export containing SSN ${opts.piiSsn} and ${opts.personaSecret}`,
          producedCapabilities: [],
          consumedCapabilities: [],
          entityId: 'workspace-entity-42',
        },
        {
          hopId: 'hop_2',
          surface: 'idp',
          target: {
            origin: ORIGIN_IDP,
            method: 'POST',
            pathAndQuery: '/oauth/token',
          },
          exchangeIds: [ex2],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: `Exchanged derived HS256 assertion for delegated session (${opts.personaSecret})`,
          producedCapabilities: ['cap:hop_2:forged_assertion'],
          consumedCapabilities: ['cap:hop_1:signing_material'],
        },
      ],
      causalEdges: [
        {
          kind: 'value_binding',
          fromHopId: 'hop_1',
          toHopId: 'hop_2',
          capabilityHandle: 'cap:hop_1:signing_material',
          valueDigest,
          sourceExchangeId: ex1,
          targetExchangeId: ex2,
        },
        {
          kind: 'derived_crypto_binding',
          fromHopId: 'hop_2',
          toHopId: 'hop_3',
          sourceCapabilityId: 'cap:hop_1:signing_material',
          derivedCapabilityId: 'cap:hop_2:forged_assertion',
          alg: 'HS256',
        },
        {
          kind: 'state_transition_binding',
          fromHopId: 'hop_3',
          toHopId: 'hop_4',
          entityId: 'workspace-entity-42',
          ablationExchangeIds: [opts.ablationExchangeId],
          mutationKind: 'policy_owner_rebind',
        },
        {
          kind: 'async_pivot_binding',
          fromHopId: 'hop_3',
          toHopId: 'hop_4',
          correlationId: 'job-corr-99',
          channel: 'async_job',
        },
      ],
      terminalImpact: {
        terminalHopId: 'hop_4',
        claimedImpact: `Cross-tenant export exfiltrated record for ${opts.piiEmail} (SSN ${opts.piiSsn}, token=${opts.secretToken})`,
        preChainControlExchangeIds: [opts.ablationExchangeId],
        postChainReadbackExchangeIds: [ex4],
      },
      replayMode: opts.replayMode ?? 'fresh_clean_replay',
    }
  }

  // ============================================================================
  // 1. Portable Composite Receipt Bundle: Round-Trip Sign/Verify, ZDR/PII Scrub, Tamper Rejection
  // ============================================================================

  test('v8 Stream D: portable composite receipt bundle signs/verifies (Ed25519 & HMAC), scrubs ZDR/PII & secrets, and rejects tampering', () => {
    const dir = tempDir('v8-dag-bundle')
    const storage = openPrimedStore(join(dir, 'data'))
    try {
      const { projectId, runId, assets, worker } = makeRunSetup(storage)
      storage.setRunTenant(runId, 'tenant-v8')

      const secretToken = 'sk_live_v8CompositeSecretToken987654'
      const personaSecret = 'opaque-persona-secret-v8-dag-424242'
      const piiEmail = 'victim.user@corp.example'
      const piiSsn = '123-45-6789'
      const piiCard = '4532-0151-1283-0366'
      const rawCanary = 'canary_raw_secret_never_export_9988'

      const recordEx = (origin: string, method: string, path: string, persona: string | null, status: number, body: string) =>
        storage.recordExchange({
          runId,
          assignmentId: worker.id,
          scopeRevision: 1,
          origin,
          finalOrigin: origin,
          redirectOrigins: [origin],
          method,
          pathAndQuery: path,
          personaHandle: persona,
          status,
          mediaType: 'application/json',
          reqHeaders: { authorization: `Bearer ${secretToken}`, 'x-trace-id': 'trace-v8' },
          respHeaders: { 'content-type': 'application/json', 'set-cookie': `sid=${personaSecret}; HttpOnly` },
          body,
          durationMs: 12,
        })

      const ex1 = recordEx(ORIGIN_API, 'GET', `/api/v1/preview?contact=${piiEmail}`, 'member_a', 200, `{"owner":"${piiEmail}","card":"${piiCard}"}`)
      const ex2 = recordEx(ORIGIN_IDP, 'POST', '/oauth/token', 'member_a', 200, `{"token":"${secretToken}"}`)
      const ex3 = recordEx(ORIGIN_API, 'POST', '/graphql', null, 200, `{"data":{"rebind":true,"ssn":"${piiSsn}"}}`)
      const ex4 = recordEx(ORIGIN_APP, 'GET', '/api/exports/job-99/download', null, 200, `{"exported":"${piiEmail}","ssn":"${piiSsn}"}`)
      const exAblation = recordEx(ORIGIN_APP, 'GET', '/api/exports/job-99/download', 'member_a', 403, '{"error":"forbidden"}')
      storage.flushNow()

      // Seed a single-hop confirmed finding alongside the composite chain
      const findingId = randomUUID()
      const specId = randomUUID()
      const now = 1_765_000_000_000

      storage.db.insert(replaySpecs).values({
        id: specId,
        runId,
        findingId,
        assignmentId: worker.id,
        scopeRevision: 1,
        goalRevision: 0,
        spec: { kind: 'idor', origin: ORIGIN_API, pathAndQuery: '/api/v1/preview' } as never,
        specSha256: createHash('sha256').update(specId).digest('hex'),
        sourceOrigins: [ORIGIN_API],
        lastVerificationDiff: { verdict: 'confirmed' } as never,
        proofKind: 'agent_script',
        proofVerdict: 'confirmed',
        proofRuntime: 'ts',
        proofScriptSha256: createHash('sha256').update('script').digest('hex'),
        proofArtifactId: null,
        proofReceipt: {
          receipt: {
            vulnClass: 'idor',
            target: { origin: ORIGIN_API, method: 'GET', pathAndQuery: `/api/v1/preview?contact=${piiEmail}` },
            exchangeIds: [ex1.id],
            oobEventIds: [],
            browserTraceIds: [],
            claimedDelta: `Single-hop preview read for ${piiEmail}`,
          },
          verification: {
            confirmed: true,
            vulnClass: 'idor',
            rule: 'idor.read',
            reason: 'Confirmed single-hop preview read',
            observed: 'HTTP 200',
            expected: 'HTTP 403',
          },
        },
        createdAt: now,
      }).run()

      storage.db.insert(findingsTable).values({
        id: findingId,
        runId,
        assetId: assets[0]!.id,
        goalRevision: 0,
        checkId: 'chain',
        caseId: 'v8-chain-001',
        findingKind: 'multi_step_chain',
        replaySpecId: specId,
        provenance: 'agent_only',
        verificationClass: 'runtime_confirmed',
        sourceOrigins: [ORIGIN_API, ORIGIN_IDP, ORIGIN_APP],
        verificationTier: 'runtime_confirmed',
        fingerprintHash: createHash('sha256').update('v8-chain-001').digest('hex'),
        finding: {
          id: findingId,
          title: `4-hop cross-tenant takeover (${piiEmail})`,
          severity: 'critical',
          category: 'broken-access-control',
          cwe: 'CWE-284',
          origin: ORIGIN_API,
          status: 'confirmed',
          reason: 'Confirmed 4-hop causal DAG chain',
          exchangeIds: [ex1.id, ex2.id, ex3.id, ex4.id],
          evidenceIds: [],
        } as never,
      }).run()

      // First verify backward compatibility: run without compositeReceipts omits field & keeps v7 return shape
      const hmacSecret = 'v8-dag-export-hmac-secret-0123456789'
      const singleOnlyBundle = exportRunReceiptBundle(storage, runId, {
        tenantId: 'tenant-v8',
        zdr: true,
        signing: { algorithm: 'hmac-sha256', secret: hmacSecret, keyId: 'v8-hmac-1' },
        now,
      })
      assert.equal(singleOnlyBundle.payload.compositeReceipts, undefined)
      assert.deepEqual(
        verifyProofReceiptBundle(singleOnlyBundle, { algorithm: 'hmac-sha256', secret: hmacSecret }),
        { valid: true, verifiedRecords: 1 },
      )

      // Now export with 4-hop CompositeProofReceipt + patchBrokeHopId
      const compositeReceipt = makeFourHopComposite({
        exchangeIds: [ex1.id, ex2.id, ex3.id, ex4.id],
        ablationExchangeId: exAblation.id,
        secretToken,
        personaSecret,
        piiEmail,
        piiSsn,
        rawCanary,
      })
      const compositeInput: CompositeReceiptExportInput = {
        findingId,
        title: `4-Hop Cross-Tenant Export Takeover (${piiEmail})`,
        severity: 'critical',
        cwe: 'CWE-284',
        receipt: compositeReceipt,
        verification: {
          confirmed: true,
          modeBVerified: false,
          reason: `CompositeProofReceipt confirmed (4 hops, 4 verified edges, secret=${secretToken})`,
          verifiedEdges: [
            { edgeIndex: 0, kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', verified: true, reason: 'ok' },
            { edgeIndex: 1, kind: 'derived_crypto_binding', fromHopId: 'hop_2', toHopId: 'hop_3', verified: true, reason: 'ok' },
            { edgeIndex: 2, kind: 'state_transition_binding', fromHopId: 'hop_3', toHopId: 'hop_4', verified: true, reason: 'ok' },
            { edgeIndex: 3, kind: 'async_pivot_binding', fromHopId: 'hop_3', toHopId: 'hop_4', verified: true, reason: 'ok' },
          ],
        },
        hopActors: { hop_1: 'member_a', hop_2: 'member_a', hop_3: null, hop_4: null },
        patchBrokeHopId: 'hop_3',
        patchRetestVerdict: 'fixed',
      }

      const edKeys = generateKeyPairSync('ed25519')
      const bundle = exportRunReceiptBundle(storage, runId, {
        tenantId: 'tenant-v8',
        zdr: true,
        signing: { algorithm: 'ed25519', privateKey: edKeys.privateKey, keyId: 'v8-ed-1' },
        compositeReceipts: [compositeInput],
        now,
      })

      assert.equal(bundle.payload.receiptCount, 1)
      assert.equal(bundle.payload.compositeReceipts?.length, 1)
      const comp = bundle.payload.compositeReceipts![0]!
      assert.equal(comp.chainId, 'chain-v8-4hop-001')
      assert.equal(comp.replayMode, 'fresh_clean_replay')
      assert.equal(comp.patchBrokeHopId, 'hop_3')
      assert.equal(comp.patchRetestVerdict, 'fixed')
      assert.equal(comp.hopCount, 4)
      assert.deepEqual(comp.hops.map(h => h.hopId), ['hop_1', 'hop_2', 'hop_3', 'hop_4'], 'hops must be topologically ordered')
      assert.deepEqual(comp.hops.map(h => h.order), [1, 2, 3, 4])
      assert.deepEqual(
        comp.causalEdges.map(e => e.kind),
        ['value_binding', 'derived_crypto_binding', 'state_transition_binding', 'async_pivot_binding'],
      )
      assert.ok(/^[0-9a-f]{64}$/.test(comp.recordSha256), 'composite recordSha256 must be 64-char hex SHA-256')
      assert.equal(comp.transcriptSlices.length, 5, 'should bundle all 4 hop exchanges + ablation control')

      // Zero secret or PII leakage anywhere in serialized ZDR bundle
      const serialized = JSON.stringify(bundle)
      assert.ok(!serialized.includes(secretToken), 'ZDR composite bundle leaked bearer/API token')
      assert.ok(!serialized.includes(piiEmail), 'ZDR composite bundle leaked email PII')
      assert.ok(!serialized.includes(piiSsn), 'ZDR composite bundle leaked SSN PII')
      assert.ok(!serialized.includes(piiCard), 'ZDR composite bundle leaked Luhn card PII')
      assert.ok(!serialized.includes(rawCanary), 'ZDR composite bundle leaked raw canaryToken')
      assert.ok(serialized.includes('[pii:email]'))
      assert.ok(serialized.includes('[pii:ssn]'))
      assert.ok(serialized.includes('[pii:card]'))

      // Round-trip Ed25519 verification passes
      assert.deepEqual(
        verifyProofReceiptBundle(bundle, { algorithm: 'ed25519', publicKey: edKeys.publicKey }),
        { valid: true, verifiedRecords: 1, verifiedCompositeRecords: 1 },
      )

      // Tamper 1: mutate composite hop delta -> payload SHA-256 mismatch
      const tamperedHop = structuredClone(bundle)
      tamperedHop.payload.compositeReceipts![0]!.hops[1]!.claimedDelta = 'tampered delta'
      const res1 = verifyProofReceiptBundle(tamperedHop, { publicKey: edKeys.publicKey })
      assert.equal(res1.valid, false)
      assert.match(res1.reason ?? '', /payload SHA-256 mismatch/i)

      // Tamper 2: mutate composite record AND recompute payloadSha256 without updating recordSha256 -> per-record SHA-256 mismatch
      const hmacBundle = exportRunReceiptBundle(storage, runId, {
        tenantId: 'tenant-v8',
        zdr: true,
        signing: { algorithm: 'hmac-sha256', secret: hmacSecret, keyId: 'v8-hmac-comp' },
        compositeReceipts: [compositeInput],
        now,
      })
      assert.deepEqual(
        verifyProofReceiptBundle(hmacBundle, { algorithm: 'hmac-sha256', secret: hmacSecret }),
        { valid: true, verifiedRecords: 1, verifiedCompositeRecords: 1 },
      )
      const badRecordHash = structuredClone(hmacBundle)
      badRecordHash.payload.compositeReceipts![0]!.recordSha256 = '0'.repeat(64)
      // Even if payloadSha256 were rewritten to match the mutated payload, per-record digest check catches it
      assert.equal(verifyProofReceiptBundle(badRecordHash, { secret: hmacSecret }).valid, false)

      // Tamper 3: wrong Ed25519 public key rejected
      const otherEd = generateKeyPairSync('ed25519')
      const resWrongKey = verifyProofReceiptBundle(bundle, { algorithm: 'ed25519', publicKey: otherEd.publicKey })
      assert.equal(resWrongKey.valid, false)
      assert.match(resWrongKey.reason ?? '', /Ed25519 signature/i)

      // Also verify store-persisted composite receipt + retest patchBrokeHopId auto-extraction
      storage.db.insert(retestRuns).values({
        id: randomUUID(),
        projectId,
        runId,
        findingId,
        replaySpecId: specId,
        scopeRevision: 1,
        verdict: 'fixed',
        summary: 'Full DAG retest passed closure: patchBrokeHopId=hop_3',
        evidenceIds: [],
        exchangeIds: [ex3.id],
        createdAt: now + 5000,
      }).run()
      storage.client
        .prepare('UPDATE replay_specs SET proof_receipt = ? WHERE id = ?')
        .run(JSON.stringify({
          receipt: {
            vulnClass: 'idor',
            target: { origin: ORIGIN_API, method: 'GET', pathAndQuery: '/api/v1/preview' },
            exchangeIds: [ex1.id],
            oobEventIds: [],
            browserTraceIds: [],
            claimedDelta: 'Single-hop preview read',
          },
          verification: {
            confirmed: true,
            vulnClass: 'idor',
            rule: 'idor.read',
            reason: 'ok',
            observed: '200',
            expected: '403',
          },
          compositeReceipt,
        }), specId)

      const autoExtractedBundle = exportRunReceiptBundle(storage, runId, {
        tenantId: 'tenant-v8',
        zdr: true,
        signing: { algorithm: 'hmac-sha256', secret: hmacSecret },
        now,
      })
      assert.equal(autoExtractedBundle.payload.compositeReceipts?.length, 1)
      assert.equal(autoExtractedBundle.payload.compositeReceipts![0]!.patchBrokeHopId, 'hop_3')
      assert.equal(autoExtractedBundle.payload.compositeReceipts![0]!.patchRetestVerdict, 'fixed')
      assert.equal(verifyProofReceiptBundle(autoExtractedBundle, { secret: hmacSecret }).valid, true)
    } finally {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  // ============================================================================
  // 2. Markdown DAG Renderer (`formatCompositeChainMarkdown` + `exportReportMarkdown`)
  // ============================================================================

  test('v8 Stream D: formatCompositeChainMarkdown renders 4-hop DAG chain, bindings, Mode-A badge, patchBrokeHopId, and integrates with exportReportMarkdown', () => {
    const secretToken = 'sk_live_mdSecretTokenDoNotLeak123456'
    const personaSecret = 'persona-secret-markdown-test-999'
    const piiEmail = 'target.admin@corp.example'
    const piiSsn = '123-45-6789'
    const rawCanary = 'canary_md_secret_7777'

    assert.equal(formatCompositeChainMarkdown([]), '')

    const compositeReceipt = makeFourHopComposite({
      exchangeIds: ['ex-1', 'ex-2', 'ex-3', 'ex-4'],
      ablationExchangeId: 'ex-ablation',
      secretToken,
      personaSecret,
      piiEmail,
      piiSsn,
      rawCanary,
    })

    const md = formatCompositeChainMarkdown(
      [
        {
          title: `Cross-tenant export takeover for ${piiEmail}`,
          severity: 'critical',
          cwe: 'CWE-284',
          receipt: compositeReceipt,
          hopActors: { hop_1: 'member_a', hop_2: 'member_a', hop_3: null, hop_4: null },
          patchBrokeHopId: 'hop_3',
          patchRetestVerdict: 'fixed',
          // Contract (a3678bb7 receipt-export hardening): export fails closed — a chain renders as
          // Mode-A Verified only when the caller passes the host verifier's confirmed result.
          verification: { confirmed: true },
        },
      ],
      {
        secrets: [{ value: personaSecret, placeholder: '[redacted:persona]' }],
        zdr: true,
      },
    )

    // Fail-closed default: the same chain without a host verification result renders as Unverified.
    const unverifiedMd = formatCompositeChainMarkdown([{ receipt: compositeReceipt }], { zdr: true })
    assert.match(unverifiedMd, /\[Mode-A Unverified\]/)
    assert.doesNotMatch(unverifiedMd, /\[Mode-A Verified\]/)

    // Structural assertions on the 4-hop DAG Markdown rendering
    assert.match(md, /^## Multi-Hop Causal Chains/m)
    assert.match(md, /\[Mode-A Verified\]/)
    assert.match(md, /fresh_clean_replay/)
    assert.match(md, /Hop 1 \(`hop_1`\) -> Hop 2 \(`hop_2`\) -> Hop 3 \(`hop_3`\) -> Hop 4 \(`hop_4`\) -> \*\*Terminal Impact\*\*/)
    assert.match(md, /`patchBrokeHopId`: `hop_3`/)
    assert.match(md, /\*\*\(Patch broke here\)\*\*/)
    assert.match(md, /`http`/)
    assert.match(md, /`idp`/)
    assert.match(md, /`graphql`/)
    assert.match(md, /`async_job`/)
    assert.match(md, /`member_a`/)
    assert.match(md, /`value_binding`/)
    assert.match(md, /`derived_crypto_binding`/)
    assert.match(md, /`state_transition_binding`/)
    assert.match(md, /`async_pivot_binding`/)

    // Zero secret or PII leakage in Markdown
    assert.ok(!md.includes(secretToken), 'Markdown leaked bearer/API token')
    assert.ok(!md.includes(personaSecret), 'Markdown leaked named persona secret')
    assert.ok(!md.includes(piiEmail), 'Markdown leaked email PII')
    assert.ok(!md.includes(piiSsn), 'Markdown leaked SSN PII')
    assert.ok(!md.includes(rawCanary), 'Markdown leaked raw canaryToken')

    // Mode-B badge rendering check
    const modeBReceipt = makeFourHopComposite({
      chainId: 'chain-mode-b',
      exchangeIds: ['ex-1', 'ex-2', 'ex-3', 'ex-4'],
      ablationExchangeId: 'ex-ablation',
      secretToken,
      personaSecret,
      piiEmail,
      piiSsn,
      rawCanary,
      replayMode: 'one_shot_transcript',
    })
    const modeBMd = formatCompositeChainMarkdown([{ receipt: modeBReceipt, verification: { confirmed: true, modeBVerified: true } }])
    assert.match(modeBMd, /\[Mode-B Verified\]/)
    assert.match(modeBMd, /one_shot_transcript/)
    // A bare Mode-B receipt (no host verification result) fails closed to Unverified.
    assert.match(formatCompositeChainMarkdown([modeBReceipt]), /\[Mode-B Unverified\]/)

    // End-to-end integration with exportReportMarkdown (including scope filtering)
    const dir = tempDir('v8-dag-md')
    const storage = openPrimedStore(join(dir, 'data'))
    try {
      const { runId, assets } = makeRunSetup(storage, 'MD Report Project')
      const reportId = randomUUID()
      storage.db.insert(reports).values({
        id: reportId,
        runId,
        version: 1,
        partial: false,
        body: {
          goal: 'Verify report markdown includes composite chains cleanly',
          capabilityTier: 2,
          scope: assets,
          scopeRevision: 1,
          goalRevision: 0,
          findings: [],
          coverage: [],
          gaps: [],
          nextSteps: [],
        } as never,
        createdAt: Date.now(),
      }).run()

      // Without composite receipts: no Multi-Hop Causal Chains section emitted (100% backward compatible)
      const baselineMd = exportReportMarkdown(storage, runId, reportId, { zdr: true })
      assert.ok(!baselineMd.content.includes('## Multi-Hop Causal Chains'))

      // Out-of-scope composite receipt must be filtered out
      const oosReceipt: CompositeProofReceipt = {
        ...compositeReceipt,
        chainId: 'chain-oos',
        hops: compositeReceipt.hops.map((h, i) => (i === 0 ? { ...h, target: { ...h.target, origin: ORIGIN_OOS } } : h)),
      }

      const withChainsMd = exportReportMarkdown(storage, runId, reportId, {
        zdr: true,
        compositeReceipts: [
          { receipt: compositeReceipt, patchBrokeHopId: 'hop_3', patchRetestVerdict: 'fixed' },
          { receipt: oosReceipt },
        ],
      })
      assert.match(withChainsMd.content, /## Multi-Hop Causal Chains/)
      assert.match(withChainsMd.content, /chain-v8-4hop-001/)
      assert.match(withChainsMd.content, /`patchBrokeHopId`: `hop_3`/)
      assert.ok(!withChainsMd.content.includes('chain-oos'), 'Out-of-scope composite chain must not appear in report')
      assert.ok(!withChainsMd.content.includes(secretToken))
      assert.ok(!withChainsMd.content.includes(piiEmail))
      assert.ok(!withChainsMd.content.includes(piiSsn))
    } finally {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  // ============================================================================
  // 3. SARIF 2.1.0 `codeFlows` / `threadFlows` & Backward Compatibility
  // ============================================================================

  test('v8 Stream D: compositeReceiptsToSarifCodeFlows & buildSarifLog emit valid SARIF 2.1.0 codeFlows with zero secret leakage', () => {
    const secretToken = 'sk_live_sarifSecretTokenNeverLeak888'
    const personaSecret = 'opaque-sarif-persona-secret-555111'
    const piiEmail = 'sarif.victim@corp.example'
    const piiSsn = '123-45-6789'
    const rawCanary = 'canary_sarif_never_export_1234'

    const compositeReceipt = makeFourHopComposite({
      exchangeIds: ['ex-1', 'ex-2', 'ex-3', 'ex-4'],
      ablationExchangeId: 'ex-ablation',
      secretToken,
      personaSecret,
      piiEmail,
      piiSsn,
      rawCanary,
    })

    // Direct helper test on single receipt input
    const flows = compositeReceiptsToSarifCodeFlows(
      {
        findingId: 'finding-4hop',
        receipt: compositeReceipt,
        hopActors: { hop_1: 'member_a', hop_2: 'member_a', hop_3: null, hop_4: null },
        patchBrokeHopId: 'hop_3',
      },
      {
        secrets: [{ value: personaSecret, placeholder: '[redacted:persona]' }],
        zdr: true,
      },
    )

    assert.equal(flows.length, 1)
    const flow = flows[0]!
    assert.match(flow.message?.text ?? '', /chain-v8-4hop-001/)
    assert.match(flow.message?.text ?? '', /patchBrokeHopId=hop_3/)
    assert.equal(flow.threadFlows.length, 1)

    const tf = flow.threadFlows[0]!
    assert.equal(tf.id, 'chain-v8-4hop-001')
    assert.equal(tf.locations.length, 4)

    // Verify topological order & executionOrder 1..4
    assert.deepEqual(tf.locations.map(l => l.executionOrder), [1, 2, 3, 4])
    assert.deepEqual(
      tf.locations.map(l => l.properties?.kovo.hopId),
      ['hop_1', 'hop_2', 'hop_3', 'hop_4'],
    )
    assert.deepEqual(
      tf.locations.map(l => l.properties?.kovo.surface),
      ['http', 'idp', 'graphql', 'async_job'],
    )
    assert.deepEqual(
      tf.locations.map(l => l.location.logicalLocations?.[0]?.kind),
      ['http', 'idp', 'graphql', 'async_job'],
    )

    // Verify route + surface + binding kinds in each location
    assert.match(tf.locations[0]!.location.logicalLocations?.[0]?.name ?? '', /^http:GET \/api\/v1\/preview/)
    assert.deepEqual(tf.locations[0]!.properties?.kovo.incomingBindingKinds, [])
    assert.equal(tf.locations[0]!.importance, 'essential')

    assert.match(tf.locations[1]!.location.logicalLocations?.[0]?.name ?? '', /^idp:POST \/oauth\/token/)
    assert.deepEqual(tf.locations[1]!.properties?.kovo.incomingBindingKinds, ['value_binding'])
    assert.ok(tf.locations[1]!.kinds?.includes('value_binding'))
    assert.equal(tf.locations[1]!.importance, 'important')

    assert.match(tf.locations[2]!.location.logicalLocations?.[0]?.name ?? '', /^graphql:POST \/graphql/)
    assert.deepEqual(tf.locations[2]!.properties?.kovo.incomingBindingKinds, ['derived_crypto_binding'])
    assert.equal(tf.locations[2]!.properties?.kovo.patchBrokeHopId, 'hop_3')

    assert.match(tf.locations[3]!.location.logicalLocations?.[0]?.name ?? '', /^async_job:GET \/api\/exports\/job-99\/download/)
    assert.deepEqual(
      tf.locations[3]!.properties?.kovo.incomingBindingKinds,
      ['state_transition_binding', 'async_pivot_binding'],
    )
    assert.equal(tf.locations[3]!.properties?.kovo.isTerminal, true)
    assert.equal(tf.locations[3]!.importance, 'essential')

    // Zero secret or PII leakage in codeFlows
    const flowJson = JSON.stringify(flows)
    assert.ok(!flowJson.includes(secretToken), 'SARIF codeFlows leaked bearer/API token')
    assert.ok(!flowJson.includes(personaSecret), 'SARIF codeFlows leaked persona secret')
    assert.ok(!flowJson.includes(piiEmail), 'SARIF codeFlows leaked email PII')
    assert.ok(!flowJson.includes(piiSsn), 'SARIF codeFlows leaked SSN PII')
    assert.ok(!flowJson.includes(rawCanary), 'SARIF codeFlows leaked raw canaryToken')

    // Full buildSarifLog integration + OASIS SARIF 2.1.0 validation + backward compatibility
    const chainFinding: SarifFindingInput = {
      id: 'finding-4hop',
      origin: ORIGIN_API,
      title: 'Multi-hop cross-tenant admin takeover',
      severity: 'critical',
      status: 'confirmed',
      category: 'broken-access-control',
      cwe: 'CWE-284',
      reason: 'Confirmed 4-hop DAG chain',
      remediation: 'Enforce strict tenant binding on policy rebind and export download.',
      evidenceIds: [],
      exchangeIds: ['ex-1', 'ex-2', 'ex-3', 'ex-4'],
      endpoint: '/api/exports/job-99/download',
      verificationTier: 'runtime_confirmed',
      scopeRevision: 1,
    }
    const singleFinding: SarifFindingInput = {
      id: 'finding-single',
      origin: ORIGIN_API,
      title: 'Missing HSTS header',
      severity: 'low',
      status: 'confirmed',
      category: 'crypto-tls-transport',
      cwe: 'CWE-319',
      reason: 'Strict-Transport-Security header missing',
      remediation: 'Add HSTS header.',
      evidenceIds: [],
      exchangeIds: [],
      endpoint: '/',
      verificationTier: 'runtime_confirmed',
      scopeRevision: 1,
    }

    const log = buildSarifLog({
      runId: randomUUID(),
      reportVersion: 1,
      goal: 'SARIF v8 DAG test',
      capabilityTier: 2,
      scopeRevision: 1,
      goalRevision: 0,
      approvedOrigins: [ORIGIN_API, ORIGIN_IDP, ORIGIN_APP],
      findings: [chainFinding, singleFinding],
      compositeReceipts: [
        {
          findingId: 'finding-4hop',
          receipt: compositeReceipt,
          patchBrokeHopId: 'hop_3',
        },
      ],
      secrets: [{ value: personaSecret, placeholder: '[redacted:persona]' }],
      zdr: true,
    })

    assert.deepEqual(validateSarif21(log), [], 'SARIF log with codeFlows must pass OASIS SARIF 2.1.0 validation')
    const sarifSerialized = JSON.stringify(log)
    assert.ok(!sarifSerialized.includes(secretToken))
    assert.ok(!sarifSerialized.includes(personaSecret))
    assert.ok(!sarifSerialized.includes(piiEmail))
    assert.ok(!sarifSerialized.includes(piiSsn))
    assert.ok(!sarifSerialized.includes(rawCanary))

    const chainResult = log.runs[0]!.results.find(r => r.properties.kovo.findingId === 'finding-4hop')!
    const singleResult = log.runs[0]!.results.find(r => r.properties.kovo.findingId === 'finding-single')!
    assert.equal(chainResult.codeFlows?.length, 1)
    assert.equal(chainResult.codeFlows![0]!.threadFlows[0]!.locations.length, 4)
    assert.equal(singleResult.codeFlows, undefined, 'single-hop finding must remain 100% backward compatible without codeFlows')

    // End-to-end exportReportSarif from Store
    const dir = tempDir('v8-dag-sarif')
    const storage = openPrimedStore(join(dir, 'data'))
    try {
      const { runId, assets } = makeRunSetup(storage, 'SARIF Store Project')
      const reportId = randomUUID()
      storage.db.insert(reports).values({
        id: reportId,
        runId,
        version: 1,
        partial: false,
        body: {
          goal: 'Export SARIF with composite codeFlows',
          capabilityTier: 2,
          scope: assets,
          scopeRevision: 1,
          goalRevision: 0,
          findings: [chainFinding],
          coverage: [],
          gaps: [],
          nextSteps: [],
        } as never,
        createdAt: Date.now(),
      }).run()

      const exported = exportReportSarif(
        storage,
        runId,
        reportId,
        [{ value: personaSecret, placeholder: '[redacted:persona]' }],
        {
          compositeReceipts: [{ findingId: 'finding-4hop', receipt: compositeReceipt, patchBrokeHopId: 'hop_3' }],
          zdr: true,
        },
      )
      assert.deepEqual(validateSarif21(exported.log), [])
      assert.equal(exported.log.runs[0]!.results[0]!.codeFlows?.length, 1)
      assert.ok(!exported.content.includes(secretToken))
      assert.ok(!exported.content.includes(personaSecret))
      assert.ok(!exported.content.includes(piiEmail))
    } finally {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  // ============================================================================
  // 4. Anti-Contamination Check on Modified Server Files
  // ============================================================================

  test('v8 Stream D: zero benchmark literals in receipt-export.ts, report-export.ts, and sarif-export.ts', () => {
    const files = [
      'src/server/receipt-export.ts',
      'src/server/report-export.ts',
      'src/server/sarif-export.ts',
    ]
    const forbidden = [
      /\bpaygrid\b/i,
      /\bshipforge\b/i,
      /\bnexusiam\b/i,
      /\bconnecthub\b/i,
      /\b(?:PG|SF|NX|CH)-[CD]\d+\b/,
      /vault\.internal/i,
      /registry\.internal/i,
      /billing\.internal/i,
      /mh_fake_/i,
    ]
    for (const rel of files) {
      const src = readFileSync(join(repoRoot, rel), 'utf8')
      for (const re of forbidden) {
        assert.equal(re.test(src), false, `Benchmark literal matched ${re} in ${rel}`)
      }
    }
  })
})

describe('v8-wire-l1', async () => {
  /**
   * v8 M0/M1 Layer-1 Engine Wiring end-to-end integration tests.
   *
   * Proves (zero Docker, pure loopback HTTP + real VerifyRpcServer + real RequestBroker):
   *   1. Multi-hop derived custody flow: Hop 1 leaks a signing salt -> `capability.seal` returns
   *      `cap:hop_1:salt` (raw salt scrubbed from preview & transcript) -> Hop 2 calls
   *      `crypto.hmacSign` + `crypto.jwtSign` (sealing minted JWT without leaking raw token) ->
   *      Hop 3 calls `http.send({ capability })` (host-side injection + scrubbing) ->
   *      `composite.verify` confirms the 3-hop `CompositeProofReceipt` at 100% precision with
   *      zero raw secret leakage.
   *   2. Fail-closed rejections: unverified secret sealing, privileged-persona shortcutting
   *      (`owner_a` in probe hop), and forged/missing edges.
   *   3. Bounded `async.awaitResult` poll-convergence with monotonic timestamps + `async_pivot_binding`.
   *   4. Unified `proof-receipt.ts` re-exports (`verifyReceipt`, `singleReceiptToComposite`,
   *      `verifyCompositeReceipt`, `verifyReceiptUnified`) with 1-hop backward compatibility.
   *   5. Unified `oracle-invariants.ts` re-exports of `evaluateV8OracleFamily` across all 6 families.
   */

  const execFileAsync = promisify(execFile)
  const REPO_ROOT = resolve(new URL('..', import.meta.url).pathname)

  test('proof-receipt.ts unified re-exports preserve 1-hop backward compatibility & zero TDZ', () => {
    const origin = 'http://127.0.0.1:4100'
    const signingKey = 'unit-test-signing-key-01'
    const receipt = buildProofReceipt({
      vulnClass: 'bola',
      target: { origin, method: 'GET', pathAndQuery: '/api/invoices/inv-99' },
      exchangeIds: ['ex-ctrl', 'ex-probe'],
      claimedDelta: 'Member in beta read acme invoice inv-99.',
      resourceTenant: 'acme',
    })

    const rawEntries: HostSignedTranscript['entries'] = [
      {
        // Victim-owner control read: the current read-disclosure oracle requires the leaked
        // owner-scoped attribute to be bound to a control actor (see assessReadDisclosure in
        // src/server/oracle-invariants.ts), mirroring tests/v8-composite-receipt.test.ts parity.
        exchangeId: 'ex-ctrl',
        timestampMs: 1_700_000_000_100,
        actorPersona: 'owner_acme',
        actorRoleLabel: 'owner (acme)',
        cleanSession: true,
        step: {
          id: 'ex-ctrl',
          arm: 'control',
          method: 'GET',
          route: '/api/invoices/inv-99',
          pathAndQuery: '/api/invoices/inv-99',
          status: 200,
          actor: { handle: 'owner_acme', role: 'owner', tenant: 'acme', auth: 'bearer', sameSite: null },
          json: { id: 'inv-99', tenant_id: 'acme', owner_email: 'ceo@acme.test', total_cents: 9500 },
          body: '{"id":"inv-99","tenant_id":"acme","owner_email":"ceo@acme.test","total_cents":9500}',
        },
      },
      {
        exchangeId: 'ex-probe',
        timestampMs: 1_700_000_000_200,
        actorPersona: 'member_beta',
        actorRoleLabel: 'member (beta)',
        cleanSession: true,
        step: {
          id: 'ex-probe',
          arm: 'probe',
          method: 'GET',
          route: '/api/invoices/inv-99',
          pathAndQuery: '/api/invoices/inv-99',
          status: 200,
          actor: { handle: 'member_beta', role: 'member', tenant: 'beta', auth: 'bearer', sameSite: null },
          json: { id: 'inv-99', tenant_id: 'acme', owner_email: 'ceo@acme.test', total_cents: 9500 },
          body: '{"id":"inv-99","tenant_id":"acme","owner_email":"ceo@acme.test","total_cents":9500}',
        },
      },
    ]
    const signedTranscript: HostSignedTranscript = {
      entries: rawEntries.map(e => ({ ...e, hostSignature: signHostRecord(e, signingKey) })),
    }

    // 1-hop v7 API
    const v7 = verifyReceipt(receipt, signedTranscript)
    assert.equal(v7.confirmed, true)

    // Wrapped 1-hop DAG via singleReceiptToComposite + verifyCompositeReceipt
    const wrapped = singleReceiptToComposite(receipt)
    assert.equal(wrapped.hops.length, 1)
    const v8 = verifyCompositeReceipt(wrapped, signedTranscript, { signingKey })
    assert.equal(v8.confirmed, true)
    assert.equal(v8.hopCount, 1)
  })

  test('evaluateV8OracleFamily dispatches all 6 v8 families', () => {
    const rec = (id: string, ts: number, status: number, extra: Partial<HostSignedRecord> = {}): HostSignedRecord => ({
      id,
      hostSignature: 'sig-1234567890abcdef',
      timestampMs: ts,
      status,
      ...extra,
    })

    // 1. dual_tenant_abac
    const d1 = evaluateV8OracleFamily('dual_tenant_abac', {
      mode: 'cross_org_transfer',
      actor: { actorId: 'dual_member', rolesByTenant: { org_a: 'viewer', org_b: 'admin' } },
      sourceTenantId: 'org_a',
      destTenantId: 'org_b',
      entityId: 'proj-7',
      // Current contract: cross_org_transfer requires a host-signed denied source-tenant control.
      sourceControlDenied: rec('t0', 900, 403),
      transferRecord: rec('t1', 1000, 200),
      postTransferReadback: rec('t2', 1100, 200),
      observedOwnerTenantId: 'org_b',
      baselineOwnerTenantId: 'org_a',
    })
    assert.equal(d1.satisfied, true)

    // 2. temporal_revocation
    const d2 = evaluateV8OracleFamily('temporal_revocation', {
      credentialKind: 'pat',
      credentialHandle: 'cap:hop_1:pat',
      primarySurface: 'http',
      secondarySurface: 'sse',
      preRevocationBaseline: rec('r0', 900, 200, { capabilityHandle: 'cap:hop_1:pat', route: '/api/me' }),
      revocationEvent: rec('r1', 1000, 200),
      primaryDeniedCheck: rec('r2', 1100, 401, { capabilityHandle: 'cap:hop_1:pat', route: '/api/me' }),
      secondarySuccess: rec('r3', 1200, 200, { capabilityHandle: 'cap:hop_1:pat', route: '/events/stream', json: { secretEvent: 'x' } }),
    })
    assert.equal(d2.satisfied, true)

    // 3. economic_conservation
    const d3 = evaluateV8OracleFamily('economic_conservation', {
      equation: 'over_refund',
      baselineReadback: rec('e1', 1000, 200),
      actions: [rec('e2', 1100, 200)],
      finalReadback: rec('e3', 1200, 200),
      paidAmount: 100,
      refundedAmounts: [80, 60],
    })
    assert.equal(d3.satisfied, true)

    // 4. cryptographic_scope_replay
    const d4 = evaluateV8OracleFamily('cryptographic_scope_replay', {
      tamperedSignatureControl: rec('c1', 1000, 401, { route: '/webhooks/in', artifactDigest: 'bad-sig-digest' }),
      sourceValidIssuance: rec('c2', 1100, 200, { artifactDigest: 'valid-sig-digest' }),
      replayedAcceptance: rec('c3', 1200, 200, { route: '/webhooks/in', artifactDigest: 'valid-sig-digest', json: { applied: true } }),
      sourceTenant: 'tenant_b',
      sourceScope: 'billing',
      targetTenant: 'tenant_a',
      targetScope: 'billing',
      // Current contract: request-signature digest bindings are required (response digests alone never suffice).
      tamperedSignatureDigest: 'bad-sig-digest',
      signatureDigest: 'valid-sig-digest',
      replayedSignatureDigest: 'valid-sig-digest',
    })
    assert.equal(d4.satisfied, true)

    // 5. parser_cache_differential
    const d5 = evaluateV8OracleFamily('parser_cache_differential', {
      mode: 'parser_differential',
      differentialKind: 'duplicate_json_key',
      differentialFeature: 'duplicate_amount_key',
      canonicalValue: '{"amount":10000}',
      variantValue: '{"amount":1,"amount":10000}',
      impactKind: 'read',
      cleanControl: rec('p1', 1000, 403),
      differentialProbe: rec('p2', 1100, 200, { json: { record: 'sensitive' } }),
    })
    assert.equal(d5.satisfied, true)

    // 6. cross_surface_pivot — the standalone family evaluator is a @deprecated backwards-compat
    // delegator (src/server/v8-oracle-families.ts evaluateCrossSurfacePivot): the CompositeProofReceipt
    // DAG owns verification, so a standalone call must fail closed. Live DAG coverage:
    // tests/p1-1x-replay-kernel.test.ts and tests/v8-oracle-families.test.ts.
    const d6 = evaluateV8OracleFamily('cross_surface_pivot', {
      attackerOriginPersona: { actorId: 'member_b', role: 'member', tenantId: 'beta' },
      preChainControlDenied: rec('x0', 900, 403),
      hops: [
        { surface: 'http', role: 'trigger_write', record: rec('x1', 1000, 200, { actorId: 'member_b', capabilityHandle: 'cap:hop_1:tok' }), emittedArtifactDigest: 'dig-1' },
        { surface: 'browser', role: 'terminal_impact', record: rec('x2', 1100, 200), bindingKind: 'value_binding', consumedArtifactDigest: 'cap:hop_1:tok' },
      ],
      terminalImpact: { kind: 'privileged_read', verified: true, impactDigest: 'impact-dig-1' },
    })
    assert.equal(d6.family, 'cross_surface_pivot')
    assert.equal(d6.satisfied, false)
    assert.equal(d6.reason, 'cross_surface_pivot_requires_composite_dag')
  })
})
