/**
 * Boundary suite that needs no Docker, no browser and no built app: what the host refuses, on real stores and loopback servers.
 *
 *   A2 local-lab gating of origins, and the compose / service sanitizer in front of Docker
 *   A3 submission-time dedupe
 *   A4 air-gapped patch author + host static gates (Gate 4 caller compatibility never certified offline)
 *   A5 OASIS SARIF 2.1.0 export (structural validation + zero secret leaks)
 *   A6 headless CLI: exit codes 0/1/2 and flags
 *   B  request broker tiers, WebSocket probe, DNS + HTTP canary, SQLite store
 *
 * The parts on real containers are in `lab-boundary-docker.test.ts` and `v5-gate-worker-lifecycle.test.ts`.
 */
import assert from 'node:assert/strict'
import { Resolver } from 'node:dns/promises'
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { Finding } from '../src/domain.ts'
import { assetOriginForEnvironment, labAssetOrigin, publicAssetOrigin, scopedAssetOrigin } from '../src/domain.ts'
import { BrokerApprovalRequired, BrokerCircuitOpen, BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { computeFindingFingerprint, normalizeEndpointTemplate } from '../src/server/core/dedup/finding-fingerprint.ts'
import { LabRunner, assertLocalLabAllowed, parseAndSanitizeComposeYaml } from '../src/server/lab-runner.ts'
import { generateAndReviewPatch } from '../src/server/remediation/patch-workflow.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { buildSarifLog } from '../src/server/sarif-export.ts'
import type { SarifFindingInput } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import { parseCliArgs } from '../scripts/lib/cli-args.ts'
import { determineExitCode } from '../scripts/lib/cli-exit-code.ts'
import { loadPersonaFile } from '../scripts/lib/cli-persona-file.ts'
import { HARDENED_NODE_FLAGS } from './app.ts'
import { createSuiteBLab, LAB_PERSONA_A_TOKEN } from './v3-fullstack-lab/lab-server.ts'
import { createSuiteBMockRepo } from './v3-fullstack-lab/mock-repo.ts'
import { validateSarif21 } from './v3-fullstack-lab/sarif-validate.ts'
import { withEnv } from './helpers/with-env.ts'
import { tier3ApprovalRequired } from '../src/server/boundary/transport/request-admission.ts'
import { REQUEST_BODY_MAX_BYTES } from '../src/server/run-safety-budgets.ts'

const repoRootDir = new URL('..', import.meta.url).pathname

function baseFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: randomUUID(),
    origin: 'http://127.0.0.1:9',
    title: 'Server Action missing invoice ownership check',
    status: 'confirmed',
    severity: 'high',
    reason: 'persona_b read persona_a invoice inv_a_1001 via getInvoiceAction.',
    remediation: 'Compare invoice.ownerId to the session user before returning.',
    evidenceIds: [],
    scopeRevision: 1,
    category: 'broken-access-control',
    cwe: 'CWE-639',
    ...overrides,
  }
}

// ============================================================================
// A2. local-lab gating + live --internal lab isolation (Invariant #7)
// ============================================================================

test('A2 local-lab origin gating: public projects never relax; lab origins need a local-lab project', async () => {
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: undefined }, () => {
    for (const bad of ['http://127.0.0.1:8080', 'https://example.com:8443', 'https://10.0.0.5', 'http://example.com']) {
      assert.equal(publicAssetOrigin.safeParse(bad).success, false, `public must reject ${bad}`)
    }
    for (const bad of ['https://example.com:8443', 'https://10.0.0.5', 'http://example.com'])
      assert.equal(scopedAssetOrigin.safeParse(bad).success, false, `scoped must reject ${bad}`)
    assert.equal(scopedAssetOrigin.parse('http://127.0.0.1:8080'), 'http://127.0.0.1:8080')
    assert.equal(assetOriginForEnvironment('local-lab').parse('http://127.0.0.1:8080'), 'http://127.0.0.1:8080')
    assert.doesNotThrow(() => assertLocalLabAllowed('local-lab'))
    assert.equal(publicAssetOrigin.parse('example.com'), 'https://example.com')
  })
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () => {
    assert.equal(labAssetOrigin.parse('http://127.0.0.1:8080'), 'http://127.0.0.1:8080')
    assert.equal(labAssetOrigin.parse('http://localhost:3000'), 'http://localhost:3000')
    assert.equal(labAssetOrigin.safeParse('http://169.254.169.254').success, false, 'metadata IP never allowed')
    assert.equal(labAssetOrigin.safeParse('http://metadata.google.internal').success, false)
    assert.equal(labAssetOrigin.safeParse('http://8.8.8.8:80').success, false, 'public IP literals are not lab origins')
    assert.equal(publicAssetOrigin.safeParse('http://127.0.0.1:8080').success, false, 'public schema unchanged even with env')
    assert.equal(assetOriginForEnvironment('public').safeParse('http://127.0.0.1:8080').success, false)
    assert.throws(() => assertLocalLabAllowed('public'), /forbidden/)
  })
})


test('M5-1 compose & service sanitizer rejects unsafe directives, >6 services, and dangerous env keys before touching Docker', async t => {
  assert.throws(
    () => parseAndSanitizeComposeYaml('services:\n  app:\n    image: node:24-bookworm-slim\n    privileged: true\n'),
    /privileged|forbidden|unsafe/i,
  )
  assert.throws(
    () => parseAndSanitizeComposeYaml('services:\n  app:\n    image: node:24-bookworm-slim\n    network_mode: host\n'),
    /network_mode|forbidden|unsafe/i,
  )
  assert.throws(
    () => parseAndSanitizeComposeYaml('services:\n  app:\n    image: node:24-bookworm-slim\n    cap_add:\n      - SYS_ADMIN\n'),
    /cap_add|forbidden|unsafe/i,
  )
  assert.throws(
    () => parseAndSanitizeComposeYaml('services:\n  app:\n    image: node:24-bookworm-slim\n    ports:\n      - "8080:8080"\n'),
    /ports|forbidden|unsafe/i,
  )
  assert.throws(
    () => parseAndSanitizeComposeYaml('services:\n  app:\n    image: node:24-bookworm-slim\n    volumes:\n      - /etc:/host-etc\n'),
    /volume|bind|forbidden|unsafe/i,
  )

  const parsedOk = parseAndSanitizeComposeYaml([
    'services:',
    '  app:',
    '    image: node:24-bookworm-slim',
    '    command: node /app/app.js',
    '  sidecar:',
    '    image: node:24-bookworm-slim',
    '    command: ["node", "/app/sidecar.js"]',
  ].join('\n'))
  assert.equal(parsedOk.length, 2)
  assert.equal(parsedOk[0].name, 'app')
  assert.deepEqual(parsedOk[1].command, ['node', '/app/sidecar.js'])

  const dir = mkdtempSync(join(tmpdir(), 'kovo-m5-san-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const runner = new LabRunner()
  t.after(() => runner.stopAll())

  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const tooMany = Array.from({ length: 13 }, (_, i) => ({ name: `svc_${i}`, image: 'node:24-bookworm-slim' }))
    await assert.rejects(
      runner.startLabTarget({
        runId: randomUUID(), environment: 'local-lab', repoDir: dir, labConfig: { enabled: true, services: tooMany },
      }),
      /6|limit|max|container/i,
    )
    const badEnvs: Array<Record<string, string>> = [{ LD_PRELOAD: '/tmp/x.so' }, { PATH: '/tmp' }, { 'bad-key': '1' }]
    for (const badEnv of badEnvs) {
      await assert.rejects(
        runner.startLabTarget({
          runId: randomUUID(), environment: 'local-lab', repoDir: dir,
          // C58: declare the boot process explicitly so the env-key sanitizer (not boot intake) is what rejects.
          labConfig: { enabled: true, startCommand: 'node /app/app.js', env: badEnv },
        }),
        /env|key|forbidden|unsafe/i,
      )
    }
  })

  assert.throws(() => assertLocalLabAllowed('public'), /forbidden/)
})

// ============================================================================
// A3. Finding fingerprint identity (§4.5B)
// ============================================================================

test('A3 fingerprint: ID-normalized endpoints collapse on one origin; a different origin or CWE stays distinct', () => {
  const origin = 'https://bulletin.dyad.sh'
  assert.equal(normalizeEndpointTemplate('/api/invoices/1001?x=1'), normalizeEndpointTemplate('/api/invoices/2002'))
  assert.equal(normalizeEndpointTemplate('/api/orgs/0b8f8a8e-1111-4c4c-9d9d-1234567890ab/members'), normalizeEndpointTemplate('/api/orgs/9f9f9f9f-2222-4c4c-9d9d-abcdefabcdef/members'))
  const bola = { origin, cwe: 'CWE-639', category: 'broken-access-control', authState: 'persona', specKind: 'http_chain' }
  const a = computeFindingFingerprint({ ...bola, endpoint: '/api/invoices/1001' })
  assert.equal(computeFindingFingerprint({ ...bola, endpoint: '/api/invoices/2002' }).hash, a.hash)
  assert.notEqual(computeFindingFingerprint({ ...bola, origin: 'https://accounts.dyad.sh', endpoint: '/api/invoices/1001' }).hash, a.hash)
  assert.notEqual(computeFindingFingerprint({ ...bola, cwe: 'CWE-89', endpoint: '/api/invoices/1001' }).hash, a.hash)
})

// ============================================================================
// A4. Air-gapped patch author + host static gates (§4.6)
// ============================================================================

test('A4 patch workflow: host gates approve the ownership fix; offline caller compat never certified; repo never mutated', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-v3-patch-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const reposDir = join(root, 'repos')
  mkdirSync(reposDir)
  const repoDir = createSuiteBMockRepo(reposDir)
  const original = readFileSync(join(repoDir, 'app/actions/invoice.ts'), 'utf8')
  const finding = baseFinding({ codeLocations: [{ repo: 'northstar-app', file: 'app/actions/invoice.ts', startLine: 6, endLine: 7 }] as never })
  const fixBefore = '  // BUG: missing ownership check comparing invoice.ownerId === _sessionUserId\n  return { ok: true, invoice }'

  const good = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: randomUUID(), finding, repo: 'northstar-app', reposDir,
    candidatePatch: {
      fixBefore,
      fixAfter: '  if (invoice.ownerId !== _sessionUserId) return { ok: false, error: "not_found" }\n  return { ok: true, invoice }',
      codeLocations: [{ repo: 'northstar-app', file: 'app/actions/invoice.ts', startLine: 6, endLine: 7 }],
      rationale: 'Enforce ownership before returning invoice.',
    },
  })
  assert.equal(good.status, 'approved', good.reviewNotes)
  // Gate 4 is decided only by a Gate-6 before/after baseline replay; offline it stays unverified.
  assert.equal(good.callerCompatibility, 'needs_operator_step')
  assert.equal(good.gates[3]?.passed, false)
  assert.equal(good.gates.length, 6)
  assert.deepEqual(good.gates.map(g => g.gate), [1, 2, 3, 4, 5, 6])
  assert.match(good.diff, /^\+.*ownerId !== _sessionUserId/m)
  assert.equal(good.dynamicRetestVerdict, 'skipped')

  const breaking = {
    fixBefore,
    fixAfter: '  return new Response("forbidden", { status: 403 })\n  return { ok: true, invoice }',
    codeLocations: [{ repo: 'northstar-app', file: 'app/actions/invoice.ts', startLine: 6, endLine: 7 }],
    rationale: 'Block everything.',
  }
  // A top-level unconditional 403 is no longer auto-withheld by a source regex, but it is never certified
  // caller-compatible offline: no lab baseline replay ran, so Gate 4 and Gate 6 stay unverified.
  const offlineBad = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: randomUUID(), finding, repo: 'northstar-app', reposDir, candidatePatch: breaking })
  assert.notEqual(offlineBad.callerCompatibility, 'attacker_only')
  assert.equal(offlineBad.gates[3]?.passed, false)
  assert.equal(offlineBad.gates[5]?.passed, false)
  assert.equal(offlineBad.dynamicRetestVerdict, 'skipped')

  const notVerbatim = await generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: randomUUID(), finding, repo: 'northstar-app', reposDir,
    candidatePatch: { ...breaking, fixBefore: '  return { ok: true, invoice: hallucinated }', fixAfter: '  return null' },
  }).catch(err => ({ status: 'error', err }))
  assert.notEqual((notVerbatim as { status: string }).status, 'approved', 'non-verbatim fixBefore can never be approved')

  await assert.rejects(generateAndReviewPatch({
    registryPolicy: 'allow_public',
    runId: randomUUID(), finding, repo: '../../etc', reposDir, candidatePatch: breaking }))
  assert.equal(readFileSync(join(repoDir, 'app/actions/invoice.ts'), 'utf8'), original, '/repos must never be mutated by patch workflow')
})

// ============================================================================
// A5. OASIS SARIF 2.1.0 export (§4.7B)
// ============================================================================

test('A5 SARIF 2.1.0: valid structure, tier separation, approved-only fixes, non-failing coverage rows, scope filtering, zero secret leaks', () => {
  const origin = 'https://app.northstar.example'
  const secret = 'opaque-persona-secret-for-sarif-31337'
  // A stored finding has the cited lines too; the export takes only their place.
  const citedLines = {
    repo: 'northstar-app', file: 'app/actions/invoice.ts', startLine: 6, endLine: 7,
    snippet: `return { ok: true, invoice } // ${secret}`,
  }
  const confirmed: SarifFindingInput = {
    ...baseFinding({ origin, id: 'f-runtime', title: 'Invoice BOLA', reason: `persona leaked ${secret} in body`, severity: 'critical', replaySpecId: 'spec-1', exchangeIds: ['ex-1', 'ex-out'] }),
    status: 'confirmed',
    verificationTier: 'runtime_confirmed',
    endpoint: '/_actions/getInvoice',
    codeLocations: [citedLines],
  }
  const staticOnly: SarifFindingInput = {
    ...baseFinding({ origin, id: 'f-static', title: 'SQL string interpolation', cwe: 'CWE-89', category: 'injection-input', severity: 'high' }),
    status: 'static_verified',
    verificationTier: 'static_verified',
    runtimeProofGap: 'Runtime reproduction requires local-lab.',
    codeLocations: [{ repo: 'northstar-app', file: 'src/routes/search.ts', startLine: 3, endLine: 3 }],
  }
  const pending: SarifFindingInput = { ...baseFinding({ origin, id: 'f-pending', cwe: 'CWE-79', title: 'Unverified XSS lead' }), status: 'pending' }
  const dismissed: SarifFindingInput = { ...baseFinding({ origin, id: 'f-dismissed', cwe: 'CWE-1336', title: 'Reflected template decoy' }), status: 'dismissed' }
  const outOfScope: SarifFindingInput = { ...baseFinding({ origin: 'https://other.example', id: 'f-oos', cwe: 'CWE-352' }), status: 'confirmed' }

  const log = buildSarifLog({
    runId: randomUUID(), reportVersion: 1, goal: 'Suite B', capabilityTier: 2, scopeRevision: 1, goalRevision: 0,
    approvedOrigins: [origin],
    findings: [confirmed, staticOnly, pending, dismissed, outOfScope],
    coverageEntries: [
      { origin, category: 'broken-access-control', status: 'reported', summary: 'BOLA reported', linkedFindingId: 'f-runtime' },
      { origin, category: 'ssrf-redirects', status: 'ruled_out', summary: 'No fetch sinks', enforcingControl: 'src/routes/webhook-preview.ts:3' },
      { origin, category: 'upload-storage', status: 'needs_follow_up', summary: 'Upload pipeline', proofGapReason: `Needs Tier 3 approval (token ${secret})` },
      { origin, category: 'llm-ai-security', status: 'not_applicable', summary: 'No LLM features' },
    ],
    patches: [
      { id: randomUUID(), findingId: 'f-runtime', repo: 'northstar-app', status: 'approved', callerCompatibility: 'attacker_only', dynamicRetestVerdict: 'fixed',
        diff: '--- a/app/actions/invoice.ts\n+++ b/app/actions/invoice.ts\n@@ -6,2 +6,2 @@\n-  // BUG\n+  if (invoice.ownerId !== _sessionUserId) return { ok: false }\n   return { ok: true, invoice }\n', reviewNotes: 'approved' },
      { id: randomUUID(), findingId: 'f-static', repo: 'northstar-app', status: 'withheld', callerCompatibility: 'breaks_callers',
        diff: '--- a/src/routes/search.ts\n+++ b/src/routes/search.ts\n@@ -3,1 +3,1 @@\n-  const sql = x\n+  throw new Error("disabled")\n', reviewNotes: 'withheld' },
    ],
    replaySpecShaById: new Map([['spec-1', 'a'.repeat(64)]]),
    approvedExchangeIds: new Set(['ex-1']),
    secrets: [{ value: secret, placeholder: '[redacted:persona]' }],
  })

  const errors = validateSarif21(log)
  assert.deepEqual(errors, [], `SARIF 2.1.0 violations:\n${errors.join('\n')}`)
  const serialized = JSON.stringify(log)
  assert.ok(!serialized.includes(secret), 'SARIF must not leak registered secrets')

  const results = log.runs[0].results
  const fails = results.filter(r => r.kind === 'fail')
  assert.deepEqual(fails.map(r => r.properties.kovo.findingId).sort(), ['f-runtime', 'f-static'])
  const runtime = fails.find(r => r.properties.kovo.findingId === 'f-runtime')!
  const stat = fails.find(r => r.properties.kovo.findingId === 'f-static')!
  assert.equal(runtime.properties.kovo.verificationTier, 'runtime_confirmed')
  assert.equal(stat.properties.kovo.verificationTier, 'static_verified')
  assert.ok(stat.properties.kovo.runtimeProofGap)
  assert.notEqual(stat.properties.kovo.status, 'confirmed')
  assert.equal(runtime.ruleId, 'CWE-639')
  assert.equal(runtime.properties.kovo.replaySpecSha256, 'a'.repeat(64))
  assert.deepEqual(runtime.properties.kovo.exchangeIds, ['ex-1'], 'only approved-scope exchanges are exported')
  assert.equal(runtime.fixes?.length, 1, 'approved patch emits SARIF fixes')
  assert.equal(stat.fixes, undefined, 'withheld patches never emit fixes')
  assert.equal(runtime.locations[0].physicalLocation?.artifactLocation.uri, 'northstar-app/app/actions/invoice.ts')

  const coverage = results.filter(r => r.properties.kovo.recordType === 'coverage_entry')
  assert.deepEqual(coverage.map(r => r.kind).sort(), ['notApplicable', 'open', 'pass', 'pass'])
  assert.ok(coverage.every(r => r.level === 'none'), 'non-failing rows must have level "none"')
  const rule = log.runs[0].tool.driver.rules.find(r => r.id === 'CWE-639')!
  assert.equal(rule.properties['security-severity'], '9.0', 'uncalibrated legacy critical -> CVSS band floor')
  assert.ok(rule.properties.tags.includes('external/cwe/cwe-639'))
})

// ============================================================================
// A6. Headless CLI: deterministic exit codes 0/1/2 (§4.7A)
// ============================================================================

test('A6 CLI: exit codes 0/1/2, --help, flag validation, local-lab gate, 0600 persona enforcement', async t => {
  const cli = join(repoRootDir, 'scripts', 'cli.ts')
  const run = (args: string[], env: Record<string, string | undefined> = {}) => new Promise<{ code: number; stdout: string; stderr: string }>(resolve => {
    const childEnv = { ...process.env, ...env } as NodeJS.ProcessEnv
    for (const [k, v] of Object.entries(env)) if (v === undefined) delete childEnv[k]
    execFile(process.execPath, [...HARDENED_NODE_FLAGS, cli, ...args], { env: childEnv, timeout: 60_000 }, (error, stdout, stderr) => {
      resolve({ code: error ? (typeof error.code === 'number' ? error.code : 1) : 0, stdout, stderr })
    })
  })

  const help = await run(['scan', '--help'])
  assert.equal(help.code, 0)
  assert.match(help.stdout, /Exit Codes/)
  assert.equal((await run(['scan', '--bogus-flag'])).code, 1)
  assert.equal((await run(['scan', '--tier', '7', '--origin', 'example.com'])).code, 1)
  assert.equal((await run(['scan'])).code, 1, 'no target is a usage error')
  // Only a lab on this computer is a target, with or without the deprecated flag.
  for (const args of [['--local-lab', '--origin', 'https://example.com'], ['--origin', 'http://192.168.1.20:8080']]) {
    const refused = await run(['scan', ...args], { KOVO_ALLOW_LOCAL_LAB: undefined })
    assert.equal(refused.code, 1)
    assert.match(refused.stderr, /Enter an allowed local-lab HTTP\/HTTPS origin/)
    assert.equal(/--local-lab is deprecated/.test(refused.stderr), args[0] === '--local-lab')
  }

  const dir = mkdtempSync(join(tmpdir(), 'kovo-v3-cli-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const loose = join(dir, 'loose.json')
  writeFileSync(loose, JSON.stringify({ secret: 'cli-persona-secret-9911', authKind: 'bearer' }))
  chmodSync(loose, 0o644)
  assert.throws(() => loadPersonaFile(`tenant_a:${loose}`, ['https://staging.example.com']), /0600/)
  const looseRun = await run(['scan', '--origin', 'http://127.0.0.1:8080', '--persona', `tenant_a:${loose}`, '--output-dir', join(dir, 'out')])
  assert.equal(looseRun.code, 1)
  assert.match(looseRun.stderr, /0600/)
  assert.ok(!looseRun.stderr.includes('cli-persona-secret-9911') && !looseRun.stdout.includes('cli-persona-secret-9911'))
  chmodSync(loose, 0o600)
  assert.equal(loadPersonaFile(`tenant_a:${loose}`, ['https://staging.example.com']).originAllowlist[0], 'https://staging.example.com')

  const opts = parseCliArgs(['scan', '--repo', '.', '--diff-base', 'origin/main', '--tier', '0', '--budget-usd', '5', '--sarif', 'out.sarif', '--fail-on', 'medium'])
  assert.equal(opts.tier, 0)
  assert.equal(opts.failOn, 'medium')
  assert.equal(opts.diffBase, 'origin/main')
  assert.throws(() => parseCliArgs(['scan', '--local-lab', '--no-llm', '--origin', 'http://127.0.0.1:3000']), /--no-llm was retired/)

  const f = (status: string, severity: Finding['severity'], verificationTier?: string) => ({ status, severity, verificationTier })
  assert.equal(determineExitCode([], 'high', 'complete'), 0)
  assert.equal(determineExitCode([f('confirmed', 'medium')], 'high', 'complete'), 0)
  assert.equal(determineExitCode([f('pending', 'critical'), f('dismissed', 'critical'), f('inconclusive', 'critical')], 'high', 'complete'), 0, 'unverified findings never fail CI')
  assert.equal(determineExitCode([f('confirmed', 'high')], 'high', 'complete'), 2)
  assert.equal(determineExitCode([f('static_verified', 'critical', 'static_verified')], 'high', 'complete'), 2)
  assert.equal(determineExitCode([f('confirmed', 'medium')], 'medium', 'complete'), 2)
  assert.equal(determineExitCode([], 'high', 'failed'), 1)
  for (const incomplete of ['stopped', 'budget_paused', 'paused', 'running']) {
    assert.equal(determineExitCode([], 'high', incomplete), 1, `incomplete run (${incomplete}) must exit 1`)
  }
})

test('M5-5 cli.ts parses v4 local-lab flags cleanly', () => {
  const opts = parseCliArgs([
    'scan', '--local-lab', '--repo', '/tmp/demo', '--compose', 'docker-compose.yml',
    '--lab-port', '3000', '--lab-health', '/healthz', '--iast',
    '--sarif', '/tmp/out.sarif', '--tier', '2',
  ])
  assert.equal(opts.localLab, true)
  assert.equal(opts.composeFile, 'docker-compose.yml')
  assert.equal(opts.labPort, 3000)
  assert.equal(opts.labHealthPath, '/healthz')
  assert.equal(opts.iast, true)
  assert.equal(opts.sarifPath, '/tmp/out.sarif')
})


// ============================================================================
// Part B — RequestBroker v3, Surface/Template Engines, Browser, WS, DNS Canary,
//          Replay Verifier v3, and SQLite v2->v3 Compatibility
// ============================================================================

function makeLabGrant(origin: string, overrides: Partial<Grant> = {}): Grant {
  return {
    origin,
    tier: 2,
    maxRpsPerOrigin: 30,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => {},
    ...overrides,
  }
}

test('B2 RequestBroker v3: DELETE & multipart/form-data hard-blocked at Tiers 0-2, HITL-gated at Tier 3, size/filter checked', async t => {
  const lab = await createSuiteBLab()
  t.after(() => lab.close())

  const personas = new Map<string, ResolvedPersona>([
    ['user_a', {
      id: 'pa', handle: 'user_a', roleLabel: 'User A', authKind: 'bearer', headerName: 'Authorization',
      originAllowlist: [lab.origin], secret: LAB_PERSONA_A_TOKEN, canaryMarkers: [],
    }],
  ])

  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new RequestBroker({ rejectUnauthorized: false })
    const sig = AbortSignal.timeout(15_000)

    // DELETE hard-blocked at Tiers 0, 1, 2
    for (const tier of [0, 1, 2] as const) {
      await assert.rejects(
        broker.executeHttp({
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: lab.origin, method: 'DELETE', pathAndQuery: '/api/orgs/org-a/members/mem_a_2',
            persona: tier >= 2 ? 'user_a' : undefined }, makeLabGrant(lab.origin, { tier, personas }), sig),
        BrokerDenied,
        `DELETE must be denied at Tier ${tier}`,
      )
    }

    // DELETE HITL-gated at Tier 3 when isStateChangeApproved returns false
    await assert.rejects(
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: lab.origin, method: 'DELETE', pathAndQuery: '/api/orgs/org-a/members/mem_a_2', persona: 'user_a' },
        makeLabGrant(lab.origin, { tier: 3, personas, isStateChangeApproved: tier3ApprovalRequired }),
        sig,
      ),
      BrokerApprovalRequired,
    )

    // DELETE succeeds at Tier 3 when approved
    const delRes = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: lab.origin, method: 'DELETE', pathAndQuery: '/api/orgs/org-a/members/mem_a_2', persona: 'user_a' },
      makeLabGrant(lab.origin, { tier: 3, personas, isStateChangeApproved: () => ({ kind: 'approved' as const }) }),
      sig,
    )
    assert.equal(delRes.status, 200)
    assert.ok(!delRes.body.includes(LAB_PERSONA_A_TOKEN))

    // multipart/form-data hard-blocked at Tiers 0-2 and HITL-gated at Tier 3
    const benignPart = [{ name: 'file', filename: 'note.svg', contentType: 'image/svg+xml', content: '<svg xmlns="http://www.w3.org/2000/svg"><text>benign</text></svg>' }]
    for (const tier of [0, 1, 2] as const) {
      await assert.rejects(
        broker.executeHttp({
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: lab.origin, method: 'POST', pathAndQuery: '/api/uploads', multipartParts: benignPart }, makeLabGrant(lab.origin,
            { tier }), sig),
        BrokerDenied,
        `multipart must be denied at Tier ${tier}`,
      )
    }
    await assert.rejects(
      broker.executeHttp(
        { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
          origin: lab.origin, method: 'POST', pathAndQuery: '/api/uploads', multipartParts: benignPart },
        makeLabGrant(lab.origin, { tier: 3, isStateChangeApproved: tier3ApprovalRequired }),
        sig,
      ),
      BrokerApprovalRequired,
    )

    // Blocked active-script upload signature & over-budget upload
    const blockedMarker = ['<', '?php echo 1; ?', '>'].join('')
    await assert.rejects(
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: lab.origin, method: 'POST', pathAndQuery: '/api/uploads', multipartParts: [{ name: 'file', filename: 'x.txt',
            contentType: 'text/plain', content: blockedMarker }] },
        makeLabGrant(lab.origin, { tier: 3, isStateChangeApproved: () => ({ kind: 'approved' as const }) }),
        sig,
      ),
      BrokerDenied,
    )
    await assert.rejects(
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: lab.origin, method: 'POST', pathAndQuery: '/api/uploads', multipartParts: [{ name: 'file', filename: 'big.txt',
            contentType: 'text/plain', content: 'A'.repeat(REQUEST_BODY_MAX_BYTES) }] },
        makeLabGrant(lab.origin, { tier: 3, isStateChangeApproved: () => ({ kind: 'approved' as const }) }),
        sig,
      ),
      BrokerDenied,
    )

    // Benign Tier-3 approved multipart upload succeeds
    const upRes = await broker.executeHttp(
      { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
        origin: lab.origin, method: 'POST', pathAndQuery: '/api/uploads', multipartParts: benignPart },
      makeLabGrant(lab.origin, { tier: 3, isStateChangeApproved: () => ({ kind: 'approved' as const }) }),
      sig,
    )
    assert.equal(upRes.status, 201)
  })
})

test('B3 probeWebsocket: broker-proxied, origin/scope enforced, persona auth on the handshake, secrets redacted', async t => {
  const lab = await createSuiteBLab()
  t.after(() => lab.close())

  const personas = new Map<string, ResolvedPersona>([
    ['user_a', {
      id: 'pa', handle: 'user_a', roleLabel: 'User A', authKind: 'bearer', headerName: 'Authorization',
      originAllowlist: [lab.origin], secret: LAB_PERSONA_A_TOKEN, canaryMarkers: [],
    }],
  ])

  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new RequestBroker({ rejectUnauthorized: false })
    const sig = AbortSignal.timeout(30_000)

    // WebSocket blocked at Tier 0 & out-of-scope
    await assert.rejects(
      broker.probeWebsocket({ custody: { kind: 'grant' },
        origin: lab.origin, pathAndQuery: '/ws/notifications' }, makeLabGrant(lab.origin, { tier: 0 }), sig),
      BrokerDenied,
    )
    await assert.rejects(
      broker.probeWebsocket({ custody: { kind: 'grant' },
        origin: 'http://127.0.0.1:9', pathAndQuery: '/ws/notifications' }, makeLabGrant(lab.origin, { tier: 2 }), sig),
      BrokerDenied,
    )

    // Live WebSocket probe through RequestBroker with persona auth + custom Origin header
    const wsRes = await broker.probeWebsocket({
      custody: { kind: 'grant' },
      origin: lab.origin,
      pathAndQuery: '/ws/notifications',
      originHeader: 'https://evil.invalid',
      persona: 'user_a',
      sendMessages: ['ping-check'],
      maxFrames: 4,
      timeoutMs: 2_500,
    }, makeLabGrant(lab.origin, { tier: 2, personas }), sig)
    assert.equal(wsRes.connected, true, `WS should connect: ${wsRes.error ?? ''}`)
    assert.equal(wsRes.upgradeStatus, 101)
    assert.ok(wsRes.receivedFrames >= 1, 'should receive initial account frame')
    assert.ok(wsRes.frames.some(f => f.data.includes('user_a')), 'persona auth must reach WS handshake')
    assert.ok(!JSON.stringify(wsRes).includes(LAB_PERSONA_A_TOKEN), 'persona token must never leak in WS result')
  })
})


test('B4 dual HTTP + authoritative UDP DNS CanaryBroker receives both protocols and shuts down cleanly', async t => {
  const canaryBroker = new CanaryBroker({ dnsDomain: 'canary.local.invalid' })
  t.after(() => canaryBroker.stopListener())

  const info = await canaryBroker.startListener({
    host: '127.0.0.1', port: 0,
    enableDns: true, dnsHost: '127.0.0.1', dnsPort: 0, dnsSinkIp: '127.0.0.1',
  })
  assert.equal(info.running, true)
  assert.equal(info.dnsRunning, true)
  assert.ok(info.dnsPort && info.dnsPort > 0)

  const minted = canaryBroker.mintCanary(randomUUID(), 'dual-oob', 'http://127.0.0.1:8080')
  assert.equal(minted.listenerActive, true)
  assert.equal(minted.dnsListenerActive, true)

  // Real UDP DNS lookup against CanaryBroker authoritative DNS listener
  const resolver = new Resolver({ timeout: 2_000, tries: 1 })
  resolver.setServers([`127.0.0.1:${info.dnsPort}`])
  const answers = await resolver.resolve4(minted.dnsHost)
  assert.deepEqual(answers, ['127.0.0.1'])

  // Real HTTP callback against CanaryBroker HTTP listener
  const resp = await fetch(minted.httpUrl, { method: 'GET' })
  assert.equal(resp.status, 200)

  const check = canaryBroker.checkCanary(minted.token)
  assert.equal(check.hit, true)
  assert.ok(check.hits.some(h => h.protocol === 'dns' && h.queryType === 'A'), 'must record DNS A hit')
  assert.ok(check.hits.some(h => h.protocol === 'http'), 'must record HTTP hit')

  await canaryBroker.stopListener()
  const after = canaryBroker.listenerInfo()
  assert.equal(after.running, false)
  assert.equal(after.dnsRunning, false)
})

test('B6 v2->v3 SQLite auto-migration & Store 3-state closure persistence', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v3-store-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const v2SmokeDb = join(repoRootDir, '.kovo', 'dyad-v2-smoke', 'data', 'kovo.sqlite')

  // If the read-only v2 smoke DB exists, copy it to /tmp and verify lossless v3 auto-migration (NEVER touching original!)
  if (existsSync(v2SmokeDb)) {
    const copyDir = join(dir, 'v2-copy')
    mkdirSync(copyDir)
    copyFileSync(v2SmokeDb, join(copyDir, 'kovo.sqlite'))
    const migrated = new Store(copyDir)
    t.after(() => migrated.close())
    const { projects } = migrated.listWorkspace()
    assert.ok(projects.length > 0, 'migrated v2 DB must preserve existing projects')
  }

  // Fresh Store: verify v3 tables & openProofGaps
  const freshDir = join(dir, 'fresh')
  mkdirSync(freshDir)
  const store = new Store(freshDir)
  t.after(() => store.close())
  const { id: projectId } = store.createProject({ requestId: randomUUID(), name: 'Closure Test', seeds: ['https://closure.example'], environment: 'public' })
  const { id: runId } = store.createRun({
    requestId: randomUUID(), projectId, goal: 'Verify closure ledger', sourceMode: 'public',
    capabilityTier: 1, budgetUsd: 1, budgetRequests: 50, maxRpsPerOrigin: 5, workerConcurrency: 2, workerMaxTurns: 10,
  })
  const run = store.run(runId)
  store.upsertCoverageEntry(run, 'assign-closure-1', {
    origin: 'https://closure.example', category: 'upload-storage', status: 'needs_follow_up',
    summary: 'Upload form requires Tier 3 approval', proofGapReason: 'Requires Tier 3 multipart HITL approval',
  })
  const gaps = store.listOpenProofGaps(runId)
  assert.equal(gaps.length, 1)
  assert.equal(gaps[0].proofGapReason, 'Requires Tier 3 multipart HITL approval')
})

test('M5-3 Store rejects public iastEnabled and persists sandboxWriteAllowlist cleanly', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-m5-store-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())

  const { id: pubId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Public Project',
    seeds: ['https://northstar.example'],
    environment: 'public',
  })
  assert.throws(
    () => storage.updateProjectLabConfig({
      requestId: randomUUID(),
      projectId: pubId,
      labConfig: { enabled: false, healthPath: '/', iastEnabled: true },
    }),
    /forbidden|public|local-lab/i,
  )

  const updated = storage.updateProjectSandboxWriteAllowlist({
    requestId: randomUUID(),
    projectId: pubId,
    change: { kind: 'add', rule: { origin: 'https://northstar.example', method: 'POST', pathPattern: '/api/orders' } },
  })
  assert.equal(updated.sandboxWriteAllowlist.length, 1)
  assert.equal(storage.project(pubId).sandboxWriteAllowlist[0]?.pathPattern, '/api/orders')
})
