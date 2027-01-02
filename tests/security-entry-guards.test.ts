// @fixes R3-08
/**
 * R3-08 Production-Entry Security Guard Spy Tests & Security-Optional Lint Verification.
 *
 * Drives real production entry points (NOT just internal helpers) to prove that security guards
 * execute and change outcomes, and cannot be silently bypassed by omitted optional inputs or
 * test-only safety switches:
 *   1. `browser-session-refresher` (`refreshBrowserSession` via `PersonaAuthManager.authenticatePersona`)
 *   2. `scope-origin-admission` (`assertOriginsWithinProjectScope` via `createBrowserSessionPersona` / `registerBrowserSessionPersonaFromAction`)
 *   3. `state-change-approval-authority` (`authorizeStateChange` with the one-request approval ledger)
 *   4. `provider-stream-sanitizer` (`sanitizeProviderStream` + `scrubOutboundProviderRequest`)
 *   5. `persona-secret-needles` (`buildPersonaSecretNeedles` via `VerifyRpcServer` live RPC)
 *   6. `host-minted-oracle-stamps` (`verifyReceipt` + `HostMintedOracle`)
 *   7. `scripts/check-security-optional.ts` AST lint, test-helper import boundary, and removal-only baseline
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { asAuthBrowserDriver, idleBrowserCdp } from './helpers/auth-browser-driver-fake.ts'
import type {
  AuthBrowserDriver,
  AuthBrowserRoute,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { newRun } from '../src/domain.ts'
import { computeApprovalHeadersDigest } from '../src/server/approval-pattern.ts'
import {
  authorizeStateChange,
  StateChangeApprovalLedger,
} from '../src/server/boundary/transport/approval-judge.ts'
import {
  admitRefreshTarget,
  BrowserSessionRefreshBlockedError,
  isVerifyPathModifiedByRun,
  refreshBrowserSession,
  registerBrowserSessionPersonaFromAction,
  type BrowserSessionChromiumLaunchOptions,
  type PlaywrightStorageState,
  type RefreshBrowserSessionOptions,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { assertOriginsWithinProjectScope, createBrowserSessionPersona } from '../src/server/boundary/custody/vault.ts'
import {
  HostMintedOracle,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import {
  sanitizeProviderStream,
  scrubOutboundProviderRequest,
} from '../src/server/runtime/llm/provider-stream.ts'
import { brokerExchanges } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import {
  scanSecurityOptional,
  writeRemovalOnlyBaseline,
} from '../scripts/check-security-optional.ts'
import { EMPTY_MOVE_LEDGER } from '../scripts/lib/path-aliases.ts'
import { cacheDelta } from './helpers/static-check-cache-delta.ts'
import { buildTestBrowserRefreshScopePolicy } from './helpers/browser-session-test-factory.ts'
import { insertWorker } from './helpers/place-worker.ts'
import { succeeded } from './helpers/sign-in-result.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function makeStubBrowser(capture: {
  launches: number
  routeHandlers: Array<(route: AuthBrowserRoute) => Promise<void> | void>
  visited: string[]
}) {
  return async (_opts: BrowserSessionChromiumLaunchOptions): Promise<AuthBrowserDriver> => {
    capture.launches += 1
    return asAuthBrowserDriver({
      newContext: async () => ({
        browser: idleBrowserCdp,
        addInitScript: async () => undefined,
        route: async (_pattern, handler) => { capture.routeHandlers.push(handler) },
        routeWebSocket: async () => undefined,
        newPage: async () => ({
          goto: async url => {
            capture.visited.push(url)
            return {
              url: () => url,
              status: () => 200,
              headers: () => ({ 'content-type': 'text/html' }),
              text: async () => '<html><main>Account settings</main></html>',
            }
          },
          waitForLoadState: async () => undefined,
          waitForTimeout: async () => undefined,
          url: () => capture.visited[capture.visited.length - 1] ?? 'about:blank',
          on: () => undefined,
          close: async () => undefined,
        }),
        storageState: async () => ({
          cookies: [{
            name: 'app_session',
            value: 'fresh_rotated_cookie_99112233',
            domain: 'app.northstar.localhost',
            path: '/',
            expires: -1,
            httpOnly: true,
            secure: true,
            sameSite: 'Lax',
          }],
          origins: [],
        }),
        close: async () => undefined,
      }),
      close: async () => undefined,
    })
  }
}

async function readStreamText(stream: ReadableStream<Uint8Array>): Promise<string> {
  const reader = stream.getReader()
  const decoder = new TextDecoder()
  let out = ''
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    out += decoder.decode(value, { stream: true })
  }
  out += decoder.decode()
  return out
}

// ============================================================================
// 1. browser-session-refresher (PersonaAuthManager.authenticatePersona -> refreshBrowserSession)
// ============================================================================
describe('R3-08 entry guard: browser-session-refresher', () => {
  test('admitRefreshTarget fails closed without scopePolicy or modifiedPaths, and refreshBrowserSession takes no other target', async () => {
    const capture = { launches: 0, routeHandlers: [] as Array<(route: AuthBrowserRoute) => Promise<void> | void>, visited: [] as string[] }
    const origin = 'https://app.northstar.example'
    const candidate = {
      targetOrigin: origin,
      allowLocalLab: false,
      scopePolicy: buildTestBrowserRefreshScopePolicy({ targetOrigin: origin }),
      modifiedPaths: [] as string[],
      verifyPath: '/settings',
      livenessCalibration: undefined,
    }
    const blocked = (code: string) => (err: unknown) => err instanceof BrowserSessionRefreshBlockedError && err.code === code
    const without = (field: 'scopePolicy' | 'modifiedPaths') => ({ ...candidate, [field]: undefined }) as unknown as typeof candidate

    assert.throws(() => admitRefreshTarget(without('scopePolicy')), blocked('SCOPE_POLICY_REQUIRED'))
    // Missing modifiedPaths MUST fail closed (never treated as empty).
    assert.throws(() => admitRefreshTarget(without('modifiedPaths')), blocked('VERIFY_PATH_MODIFIED'))
    assert.throws(() => admitRefreshTarget({ ...candidate, modifiedPaths: ['/settings'] }), blocked('VERIFY_PATH_MODIFIED'))

    // Neither an absent target nor a copy of an admitted one is admitted.
    const admitted = admitRefreshTarget(candidate)
    for (const target of [undefined, null, { ...admitted }, { ...candidate }]) {
      await assert.rejects(
        () => refreshBrowserSession({
          target,
          timers: liveHostRuntime,
          beginWrites: () => () => undefined,
          storageState: { cookies: [], origins: [] },
          launchBrowser: makeStubBrowser(capture),
        } as unknown as RefreshBrowserSessionOptions),
        blocked('TARGET_NOT_ADMITTED'),
      )
    }

    // Direct isVerifyPathModifiedByRun with nullish modifiedPaths fails closed (no `if (!modifiedPaths) return false`).
    assert.throws(
      () => isVerifyPathModifiedByRun('/dashboard', 'https://app.northstar.example', undefined as unknown as readonly string[]),
      err => err instanceof BrowserSessionRefreshBlockedError && err.code === 'VERIFY_PATH_MODIFIED',
    )
    assert.equal(capture.launches, 0, 'Chromium must NEVER launch when required security inputs are missing')
  })

  test('production PersonaAuthManager.authenticatePersona enforces host-derived scopePolicy and modifiedPaths guards', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r3-08-refresher-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const store = new Store(dir, { ftsMode: 'preview' })
    t.after(() => store.close())

    const origin = 'https://app.northstar.localhost'
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'R3-08 Entry Guard App',
      seeds: [origin],
    })
    const persona = registerBrowserSessionPersonaFromAction(store, {
      requestId: randomUUID(),
      projectId: project.id,
      handle: 'entry-user',
      roleLabel: 'member',
      originAllowlist: [origin],
      verifyPath: '/settings',
      storageState: {
        cookies: [{
          name: 'app_session',
          value: 'seed_cookie_val_88776655',
          domain: 'app.northstar.localhost',
          path: '/',
          expires: -1,
          httpOnly: true,
          secure: true,
          sameSite: 'Lax',
        }],
        origins: [],
      },
    })
    const run = store.run(
      store.createRun(newRun.parse({
          requestId: randomUUID(),
          projectId: project.id,
          goal: 'Verify production refresher entry guard',
          capabilityTier: 2,
          approvedPersonaIds: [persona.id],
        })).id,
    )

    const capture = { launches: 0, routeHandlers: [] as Array<(route: AuthBrowserRoute) => Promise<void> | void>, visited: [] as string[] }
    const authManager = new PersonaAuthManager({
      launchBrowserSession: makeStubBrowser(capture),
      resolveHost: async () => ['127.0.0.1'],
    })
    t.after(() => authManager.stopAll())

    const res = succeeded(await authManager.authenticatePersona(store, project.id, persona.id, undefined, run.id))
    assert.equal(res.adapterUsed, 'browser_session')
    assert.equal(capture.launches, 1)
    assert.equal(capture.routeHandlers.length, 1, 'Expected production route guard to be installed')

    let aborted = false
    await capture.routeHandlers[0]!({
      request: () => ({ url: () => 'https://elsewhere.example/', method: () => 'GET', headers: () => ({}) }),
      abort: async () => { aborted = true },
      continue: async () => undefined,
    })
    assert.equal(aborted, true, 'Host-derived ScopePolicy MUST abort an origin outside the run at production entry')

    // Record a run mutation against /settings -> next refresh via PersonaAuthManager MUST block before launching browser.
    const assignmentId = randomUUID()
    insertWorker(store, {
      id: assignmentId,
      runId: run.id,
      phase: 'investigation',
      status: 'running',
      scopeRevision: run.scopeRevision,
      goalRevision: run.goalRevision,
      sessionId: 'sess-r3-08',
      attempt: 1,
      maxTurns: 5,
      turnsUsed: 1,
      requestsUsed: 1,
      parentFactIds: [],
      sourceOrigins: [origin],
      title: 'Mutated settings',
      objective: 'Test',
      createdAt: Date.now(),
    })
    store.db.insert(brokerExchanges).values({
      id: randomUUID(),
      runId: run.id,
      assignmentId,
      scopeRevision: run.scopeRevision,
      origin,
      finalOrigin: origin,
      redirectOrigins: [],
      method: 'POST',
      pathAndQuery: '/settings',
      personaHandle: 'entry-user',
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: {},
      bodyPreview: '{}',
      bodySha256: '0'.repeat(64),
      extent: 'whole',
      secretMatches: [],
      durationMs: 10,
      createdAt: Date.now(),
    }).run()

    await assert.rejects(
      () => authManager.authenticatePersona(store, project.id, persona.id, undefined, run.id).then(succeeded),
      err => err instanceof BrowserSessionRefreshBlockedError && err.code === 'VERIFY_PATH_MODIFIED',
    )
    assert.equal(capture.launches, 1, 'Browser must not relaunch once verifyPath is mutated by the active run')
  })
})

// ============================================================================
// 2. scope-origin-admission (createBrowserSessionPersona -> assertOriginsWithinProjectScope)
// ============================================================================
describe('R3-08 entry guard: scope-origin-admission', () => {
  test('production persona creation invokes assertOriginsWithinProjectScope and rejects out-of-scope / PSL-sibling origins', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r3-08-scope-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const store = new Store(dir, { ftsMode: 'preview' })
    t.after(() => store.close())

    const project = store.createProject({
      requestId: randomUUID(),
      name: 'Tenant A Project',
      seeds: ['https://tenant-a.vercel.app'],
    })
    const state: PlaywrightStorageState = {
      cookies: [{
        name: 'sid',
        value: 'tenant_a_cookie_val_11223344',
        domain: 'tenant-a.vercel.app',
        path: '/',
        expires: -1,
        httpOnly: true,
        secure: true,
        sameSite: 'Lax',
      }],
      origins: [],
    }

    assert.throws(
      () => createBrowserSessionPersona(store, {
        requestId: randomUUID(),
        projectId: project.id,
        handle: 'cross-tenant',
        roleLabel: 'member',
        originAllowlist: ['https://tenant-b.vercel.app'],
        storageState: state,
      }),
      /outside the project scope/i,
    )
    assert.deepEqual(
      assertOriginsWithinProjectScope(store, project.id, ['https://tenant-a.vercel.app']),
      ['https://tenant-a.vercel.app'],
    )
  })
})

// ============================================================================
// 3. approval authority (authorizeStateChange)
// ============================================================================
describe('R3-08 entry guard: approval authority', () => {
  test('production authorizeStateChange approves only an exact single-use grant', () => {
    const origin = requireCanonicalOrigin('https://app.northstar.example')
    const at = { runId: 'run-r3-08', origin, method: 'POST', pathAndQuery: '/api/v1/orders', scopeRevision: 1 }
    const headers = { 'content-type': 'application/json' }
    const context = { personaHandle: 'alice', body: '{"qty":1}', headers, assignmentId: 'worker-1' }
    const ledger = new StateChangeApprovalLedger()
    const ask = (over: Partial<Parameters<typeof authorizeStateChange>[0]> = {}) =>
      authorizeStateChange({ ...at, context, ledger, ...over })

    assert.deepEqual(ask(), { approved: false, via: 'none' }, 'nothing was granted')
    const headersDigest = computeApprovalHeadersDigest(headers)
    ledger.grant({ ...at, ...context, headersDigest }, { expiresAt: Date.now() + 60_000 })
    assert.equal(ask({ context: null }).approved, false, 'a call without its request facts')
    assert.equal(ask({ context: { ...context, body: '{"qty":2}' } }).approved, false, 'another body')
    assert.equal(ask({ context: { ...context, assignmentId: 'worker-2' } }).approved, false, 'another worker')
    assert.deepEqual(ask(), { approved: true, via: 'one_shot' })
    assert.equal(ask().approved, false, 'the grant is spent')
  })
})

// ============================================================================
// 4. provider-stream-sanitizer (scrubOutboundProviderRequest + sanitizeProviderStream)
// ============================================================================
describe('R3-08 entry guard: provider-stream-sanitizer', () => {
  test('production provider outbound & inbound stream entry points scrub primary secrets while preserving protocol frames', async () => {
    const providerKey = 'sk-provider-secret-key-r308-998877'
    const personaSecret = 'persona_bearer_r308_secret_445566'
    const secrets = [{ value: personaSecret, placeholder: '[persona:alice]' }]

    const outbound = scrubOutboundProviderRequest(
      {
        model: 'test-model',
        input: [{ role: 'user', content: `Header leaked ${personaSecret} and ${providerKey}` }],
      },
      providerKey,
      secrets,
    )
    const serializedOutbound = JSON.stringify(outbound)
    assert.equal(serializedOutbound.includes(personaSecret), false, 'Outbound provider scrubber must redact persona secret')
    assert.equal(serializedOutbound.includes(providerKey), false, 'Outbound provider scrubber must redact provider key')

    let frameSpyCount = 0
    const ssePayload = [
      'event: response.output_text.delta',
      `data: ${JSON.stringify({ type: 'response.output_text.delta', delta: `Token ${personaSecret} ok` })}`,
      '',
      'data: [DONE]',
      '',
    ].join('\n')
    const rawStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(ssePayload))
        controller.close()
      },
    })
    const sanitizedStream = sanitizeProviderStream(rawStream, providerKey, 'responses', {
      secrets,
      onFrame: () => { frameSpyCount += 1 },
    })
    const outText = await readStreamText(sanitizedStream)
    assert.ok(frameSpyCount >= 1, 'sanitizeProviderStream must process SSE frames')
    assert.equal(outText.includes(personaSecret), false, 'Inbound sanitizeProviderStream must scrub persona secret from delta text')
    assert.equal(outText.includes('event: response.output_text.delta'), true, 'SSE control line must remain intact')
    assert.equal(outText.includes('[persona:alice]'), true, 'Persona redaction placeholder must appear in sanitized frame')
  })
})

// ============================================================================
// 6. host-minted-oracle-stamps (verifyReceipt + HostMintedOracle)
// ============================================================================
describe('R3-08 entry guard: host-minted-oracle-stamps', () => {
  test('production verifyReceipt fails closed when hostMintedOracle is omitted or exchange lacks per-exchange stamp', () => {
    const origin = 'https://app.northstar.example'
    const runId = 'run-r3-08-entry-guard'
    const oracle = new HostMintedOracle()
    // BH2-01: host_evaluated_expression needs >=2 distinct host-minted challenges, so stamp two probes.
    const mint = (exchangeId: string) =>
      oracle.mintExpressionChallenge('ssti', '*', {
        runId,
        origin,
        method: 'GET',
        route: '/render',
        param: 'q',
        armRole: 'probe',
        exchangeId,
      })
    const ch = mint('p1')
    const ch2 = mint('p2')
    const stampedProbe = (id: string, c: typeof ch) => ({
      exchangeId: id,
      origin,
      hostExpressionChallenge: c,
      step: {
        id, arm: 'probe' as const, method: 'GET', route: '/render',
        pathAndQuery: `/render?q=${encodeURIComponent(c.expressionSyntax)}`,
        status: 200, body: `out=${c.expectedOutput}`,
        actor: { handle: null, role: null, tenant: null, auth: 'unknown' as const, sameSite: null },
      },
    })
    const receipt = buildProofReceipt({
      vulnClass: 'ssti',
      target: { origin, method: 'GET', pathAndQuery: '/render?q=hi', param: 'q' },
      exchangeIds: ['c1', 'p1', 'p2'],
      claimedDelta: 'Expression evaluation check',
    })

    const transcript = {
      runId,
      entries: [
        {
          exchangeId: 'c1',
          origin,
          step: {
            id: 'c1', arm: 'control' as const, method: 'GET', route: '/render', pathAndQuery: '/render?q=hi',
            status: 200, body: 'hi', actor: { handle: null, role: null, tenant: null, auth: 'unknown' as const, sameSite: null },
          },
        },
        stampedProbe('p1', ch),
        stampedProbe('p2', ch2),
      ],
    }

    // Without hostMintedOracle -> MUST fail closed (confirmed: false)!
    const withoutOracle = verifyReceipt(receipt, transcript, { runId })
    assert.equal(withoutOracle.confirmed, false, 'verifyReceipt without hostMintedOracle MUST fail closed')

    // With mismatched/fresh oracle that did not mint `ch` -> MUST fail closed!
    const foreignOracle = new HostMintedOracle()
    const withForeignOracle = verifyReceipt(receipt, transcript, { hostMintedOracle: foreignOracle, runId })
    assert.equal(withForeignOracle.confirmed, false, 'verifyReceipt with foreign HostMintedOracle MUST fail closed')

    // With the real minting oracle -> confirms!
    const withMintingOracle = verifyReceipt(receipt, transcript, { hostMintedOracle: oracle, runId })
    assert.equal(withMintingOracle.confirmed, true, 'verifyReceipt with matching HostMintedOracle should confirm valid stamped probe')
  })
})

// ============================================================================
// 7. Static lint & test-helper import boundary checks (`check-security-optional.ts`)
// ============================================================================
describe('R3-08 static gate: check-security-optional.ts & test-factory isolation', () => {
  test('live repository passes check-security-optional with 0 forbidden test seams, 0 fail-open early returns, and 0 src->tests imports', () => {
    const audit = scanSecurityOptional(REPO_ROOT)
    // `scanSecurityOptional` runs `scanSourceForTestHelperImports(rootDir)` over all of src/** and
    // appends its hits verbatim as `test_helper_import_in_src`, so assert on that single live walk
    // instead of re-walking src/** a second time.
    assert.ok(audit.srcFilesScannedForTestImports > 0, 'the src/** -> tests/** import-boundary scan must have run')
    const importScanHits = audit.hits.filter(h => h.kind === 'test_helper_import_in_src')
    assert.deepEqual(importScanHits, [], 'No file under src/** may import tests/helpers/browser-session-test-factory.ts or any tests/** module')

    assert.equal(audit.ok, true, `check-security-optional failed:\n${audit.regressions.join('\n')}`)
    assert.equal(audit.hits.some(h => h.name === 'allowUnscopedRefreshForTest'), false, 'allowUnscopedRefreshForTest MUST be absent from src/server/**')
    assert.equal(audit.zeroToleranceHits.length, 0)
    assert.equal(audit.newBaselinedViolations.length, 0)
    assert.ok(audit.entryGuardCoverage.every(c => c.covered), 'Every registered security guard must be covered by tests/security-entry-*.test.ts')
  })

  test('check-security-optional serves unchanged files from the findings cache and still reports their violations', async t => {
    const tmp = mkdtempSync(join(tmpdir(), 'security-optional-cache-'))
    t.after(() => rmSync(tmp, { recursive: true, force: true }))
    mkdirSync(join(tmp, 'src/server'), { recursive: true })
    const put = (name: string, text: string) => writeFileSync(join(tmp, 'src/server', name), `${text}// ${randomUUID()}\n`)
    const violation = "import '../../tests/helpers/x.ts'\nexport interface O { scopePolicy?: string }\n"
    put('bad.ts', violation)
    put('clean.ts', 'export const x = 1\n')
    const check = () => cacheDelta(() => scanSecurityOptional(tmp, { skipEntryCoverage: true, moveLedger: EMPTY_MOVE_LEDGER }))

    // Two scans per file: the security inputs and the imports.
    const first = await check()
    assert.deepEqual([first.hits, first.misses], [0, 4])
    assert.deepEqual(first.result.hits.map(h => `${h.file}:${h.line} ${h.kind}`), [
      'src/server/bad.ts:2 optional_security_input',
      'src/server/bad.ts:1 test_helper_import_in_src',
    ])
    const second = await check()
    assert.deepEqual([second.hits, second.misses], [4, 0])
    assert.deepEqual(second.result.regressions, first.result.regressions)

    put('clean.ts', violation)
    const edited = await check()
    assert.deepEqual([edited.hits, edited.misses], [2, 2])
    assert.equal(edited.result.regressions.length, 4)
  })

  test('check-security-optional catches new optional security inputs, forbidden test seams, fail-open returns, src->tests imports, and enforces removal-only baselines', t => {
    const tmp = mkdtempSync(join(tmpdir(), 'kovo-r3-08-lint-'))
    t.after(() => rmSync(tmp, { recursive: true, force: true }))

    mkdirSync(join(tmp, 'src/server'), { recursive: true })
    mkdirSync(join(tmp, 'scripts'), { recursive: true })
    mkdirSync(join(tmp, 'tests/helpers'), { recursive: true })

    writeFileSync(join(tmp, 'tests/helpers/browser-session-test-factory.ts'), 'export const helper = true\n')
    writeFileSync(
      join(tmp, 'src/server/bad.ts'),
      [
        "import { helper } from '../../tests/helpers/browser-session-test-factory.ts'",
        'export interface BadOpts {',
        '  scopePolicy?: { mode: string }',
        '  allowUnscopedRefreshForTest?: boolean',
        '}',
        'export function badGuard(modifiedPaths?: string[]) {',
        '  if (!modifiedPaths) return false',
        '  return Boolean(helper) && modifiedPaths.length > 0',
        '}',
      ].join('\n'),
    )

    const baselinePath = join(tmp, 'scripts/security-optional-baseline.json')
    writeFileSync(baselinePath, JSON.stringify({ version: 1, description: 'empty', baselinedKeys: [] }))

    const result = scanSecurityOptional(tmp, { baselinePath, skipEntryCoverage: true })
    assert.equal(result.ok, false)
    const kinds = new Set(result.hits.map(h => h.kind))
    assert.ok(kinds.has('optional_security_input'), 'Must catch optional scopePolicy?:')
    assert.ok(kinds.has('forbidden_test_seam'), 'Must catch allowUnscopedRefreshForTest')
    assert.ok(kinds.has('fail_open_early_return'), 'Must catch if (!modifiedPaths) return false')
    assert.ok(kinds.has('test_helper_import_in_src'), 'Must catch src/ importing tests/helpers/')

    // Removal-only baseline must refuse to add new optional_security_input entries.
    writeFileSync(
      join(tmp, 'src/server/bad.ts'),
      'export interface CleanExceptOpt { scopePolicy?: { mode: string } }\n',
    )
    assert.throws(
      () => writeRemovalOnlyBaseline(tmp, { baselinePath }),
      /Refusing to add 1 new optional security input/i,
    )

    // Removal-only baseline DOES prune keys once fixed!
    writeFileSync(baselinePath, JSON.stringify({
      version: 1,
      description: 'seeded',
      baselinedKeys: ['src/server/bad.ts::CleanExceptOpt::scopePolicy'],
    }))
    writeFileSync(
      join(tmp, 'src/server/bad.ts'),
      'export interface CleanExceptOpt { scopePolicy: { mode: string } }\n',
    )
    const pruned = writeRemovalOnlyBaseline(tmp, { baselinePath })
    assert.equal(pruned.prunedCount, 1)
    assert.deepEqual(pruned.writtenKeys, [])
  })
})
