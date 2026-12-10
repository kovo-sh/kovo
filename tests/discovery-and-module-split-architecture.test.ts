/**
 * Discovery and module-split architecture suite.
 *
 * Consolidates former per-ticket architecture files covering the discovery browser port, the Phase-0
 * declared-spec projection, the lab-runner / github-connector module split, and the
 * verify-rpc decomposition (LOC ceilings, acyclic verify module graph, export parity). Each former file
 * lives in its own `describe` block.
 */

import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, posix, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  isPureReexportShim,
  loadRepoMoveLedger,
  parseMoveLedger,
  resolveCanonicalPath,
  validateLedgerEntries,
} from '../scripts/lib/path-aliases.ts'
import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import type { BrowserHandle, BrowserScope, OpenedBrowser } from '../src/server/boundary/browser/port.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'
import { extractCodeRoutesDelta } from '../src/server/discovery/providers/code-routes.ts'
import * as githubAuth from '../src/server/github-auth.ts'
import * as labProxy from '../src/server/lab-proxy.ts'
import * as labRunner from '../src/server/lab-runner.ts'
import type { DockerRunner, LabContainerStore } from '../src/server/lab-runner.ts'
import * as githubConnector from '../src/server/remediation/github-connector.ts'
import * as githubRepoSync from '../src/server/remediation/github-repo-sync.ts'
import type { Store } from '../src/server/store.ts'
import * as verifyClaims from '../src/server/verify-claims.ts'
import * as verifyProveHandlers from '../src/server/verify-prove-handlers.ts'
import * as verifyRpc from '../src/server/verify/rpc/verify-rpc.ts'
import * as verifyRunner from '../src/server/verify/script/verify-runner.ts'
import { parseDnsInventory } from '../src/shared/passive-dns.ts'
import { withEnv } from './helpers/with-env.ts'

// Consolidated from tests/arch-w1d-discovery-browser.test.ts.
describe('discovery browser port', () => {
  /**
   * W1-D browser port: BrowserPort, the moved
   * route-template / passive-dns primitives, and shim/ledger parity for all six W1-D moves.
   * Hermetic: no network, no DNS, no Chromium launch.
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const ORIGIN = 'https://app.fixture.test'

  // ---------------------------------------------------------------------------------------------
  // BrowserPort
  // ---------------------------------------------------------------------------------------------

  const SCOPE: BrowserScope = { allowedOrigins: [ORIGIN], scopePolicy: undefined, runId: 'run-1' }

  function mockFactory() {
    const state = { opened: 0, closed: 0, scopes: [] as BrowserScope[] }
    const openBrowser = async (scope: BrowserScope): Promise<OpenedBrowser> => {
      state.opened += 1
      state.scopes.push(scope)
      return { browser: {} as BrowserHandle, close: async () => { state.closed += 1 } }
    }
    return { state, openBrowser }
  }

  test('BrowserPort leases a scoped browser with idempotent close and async dispose', async () => {
    const { state, openBrowser } = mockFactory()
    const port = createBrowserPort({ openBrowser })
    const lease = await port.open(SCOPE)
    assert.equal(state.opened, 1)
    assert.deepEqual(lease.scope, SCOPE)
    assert.ok(Object.isFrozen(lease.scope) && Object.isFrozen(lease.scope.allowedOrigins))
    assert.equal(lease.closed, false)
    assert.equal(lease.signal.aborted, false)
    await Promise.all([lease.close(), lease.close()])
    await lease.close()
    assert.equal(state.closed, 1)
    assert.equal(lease.closed, true)
    assert.equal(lease.signal.aborted, true)

    const disposable = await port.open(SCOPE)
    await disposable[Symbol.asyncDispose]()
    await disposable.close()
    assert.equal(state.closed, 2)
  })

  test('BrowserPort closes the lease when the open signal aborts', async () => {
    const { state, openBrowser } = mockFactory()
    const port = createBrowserPort({ openBrowser })
    const controller = new AbortController()
    const lease = await port.open(SCOPE, controller.signal)
    controller.abort(new Error('run stopped'))
    await lease.close()
    assert.equal(state.closed, 1)
    assert.equal(lease.signal.aborted, true)
    assert.match(String((lease.signal.reason as Error).message), /run stopped/)
  })

  test('BrowserPort rejects pre-aborted signals and invalid scopes without opening a browser', async () => {
    const { state, openBrowser } = mockFactory()
    const port = createBrowserPort({ openBrowser })
    const controller = new AbortController()
    controller.abort(new Error('already gone'))
    await assert.rejects(port.open(SCOPE, controller.signal), /already gone/)
    await assert.rejects(port.open({ allowedOrigins: [], scopePolicy: undefined }), TypeError)
    await assert.rejects(port.open({ allowedOrigins: [`${ORIGIN}/path`], scopePolicy: undefined }), TypeError)
    await assert.rejects(port.open({ allowedOrigins: ['file:///etc'], scopePolicy: undefined }), TypeError)
    await assert.rejects(port.open({ allowedOrigins: [ORIGIN] } as unknown as BrowserScope), /scopePolicy must be set explicitly/)
    assert.equal(state.opened, 0)
  })

  test('BrowserPort closes a browser opened while the signal aborted', async () => {
    let closed = 0
    const controller = new AbortController()
    const port = createBrowserPort({
      openBrowser: async () => {
        controller.abort(new Error('aborted during open'))
        return { browser: {} as BrowserHandle, close: async () => { closed += 1 } }
      },
    })
    await assert.rejects(port.open(SCOPE, controller.signal), /aborted during open/)
    assert.equal(closed, 1)
  })

  test('BrowserPort default factory wraps ScopedBrowser without launching Chromium', async () => {
    assert.throws(() => createBrowserPort({ broker: undefined as unknown as RequestBroker }), /broker is required/)
    const port = createBrowserPort({ broker: {} as RequestBroker, browserOptions: { launchBrowser: async () => { throw new Error('must not launch') } } })
    const lease = await port.open(SCOPE)
    assert.ok(lease.browser instanceof ScopedBrowser)
    await lease.close()
  })

  // ---------------------------------------------------------------------------------------------
  // Moved primitives + W4-D shim retirement / ledger parity
  // ---------------------------------------------------------------------------------------------

  test('route-template normalization through the canonical core/url path', () => {
    assert.equal(normalizeRouteTemplate('/api/orders/123'), '/api/orders/:id')
    assert.equal(normalizeRouteTemplate('/api/orders/{orderId}/items'), '/api/orders/:id/items')
    assert.equal(normalizeRouteTemplate('https://x.test/a//b/?q=1'), '/a/b')
  })

  test('passive-dns parsing through the canonical src/shared path', () => {
    const doc = ['$ORIGIN example.com.', 'www 300 IN A 192.0.2.1', 'api IN CNAME edge.cdn.test.', 'mail IN MX 10 mx.example.com.'].join('\n')
    const parsed = parseDnsInventory('example.com', doc)
    assert.equal(parsed.zone, 'example.com')
    assert.deepEqual(parsed.candidates.map(c => [c.origin, c.thirdParty]), [['https://api.example.com', true], ['https://www.example.com', false]])
  })

  const W1D_MOVES = [
    ['src/server/world-graph.ts', 'src/server/discovery/graph/world-graph.ts'],
    ['src/server/subdomain-discovery.ts', 'src/server/discovery/surface/subdomain-discovery.ts'],
    ['src/server/scoped-browser.ts', 'src/server/boundary/browser/scoped-browser.ts'],
    ['src/server/route-template.ts', 'src/server/core/url/route-template.ts'],
    ['src/passive-dns.ts', 'src/shared/passive-dns.ts'],
  ] as const

  test('every W1-D shim is retired (W4-D) and its canonical target carries the runtime surface', async () => {
    for (const [from, to] of W1D_MOVES) {
      assert.equal(existsSync(resolve(REPO_ROOT, from)), false, `${from}: D3=A shim must be deleted after W4-D`)
      const canonical = await import(`../${to}`) as Record<string, unknown>
      assert.ok(Object.keys(canonical).length > 0, `${to} must export its runtime surface`)
    }
  })

  test('scripts/path-moves.json records all W1-D moves with fingerprints', () => {
    const ledger = loadRepoMoveLedger(REPO_ROOT)
    for (const [from, to] of W1D_MOVES) {
      const entry = ledger.moves.find(m => m.from === from)
      assert.ok(entry, `ledger entry for ${from}`)
      assert.equal(entry.to, to)
      assert.equal(entry.kind, 'move')
      assert.equal(entry.wave, 'W1')
      assert.equal(entry.shimExpiresWave, 'W4-D')
      assert.match(entry.astFingerprint ?? '', /^[0-9a-f]{64}$/)
    }
    // The full validateLedgerEntries(REPO_ROOT, ledger) pass is asserted (strict superset, W5 mode) by tests/arch-w4d-closeout.test.ts.
  })
})

// Consolidated from tests/arch-w2b-discovery-engine.test.ts.
describe('discovery engine Phase-0 projection', () => {
  /**
   * W2-B discovery engine: the Phase-0 declared-spec RouteGuardIR projection (`extractCodeRoutesDelta`) and
   * shim/ledger parity for the W2-B moves. Hermetic: no network, no DNS, no Chromium.
   */

  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const ORIGIN = 'https://app.fixture.test'
  test('Phase-0 declared-spec projection issues no requests and ignores non-http origins', () => {
    const sourceFiles = new Map([['openapi.json', JSON.stringify({
      openapi: '3.0.0', info: { title: 'fixture', version: '1' },
      paths: { '/api/search': { get: { responses: {} } }, '/api/orders/{orderId}': { patch: { responses: {} } } },
    })]])
    const delta = extractCodeRoutesDelta({ files: sourceFiles }, [ORIGIN, 'chrome://ignored'], new AbortController().signal)
    assert.ok(delta)
    assert.deepEqual(delta.endpoints.map(e => `${e.origin} ${e.method} ${e.routeTemplate}`).sort(), [
      `${ORIGIN} GET /api/search`,
      `${ORIGIN} PATCH /api/orders/:id`,
    ])
    assert.equal(extractCodeRoutesDelta({}, [ORIGIN], new AbortController().signal), null, 'no repository -> nothing to extract')
  })

  // ---------------------------------------------------------------------------------------------
  // Shim + ledger parity (scoped to W2-B discovery moves so sibling W2 streams never collide)
  // ---------------------------------------------------------------------------------------------

  const W2B_MOVES: ReadonlyArray<readonly [string, string]> = [
    ['src/server/phase0-recon.ts', 'src/server/discovery/providers/phase0-recon.ts'],
    ['src/server/deterministic-engine.ts', 'src/server/discovery/detectors/deterministic-engine.ts'],
    ['src/server/coverage-gaps.ts', 'src/server/discovery/audit/coverage-gaps.ts'],
  ]

  function w2bLedgerEntries() {
    return loadRepoMoveLedger(REPO_ROOT).moves.filter(m => m.wave === 'W2' && m.to.startsWith('src/server/discovery/'))
  }

  test('every W2-B shim is retired (W4-D) and its canonical target carries the runtime surface', async () => {
    for (const [from, to] of W2B_MOVES) {
      assert.equal(existsSync(resolve(REPO_ROOT, from)), false, `${from}: D3=A shim must be deleted after W4-D`)
      assert.equal(isPureReexportShim(resolve(REPO_ROOT, to)), false, `${to} must be the real module`)
      const canonical = await import(resolve(REPO_ROOT, to)) as Record<string, unknown>
      assert.ok(Object.keys(canonical).length > 0, `${to} must export its runtime surface`)
    }
  })

  test('scripts/path-moves.json records the W2-B discovery moves and they validate against the tree', () => {
    const entries = w2bLedgerEntries()
    for (const [from, to] of W2B_MOVES) {
      const entry = entries.find(m => m.from === from)
      assert.ok(entry, `ledger entry for ${from}`)
      assert.equal(entry.to, to)
      assert.equal(entry.kind, 'move')
      assert.equal(entry.shimExpiresWave, 'W4-D')
    }
    const result = validateLedgerEntries(REPO_ROOT, parseMoveLedger({ version: 1, moves: entries }, 'w2b-scoped-ledger'))
    assert.deepEqual(result.errors, [])
  })
})

// Consolidated from tests/arch-c3-split.test.ts.
describe('lab-runner and github-connector module split', () => {
  const REPO_ROOT = resolve(import.meta.dirname, '..')
  const MOVE_LEDGER = loadRepoMoveLedger(REPO_ROOT)

  // W2-D: read each module at its canonical location (`scripts/path-moves.json`), never its D3=A shim.
  function canonicalServerFile(fileName: string): string {
    return join(REPO_ROOT, resolveCanonicalPath(`src/server/${fileName}`, MOVE_LEDGER))
  }

  function lineCount(fileName: string): number {
    const text = readFileSync(canonicalServerFile(fileName), 'utf8')
    return text.split('\n').length
  }

  function readSource(fileName: string): string {
    return readFileSync(canonicalServerFile(fileName), 'utf8')
  }

  test('arch-c3 line budgets: lab-runner <= 1,800 LOC and github-connector <= 150 LOC barrel', () => {
    const labRunnerLines = lineCount('lab-runner.ts')
    const labProxyLines = lineCount('lab-proxy.ts')
    const githubConnectorLines = lineCount('github-connector.ts')
    const githubAuthLines = lineCount('github-auth.ts')
    // The repo-sync facade is itself split into `github-repo-sync-*.ts` stage modules; measure the family.
    const repoSyncDir = dirname(canonicalServerFile('github-repo-sync.ts'))
    const githubRepoSyncLines = readdirSync(repoSyncDir)
      .filter(name => name.startsWith('github-repo-sync') && name.endsWith('.ts'))
      .reduce((total, name) => total + readFileSync(join(repoSyncDir, name), 'utf8').split('\n').length, 0)

    assert.ok(labRunnerLines <= 1800, `Expected lab-runner.ts <= 1800 LOC, got ${labRunnerLines}`)
    assert.ok(githubConnectorLines <= 150, `Expected github-connector.ts <= 150 LOC barrel, got ${githubConnectorLines}`)
    assert.ok(labProxyLines > 300, `Expected lab-proxy.ts to hold extracted proxy/network logic, got ${labProxyLines}`)
    assert.ok(githubAuthLines > 400, `Expected github-auth.ts to hold extracted auth/discovery logic, got ${githubAuthLines}`)
    assert.ok(githubRepoSyncLines > 400, `Expected github-repo-sync*.ts to hold extracted clone/sync logic, got ${githubRepoSyncLines}`)
  })

  test('arch-c3 module boundaries: strictly acyclic imports and pure github-connector barrel', () => {
    const labProxySrc = readSource('lab-proxy.ts')
    const githubAuthSrc = readSource('github-auth.ts')
    const githubRepoSyncSrc = readSource('github-repo-sync.ts')
    const githubConnectorSrc = readSource('github-connector.ts')

    assert.equal(/from\s+['"]\.\/lab-runner\.ts['"]/.test(labProxySrc), false, 'lab-proxy.ts must not depend on lab-runner.ts')
    assert.equal(/from\s+['"]\.\/github-(?:connector|repo-sync)\.ts['"]/.test(githubAuthSrc), false, 'github-auth.ts must not depend on github-connector.ts or github-repo-sync.ts')
    assert.equal(/from\s+['"]\.\/github-connector\.ts['"]/.test(githubRepoSyncSrc), false, 'github-repo-sync.ts must not depend on github-connector.ts')

    // github-connector.ts must remain a pure re-export facade with no local runtime declarations.
    assert.equal(/^\s*(?:export\s+)?(?:async\s+)?(?:function|class|const|let|var)\s+/m.test(githubConnectorSrc), false, 'github-connector.ts must be a pure barrel facade')
    assert.match(githubConnectorSrc, /from\s+['"]\.{1,2}\/github-auth\.ts['"]/)
    assert.match(githubConnectorSrc, /from\s+['"]\.\/github-repo-sync\.ts['"]/)
  })

  test('arch-c3 export parity: lab-runner facade preserves 100% of public runtime exports', () => {
    const expectedLabExports = [
      'ContainerSupervisor',
      'DEFAULT_LAB_CPUS',
      'DEFAULT_LAB_MEMORY_LIMIT',
      'DEFAULT_LAB_PIDS_LIMIT',
      'LAB_CONTAINER_USER_ENV',
      'LAB_DB_VOLUMES_ENV',
      'LAB_LABELS',
      'LAB_OWNER_PID_LABEL',
      'LAB_PATHS',
      'LAB_PROXY_IMAGE_DEFAULT',
      'LAB_PROXY_IMAGE_ENV',
      'LAB_PROXY_SCRIPT',
      'LabRunner',
      'MAX_LAB_CPUS',
      'MAX_LAB_MEMORY_LIMIT_MB',
      'MAX_LAB_PIDS_LIMIT',
      'applyUnifiedDiffToDirectory',
      'assertLabRunnerAllowed',
      'assertLocalLabAllowed',
      'bindLabSignalHooks',
      'buildLabContainerRunArgs',
      'buildLabNetworkCreateArgs',
      'buildLabProxyRunArgs',
      'buildWritableDataOverlay',
      'createLabProxyDir',
      'createLoopbackSocketForwarder',
      'defaultLabDatabasePort',
      'deriveHealthPathFromHealthcheck',
      'detectLabDatabaseKind',
      'getSharedContainerSupervisor',
      'getSharedLabRunner',
      'labDataVolumeName',
      'labProxySocketMode',
      'labRunRecordPath',
      'labStateDir',
      'normalizeImageRepository',
      'parseAndSanitizeComposeYaml',
      'peekSharedLabRunner',
      'readLabRunRecord',
      'removeLabRunRecord',
      'resolveLabContainerUser',
      'resolveLabServiceResourceLimits',
      'rewriteSqliteDatabaseUrl',
      'safeRemoveLabTempDir',
      'safeResolveUnderRoot',
      'validateLabRunId',
      'waitForLabProxySocket',
      'writeLabProxyTarget',
      'writeLabRunRecord',
    ].sort()

    const actualLabExports = Object.keys(labRunner).sort()
    assert.deepEqual(actualLabExports, expectedLabExports)

    // Verify identity parity between facade and extracted modules.
    const proxySymbols = [
      'LAB_CONTAINER_USER_ENV',
      'LAB_DB_VOLUMES_ENV',
      'LAB_LABELS',
      'LAB_PATHS',
      'LAB_PROXY_IMAGE_DEFAULT',
      'LAB_PROXY_IMAGE_ENV',
      'LAB_PROXY_SCRIPT',
      'buildLabContainerRunArgs',
      'buildLabNetworkCreateArgs',
      'buildLabProxyRunArgs',
      'buildWritableDataOverlay',
      'createLabProxyDir',
      'createLoopbackSocketForwarder',
      'defaultLabDatabasePort',
      'deriveHealthPathFromHealthcheck',
      'detectLabDatabaseKind',
      'labDataVolumeName',
      'labProxySocketMode',
      'normalizeImageRepository',
      'parseAndSanitizeComposeYaml',
      'resolveLabContainerUser',
      'rewriteSqliteDatabaseUrl',
      'safeRemoveLabTempDir',
      'validateLabRunId',
      'waitForLabProxySocket',
      'writeLabProxyTarget',
    ] as const
    for (const sym of proxySymbols) {
      assert.strictEqual(labRunner[sym], labProxy[sym], `lab-runner.${sym} must re-export lab-proxy.${sym}`)
    }
  })

  test('arch-c3 export parity: github-connector barrel preserves 100% of public runtime exports', () => {
    const expectedGithubExports = [
      'DEFAULT_GITHUB_API_BASE_URL',
      'DEFAULT_GITHUB_BASE_URL',
      'DEFAULT_GITHUB_MAX_AUTO_SELECT',
      'cancelGithubDeviceFlow',
      'classifyGithubPatKind',
      'clearGithubPat',
      'cloneGithubRepos',
      'defaultSelectedRepoNames',
      'getGithubAuthStatus',
      'getGithubPatStatus',
      'githubAppInstallUrl',
      'hasGithubPat',
      'listAccessibleGithubRepos',
      'listMountedRepos',
      'parseDependenciesFromFile',
      'pollGithubDeviceFlow',
      'projectReposDir',
      'readGithubVaultCredential',
      'resolveGithubAppSlug',
      'resolveGithubClientId',
      'resolveGithubPatPath',
      'saveGithubClientId',
      'saveGithubPat',
      'saveGithubVaultCredential',
      'startGithubDeviceFlow',
      'syncGithubRepos',
    ].sort()

    const actualGithubExports = Object.keys(githubConnector).sort()
    assert.deepEqual(actualGithubExports, expectedGithubExports)

    const authSymbols = [
      'DEFAULT_GITHUB_API_BASE_URL',
      'DEFAULT_GITHUB_BASE_URL',
      'DEFAULT_GITHUB_MAX_AUTO_SELECT',
      'cancelGithubDeviceFlow',
      'classifyGithubPatKind',
      'clearGithubPat',
      'defaultSelectedRepoNames',
      'getGithubAuthStatus',
      'getGithubPatStatus',
      'githubAppInstallUrl',
      'hasGithubPat',
      'listAccessibleGithubRepos',
      'pollGithubDeviceFlow',
      'readGithubVaultCredential',
      'resolveGithubAppSlug',
      'resolveGithubClientId',
      'resolveGithubPatPath',
      'saveGithubClientId',
      'saveGithubPat',
      'saveGithubVaultCredential',
      'startGithubDeviceFlow',
    ] as const
    for (const sym of authSymbols) {
      assert.strictEqual(githubConnector[sym], githubAuth[sym], `github-connector.${sym} must re-export github-auth.${sym}`)
    }

    const syncSymbols = [
      'cloneGithubRepos',
      'listMountedRepos',
      'parseDependenciesFromFile',
      'projectReposDir',
      'syncGithubRepos',
    ] as const
    for (const sym of syncSymbols) {
      assert.strictEqual(githubConnector[sym], githubRepoSync[sym], `github-connector.${sym} must re-export github-repo-sync.${sym}`)
    }
  })

  test('arch-c3 crash-recovery consolidation: skips duplicate tmpdir JSON record when SQLite store is attached', async t => {
    const workspace = mkdtempSync(join(tmpdir(), 'kovo-arch-c3-state-'))
    t.after(() => rmSync(workspace, { recursive: true, force: true }))
    const repoDir = join(workspace, 'repo')
    const stateDir = join(workspace, 'state')
    mkdirSync(repoDir, { recursive: true })
    writeFileSync(join(repoDir, 'server.js'), "require('http').createServer((_q, r) => r.end('ok')).listen(8080)\n")

    const rows = new Map<string, { runId: string; containerName: string; status: string }>()
    const store: LabContainerStore = {
      recordLabContainer(input) {
        rows.set(`${input.runId}/${input.containerName}`, {
          runId: input.runId,
          containerName: input.containerName,
          status: input.status ?? 'running',
        })
      },
      markLabContainerOrphaned(runId, containerName) {
        const row = rows.get(`${runId}/${containerName}`)
        if (row) row.status = 'orphaned'
      },
      listLabContainers(runId) {
        return [...rows.values()].filter(r => r.runId === runId)
      },
      listOrphanedLabContainers() {
        return [...rows.values()].filter(r => r.status === 'running' || r.status === 'orphaned')
      },
      deleteLabContainer(runId, containerName) {
        rows.delete(`${runId}/${containerName}`)
      },
    }

    const live = new Map<string, string>()
    const servers: Array<{ close: (cb: () => void) => void }> = []
    let seq = 0
    const docker: DockerRunner = async args => {
      if (args[0] === 'network' || args[0] === 'volume' || args[0] === 'build' || args[0] === 'exec' || args[0] === 'ps') return ''
      if (args[0] === 'run') {
        const name = args[args.indexOf('--name') + 1]
        if (name.includes('-proxy-')) {
          const mountArg = args.find(arg => arg.startsWith('type=bind,source=')) ?? ''
          const dir = mountArg.slice('type=bind,source='.length, mountArg.indexOf(',target='))
          const server = createServer(socket => {
            socket.once('data', () => socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'))
            socket.on('error', () => undefined)
          })
          await new Promise<void>(resolvePromise => server.listen(join(dir, 'proxy.sock'), resolvePromise))
          servers.push(server)
        }
        seq += 1
        live.set(name, `a${String(seq).padStart(11, '0')}`)
        return ''
      }
      if (args[0] === 'inspect') {
        const name = args[args.length - 1]
        const format = args[2] ?? ''
        if (!live.has(name)) throw new Error(`No such container: ${name}`)
        if (format === '{{.Id}}') return live.get(name)!
        if (format.includes('NetworkSettings')) return '172.18.0.5'
        return 'running exit=0'
      }
      if (args[0] === 'container' && args[1] === 'rm') {
        live.delete(args[args.length - 1])
        return ''
      }
      return ''
    }
    t.after(async () => {
      await Promise.all(servers.map(s => new Promise<void>(r => s.close(() => r()))))
    })

    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    try {
      const runner = new labRunner.LabRunner({ docker, stateDir })
      await runner.startLabTarget({
        runId: 'run-store-backed',
        environment: 'local-lab',
        repoDir,
        storage: store as unknown as Store,
        labConfig: {
          enabled: true,
          image: 'node:24-bookworm-slim',
          startCommand: 'node /app/server.js',
          internalPort: 8080,
          healthPath: '/health',
          healthTimeoutMs: 5_000,
        },
        signal: AbortSignal.timeout(15_000),
      })

      assert.equal(store.listLabContainers('run-store-backed').length, 2, 'SQLite store holds both containers')
      assert.equal(existsSync(labRunner.labRunRecordPath(stateDir, 'run-store-backed')), false, 'no duplicate tmpdir JSON record written when SQLite store is attached')
      await runner.stopLabTarget('run-store-backed')

      // Standalone (without storage) still writes the JSON crash-recovery record.
      await runner.startLabTarget({
        runId: 'run-standalone',
        environment: 'local-lab',
        repoDir,
        labConfig: {
          enabled: true,
          image: 'node:24-bookworm-slim',
          startCommand: 'node /app/server.js',
          internalPort: 8080,
          healthPath: '/health',
          healthTimeoutMs: 5_000,
        },
        signal: AbortSignal.timeout(15_000),
      })
      assert.equal(existsSync(labRunner.labRunRecordPath(stateDir, 'run-standalone')), true, 'standalone caller writes JSON recovery record')
      await runner.stopLabTarget('run-standalone')
      assert.deepEqual(existsSync(stateDir) ? readdirSync(stateDir) : [], [], 'stopLabTarget cleans up standalone record')
    } finally {
      env[Symbol.dispose]()
    }
  })
})

// Consolidated from tests/arch-p1-verify-rpc-split.test.ts.
describe('verify-rpc module decomposition', () => {
  /**
   * Architectural regression test for P1 #2 (`verify-rpc.ts` decomposition):
   *
   *  1. LOC ceilings: `verify-rpc.ts` and every extracted `verify-*.ts` module stay <= 2,300 LOC.
   *  2. Strictly acyclic import graph across all `src/server/verify-*.ts` modules (including
   *     type-only imports and re-exports) with the intended downward layering:
   *       verify-claims.ts (leaf) <- verify-prove-handlers.ts / verify-runner.ts <- verify-rpc.ts
   *  3. 100% public runtime export parity from `src/server/verify-rpc.ts` with identity
   *     preservation to the canonical definitions in `verify-claims.ts` and `verify-runner.ts`.
   */

  const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const SERVER_DIR = join(REPO_ROOT, 'src/server')
  const LOC_CEILING = 2300
  // verify-claims.ts is an oxfmt-canonical confirmation-kernel file (KERNEL-OXFMT PR-3): raw LOC x1.76.
  const LOC_CEILING_BY_MODULE: Partial<Record<string, number>> = { 'verify-claims.ts': 4050 }

  const SPLIT_MODULES = [
    'verify-rpc.ts',
    'verify-claims.ts',
    'verify-prove-handlers.ts',
    'verify-runner.ts',
  ] as const

  const MOVE_LEDGER = loadRepoMoveLedger(REPO_ROOT)
  /** Repo-relative canonical path of a `src/server/verify-*.ts` module (W4-A3 moved some behind D3=A shims). */
  const canonicalVerifyModule = (mod: string): string => resolveCanonicalPath(`src/server/${mod}`, MOVE_LEDGER)

  function countLoc(filePath: string): number {
    return readFileSync(filePath, 'utf8').trimEnd().split('\n').length
  }

  function parseVerifyImports(mod: string, verifyFiles: readonly string[]): string[] {
    const canonical = canonicalVerifyModule(mod)
    const src = readFileSync(join(REPO_ROOT, canonical), 'utf8')
    const byPath = new Map<string, string>()
    for (const name of verifyFiles) {
      byPath.set(`src/server/${name}`, name)
      byPath.set(canonicalVerifyModule(name), name)
    }
    const deps = new Set<string>()
    // Matches static `import ... from '<rel>'`, `export ... from '<rel>'`, and dynamic `import('<rel>')`,
    // resolved from the module's canonical location and mapped back to its `verify-*.ts` module name.
    const re = /(?:from\s+|import\s*\(\s*)['"](\.\.?\/[^'"]+\.ts)['"]/g
    let match: RegExpExecArray | null
    while ((match = re.exec(src)) !== null) {
      const dep = byPath.get(posix.normalize(posix.join(posix.dirname(canonical), match[1]!)))
      if (dep && dep !== mod) deps.add(dep)
    }
    return [...deps]
  }

  test('verify-rpc.ts and every extracted sibling module stay <= 2,300 LOC', () => {
    for (const mod of SPLIT_MODULES) {
      const loc = countLoc(join(REPO_ROOT, canonicalVerifyModule(mod)))
      const ceiling = LOC_CEILING_BY_MODULE[mod] ?? LOC_CEILING
      assert.ok(loc <= ceiling, `${mod} is ${loc} LOC (ceiling is <= ${ceiling} LOC)`)
      assert.ok(loc > 0, `${mod} must be non-empty`)
    }
  })

  test('import graph across src/server/verify-*.ts is strictly acyclic and respects downward layering', () => {
    // W4-D retired the flat D3=A shims: ledger-moved `verify-*.ts` modules keep their module name and are
    // read from their canonical location via `canonicalVerifyModule`.
    const movedVerifyModules = MOVE_LEDGER.moves
      .map(m => m.from)
      .filter(from => /^src\/server\/verify-[^/]+\.ts$/.test(from))
      .map(from => from.slice('src/server/'.length))
    const verifyFiles = [...new Set([...readdirSync(SERVER_DIR).filter(name => /^verify-.*\.ts$/.test(name)), ...movedVerifyModules])]
      .sort()
    for (const mod of SPLIT_MODULES) {
      assert.ok(verifyFiles.includes(mod), `expected split module ${mod} in src/server/`)
    }

    const graph = new Map<string, string[]>()
    for (const file of verifyFiles) {
      graph.set(file, parseVerifyImports(file, verifyFiles))
    }

    // 3-color DFS cycle check across ALL verify-*.ts files (value + type imports + re-exports).
    const state = new Map<string, 'visiting' | 'visited'>()
    const stack: string[] = []
    function dfs(node: string): void {
      state.set(node, 'visiting')
      stack.push(node)
      for (const dep of graph.get(node) ?? []) {
        const depState = state.get(dep)
        if (depState === 'visiting') {
          const cycleStart = stack.indexOf(dep)
          assert.fail(`Circular import detected in verify-*.ts: ${[...stack.slice(cycleStart), dep].join(' -> ')}`)
        }
        if (!depState) dfs(dep)
      }
      stack.pop()
      state.set(node, 'visited')
    }
    for (const file of verifyFiles) {
      if (!state.has(file)) dfs(file)
    }

    // Layering invariants:
    const claimsDeps = graph.get('verify-claims.ts') ?? []
    assert.deepEqual(
      claimsDeps.filter(d => d !== 'verify-support.ts'),
      [],
      `verify-claims.ts must be the leaf (only verify-support.ts allowed), got: ${claimsDeps.join(', ')}`,
    )

    const proveDeps = graph.get('verify-prove-handlers.ts') ?? []
    assert.ok(proveDeps.includes('verify-claims.ts'), 'verify-prove-handlers.ts must depend on verify-claims.ts')
    assert.equal(proveDeps.includes('verify-rpc.ts'), false, 'verify-prove-handlers.ts must not import verify-rpc.ts')
    assert.equal(proveDeps.includes('verify-runner.ts'), false, 'verify-prove-handlers.ts must not import verify-runner.ts')

    const runnerDeps = graph.get('verify-runner.ts') ?? []
    assert.ok(runnerDeps.includes('verify-claims.ts'), 'verify-runner.ts must depend on verify-claims.ts')
    assert.equal(runnerDeps.includes('verify-rpc.ts'), false, 'verify-runner.ts must not import verify-rpc.ts')
    assert.equal(runnerDeps.includes('verify-prove-handlers.ts'), false, 'verify-runner.ts must not import verify-prove-handlers.ts')

    const rpcDeps = graph.get('verify-rpc.ts') ?? []
    assert.ok(rpcDeps.includes('verify-claims.ts'), 'verify-rpc.ts must wire verify-claims.ts')
    assert.ok(rpcDeps.includes('verify-prove-handlers.ts'), 'verify-rpc.ts must wire verify-prove-handlers.ts')
    assert.ok(rpcDeps.includes('verify-runner.ts'), 'verify-rpc.ts must wire verify-runner.ts')
  })

  test('verify-rpc.ts preserves 100% public runtime export parity with canonical sibling modules', () => {
    const expectedRuntimeExports: Record<string, string> = {
      VERIFY_RPC_CONTAINER_DIR: 'string',
      VERIFY_RPC_SOCKET_NAME: 'string',
      VERIFY_RPC_TOKEN_NAME: 'string',
      VERIFY_RPC_CONTEXT_NAME: 'string',
      VERIFY_RPC_SOCKET_ENV: 'string',
      VERIFY_RPC_TOKEN_ENV: 'string',
      VERIFY_RPC_CONTEXT_ENV: 'string',
      VERIFY_NONCE_ENV: 'string',
      VERIFY_RESULT_ENV: 'string',
      VERIFY_RPC_HEADER: 'string',
      VERIFY_NONCE_HEADER: 'string',
      VERIFY_RPC_SDK_VERSION: 'string',
      VERIFY_SDK_HEADER: 'string',
      VERIFY_RESULT_MARKER: 'string',
      TranscriptStore: 'function',
      normalizeDynamic: 'function',
      parseVerifyScriptResult: 'function',
      mannWhitneyU: 'function',
      describeMissingEvidence: 'function',
      causalFingerprints: 'function',
      VerifyRpcServer: 'function',
      KOVO_VERIFY_STDERR_PREVIEW_MAX_CHARS: 'number',
      KOVO_VERIFY_USAGE_HINT: 'string',
      redactStderrPreview: 'function',
      prepareVerifyScript: 'function',
      verifyScript: 'function',
      createLocalAttemptFactory: 'function',
      runCandidateLocally: 'function',
    }

    const actualKeys = Object.keys(verifyRpc).sort()
    const expectedKeys = Object.keys(expectedRuntimeExports).sort()
    assert.deepEqual(actualKeys, expectedKeys, 'verify-rpc.ts runtime export set must match pre-split public surface')

    const rpcRecord = verifyRpc as Record<string, unknown>
    for (const [name, expectedType] of Object.entries(expectedRuntimeExports)) {
      assert.equal(typeof rpcRecord[name], expectedType, `verify-rpc.ts export ${name} must have typeof ${expectedType}`)
    }

    // Identity parity: re-exported symbols are exact references to the extracted modules (no duplication).
    const claimsSymbols = [
      'VERIFY_RPC_CONTAINER_DIR',
      'VERIFY_RPC_SOCKET_NAME',
      'VERIFY_RPC_TOKEN_NAME',
      'VERIFY_RPC_CONTEXT_NAME',
      'VERIFY_RPC_SOCKET_ENV',
      'VERIFY_RPC_TOKEN_ENV',
      'VERIFY_RPC_CONTEXT_ENV',
      'VERIFY_NONCE_ENV',
      'VERIFY_RESULT_ENV',
      'VERIFY_RPC_HEADER',
      'VERIFY_NONCE_HEADER',
      'VERIFY_RESULT_MARKER',
      'TranscriptStore',
      'normalizeDynamic',
      'parseVerifyScriptResult',
      'mannWhitneyU',
      'describeMissingEvidence',
      'causalFingerprints',
    ] as const
    for (const name of claimsSymbols) {
      assert.strictEqual(rpcRecord[name], (verifyClaims as Record<string, unknown>)[name], `${name} must re-export verify-claims.ts`)
    }

    const runnerSymbols = [
      'KOVO_VERIFY_STDERR_PREVIEW_MAX_CHARS',
      'KOVO_VERIFY_USAGE_HINT',
      'redactStderrPreview',
      'prepareVerifyScript',
      'verifyScript',
      'runCandidateLocally',
    ] as const
    for (const name of runnerSymbols) {
      assert.strictEqual(rpcRecord[name], (verifyRunner as Record<string, unknown>)[name], `${name} must re-export verify-runner.ts`)
    }

    // All 6 host `prove.*` executors live in verify-prove-handlers.ts.
    for (const handler of [
      'handleProveAccessBoundary',
      'handleProvePersistedMutation',
      'handleProveDifferential',
      'handleProveOob',
      'handleProveRace',
      'handleProveInjection',
    ] as const) {
      assert.equal(typeof (verifyProveHandlers as Record<string, unknown>)[handler], 'function', `verify-prove-handlers.ts must export ${handler}`)
    }
  })
})
