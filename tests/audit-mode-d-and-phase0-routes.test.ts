/**
 * Hollow-seam audit guards (P1 #12/#13, credential-header unification):
 *   1. Phase-0 endpoint metadata (`authRequirement`, ownership guard, sinks, code location) survives the v9 route
 *      bootstrap, and `runtime_spa_routes` API calls become live route candidates.
 *   2. One authoritative credential-header vocabulary is shared by the broker, wire provenance, and the
 *      non-AuthZ replay header builder.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { crossOriginSensitiveHeaders } from '../src/server/boundary/transport/broker-helpers.ts'
import {
  buildWireCredentialProvenance,
  computeWireCredentialFingerprint,
} from '../src/server/boundary/transport/broker-types.ts'
import {
  BROKER_OWNED_HEADERS,
  CREDENTIAL_HEADERS,
} from '../src/server/core/http/credential-headers.ts'
import {
  bootstrapV9Routes,
  loadPhase0RuntimeCatalogsFromStorage,
  mergePhase0CatalogRoutes,
} from '../src/server/engine/live-bootstrap.ts'
import { Store } from '../src/server/store.ts'
import {
  buildReplayHeaders,
  CREDENTIAL_HEADERS as CHOREO_CREDENTIAL_HEADERS,
} from '../src/server/verify/compiler/non-authz-choreo-primitives.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:9'

describe('P1 #12/#13: Phase-0 route metadata survives the v9 bootstrap', () => {
  test('projects the persisted authRequirement into bootstrap route auth schemes', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-audit-bootstrap-'))
    const storage = new Store(dataDir)
    try {
      const { runId } = await setupApprovedRun(storage, {
        environment: 'local-lab',
        seeds: [ORIGIN],
        tier: 2,
      })
      storage.upsertEndpoint({
        runId,
        origin: ORIGIN,
        method: 'GET',
        pathTemplate: '/api/projects/:id',
        source: 'repo_ast',
        authRequirement: 'bearerAuth',
        ownershipGuard: 'tenantId',
        sinkKinds: ['db_query'],
        codeLocation: { repo: 'app', file: 'src/routes/projects.ts', startLine: 42, endLine: 60 },
      })
      storage.upsertEndpoint({
        runId,
        origin: ORIGIN,
        method: 'GET',
        pathTemplate: '/api/public',
        source: 'spa_crawl',
      })
      const routes = bootstrapV9Routes(storage, storage.run(runId))
      const guarded = routes.find(r => r.pathTemplate === '/api/projects/:id')
      assert.ok(guarded, 'persisted endpoint bootstrapped')
      assert.deepEqual(
        guarded.authSchemes,
        ['bearerAuth'],
        'persisted requirement projected verbatim',
      )
      const open = routes.find(r => r.pathTemplate === '/api/public')
      assert.ok(open)
      assert.deepEqual(open.authSchemes, [], 'no persisted requirement -> no invented scheme')
    } finally {
      storage.close()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })

  test('loads runtime_spa_routes API calls and merges in-scope ones into bootstrap routes', () => {
    const facts = [
      {
        id: 'f1',
        kind: 'note',
        origin: ORIGIN,
        data: {
          subkind: 'runtime_spa_routes',
          origin: ORIGIN,
          spaRoutes: [
            {
              path: '/dashboard',
              apiCalls: [
                { method: 'get', path: '/api/dashboard/widgets' },
                { method: 'POST', path: '/api/dashboard/widgets' },
                { method: 'GET', path: '/api/dashboard/widgets' },
                { method: 'GET', path: '/api/billing', serviceOrigin: 'http://127.0.0.1:10' },
                { method: 'BOGUS', path: '/api/x' },
                { method: 'GET', path: 'relative' },
              ],
            },
            {
              path: '/settings',
              serviceOrigin: 'http://127.0.0.1:11',
              apiCalls: [{ method: 'GET', path: '/api/me' }],
            },
          ],
        },
      },
      {
        id: 'f2',
        kind: 'note',
        origin: ORIGIN,
        tainted: true,
        data: {
          subkind: 'runtime_spa_routes',
          spaRoutes: [{ path: '/', apiCalls: [{ method: 'GET', path: '/api/tainted' }] }],
        },
      },
    ]
    const catalogs = loadPhase0RuntimeCatalogsFromStorage({ listFacts: () => facts }, 'run_audit')
    assert.deepEqual(catalogs.spaApiCalls, [
      { origin: ORIGIN, method: 'GET', path: '/api/dashboard/widgets' },
      { origin: ORIGIN, method: 'POST', path: '/api/dashboard/widgets' },
      { origin: 'http://127.0.0.1:10', method: 'GET', path: '/api/billing' },
      { origin: 'http://127.0.0.1:11', method: 'GET', path: '/api/me' },
    ])
    const merged = mergePhase0CatalogRoutes([], catalogs, [ORIGIN, 'http://127.0.0.1:11'])
    assert.deepEqual(
      merged.map(r => r.routeKey).sort(),
      [
        'http://127.0.0.1:11 GET /api/me',
        `${ORIGIN} GET /api/dashboard/widgets`,
        `${ORIGIN} POST /api/dashboard/widgets`,
      ],
      'only approved origins become routes; the unapproved service origin is dropped',
    )
    assert.equal(merged.find(r => r.method === 'POST')?.isMutation, true)
  })
})

describe('Unified CREDENTIAL_HEADERS', () => {
  test('one vocabulary covers x-access-token and x-session-token', () => {
    for (const h of [
      'authorization',
      'proxy-authorization',
      'cookie',
      'x-api-key',
      'x-auth-token',
      'x-access-token',
      'x-session-token',
    ])
      assert.ok(CREDENTIAL_HEADERS.has(h), h)
    for (const h of CREDENTIAL_HEADERS) assert.ok(BROKER_OWNED_HEADERS.has(h), `broker owns ${h}`)
    assert.ok(BROKER_OWNED_HEADERS.has('host') && BROKER_OWNED_HEADERS.has('content-length'))
  })

  test('broker redirect stripping and the non-AuthZ choreography share the same set', () => {
    assert.equal(crossOriginSensitiveHeaders, CREDENTIAL_HEADERS)
    assert.equal(CHOREO_CREDENTIAL_HEADERS, CREDENTIAL_HEADERS)
    const replay = buildReplayHeaders(
      {
        'X-Access-Token': 'a',
        'x-session-token': 'b',
        authorization: 'c',
        Host: 'evil.example',
        'content-length': '3',
        connection: 'keep-alive',
        accept: 'application/json',
      },
      {},
    )
    assert.deepEqual(
      replay,
      { accept: 'application/json' },
      'credential headers never ride a replayed control',
    )
  })

  test('wire provenance and credential fingerprint honour every credential header', () => {
    const prov = (headers: Record<string, string>) =>
      buildWireCredentialProvenance({
        outboundHeaders: headers,
        vaultHeaderNames: [],
        vaultCookieNames: [],
        jarCookieNames: [],
        mergedCookieNames: [],
        personaHandle: null,
        session: null,
        authMutated: false,
      })
    for (const h of CREDENTIAL_HEADERS) {
      if (h === 'cookie') continue
      const p = prov({ [h]: 'v' })
      assert.equal(p.authenticated, true, h)
      assert.ok(p.headerNames.includes(h), h)
    }
    const a = { 'x-access-token': 'tok-a' },
      b = { 'x-access-token': 'tok-b' }
    assert.notEqual(
      computeWireCredentialFingerprint(a, null, prov(a)),
      computeWireCredentialFingerprint(b, null, prov(b)),
      'two distinct x-access-token principals never share a wire fingerprint',
    )
  })
})
