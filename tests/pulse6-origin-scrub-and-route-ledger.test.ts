/**
 * PULSE6-P0 stream 2 (Rung 1, hermetic, `$0`):
 *
 *   - an operator extra header naming one of the persona's own allowlisted origins (`Origin: <target>`) is the target's
 *     public address, never a scrub needle; a non-allowlisted origin and every other extra value stay primary;
 *   - `resolveOpenApiServerMounts` never mounts a redaction placeholder (`[persona:...]`) as a path prefix;
 *   - `foldServedSpecs` persists a live-captured spec's rows to `openapi-routes.jsonl` even when it was never published;
 *   - `liveRoutes` lists only a route the wire answered live.
 */
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { resolveOpenApiServerMounts } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { OPENAPI_ROUTES_DOC } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { ProveExploreExchange } from '../src/server/verify/coding-prove/prove-explore.ts'
import { liveRoutes } from './helpers/route-coverage.ts'

const TARGET = 'http://127.0.0.1:41207'
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'pulse6-'))
  dirs.push(d)
  return d
}

describe('extra-header scrub needles', () => {
  const needlesOf = (extraHeaders: Record<string, string>): string[] => {
    const persona: ResolvedPersona = {
      id: 'p-u1',
      handle: 'u1',
      roleLabel: 'member',
      originAllowlist: [TARGET],
      authKind: 'bearer',
      headerName: null,
      secret: 'tok_9f2c4e7a1b3d5f60a8c2e4b6d8f0a1c3',
      canaryMarkers: [],
      extraHeaders: custodyHeaderMap(extraHeaders),
    }
    const builder = createSecretNeedleBuilder()
    builder.addPersona(persona, { refreshFromDisk: false })
    return builder.values()
  }

  it('exempts only a value naming an allowlisted origin', () => {
    const values = needlesOf({
      Origin: TARGET,
      Referer: `${TARGET}/app`,
      'X-Forwarded-Host': 'https://internal.corp',
      'X-Api-Key': 'secret-123-7d1e9a0c4b6f',
    })
    assert.equal(values.includes(TARGET), false, 'an allowlisted Origin is never a needle')
    assert.equal(
      values.includes(`${TARGET}/app`),
      false,
      'a URL on an allowlisted origin is never a needle',
    )
    assert.ok(values.includes('https://internal.corp'), 'a non-allowlisted origin stays primary')
    assert.ok(values.includes('secret-123-7d1e9a0c4b6f'), 'an API key stays primary')
    assert.ok(
      values.includes('tok_9f2c4e7a1b3d5f60a8c2e4b6d8f0a1c3'),
      'the primary credential stays primary',
    )
  })

  it('a non-allowlisted Origin header value stays a primary needle', () => {
    assert.ok(needlesOf({ Origin: 'https://internal.corp' }).includes('https://internal.corp'))
  })
})

describe('resolveOpenApiServerMounts redaction placeholders', () => {
  it('never mounts a placeholder; a whole-origin placeholder keeps its clean /path', () => {
    assert.deepEqual(
      resolveOpenApiServerMounts({ servers: [{ url: '[persona:u1:secret]/api/v2' }] }).mounts,
      [{ kind: 'unknown_host', basePrefix: '/api/v2' }],
    )
    assert.deepEqual(
      resolveOpenApiServerMounts({ servers: [{ url: 'https://[redacted]/api' }] }).mounts,
      [{ kind: 'unknown_host', basePrefix: '/api' }],
    )
    for (const url of [
      '/[persona:u1:secret]/api/v2',
      'https://app.example/[persona:u1:secret]/v2',
      '[persona:u1:secret]',
      '[persona:u1:secret]//evil.example/x',
      '[persona:u1:secret]/a/[redacted]/b',
    ]) {
      const mounts = resolveOpenApiServerMounts({ servers: [{ url }] }).mounts
      assert.deepEqual(mounts, [{ kind: 'relative', basePrefix: '' }], url)
    }
  })

  it('a clean server URL is unchanged', () => {
    assert.deepEqual(
      resolveOpenApiServerMounts({ servers: [{ url: `${TARGET}/api/v1/` }] }).mounts,
      [{ kind: 'absolute', origin: TARGET, basePrefix: '/api/v1' }],
    )
  })
})

describe('RunSurfaceAdapter', () => {
  const ledgerOf = () =>
    new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
      target: TARGET,
      counter: () => {},
      personas: [{ id: 'owner', authenticated: true }],
      onAnomaly: () => {},
    })

  it('foldServedSpecs creates openapi-routes.jsonl when it was never published', () => {
    const root = tmp()
    const exchangesDir = join(root, 'exchanges')
    const plane = join(root, 'shared', 'plane')
    mkdirSync(exchangesDir, { recursive: true })
    const body = JSON.stringify({
      openapi: '3.0.3',
      info: { title: 'app-a', version: '1' },
      paths: { '/invoices': { get: {} } },
    })
    writeFileSync(join(exchangesDir, 'r1-e1.body'), body)
    const exchange: ProveExploreExchange = {
      exchangeId: 'e1',
      persona: 'owner',
      method: 'GET',
      path: '/openapi.json',
      status: 200,
      bytes: body.length,
      preview: body,
      bodyDigest: 'sha256:spec',
      universe: { kind: 'canonical' as const },
      foreignCanaryHits: [],
      archive: {
        origin: TARGET,
        artifact: '/kovo-scratch/exchanges/r1-e1.body',
        meta: '/kovo-scratch/exchanges/r1-e1.meta.json',
        contentType: 'application/json',
        bodyBytes: body.length,
        bodyDigest: 'sha256:spec',
        bodyTruncated: false,
      },
    }
    ledgerOf().foldServedSpecs({ exchanges: [exchange], exchangesDir, plane })
    const rows = readFileSync(join(plane, OPENAPI_ROUTES_DOC), 'utf8').trim().split('\n')
    assert.equal(rows.length, 1)
    assert.equal((JSON.parse(rows[0]!) as { pathTemplate: string }).pathTemplate, '/invoices')
  })

  it('only a route the wire answered live is a live route', () => {
    const ledger = ledgerOf()
    let seq = 0
    const ex = (path: string, status: number): ExploreScriptExchange => ({
      exchangeId: `e${(seq += 1)}`,
      persona: 'owner',
      method: 'GET',
      path,
      status,
      bytes: 2,
      preview: '{}',
      bodyDigest: `sha256:${seq}`,
      universe: { kind: 'canonical' as const },
      foreignCanaryHits: [],
    })
    ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      exchanges: [ex('/api/invoices', 200), ex('/missing-page', 404)],
      personaCount: 1,
      plane: tmp(),
    })
    assert.deepEqual(
      liveRoutes(ledger).map(r => r.op),
      ['GET /api/invoices'],
    )
  })
})
