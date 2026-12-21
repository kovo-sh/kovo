/**
 * PULSE6-P0 stream 2 (Rung 1, hermetic, `$0`):
 *
 *   - an operator extra header naming one of the persona's own allowlisted origins (`Origin: <target>`) is the target's
 *     public address, never a scrub needle; a non-allowlisted origin and every other extra value stay primary;
 *   - `resolveOpenApiServerMount` never mounts a redaction placeholder (`[persona:...]`) as a path prefix;
 *   - `foldServedSpecs` persists a live-captured spec's rows to `openapi-routes.jsonl` even when it was never published;
 *   - `routeStrataGaps` emits `no_write_sibling` only for a `GET` the wire answered `2xx` with a discovered unsent
 *     write sibling.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { resolveOpenApiServerMount } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { OPENAPI_ROUTES_DOC } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type { ProveExploreExchange } from '../src/server/verify/coding-prove/prove-explore.ts'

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
      extraHeaders,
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

describe('resolveOpenApiServerMount redaction placeholders', () => {
  it('never mounts a placeholder; a whole-origin placeholder keeps its clean /path', () => {
    assert.deepEqual(
      resolveOpenApiServerMount({ servers: [{ url: '[persona:u1:secret]/api/v2' }] }),
      {
        origin: null,
        basePrefix: '/api/v2',
      },
    )
    assert.deepEqual(resolveOpenApiServerMount({ servers: [{ url: 'https://[redacted]/api' }] }), {
      origin: null,
      basePrefix: '/api',
    })
    for (const url of [
      '/[persona:u1:secret]/api/v2',
      'https://app.example/[persona:u1:secret]/v2',
      '[persona:u1:secret]',
      '[persona:u1:secret]//evil.example/x',
      '[persona:u1:secret]/a/[redacted]/b',
    ]) {
      const mount = resolveOpenApiServerMount({ servers: [{ url }] })
      assert.deepEqual(mount, { origin: null, basePrefix: '' }, url)
    }
  })

  it('a clean server URL is unchanged', () => {
    assert.deepEqual(resolveOpenApiServerMount({ servers: [{ url: `${TARGET}/api/v1/` }] }), {
      origin: TARGET,
      basePrefix: '/api/v1',
    })
  })
})

describe('SwarmRouteLedger', () => {
  const ledgerOf = () =>
    new SwarmRouteLedger({
      target: TARGET,
      counter: () => {},
      personas: [{ id: 'owner', authenticated: true, tenant: 't1', role: 'r1' }],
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
      foreignCanaryHits: [],
      archive: {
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

  it('routeStrataGaps emits no_write_sibling only for a 2xx-seen GET collection', () => {
    const ledger = ledgerOf()
    const write = (method: string, path: string) => ({
      method,
      path,
      handler: { file: 'src/a.ts', line: 1 },
      guards: [],
      stateChanging: true,
      principalScope: 'tenant' as const,
    })
    ledger.seedRepoMapRoutes([write('POST', '/api/invoices'), write('POST', '/missing-page')])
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
      foreignCanaryHits: [],
    })
    ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      exchanges: [ex('/api/invoices', 200), ex('/missing-page', 404)],
      personaCount: 1,
      plane: tmp(),
    })
    const siblings = ledger
      .routeStrataGaps()
      .flatMap(g => (g.kind === 'no_write_sibling' ? [[g.op, ...g.unsentWriteSiblings]] : []))
    assert.deepEqual(siblings, [['GET /api/invoices', 'POST /api/invoices']])
  })
})
