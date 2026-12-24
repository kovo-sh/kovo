/**
 * P24-BS2b (Rung 1, hermetic, `$0`): once swarm live traffic reveals a mount prefix (`/app-ctx/api/v1/...` sightings or
 * an attested persona auth pathname) the route ledger probes the
 * mounted spec locations ONCE per newly observed ancestor prefix through the run broker, follows a response's RFC 8288
 * `Link: rel="service-desc"` one hop to the same-origin spec it names, and folds the document into `openapi-routes.jsonl` through the ONE
 * declared-spec codec. Root locations stay Phase-0's; a declared or already folded spec never
 * suppresses another mount's probe.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import { OPENAPI_ROUTES_DOC } from '../src/server/engine/coding-swarm/seam-surface.ts'
import {
  mountSpecProbePortOf,
  type MountSpecProbePort,
} from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import { tappedHop } from './helpers/route-hops.ts'

const TARGET = 'http://127.0.0.1:9'

const SPEC = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'app-a', version: '1' },
  servers: [{ url: '/app-ctx/api/v1' }],
  paths: { '/items/{id}': { get: {} }, '/items': { post: {} } },
})

/** A loopback broker: every path 404 except the served documents (with their `Link`); records each sent pathname. */
function broker(
  served: Readonly<Record<string, string>>,
  links: Readonly<Record<string, string>> = {},
) {
  const sent: string[] = []
  const send: MountSpecProbePort['send'] = async (_persona, req) => {
    const path = new URL(req.url).pathname
    sent.push(path)
    const body = served[path]
    const notFound: Record<string, string> = {}
    return body === undefined
      ? { status: 404, headers: notFound, body: 'not found' }
      : {
          status: 200,
          headers: {
            'content-length': String(Buffer.byteLength(body)),
            ...(links[path] === undefined ? {} : { Link: links[path] }),
          },
          body,
        }
  }
  return { sent, send }
}

function harness(
  authPaths: readonly string[],
  served: Readonly<Record<string, string>>,
  links: Readonly<Record<string, string>> = {},
) {
  const counters = new Map<string, number>()
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: (n, d = 1) => counters.set(n, (counters.get(n) ?? 0) + d),
    personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: null }],
    onAnomaly: () => {},
  })
  const b = broker(served, links)
  const port = mountSpecProbePortOf(
    { broker: { send: b.send, factLogCount: () => 0 }, personas: [], authPaths },
    new AbortController().signal,
  )
  const plane = mkdtempSync(join(tmpdir(), 'bs2b-plane-'))
  return { ledger, port, plane, sent: b.sent, counters }
}

const hop = (path: string) =>
  tappedHop({ url: `${TARGET}${path}`, persona: 'alice', status: 200, exchangeId: `ex-${path}` })

const rowsOf = (plane: string): { method: string; pathTemplate: string; sourceFile: string }[] =>
  readFileSync(join(plane, OPENAPI_ROUTES_DOC), 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l))

describe('probeMountSpecs (live-observed mount-prefix spec probing)', () => {
  it('follows a mounted service-desc Link one hop to its spec, once per new prefix, never the root', async t => {
    const h = harness(
      [],
      { '/app-ctx/api-docs': '<html>docs</html>', '/app-ctx/contract/spec.json': SPEC },
      { '/app-ctx/api-docs': '<contract/spec.json>; rel="service-desc"' },
    )
    t.after(() => rmSync(h.plane, { recursive: true, force: true }))
    h.ledger.recordHop(hop('/app-ctx/api/v1/items/1'))
    h.ledger.recordHop(hop('/app-ctx/api/v1/orders/2'))
    h.ledger.recordHop(hop('/app-ctx/api/v1/users/3'))
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.ok(
      h.sent.every(p => p.startsWith('/app-ctx/')),
      `root location sent: ${h.sent}`,
    )
    assert.ok(h.sent.includes('/app-ctx/contract/spec.json'))
    const rows = rowsOf(h.plane)
    assert.deepEqual(rows.map(r => `${r.method} ${r.pathTemplate}`).sort(), [
      'GET /app-ctx/api/v1/items/:id',
      'POST /app-ctx/api/v1/items',
    ])
    assert.equal(rows[0]!.sourceFile, `${TARGET}/app-ctx/contract/spec.json`)
    assert.equal(h.counters.get('route_ledger.served_spec_documents'), 1)
    // One plain route is no mount: a later round without new prefix evidence sends nothing more.
    const before = h.sent.length
    h.ledger.recordHop(hop('/other-ctx/x/1'))
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.equal(h.sent.length, before)
    // A folded spec never hides another explicit mount: only that mount's locations are sent.
    await h.ledger.probeMountSpecs(h.port, h.plane, [{ kind: 'target_path', path: '/other-ctx/' }])
    const later = h.sent.slice(before)
    assert.ok(later.includes('/other-ctx/openapi.json'))
    assert.ok(
      later.every(p => p.startsWith('/other-ctx/')),
      `${later}`,
    )
  })

  it('follows an empty mounted OpenAPI stub to its swagger-config and folds the urls[].url spec', async t => {
    const stub = JSON.stringify({
      openapi: '3.0.1',
      info: { title: 'app-a', version: '1' },
      paths: {},
    })
    const h = harness(['/app-ctx/api/v1/auth/login'], {
      '/app-ctx/v3/api-docs': stub,
      '/app-ctx/v3/api-docs/swagger-config': JSON.stringify({
        configUrl: '/app-ctx/v3/api-docs/swagger-config',
        urls: [{ url: '/app-ctx/v3/api-docs/public', name: 'public' }],
      }),
      '/app-ctx/v3/api-docs/public': SPEC,
    })
    t.after(() => rmSync(h.plane, { recursive: true, force: true }))
    await h.ledger.probeMountSpecs(h.port, h.plane)
    const stubAt = h.sent.indexOf('/app-ctx/v3/api-docs')
    assert.deepEqual(h.sent.slice(stubAt), [
      '/app-ctx/v3/api-docs',
      '/app-ctx/v3/api-docs/swagger-config',
      '/app-ctx/v3/api-docs/public',
    ])
    const rows = rowsOf(h.plane)
    assert.deepEqual(rows.map(r => `${r.method} ${r.pathTemplate}`).sort(), [
      'GET /app-ctx/api/v1/items/:id',
      'POST /app-ctx/api/v1/items',
    ])
    assert.equal(rows[0]!.sourceFile, `${TARGET}/app-ctx/v3/api-docs/public`)
    assert.equal(h.counters.get('route_ledger.served_spec_documents'), 1)
  })

  it('sends zero swagger-config probes on a 404, an HTML body or a non-empty spec', async t => {
    const cases: readonly Readonly<Record<string, string>>[] = [
      {},
      { '/app-ctx/v3/api-docs': '<html>docs</html>' },
      { '/app-ctx/v3/api-docs': SPEC },
    ]
    for (const served of cases) {
      const h = harness(['/app-ctx/api/v1/auth/login'], served)
      t.after(() => rmSync(h.plane, { recursive: true, force: true }))
      await h.ledger.probeMountSpecs(h.port, h.plane)
      assert.ok(h.sent.includes('/app-ctx/v3/api-docs'))
      assert.ok(!h.sent.some(p => p.endsWith('/swagger-config')), `${h.sent}`)
    }
  })

  it('probes an attested auth pathname directory and each ancestor exactly once across rounds', async t => {
    const h = harness(['/app-ctx/api/v1/auth/login'], {})
    t.after(() => rmSync(h.plane, { recursive: true, force: true }))
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.ok(h.sent.includes('/app-ctx/v3/api-docs'))
    assert.ok(h.sent.includes('/app-ctx/app-ctx.json'))
    assert.ok(!h.sent.includes('/openapi.json'))
    assert.equal(new Set(h.sent).size, h.sent.length, 'each path sent once')
    assert.equal(h.counters.get('route_ledger.mount_spec_probe_prefixes'), 4)
    const before = h.sent.length
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.equal(h.sent.length, before, 'no newly observed prefix: zero sends')
  })

  it('probes an observed mount although the run already holds declared spec routes', async t => {
    const h = harness(['/app-ctx/api/v1/auth/login'], { '/app-ctx/openapi.json': SPEC })
    t.after(() => rmSync(h.plane, { recursive: true, force: true }))
    h.ledger.seedDeclaredRoutes([{ method: 'GET', pathTemplate: '/api/v1/items/{id}' }])
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.deepEqual(h.sent, ['/app-ctx/openapi.json'])
    assert.equal(rowsOf(h.plane).length, 2)
  })

  it('declared routes alone are no mount evidence: zero sends', async t => {
    const h = harness([], {})
    t.after(() => rmSync(h.plane, { recursive: true, force: true }))
    h.ledger.seedDeclaredRoutes(
      ['a', 'b', 'c'].map(r => ({ method: 'GET', pathTemplate: `/api/v1/${r}` })),
    )
    await h.ledger.probeMountSpecs(h.port, h.plane)
    assert.deepEqual(h.sent, [])
  })

  it('skips a clipped body (shorter than its content-length) instead of parsing it', async t => {
    const h = harness(['/app-ctx/api/v1/auth/login'], {})
    t.after(() => rmSync(h.plane, { recursive: true, force: true }))
    const clipped: MountSpecProbePort = {
      ...h.port,
      send: async () => ({ status: 200, headers: { 'content-length': '999999' }, body: SPEC }),
    }
    await h.ledger.probeMountSpecs(clipped, h.plane)
    assert.ok((h.counters.get('route_ledger.mount_spec_probe_body_truncated') ?? 0) > 0)
    assert.equal(h.counters.get('route_ledger.served_spec_documents'), undefined)
  })

  it('skips a broker-cut body that carries the reserved cut mark but no content-length (chunked)', async t => {
    const h = harness(['/app-ctx/api/v1/auth/login'], {})
    t.after(() => rmSync(h.plane, { recursive: true, force: true }))
    // A YAML prefix that still parses as a (partial) spec: only the broker's cut mark says it is not whole.
    const cut: MountSpecProbePort = {
      ...h.port,
      send: async () => ({ status: 200, headers: { [BROKER_CUT_MARK_HEADER]: '1' }, body: SPEC }),
    }
    await h.ledger.probeMountSpecs(cut, h.plane)
    assert.ok((h.counters.get('route_ledger.mount_spec_probe_body_truncated') ?? 0) > 0)
    assert.equal(h.counters.get('route_ledger.served_spec_documents'), undefined)
  })

  it('stops the walk on a structural broker refusal instead of sending every remaining location', async t => {
    const h = harness(['/app-ctx/api/v1/auth/login'], {})
    t.after(() => rmSync(h.plane, { recursive: true, force: true }))
    let sends = 0
    const refused: MountSpecProbePort = {
      ...h.port,
      send: async () => {
        sends += 1
        throw new SeamBrokerRefusal('BROKER_CIRCUIT_OPEN', TARGET, null)
      },
    }
    await h.ledger.probeMountSpecs(refused, h.plane)
    assert.equal(sends, 1)
    assert.equal(h.counters.get('route_ledger.mount_spec_probe_stopped.BROKER_CIRCUIT_OPEN'), 1)
    assert.equal(h.counters.get('route_ledger.mount_spec_probe_send_failed'), undefined)
  })
})
