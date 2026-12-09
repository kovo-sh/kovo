/**
 * Class-level guard: distinct multiplexed operations sharing one `(method, path)` (Next.js Server Actions, GraphQL /
 * tRPC / JSON-RPC ops) keep their own operation identity through every runtime surface every engine reads:
 *   (a) `vault.listTemplates()` on BOTH the seam bridge and the hosted adapter (never collapsed to one row);
 *   (b) the hosted `/surface/` projection (`opId` written and read back), and the Next.js action lane gated on the
 *       anonymous landing exchange (a Next.js landing harvests a page-bound Server Action; a plain twin never dials);
 *   (c) `detectOperationProtocol` on full operation keys and bare protocol opIds;
 *   (d) the compact LLM route-triage catalog (protocol + distinct operation count, never a plain page POST),
 *       and the structural risk fallback (an RPC op never ranks below a bare page read).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import {
  projectCodingSurface,
  readCodingSurface,
} from '../src/server/app/coding-surface-projector.ts'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { createRuntimeSurfaceBinding } from '../src/server/app/kovo-scan-runtime-surface.ts'
import {
  buildCompactRouteCatalog,
  renderRouteCatalogPrompt,
} from '../src/server/core/coverage/llm-route-triage.ts'
import {
  computeObligationRiskScore,
  detectOperationProtocol,
  extractApiNamespace,
  extractRouteFamily,
  wireTemplateIdentity,
} from '../src/server/core/coverage/obligation-priority.ts'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeWireTemplate,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'

const ORIGIN = 'http://app.parity.test:8080'
const PAGE = '/environments/env1/surveys'
const ACTION_IDS = ['a1b2c3', 'd4e5f6', '0f9e8d']
const opKey = (id: string): string => `POST ${PAGE}#next-action:${id}`
const ACTION_TEMPLATES: RuntimeWireTemplate[] = ACTION_IDS.map(id => ({
  method: 'POST',
  pathTemplate: PAGE,
  opId: opKey(id),
}))

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tmp = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

const actionOpIds = (rows: readonly RuntimeWireTemplate[]): string[] =>
  rows
    .filter(t => t.method === 'POST' && t.pathTemplate.split('#')[0] === PAGE)
    .map(t => t.opId ?? '')
    .sort()

/** Minimal seam whose broker wire catalog reports the three Server Actions plus a REST row (twice). */
function catalogSeam(): V9Option7ExecutionSeam {
  const exemplars = [
    ...ACTION_IDS.map(id => ({ method: 'POST', pathTemplate: PAGE, operationKey: opKey(id) })),
    { method: 'GET', pathTemplate: PAGE, operationKey: `GET ${PAGE}` },
    { method: 'GET', pathTemplate: PAGE, operationKey: `GET ${PAGE}` },
  ]
  return {
    storage: {
      event: () => undefined,
      listEndpoints: () => [],
      run: (id: string) => ({ id, budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '{}' }),
    allowedOrigins: [ORIGIN],
    hostRolePremises: [],
    principals: [],
    wireCatalog: { size: exemplars.length, topTemplates: () => exemplars },
    routes: [{ method: 'POST', pathTemplate: `${PAGE}#next-action:${ACTION_IDS[0]}` }],
    swarmRuntime: {
      factLog: { size: 0 },
      personas: new Map(),
      verifyFinding: async () => ({ verified: false }),
      hostBreaker: { check: () => ({ quarantined: false }) },
    },
    transcript: { directory: tmp('next-action-seam-'), sessionId: 'parity-1' },
  } as unknown as V9Option7ExecutionSeam
}

describe('multiplexed operation identity survives the runtime surface', () => {
  it('(a) seam bridge listTemplates keeps every Server Action on one URL', async () => {
    const bridge = buildCodingSwarmRuntimeFromSeam(catalogSeam(), { id: 'run-next-action' })
    const rows = bridge.runtime.vault.listTemplates()
    assert.deepEqual(actionOpIds(rows), ACTION_IDS.map(opKey).sort())
    assert.equal(rows.filter(t => t.method === 'GET').length, 1, 'REST rows still de-duplicate')
    assert.equal(
      rows.length,
      ACTION_IDS.length + 1,
      'the suffix-carrying stored route is not a 5th row',
    )
    await bridge.close()
  })

  it('(a) hosted adapter listTemplates keeps every Server Action on one URL', () => {
    const rt = createKovoScanRuntime({
      target: ORIGIN,
      seedTemplates: [
        ...ACTION_TEMPLATES,
        ACTION_TEMPLATES[0]!,
        { method: 'get', pathTemplate: PAGE },
      ],
    })
    try {
      const rows = rt.vault.listTemplates()
      assert.deepEqual(actionOpIds(rows), ACTION_IDS.map(opKey).sort())
      assert.equal(rows.length, ACTION_IDS.length + 1)
      assert.deepEqual(rows.find(t => t.method === 'GET')?.opId, `GET ${PAGE}`)
    } finally {
      rt.dispose()
    }
  })

  it('wireTemplateIdentity splits protocol ops and keeps REST identity suffix-free', () => {
    const ids = ACTION_TEMPLATES.map(wireTemplateIdentity)
    assert.equal(new Set(ids).size, ACTION_IDS.length)
    assert.equal(
      wireTemplateIdentity({
        method: 'POST',
        pathTemplate: `${PAGE}#next-action:${ACTION_IDS[0]}`,
      }),
      ids[0],
      'a suffix-carrying template equals its opId-carrying twin',
    )
    assert.equal(
      wireTemplateIdentity({ method: 'get', pathTemplate: PAGE, opId: `GET ${PAGE}` }),
      wireTemplateIdentity({ method: 'GET', pathTemplate: PAGE }),
    )
  })

  it('(b) the /surface/ projection writes and reads back opId per operation', async () => {
    const outDir = join(tmp('next-action-surface-'), 'surface')
    await projectCodingSurface({
      outDir,
      targetUrl: `${ORIGIN}/`,
      allowedOrigins: [],
      personas: [],
      repoDir: null,
      mode: 'minimal',
      capturedWireTemplates: [
        ...ACTION_TEMPLATES,
        { method: 'POST', pathTemplate: `${PAGE}#next-action:suffixonly` },
        { method: 'GET', pathTemplate: PAGE, opId: `GET ${PAGE}` },
      ],
      readRoleDenials: () => [],
    })
    const snap = readCodingSurface(outDir)
    const posts = snap.templates.filter(t => t.method === 'POST')
    assert.deepEqual(posts.map(t => t.opId).sort(), [...ACTION_IDS, 'suffixonly'].map(opKey).sort())
    assert.ok(posts.every(t => t.pathTemplate === PAGE))
    assert.equal(
      snap.templates.find(t => t.method === 'GET')?.opId,
      undefined,
      'REST rows stay METHOD path',
    )
  })
})

const LANDING_ACTION = '40abcdef1234567890abcdef1234567890abcdef12'
const LANDING_CHUNK = '/_next/static/chunks/app/page-landing.js'

/** In-memory broker behind the binding: the landing document is Next.js (client chunk ref) or a plain twin. */
function landingBinding(next: boolean) {
  const sent: { persona: string; path: string }[] = []
  const counters: Record<string, number> = {}
  const send = async (persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> => {
    const path = new URL(req.url).pathname
    sent.push({ persona, path })
    if (path === '/') {
      const body = next
        ? `<html><script src="${LANDING_CHUNK}"></script></html>`
        : '<html>Plain landing</html>'
      return { status: 200, headers: { 'content-type': 'text/html' }, body }
    }
    if (path === LANDING_CHUNK) {
      return {
        status: 200,
        headers: { 'content-type': 'application/javascript' },
        body: `createServerReference("${LANDING_ACTION}",callServer,void 0,void 0,"saveSettings");`,
      }
    }
    return { status: 404, headers: {}, body: '' }
  }
  const binding = createRuntimeSurfaceBinding({
    origin: ORIGIN,
    targetUrl: `${ORIGIN}/`,
    repoDir: null,
    personas: [
      { name: 'owner', tenant: 't1', role: 'admin', cookies: { session: 'landing-owner' } },
    ],
    sendNoRedirect: send,
    listTemplates: () => [],
    rolePairs: () => [],
    bump: (name, delta = 1) => {
      counters[name] = (counters[name] ?? 0) + delta
    },
  })
  return { binding, sent, counters }
}

describe('Next.js action lane gated on the anonymous landing exchange', () => {
  it('a Next.js landing response flips the gate and the lane harvests the page-bound Server Action', async () => {
    const { binding, sent, counters } = landingBinding(true)
    await binding.project({ outDir: join(tmp('next-action-landing-'), 'surface'), mode: 'minimal' })
    assert.deepEqual(
      sent[0],
      { persona: 'anonymous', path: '/' },
      'the landing GET is the first, anonymous exchange',
    )
    assert.equal(counters['surface.landing_exchanges'], 1)
    assert.equal(
      counters['surface.next_actions.lane_started'],
      1,
      'the landing signal opened the lane',
    )
    assert.ok(
      sent.some(s => s.persona === 'owner'),
      'the lane fetches pages as the credentialed persona',
    )
    const posts = binding.read()!.templates.filter(t => t.method === 'POST')
    assert.deepEqual(
      posts.map(t => t.opId),
      [`POST /#next-action:${LANDING_ACTION}`],
      JSON.stringify(posts),
    )
  })

  it('a plain landing twin keeps the gate closed: zero persona exchanges, zero actions', async () => {
    const { binding, sent, counters } = landingBinding(false)
    await binding.project({
      outDir: join(tmp('next-action-landing-plain-'), 'surface'),
      mode: 'minimal',
    })
    assert.deepEqual(sent, [{ persona: 'anonymous', path: '/' }], 'only the landing GET is dialed')
    assert.equal(counters['surface.landing_exchanges'], 1)
    assert.equal(counters['surface.next_actions.lane_started'], undefined)
    assert.deepEqual(binding.read()!.templates, [])
  })
})

describe('protocol identity in route triage', () => {
  it('(c) detectOperationProtocol reads full operation keys, bare opIds, and template suffixes', () => {
    assert.equal(detectOperationProtocol(PAGE, opKey('abc')), 'next-action')
    assert.equal(detectOperationProtocol('/', 'POST /#next-action:abc'), 'next-action')
    assert.equal(detectOperationProtocol('/', 'next-action:abc'), 'next-action')
    assert.equal(detectOperationProtocol(`${PAGE}#next-action:abc`), 'next-action')
    assert.equal(
      detectOperationProtocol('/graphql', 'POST /graphql#gql:mutation:update'),
      'graphql',
    )
    assert.equal(detectOperationProtocol('/api/graphql'), 'graphql')
    assert.equal(detectOperationProtocol('/api/trpc/items.list'), 'trpc')
    assert.equal(detectOperationProtocol('/rpc', 'jsonrpc:items.get'), 'jsonrpc')
    assert.equal(detectOperationProtocol(PAGE, `POST ${PAGE}`), 'rest')
    assert.equal(detectOperationProtocol('/settings#section'), 'rest')
  })

  it('(d) the catalog surfaces Server Actions as a protocol family with a distinct-operation count', () => {
    const catalog = buildCompactRouteCatalog([
      { method: 'GET', pathTemplate: PAGE },
      ...ACTION_TEMPLATES,
      { method: 'POST', pathTemplate: '/', opId: 'POST /#next-action:root1' },
      { method: 'GET', pathTemplate: '/' },
    ])
    const page = catalog.find(e => e.family === '/environments/env1/surveys')
    const actions = catalog.find(e => e.family === '/environments/env1/surveys#next-action')
    assert.equal(page?.protocol, 'rest')
    assert.deepEqual(page?.methods, ['GET'], 'Server Actions are not folded into the page family')
    assert.equal(actions?.protocol, 'next-action')
    assert.equal(actions?.operationIds?.length, ACTION_IDS.length)
    assert.equal(actions?.namespace, '/environments#next-action')
    assert.equal(catalog.find(e => e.family === '/#next-action')?.namespace, '/#next-action')
    const prompt = renderRouteCatalogPrompt(catalog)
    const line = prompt
      .split('\n')
      .find(l => l.startsWith('/environments/env1/surveys#next-action |'))
    assert.ok(line?.includes('protocol=next-action | operations=3'), String(line))
    for (const id of ACTION_IDS) assert.ok(line?.includes(`next-action:${id}`))
    const pageLine = prompt.split('\n').find(l => l.startsWith('/environments/env1/surveys |'))
    assert.ok(pageLine && !pageLine.includes('protocol='), 'plain REST lines stay unchanged')
  })

  it('obligation families / namespaces / risk keep the multiplex marker from the template suffix', () => {
    const action = `${PAGE}#next-action:abc`
    assert.equal(extractRouteFamily(action, undefined), '/environments/env1/surveys#next-action')
    assert.equal(extractRouteFamily(PAGE, opKey('abc')), extractRouteFamily(action, undefined))
    assert.equal(extractApiNamespace(action, undefined), '/environments#next-action')
    const risk = (method: string, pathTemplate: string): number =>
      computeObligationRiskScore({ method, pathTemplate })
    assert.ok(risk('POST', action) > risk('GET', PAGE), 'never below a bare page read')
    assert.ok(
      risk('POST', action) >= risk('POST', '/api/v1/items/{id}'),
      'alongside API object routes',
    )
    assert.ok(risk('POST', '/#next-action:x') > risk('POST', '/'), 'above a plain page POST')
  })
})
