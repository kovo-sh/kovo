/**
 * Coding-swarm surface projection + transcript rendering (hermetic, loopback only):
 *   1. `mineRepoTestRequests` mines Rails request specs, multi-line Supertest chains, and Go httptest/table tests;
 *   2. `replayMinedTemplates` runs read -> create -> update over discovery-SPI clients, never sends DELETE / logout,
 *      and reports client budget / scope refusals and transport rejections;
 *   3. `rt.projectSurface` writes the secret-free `/surface/` directory through the runtime broker (role denials from
 *      the host ledger) in minimal, accelerated, and black-box modes; `rt.surface.read` feeds the engine bootstrap;
 *   4. `readWorkerSession` renders `repo_bash` durable transcript rows;
 *   5. `scripts/experiment-smoke.ts` accepts the surface flags in `--dry-run --json`;
 *   6. `projectCodingSurface` projects `git-priority-hints.json` (release diff + fix-commit variant siblings) from a
 *      git checkout, skips it for non-git / black-box runs, and copies a validated `ghsa-variant-leads.json` summary.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, relative } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createKovoScanRuntime,
  type RuntimePersonaWire,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  mineRepoTestRequests,
  replayMinedTemplates,
  type ReplayPersonaClient,
} from '../src/server/discovery/repo-test-request-miner.ts'
import { createScopedHttpClient } from '../src/server/discovery/surface/http.ts'
import {
  projectCodingSurface,
  readCodingSurface,
  type ProjectCodingSurfaceInput,
} from '../src/server/app/coding-surface-projector.ts'
import type {
  ExperimentManifest,
  KovoEngine,
  KovoScanRuntime,
  RuntimeSurfaceSnapshot,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { registerExperimentEngine } from '../src/server/experiments/registry.ts'
import { parseArenaArgs, runExperimentStep } from '../scripts/arena-race.ts'
import { parseSmokeArgs, runLiveSmoke } from '../scripts/experiment-smoke.ts'
import { createV9DurableTranscriptWriter } from '../src/server/engine/index.ts'
import { FactsLeadsBoard } from '../src/server/experiments/lead-coordinator/facts-leads-board.ts'
import {
  bootstrapOps,
  createSliceContext,
} from '../src/server/experiments/lead-coordinator/lead-coordinator.ts'
import { Store } from '../src/server/store.ts'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const tmpRoots: string[] = []
const tmp = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  tmpRoots.push(d)
  return d
}
after(() => tmpRoots.forEach(d => rmSync(d, { recursive: true, force: true })))

const OWNER_TOKEN = 'Bearer c38-alpha-tok-7f1e2d3c4b5a'
const MEMBER_COOKIE = 'c38-beta-cookie-9a8b7c6d5e4f'

function writeRepo(files: Record<string, string>): string {
  const repo = tmp('kovo-c38-repo-')
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(repo, dirname(rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  return repo
}

const RAILS_SPEC = `
require 'rails_helper'
RSpec.describe 'Accounts API', type: :request do
  it 'lists accounts' do
    get '/api/v1/accounts', headers: admin.create_new_auth_token
    expect(response).to have_http_status(:success)
  end
  it 'creates a conversation' do
    post "/api/v1/accounts/#{account.id}/conversations", params: { inbox_id: 1 }
  end
  it 'removes it' do
    delete "/api/v1/accounts/#{account.id}"
  end
end
`
const SUPERTEST_SPEC = `
import request from 'supertest'
describe('items', () => {
  it('creates', async () => {
    await request(app)
      .post('/api/items')
      .send({ name: 'x' })
      .expect(201)
  })
  it('reads one', async () => {
    const res = await request(app)
      .get(\`/api/items/\${item.id}?expand=1\`)
    expect(res.status).toBe(200)
  })
  it('patches', () => request(app).patch('/api/items/7').send({}))
})
`
const GO_TEST = `
package api
func TestRoutes(t *testing.T) {
  req := httptest.NewRequest("GET", "/api/health", nil)
  req2, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/settings", body)
  cases := []struct{ method, path string }{
    {method: "POST", path: "/api/teams"},
    {"GET", "/api/teams"},
  }
}
`

describe('mineRepoTestRequests', () => {
  it('mines Rails, multi-line Supertest, and Go httptest/table tests (non-test files ignored)', () => {
    const repo = writeRepo({
      'spec/requests/accounts_spec.rb': RAILS_SPEC,
      'test/items.test.ts': SUPERTEST_SPEC,
      'internal/api/routes_test.go': GO_TEST,
      // Production source: route declarations must never be mined as test requests.
      'src/server.ts': "router.get('/api/should-not-mine', handler)\n",
      'node_modules/pkg/test/x.test.js': "request(app).get('/api/vendored')\n",
    })
    const res = mineRepoTestRequests(repo)
    const keys = res.templates.map(t => `${t.method} ${t.path}`).sort()
    assert.deepEqual(keys, [
      'DELETE /api/v1/accounts/{id}',
      'GET /api/health',
      'GET /api/items/{id}',
      'GET /api/teams',
      'GET /api/v1/accounts',
      'PATCH /api/items/7',
      'POST /api/items',
      'POST /api/teams',
      'POST /api/v1/accounts/{id}/conversations',
      'PUT /api/settings',
    ])
    assert.equal(res.testFilesScanned, 3)
    assert.equal(res.truncated, false)
    assert.equal(res.unreadableDirs, 0)
    assert.equal(res.unreadableFiles, 0)
    assert.deepEqual(res.byLanguage, { ruby: 1, js: 1, go: 1, python: 0, java: 0 })
    const post = res.templates.find(t => t.method === 'POST' && t.path === '/api/items')!
    assert.equal(post.file, 'test/items.test.ts')
    assert.equal(post.line, 6, 'multi-line chain resolves to the `.post(` line')
  })

  it('reports truncation when a registered scan budget is hit', () => {
    const repo = writeRepo({
      'a.test.ts': "request(app).get('/a')\n",
      'b.test.ts': "request(app).get('/b')\n",
    })
    const res = mineRepoTestRequests(repo, {
      maxFiles: 1,
      maxFileBytes: 4096,
      maxTotalBytes: 1 << 20,
      maxDepth: 4,
      maxObligations: 1,
      maxSitesPerFile: 1,
    })
    assert.equal(res.truncated, true)
    assert.equal(res.testFilesScanned, 1)
  })

  it('never truncates silently at the depth ceiling: counts skipped subtrees and keeps mining siblings', () => {
    const repo = writeRepo({
      'a.test.ts': "request(app).get('/a')\n",
      'l1/b.test.ts': "request(app).get('/b')\n",
      'l1/l2/c.test.ts': "request(app).get('/c')\n",
      'l1/l2b/d.test.ts': "request(app).get('/d')\n",
      'z.test.ts': "request(app).get('/z')\n",
    })
    const res = mineRepoTestRequests(repo, {
      maxFiles: 100,
      maxFileBytes: 4096,
      maxTotalBytes: 1 << 20,
      maxDepth: 1,
      maxObligations: 1,
      maxSitesPerFile: 1,
    })
    assert.equal(res.truncated, true, 'a depth-skipped subtree is a truncation')
    assert.equal(res.depthTruncatedDirs, 2)
    assert.deepEqual(
      res.templates.map(t => t.path),
      ['/a', '/b', '/z'],
    )
    const shallow = mineRepoTestRequests(repo)
    assert.equal(shallow.depthTruncatedDirs, 0)
    assert.equal(shallow.truncated, false)
  })

  it('throws on an unreadable root and counts unreadable subtrees instead of erasing them', () => {
    assert.throws(
      () => mineRepoTestRequests(join(tmp('kovo-c38-none-'), 'nope')),
      /repository root is not readable/,
    )
    if (process.getuid?.() === 0) return // root bypasses directory permissions
    const repo = writeRepo({
      'a.test.ts': "request(app).get('/a')\n",
      'locked/b.test.ts': "request(app).get('/b')\n",
    })
    chmodSync(join(repo, 'locked'), 0o000)
    try {
      const res = mineRepoTestRequests(repo)
      assert.equal(res.unreadableDirs, 1)
      assert.deepEqual(
        res.templates.map(t => t.path),
        ['/a'],
      )
    } finally {
      chmodSync(join(repo, 'locked'), 0o755)
    }
  })
})

// ---- loopback fixture -----------------------------------------------------------------------------------------

interface Seen {
  method: string
  path: string
  persona: string
}
const seen: Seen[] = []
let server: Server
let base = ''

function personaOf(req: IncomingMessage): string {
  if (req.headers.authorization === OWNER_TOKEN) return 'alpha'
  if ((req.headers.cookie ?? '').includes(MEMBER_COOKIE)) return 'beta'
  return 'anon'
}

const ACCOUNTS_BODY = JSON.stringify({ accounts: [{ id: 11, name: 'north', plan: 'team' }] })
const ITEM_BODY = JSON.stringify({ item: { id: 7, name: 'widget', status: 'active' } })

before(async () => {
  server = createServer((req, res) => {
    const persona = personaOf(req)
    const path = (req.url ?? '/').split('?')[0]!
    seen.push({ method: req.method ?? '', path, persona })
    const send = (status: number, body = '{}', headers: Record<string, string> = {}): void => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(body)
    }
    if (path === '/api/accounts') {
      return persona === 'alpha' ? send(200, ACCOUNTS_BODY) : send(persona === 'beta' ? 403 : 401)
    }
    if (path === '/api/public') return send(200, ACCOUNTS_BODY)
    if (path === '/api/items' && req.method === 'POST')
      return persona === 'anon' ? send(401) : send(201, ITEM_BODY)
    if (path === '/api/items/7' && req.method === 'PATCH')
      return persona === 'alpha' ? send(200, ITEM_BODY) : send(403)
    if (path === '/api/redirect') return send(302, '', { location: '/api/redirect-target' })
    return send(404)
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => new Promise<void>(r => server.close(() => r())))

const WIRES: Record<string, RuntimePersonaWire> = {
  alpha: { tenant: 't1', role: 'admin', headers: { authorization: OWNER_TOKEN } },
  beta: { tenant: 't1', role: 'viewer', cookies: { sid: MEMBER_COOKIE } },
  anon: {},
}

/** Test transport port: persona credentials injected host-side, redirects never followed. */
function personaClient(
  persona: string,
  maxRequests: number,
  allowedOrigins = [base],
): ReplayPersonaClient {
  const wire = WIRES[persona]!
  return {
    persona,
    http: createScopedHttpClient({
      scope: { allowedOrigins },
      maxRequests,
      send: async req => {
        const cookie = Object.entries(wire.cookies ?? {})
          .map(([k, v]) => `${k}=${v}`)
          .join('; ')
        const res = await fetch(new URL(req.path, req.origin), {
          method: req.method,
          headers: { ...req.headers, ...wire.headers, ...(cookie ? { cookie } : {}) },
          body: req.body ?? undefined,
          redirect: 'manual',
        })
        return { request: req, status: res.status, headers: {}, body: await res.text() }
      },
    }),
  }
}

describe('replayMinedTemplates (discovery-SPI clients)', () => {
  it('replays read -> create -> update, skips DELETE / logout / unresolved params; transport owns redirects', async () => {
    seen.length = 0
    const res = await replayMinedTemplates({
      origin: base,
      clients: Object.keys(WIRES).map(p => personaClient(p, 100)),
      templates: [
        { method: 'PATCH', path: '/api/items/7' },
        { method: 'POST', path: '/api/items' },
        { method: 'DELETE', path: '/api/accounts' },
        { method: 'POST', path: '/api/logout' },
        { method: 'GET', path: '/users/sign_out' },
        { method: 'GET', path: '/api/items/{id}' },
        { method: 'GET', path: '/api/redirect' },
        { method: 'GET', path: '/api/accounts' },
        { method: 'GET', path: '/api/public' },
      ],
    })
    assert.equal(seen.filter(s => s.method === 'DELETE').length, 0, 'DELETE is never sent')
    assert.equal(seen.filter(s => /log.?out|sign.?out/.test(s.path)).length, 0, 'logout never sent')
    assert.equal(seen.filter(s => s.path === '/api/redirect-target').length, 0)
    assert.deepEqual(
      [...new Set(seen.map(s => s.method))],
      ['GET', 'POST', 'PATCH'],
      'safe phase order',
    )
    assert.deepEqual(res.skipped, {
      destructiveMethod: 1,
      sessionDestructive: 2,
      unresolvedParam: 1,
      budgetExhausted: 0,
      duplicate: 0,
      offScope: 0,
    })
    assert.equal(res.requestsSent, 5 * 3)
    assert.equal(res.transportErrors, 0)
    assert.deepEqual(
      res.working.map(w => `${w.method} ${w.path} ${w.personas.join(',')}`),
      [
        'GET /api/accounts alpha',
        'GET /api/public alpha,beta,anon',
        'POST /api/items alpha,beta',
        'PATCH /api/items/7 alpha',
      ],
    )
    assert.ok(!('roleDenialPairs' in res), 'pairing belongs to the host ledger, not the replay')
  })

  it('reports client budget / scope refusals and counts transport rejections', async () => {
    const res = await replayMinedTemplates({
      origin: base,
      clients: [
        personaClient('alpha', 1),
        personaClient('beta', 10, ['http://127.0.0.1:1']),
        {
          persona: 'anon',
          http: createScopedHttpClient({
            scope: { allowedOrigins: [base] },
            maxRequests: 10,
            send: async () => {
              throw new Error('transport down')
            },
          }),
        },
      ],
      templates: [
        { method: 'GET', path: '/api/public' },
        { method: 'GET', path: '/api/accounts' },
      ],
    })
    assert.equal(res.requestsSent, 1)
    assert.equal(res.skipped.budgetExhausted, 1)
    assert.equal(res.skipped.offScope, 2)
    assert.equal(res.transportErrors, 2)
  })
})

// ---- surface projection through the runtime host -------------------------------------------------------------

/** Every projected file, recursively (the live black-box harvest writes `js-bundles/<hash>.json`). */
function readSurface(dir: string): { names: string[]; bytes: string } {
  const names = readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter(e => e.isFile())
    .map(e => relative(dir, join(e.parentPath, e.name)))
    .sort()
  return { names, bytes: names.map(n => readFileSync(join(dir, n), 'utf8')).join('\n') }
}

function assertSecretFree(bytes: string): void {
  for (const secret of [OWNER_TOKEN, 'c38-alpha-tok', MEMBER_COOKIE]) {
    assert.ok(!bytes.includes(secret), `credential leaked to /surface/: ${secret}`)
  }
  assert.ok(
    !/authorization|"cookies?"|"headers"/i.test(bytes),
    'no header / cookie structures on disk',
  )
}

describe('rt.projectSurface -> rt.surface.read', () => {
  it('minimal mode writes target / personas / captured templates without credentials', async () => {
    const outDir = join(tmp('kovo-c38-surface-'), 'surface')
    const rt = createKovoScanRuntime({
      target: `${base}/app?session=${MEMBER_COOKIE}`,
      personas: WIRES,
      repoDir: writeRepo({ 'spec/x_spec.rb': RAILS_SPEC }),
      seedTemplates: [{ method: 'get', pathTemplate: '/api/accounts' }],
    })
    try {
      assert.equal(rt.surface.read(), null, 'no projection before projectSurface')
      const res = await rt.projectSurface({ outDir, mode: 'minimal', replay: true })
      assert.equal(res.mode, 'minimal')
      assert.equal(res.blackbox, false)
      assert.equal(res.mining, null, 'minimal mode never mines')
      assert.equal(res.replay, null, 'minimal mode never replays')
      assert.deepEqual(res.filesWritten.sort(), [
        'personas.json',
        'role-denials.json',
        'target.json',
        'wire-templates.json',
      ])
      assert.deepEqual(rt.surface.read(), {
        templates: [
          { method: 'GET', pathTemplate: '/api/accounts', sources: ['captured'], personas2xx: [] },
        ],
        roleDenials: [],
        testRoutes: [],
        miningCoverage: null,
        priorityHints: { focus: [], variantLeads: [] },
      })
      assertSecretFree(readSurface(outDir).bytes)
      const personas = JSON.parse(readFileSync(join(outDir, 'personas.json'), 'utf8')) as {
        personas: unknown[]
      }
      assert.deepEqual(personas.personas, [
        { name: 'alpha', tenant: 't1', role: 'admin', authenticated: true },
        { name: 'beta', tenant: 't1', role: 'viewer', authenticated: true },
        { name: 'anon', tenant: null, role: null, authenticated: false },
      ])
      assert.equal(rt.counters()['surface.projected'], 1)
    } finally {
      rt.dispose()
    }
  })

  it('accelerated mode replays through the runtime broker; role denials come from the host ledger', async () => {
    seen.length = 0
    const repo = writeRepo({
      'test/api.test.ts': `
        await request(app).get('/api/accounts')
        await request(app).get('/api/redirect')
        await request(app)
          .patch('/api/items/7')
        await request(app).delete('/api/accounts')
        await request(app).post('/api/logout')
      `,
    })
    const outDir = tmp('kovo-c38-surface-acc-')
    const rt = createKovoScanRuntime({ target: base, personas: WIRES, repoDir: repo })
    try {
      const res = await rt.projectSurface({ outDir, mode: 'accelerated', replay: true })
      assert.equal(res.blackbox, false)
      assert.ok(res.filesWritten.includes('route-sink-map.json'))
      assert.equal(res.mining?.testFilesScanned, 1)
      assert.equal(res.mining?.unreadableDirs, 0)
      assert.equal(res.replay?.skipped.destructiveMethod, 1)
      assert.equal(res.replay?.skipped.sessionDestructive, 1)
      assert.equal(seen.filter(s => s.method === 'DELETE' || s.path === '/api/logout').length, 0)
      assert.equal(
        seen.filter(s => s.path === '/api/redirect-target').length,
        0,
        'replay never follows redirects',
      )
      assert.ok(
        rt.broker.factLogCount() >= res.replay!.requestsSent,
        'every replayed exchange is fact-logged',
      )
      const counters = rt.counters()
      assert.equal(counters['surface.replay.requests_sent'], res.replay!.requestsSent)
      // Every mining ceiling and replay skip reason / phase reaches the runtime counters (none silently dropped).
      assert.equal(counters['surface.mining.oversize_skipped'], res.mining!.oversizeSkipped)
      for (const [reason, n] of Object.entries(res.replay!.skipped)) {
        assert.equal(counters[`surface.replay.skipped.${reason}`], n, reason)
      }
      assert.equal(counters['surface.replay.skipped.destructiveMethod'], 1)
      for (const p of res.replay!.phases) {
        assert.equal(counters[`surface.replay.phase.${p.phase}.templates`], p.templates, p.phase)
      }
      // The broker carries exactly the replay plus the anonymous live black-box harvest (Layer 3), nothing else.
      assert.equal(
        counters['broker.exchanges'],
        res.replay!.requestsSent + counters['surface.blackbox.harvest_exchanges']!,
      )

      const snap = rt.surface.read()!
      const denials = snap.roleDenials.map(
        d => `${d.method} ${d.path} ${d.allowedPersona}/${d.deniedPersona}=${d.deniedStatus}`,
      )
      assert.ok(denials.includes('GET /api/accounts alpha/beta=403'), denials.join('\n'))
      assert.ok(denials.includes('PATCH /api/items/7 alpha/beta=403'), denials.join('\n'))
      assert.equal(res.roleDenialPairs, snap.roleDenials.length)
      assert.equal(
        rt.vault.roleDenialCount(),
        snap.roleDenials.length,
        'one authoritative pairing (the ledger)',
      )
      // Replay evidence survives read-back: provenance + 2xx personas per template and per test route.
      const snapAccounts = snap.templates.find(
        t => t.method === 'GET' && t.pathTemplate === '/api/accounts',
      )!
      assert.deepEqual(snapAccounts.sources, ['repo_test', 'replay_2xx'])
      assert.deepEqual(snapAccounts.personas2xx, ['alpha'])
      const routeAccounts = snap.testRoutes.find(
        r => r.method === 'GET' && r.path === '/api/accounts',
      )!
      assert.equal(routeAccounts.occurrences, 1)
      assert.deepEqual(routeAccounts.live2xxPersonas, ['alpha'])
      assert.deepEqual(snap.miningCoverage, {
        stacks: snap.miningCoverage!.stacks,
        truncated: false,
        depthTruncatedDirs: 0,
        oversizeSkipped: res.mining!.oversizeSkipped,
        unreadableDirs: 0,
        unreadableFiles: 0,
      })
      assert.equal(snap.miningCoverage!.stacks.js, 1)
      assert.deepEqual(
        snap.testRoutes.map(r => `${r.method} ${r.path} ${r.testFile}:${r.line}`),
        [
          'DELETE /api/accounts test/api.test.ts:6',
          'GET /api/accounts test/api.test.ts:2',
          'PATCH /api/items/7 test/api.test.ts:5',
          'POST /api/logout test/api.test.ts:7',
          'GET /api/redirect test/api.test.ts:3',
        ],
      )
      const wire = JSON.parse(readFileSync(join(outDir, 'wire-templates.json'), 'utf8')) as {
        templates: Array<{
          method: string
          pathTemplate: string
          sources: string[]
          personas2xx?: string[]
        }>
      }
      const accounts = wire.templates.find(
        t => t.pathTemplate === '/api/accounts' && t.method === 'GET',
      )!
      assert.deepEqual(accounts.sources, ['repo_test', 'replay_2xx'])
      assert.deepEqual(accounts.personas2xx, ['alpha'])
      assertSecretFree(readSurface(outDir).bytes)

      // Engine consumer: the lead-coordinator bootstrap reads the projection back through `rt.surface`.
      const board = new FactsLeadsBoard()
      try {
        const ops = await bootstrapOps(createSliceContext(rt, board, base))
        assert.ok(ops.has('PATCH /api/items/7'), 'projected templates seed the route map')
        const facts = board.readSince(0)
        assert.ok(
          facts.some(
            f =>
              f.kind === 'role_denial_pair' &&
              f.opId === 'GET /api/accounts' &&
              f.persona === 'beta',
          ),
        )
        const notes = facts
          .filter(f => f.kind === 'repo_fact')
          .map(f => `${f.opId ?? '-'} ${f.note}`)
        assert.ok(
          notes.some(n =>
            n.startsWith('PATCH /api/items/7 tested_in=test/api.test.ts:5 occurrences=1'),
          ),
          notes.join('\n'),
        )
        assert.ok(
          notes.includes('GET /api/accounts live_2xx=alpha sources=repo_test+replay_2xx'),
          notes.join('\n'),
        )
        assert.ok(
          notes.includes(
            'GET /api/accounts tested_in=test/api.test.ts:2 occurrences=1 live_2xx=alpha',
          ),
          notes.join('\n'),
        )
        assert.ok(notes.includes('- test_stacks=js:1 mining_complete'), notes.join('\n'))
        assert.equal(
          [...ops.keys()][0],
          'GET /api/accounts',
          'replay-confirmed templates seed the route map first',
        )
      } finally {
        board.dispose()
      }
    } finally {
      rt.dispose()
    }
  })

  it('black-box mode (repoDir: null) projects host-captured templates only and never mines', async () => {
    const outDir = tmp('kovo-c38-surface-bb-')
    const rt = createKovoScanRuntime({
      target: base,
      personas: WIRES,
      seedTemplates: [{ method: 'GET', pathTemplate: `/api/x?token=${MEMBER_COOKIE}` }],
    })
    try {
      const res = await rt.projectSurface({ outDir, mode: 'accelerated', replay: true })
      assert.equal(res.blackbox, true)
      assert.equal(res.mining, null)
      assert.equal(res.replay, null)
      assert.ok(!res.filesWritten.includes('route-sink-map.json'))
      assert.deepEqual(rt.surface.read()?.templates, [
        { method: 'GET', pathTemplate: '/api/x', sources: ['captured'], personas2xx: [] },
      ])
      assert.equal(rt.surface.read()?.miningCoverage, null)
      assertSecretFree(readSurface(outDir).bytes)
    } finally {
      rt.dispose()
    }
  })

  it('fails fast on an unreadable repository root and on a malformed projection', async () => {
    const rt = createKovoScanRuntime({
      target: base,
      personas: WIRES,
      repoDir: join(tmp('kovo-c38-gone-'), 'missing'),
    })
    try {
      await assert.rejects(
        rt.projectSurface({
          outDir: tmp('kovo-c38-surface-x-'),
          mode: 'accelerated',
          replay: false,
        }),
        /repository root is not readable/,
      )
      assert.equal(rt.surface.read(), null)
    } finally {
      rt.dispose()
    }
    const dir = tmp('kovo-c38-surface-bad-')
    writeFileSync(
      join(dir, 'target.json'),
      JSON.stringify({ schema: 'kovo-coding-surface/v1', mode: 'minimal' }),
    )
    writeFileSync(
      join(dir, 'wire-templates.json'),
      JSON.stringify({ schema: 'kovo-coding-surface/v1', templates: [{}] }),
    )
    assert.throws(() => readCodingSurface(dir), /'method' must be a string/)
    writeFileSync(
      join(dir, 'wire-templates.json'),
      JSON.stringify({
        schema: 'kovo-coding-surface/v1',
        templates: [{ method: 'GET', pathTemplate: '/x', sources: ['guessed'], personas2xx: [] }],
      }),
    )
    assert.throws(() => readCodingSurface(dir), /'sources' must list known template sources/)
  })
})

// ---- worker-session-reader -------------------------------------------------------------------------------------

describe('readWorkerSession repo_bash rendering', () => {
  it('renders repo_bash turns with first command line, cwd, exit status, and no secrets', async () => {
    const dataDir = tmp('kovo-c38-reader-')
    const origin = 'http://127.0.0.1:49996'
    await withEnv({ KOVO_DATA_DIR: dataDir, KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const storage = new Store(dataDir)
      try {
        const setup = await setupApprovedRun(storage, {
          environment: 'local-lab',
          seeds: [origin],
          tier: 2,
        })
        const run = storage.run(setup.runId)
        const assignment = storage.makeWorker(
          run,
          'investigation',
          run.candidates[0],
          'Repo',
          'repo_bash render',
        )
        const writer = createV9DurableTranscriptWriter({
          directory: storage.directory,
          sessionId: assignment.sessionId,
        })
        // Structured repo_bash result shape the reader parses (`exit_code`).
        const ok = (exit: number) =>
          JSON.stringify({
            tool: 'repo_bash',
            ok: exit === 0,
            exit_code: exit,
            timed_out: false,
            truncated: false,
            stdout: '3',
            stderr: '',
          })
        writer.recordTurn({
          assetId: 'a',
          branchId: 'b',
          turn: 1,
          turnsExecuted: 1,
          text: 'repo map',
          entries: [
            {
              callId: 'b1',
              tool: 'repo_bash',
              arguments: { command: 'rg -l "router" src | wc -l', cwd: 'app' },
              result: ok(0),
            },
            {
              callId: 'b2',
              tool: 'repo_bash',
              arguments: { command: `grep -rn x . --cookie sid=${MEMBER_COOKIE}\nhead -5` },
              result: ok(1),
            },
            {
              callId: 'b3',
              tool: 'repo_bash',
              arguments: { command: 'ls' },
              result: 'Tool repo_bash error: executor unavailable',
              isError: true,
            },
          ],
        })
        await writer.close()
        const tools = readWorkerSession(storage, setup.runId, assignment.id).turns[0]!.tools
        const by = (id: string) => tools.find(t => t.id === id)!
        assert.equal(by('b1').argsPreview, '$ rg -l "router" src | wc -l in app → exit 0')
        assert.equal(by('b1').status, 'ok')
        assert.equal(by('b2').argsPreview, '$ grep -rn x . --cookie [redacted] (+1 lines) → exit 1')
        assert.equal(by('b2').status, 'error')
        assert.ok(!JSON.stringify(by('b2')).includes(MEMBER_COOKIE))
        assert.equal(by('b3').argsPreview, '$ ls → exit ?')
        assert.equal(by('b3').status, 'error')
      } finally {
        storage.close()
      }
    })
  })
})

// ---- experiment-smoke CLI --------------------------------------------------------------------------------------

describe('experiment-smoke surface flags', () => {
  const smoke = (args: string[]) =>
    spawnSync(process.execPath, ['scripts/experiment-smoke.ts', ...args], {
      cwd: ROOT,
      encoding: 'utf8',
    })

  it('--engine lead-coordinator --surface-mode accelerated --dry-run --json exits 0 with the surface plan', () => {
    const res = smoke([
      '--engine',
      'lead-coordinator',
      '--surface-mode',
      'accelerated',
      '--dry-run',
      '--json',
    ])
    assert.equal(res.status, 0, res.stderr)
    const plan = JSON.parse(res.stdout) as {
      surface: { mode: string; blackbox: boolean }
      surfaceProjection: unknown
    }
    assert.equal(plan.surface.mode, 'accelerated')
    assert.equal(plan.surface.blackbox, true)
    assert.equal(plan.surfaceProjection, null)
  })

  it('--surface-dir projects the surface on dry-run (no replay) with --repo-dir/--data-dir/--personas-json', () => {
    const repo = writeRepo({ 'spec/x_spec.rb': RAILS_SPEC })
    const dir = tmp('kovo-c38-smoke-')
    const personasJson = join(dir, 'personas.json')
    writeFileSync(
      personasJson,
      JSON.stringify({ alpha: { headers: { authorization: OWNER_TOKEN }, role: 'admin' } }),
    )
    const surfaceDir = join(dir, 'surface')
    const res = smoke([
      ...[
        '--engine',
        'lead-coordinator',
        '--target',
        'http://127.0.0.1:9',
        '--surface-mode',
        'accelerated',
      ],
      ...[
        '--repo-dir',
        repo,
        '--data-dir',
        dir,
        '--personas-json',
        personasJson,
        '--surface-dir',
        surfaceDir,
      ],
      ...['--dry-run', '--json'],
    ])
    assert.equal(res.status, 0, res.stderr)
    const plan = JSON.parse(res.stdout) as {
      dataDir: string
      repoDir: string
      surfaceProjection: {
        templatesProjected: number
        replay: unknown
        mining: { testFilesScanned: number }
      }
    }
    assert.equal(plan.repoDir, repo)
    assert.equal(plan.dataDir, dir)
    assert.equal(plan.surfaceProjection.replay, null, 'dry-run never replays against the target')
    assert.equal(plan.surfaceProjection.mining.testFilesScanned, 1)
    assert.equal(plan.surfaceProjection.templatesProjected, 3)
    assertSecretFree(readSurface(surfaceDir).bytes)
  })

  it('rejects an unknown --surface-mode as a usage error', () => {
    const res = smoke(['--engine', 'lead-coordinator', '--surface-mode', 'turbo', '--dry-run'])
    assert.equal(res.status, 2)
    assert.match(res.stderr, /--surface-mode must be one of minimal, accelerated/)
  })
})

// ---- scored arena cells + smoke temp-dir hygiene ---------------------------------------------------------------

describe('projection wiring in scored runs', () => {
  const snapshots: (RuntimeSurfaceSnapshot | null)[] = []
  const register = (id: string, onRun: (rt: KovoScanRuntime) => void): void => {
    const manifest: ExperimentManifest = {
      id,
      owner: 'arena-team',
      createdAt: '2026-11-07T00:00:00Z',
      hypothesis: 'h',
      winMetric: 'confirmed at 0 twin FP',
      killCriterion: 'no lift',
      status: 'active',
    }
    const engine: KovoEngine = {
      id,
      experimental: true,
      async run(rt, cfg) {
        onRun(rt)
        return {
          engineId: id,
          target: cfg.target,
          confirmedCount: 0,
          nonAuthzConfirmedCount: 0,
          confirmedByOracle: {},
          distinct2xxOps: 0,
          twoXxRate: 0,
          turnsUsed: 0,
          spendUsd: 0,
          elapsedSec: rt.telemetry.elapsedSec(),
        }
      },
    }
    registerExperimentEngine(manifest, engine)
  }
  register('surface-probe-arena', rt => snapshots.push(rt.surface.read()))
  register('surface-probe-smoke', () => {})

  const leaked = (dir: string, prefix: string): string[] =>
    readdirSync(dir).filter(n => n.startsWith(prefix))

  it('runExperimentStep projects /surface/ before the engine runs (rt.surface.read() is live) and removes it', async () => {
    const isolatedTmp = tmp('kovo-c38-arena-tmp-')
    const dir = tmp('kovo-c38-arena-')
    const personasJson = join(dir, 'personas.json')
    writeFileSync(personasJson, JSON.stringify(WIRES))
    const templatesJson = join(dir, 'templates.json')
    writeFileSync(templatesJson, JSON.stringify([{ method: 'GET', pathTemplate: '/api/accounts' }]))
    const repo = writeRepo({ 'test/api.test.ts': "await request(app).get('/api/public')\n" })
    const opts = {
      ...parseArenaArgs(['--engines', 'surface-probe-arena', '--apps', 'loop']),
      targetUrls: { loop: base },
      repoDir: repo,
      personasJson,
      templatesJson,
      noLlm: true,
    }
    snapshots.length = 0
    const env = withEnv({ TMPDIR: isolatedTmp })
    try {
      const step = {
        engineId: 'surface-probe-arena',
        target: 'loop',
        role: 'app' as const,
        node: null,
        budgetUsd: 0.01,
        benchCmd: null,
      }
      const res = await runExperimentStep(step, opts)
      assert.equal(res.engineId, 'surface-probe-arena')
    } finally {
      env[Symbol.dispose]()
    }
    assert.equal(snapshots.length, 1)
    const snap = snapshots[0]
    assert.ok(snap, 'rt.surface.read() must return the projection inside runExperimentStep')
    assert.ok(snap.templates.some(t => t.pathTemplate === '/api/accounts'))
    assert.ok(
      snap.testRoutes.some(r => r.path === '/api/public' && r.testFile === 'test/api.test.ts'),
    )
    assert.deepEqual(
      leaked(isolatedTmp, 'kovo-arena-surface-'),
      [],
      'per-cell projection dir removed',
    )
    assert.deepEqual(readdirSync(repo), ['test'], 'projection never written into --repo-dir')
  })

  it('runLiveSmoke without --surface-dir leaves zero temp projection dirs (main + twin)', async () => {
    const isolatedTmp = tmp('kovo-c38-smoke-tmp-')
    const env = withEnv({ TMPDIR: isolatedTmp })
    try {
      const { telemetry, errors } = await runLiveSmoke({
        ...parseSmokeArgs(['--engine', 'surface-probe-smoke', '--target', base]),
        twin: base,
      })
      assert.deepEqual(errors, [])
      assert.equal(telemetry.exitCode, 0)
    } finally {
      env[Symbol.dispose]()
    }
    assert.deepEqual(leaked(isolatedTmp, 'kovo-smoke-surface-'), [])
  })
})

// ---- git priority hints + pre-computed variant leads -----------------------------------------------------------

const GIT_FIXTURE_ENV = {
  ...process.env,
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_AUTHOR_NAME: 'fixture',
  GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
  GIT_COMMITTER_NAME: 'fixture',
  GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
}

function gitFixture(dir: string, ...args: string[]): void {
  const res = spawnSync('git', ['-C', dir, ...args], { env: GIT_FIXTURE_ENV, encoding: 'utf8' })
  assert.equal(res.status, 0, `git ${args[0]} failed`)
}

const SCOPE_IMPORT = "import { scopeToOwner } from '../shared/scope-helper'\n"

/** Tag v1.0.0, then a structured fix commit on one filter (unedited sibling shares its import), then a new route. */
function writeGitRepo(): string {
  const repo = writeRepo({
    'src/shared/scope-helper.ts': 'export const scopeToOwner = (q: unknown) => q\n',
    'src/filters/contacts-filter.ts': `${SCOPE_IMPORT}export const contacts = 1\n`,
    'src/filters/conversations-filter.ts': `${SCOPE_IMPORT}export const conversations = 1\n`,
  })
  gitFixture(repo, 'init', '-q', '-b', 'main')
  gitFixture(repo, 'add', '-A')
  gitFixture(repo, 'commit', '-q', '-m', 'chore: initial import')
  gitFixture(repo, 'tag', 'v1.0.0')
  writeFileSync(
    join(repo, 'src/filters/contacts-filter.ts'),
    `${SCOPE_IMPORT}export function contacts(q: unknown) {\n  return scopeToOwner(q)\n}\n`,
  )
  gitFixture(repo, 'add', '-A')
  gitFixture(repo, 'commit', '-q', '-m', 'fix(filters): apply owner scope to contact listing')
  mkdirSync(join(repo, 'src/routes'), { recursive: true })
  writeFileSync(join(repo, 'src/routes/reports.controller.ts'), 'export const reports = []\n')
  gitFixture(repo, 'add', '-A')
  gitFixture(repo, 'commit', '-q', '-m', 'feat: reports listing')
  return repo
}

const LEAD_ROW = {
  rank: 1,
  score: 7.5,
  status: 'unpatched',
  sibling: 'src/filters/conversations-filter.ts',
  sibling_layer: 'filter',
  patched_file: 'src/filters/contacts-filter.ts',
  advisory_id: 'GHSA-2c3f-4g5h-6j7m',
  source: 'advisory',
  severity: 'high',
  cve_id: null,
  fix_commit: 'abcdef012345',
  reasons: ['shares-helper'],
  shared_imports: ['../shared/scope-helper'],
  shared_helpers: ['scopeToOwner'],
  helper_categories: ['scope'],
  missing_fix_tokens: ['scopeToOwner'],
  present_fix_tokens: [],
  hint: `free-text hint ${MEMBER_COOKIE}`,
}

function writeLeads(
  leads: readonly Record<string, unknown>[],
  schema = 'kovo-ghsa-variant-leads/v1',
): string {
  const path = join(tmp('kovo-c38-leads-'), 'ghsa-variant-leads.json')
  writeFileSync(
    path,
    JSON.stringify({
      schema,
      repo: 'owner/name',
      summary: { leads: leads.length },
      leads,
      advisories: [{ id: 'GHSA-2c3f-4g5h-6j7m', summary: 'advisory free text' }],
    }),
  )
  return path
}

function surfaceInput(over: Partial<ProjectCodingSurfaceInput>): ProjectCodingSurfaceInput {
  return {
    outDir: join(tmp('kovo-c38-prio-'), 'surface'),
    targetUrl: 'http://127.0.0.1:9/app',
    allowedOrigins: [],
    personas: [{ name: 'beta', tenant: 't1', role: 'viewer', cookies: { sid: MEMBER_COOKIE } }],
    repoDir: null,
    mode: 'minimal',
    capturedWireTemplates: [],
    readRoleDenials: () => [],
    ...over,
  }
}

const readJson = (dir: string, name: string): Record<string, unknown> =>
  JSON.parse(readFileSync(join(dir, name), 'utf8')) as Record<string, unknown>

describe('projectCodingSurface priority hints', () => {
  it('projects release-diff focus + fix-commit variant siblings and a validated variant-leads summary', async () => {
    const input = surfaceInput({
      repoDir: writeGitRepo(),
      variantLeadsPath: writeLeads([LEAD_ROW]),
    })
    const res = await projectCodingSurface(input)
    assert.ok(res.filesWritten.includes('git-priority-hints.json'))
    assert.ok(res.filesWritten.includes('ghsa-variant-leads.json'))
    assert.equal(res.gitPriority?.written, true)
    assert.equal(res.gitPriority?.releaseDiffReason, null)
    assert.equal(res.gitPriority?.fixVariantsReason, null)
    assert.ok((res.gitPriority?.fixCommits ?? 0) >= 1)
    assert.deepEqual(res.variantLeads, { leads: 1, unpatchedLeads: 1 })

    const hints = readJson(input.outDir, 'git-priority-hints.json') as {
      schema: string
      advisory: boolean
      releaseDiff: { sinceRef: string; sinceRefSource: string; files: { path: string }[] }
      fixVariants: { siblings: { path: string; fixedPaths: string[] }[] }
      focus: string[]
    }
    assert.equal(hints.schema, 'kovo.git-priority-hints/v1')
    assert.equal(hints.advisory, true)
    assert.equal(hints.releaseDiff.sinceRef, 'refs/tags/v1.0.0')
    assert.equal(hints.releaseDiff.sinceRefSource, 'previous_tag')
    const diffPaths = hints.releaseDiff.files.map(f => f.path)
    assert.ok(diffPaths.includes('src/routes/reports.controller.ts'))
    assert.ok(diffPaths.includes('src/filters/contacts-filter.ts'))
    const sibling = hints.fixVariants.siblings.find(
      s => s.path === 'src/filters/conversations-filter.ts',
    )
    assert.deepEqual(sibling?.fixedPaths, ['src/filters/contacts-filter.ts'])
    assert.ok(hints.focus.includes('src/filters/conversations-filter.ts'))
    assert.equal(res.gitPriority?.releaseDiffFiles, hints.releaseDiff.files.length)
    assert.equal(res.gitPriority?.focus, hints.focus.length)

    const leads = readJson(input.outDir, 'ghsa-variant-leads.json') as {
      summary: unknown
      leads: Record<string, unknown>[]
    }
    assert.deepEqual(leads.summary, { leads: 1, unpatchedLeads: 1 })
    assert.equal(leads.leads[0]?.sibling, 'src/filters/conversations-filter.ts')
    assert.equal(leads.leads[0]?.advisoryId, 'GHSA-2c3f-4g5h-6j7m')
    assert.equal('hint' in (leads.leads[0] ?? {}), false, 'free-text hints are never projected')

    const target = readJson(input.outDir, 'target.json')
    assert.deepEqual(target.priorityHints, {
      gitPriorityHints: {
        releaseDiffFiles: hints.releaseDiff.files.length,
        variantSiblings: hints.fixVariants.siblings.length,
      },
      ghsaVariantLeads: 1,
    })
    const bytes = readSurface(input.outDir).bytes
    assert.ok(!bytes.includes(MEMBER_COOKIE) && !bytes.includes('free text'))
    const snapshot = readCodingSurface(input.outDir)
    assert.deepEqual(snapshot.templates, [])
    assert.deepEqual(snapshot.priorityHints, {
      focus: hints.focus,
      variantLeads: [
        {
          sibling: 'src/filters/conversations-filter.ts',
          patchedFile: 'src/filters/contacts-filter.ts',
          status: 'unpatched',
          score: 7.5,
        },
      ],
    })
  })

  it('rt.projectSurface carries sinceRef / variantLeadsPath, records telemetry, and seeds the lead-coordinator', async () => {
    const outDir = join(tmp('kovo-c38-prio-rt-'), 'surface')
    const rt = createKovoScanRuntime({ target: base, personas: WIRES, repoDir: writeGitRepo() })
    try {
      const res = await rt.projectSurface({
        outDir,
        mode: 'minimal',
        replay: false,
        sinceRef: 'v1.0.0',
        variantLeadsPath: writeLeads([LEAD_ROW]),
      })
      const hints = readJson(outDir, 'git-priority-hints.json') as {
        releaseDiff: { sinceRefSource: string }
        focus: string[]
      }
      assert.equal(hints.releaseDiff.sinceRefSource, 'explicit')
      assert.deepEqual(res.variantLeads, { leads: 1, unpatchedLeads: 1 })
      const c = rt.counters()
      assert.equal(c['surface.git_priority.projected'], 1)
      assert.equal(c['surface.git_priority.focus'], hints.focus.length)
      assert.equal(c['surface.git_priority.release_diff_files'], res.gitPriority?.releaseDiffFiles)
      assert.equal(c['surface.git_priority.truncated'] ?? 0, res.gitPriority?.truncated)
      assert.equal(c['surface.variant_leads.leads'], 1)
      assert.equal(c['surface.variant_leads.unpatched'], 1)
      assert.deepEqual(rt.surface.read()?.priorityHints.focus, hints.focus)

      const board = new FactsLeadsBoard()
      try {
        await bootstrapOps(createSliceContext(rt, board, base))
        const facts = board.readSince(0).filter(f => f.kind === 'repo_fact')
        const notes = facts.map(f => f.note ?? '')
        hints.focus.forEach((file, i) =>
          assert.ok(notes.includes(`priority_focus=${file} rank=${i + 1}`), notes.join('\n')),
        )
        const lead = facts.find(f => f.note?.startsWith('variant_lead '))
        assert.equal(
          lead?.note,
          'variant_lead sibling=src/filters/conversations-filter.ts patched=src/filters/contacts-filter.ts' +
            ' status=unpatched score=7.5',
        )
        assert.equal(lead?.priority, 'high')
      } finally {
        board.dispose()
      }
    } finally {
      rt.dispose()
    }
  })

  it('records structured skip reasons for a non-git repo and fails closed on a corrupted priority doc', async () => {
    const outDir = join(tmp('kovo-c38-prio-nogit-'), 'surface')
    const rt = createKovoScanRuntime({
      target: base,
      personas: WIRES,
      repoDir: writeRepo({ 'src/a.ts': 'export {}\n' }),
    })
    try {
      await rt.projectSurface({ outDir, mode: 'minimal', replay: false })
      const c = rt.counters()
      assert.equal(c['surface.git_priority.projected'], undefined)
      assert.equal(c['surface.git_priority.release_diff_reason.not_a_git_repo'], 1)
      assert.equal(c['surface.git_priority.fix_variants_reason.not_a_git_repo'], 1)
      assert.equal(c['surface.variant_leads.projected'], undefined)
      assert.deepEqual(rt.surface.read()?.priorityHints, { focus: [], variantLeads: [] })
    } finally {
      rt.dispose()
    }

    const input = surfaceInput({
      repoDir: writeGitRepo(),
      variantLeadsPath: writeLeads([LEAD_ROW]),
    })
    await projectCodingSurface(input)
    writeFileSync(join(input.outDir, 'ghsa-variant-leads.json'), JSON.stringify({ schema: 'x' }))
    assert.throws(() => readCodingSurface(input.outDir), /is not a kovo-ghsa-variant-leads\/v1/)
    writeFileSync(join(input.outDir, 'git-priority-hints.json'), JSON.stringify({ focus: [] }))
    assert.throws(() => readCodingSurface(input.outDir), /is not a kovo.git-priority-hints\/v1/)
  })

  it('redacts priority docs structurally: escaped quotes and JSON-token persona secrets keep valid JSON', async () => {
    const quoted = 'const password = "secret-val";'
    const input = surfaceInput({
      personas: [
        {
          name: 'beta',
          tenant: 't1',
          role: 'viewer',
          cookies: { sid: 'secret-val', flag: 'true' },
        },
        { name: 'gamma', tenant: 't2', role: 'viewer', headers: { 'x-mode': 'null' } },
      ],
      variantLeadsPath: writeLeads([
        { ...LEAD_ROW, advisory_id: null, missing_fix_tokens: [quoted, 'plain\\"quote'] },
      ]),
    })
    const res = await projectCodingSurface(input)
    assert.deepEqual(res.variantLeads, { leads: 1, unpatchedLeads: 1 })
    const raw = readFileSync(join(input.outDir, 'ghsa-variant-leads.json'), 'utf8')
    assert.ok(!raw.includes('secret-val'))
    const doc = JSON.parse(raw) as {
      advisory: unknown
      leads: { advisoryId: unknown; score: unknown; missingFixTokens: string[] }[]
    }
    // Shared redactJsonValue: a boolean leaf equal to a persona secret becomes the placeholder; null stays typed.
    assert.equal(doc.advisory, '[redacted]')
    assert.equal(doc.leads[0]?.advisoryId, null)
    assert.equal(typeof doc.leads[0]?.score, 'number')
    const [assignment, escaped] = doc.leads[0]?.missingFixTokens ?? []
    assert.match(assignment ?? '', /^const .*\[redacted\];$/)
    assert.equal(escaped, 'plain\\"quote')
  })

  it('honours an explicit sinceRef', async () => {
    const input = surfaceInput({ repoDir: writeGitRepo(), sinceRef: 'v1.0.0' })
    const res = await projectCodingSurface(input)
    assert.equal(res.variantLeads, null)
    const hints = readJson(input.outDir, 'git-priority-hints.json') as {
      releaseDiff: { sinceRefSource: string }
    }
    assert.equal(hints.releaseDiff.sinceRefSource, 'explicit')
    const manifest = readJson(input.outDir, 'target.json').priorityHints as Record<string, unknown>
    assert.notEqual(manifest.gitPriorityHints, null)
    assert.equal(manifest.ghsaVariantLeads, null)
  })

  it('skips git hints for non-git and black-box runs; reads KOVO_VARIANT_LEADS_PATH; fails closed on bad leads', async () => {
    const plain = surfaceInput({ repoDir: writeRepo({ 'src/a.ts': 'export {}\n' }) })
    const plainRes = await projectCodingSurface(plain)
    assert.equal(plainRes.gitPriority?.written, false)
    assert.equal(plainRes.gitPriority?.releaseDiffReason, 'not_a_git_repo')
    assert.ok(!plainRes.filesWritten.includes('git-priority-hints.json'))
    assert.deepEqual(readJson(plain.outDir, 'target.json').priorityHints, {
      gitPriorityHints: null,
      ghsaVariantLeads: null,
    })

    const bb = surfaceInput({})
    const env = withEnv({
      KOVO_VARIANT_LEADS_PATH: writeLeads([LEAD_ROW, { ...LEAD_ROW, status: 'likely-patched' }]),
    })
    try {
      const bbRes = await projectCodingSurface(bb)
      assert.equal(bbRes.gitPriority, null)
      assert.deepEqual(bbRes.variantLeads, { leads: 2, unpatchedLeads: 1 })
      assert.deepEqual(bbRes.filesWritten.sort(), [
        'ghsa-variant-leads.json',
        'personas.json',
        'role-denials.json',
        'target.json',
        'wire-templates.json',
      ])
    } finally {
      env[Symbol.dispose]()
    }

    const missing = join(tmp('kovo-c38-leads-gone-'), 'ghsa-variant-leads.json')
    await assert.rejects(
      projectCodingSurface(surfaceInput({ variantLeadsPath: missing })),
      /not a readable file/,
    )
    await assert.rejects(
      projectCodingSurface(surfaceInput({ variantLeadsPath: writeLeads([LEAD_ROW], 'other/v1') })),
      /is not a kovo-ghsa-variant-leads\/v1 document/,
    )
    await assert.rejects(
      projectCodingSurface(
        surfaceInput({ variantLeadsPath: writeLeads([{ ...LEAD_ROW, sibling: '../outside.ts' }]) }),
      ),
      /'sibling' must be a repo-relative path/,
    )
    await assert.rejects(
      projectCodingSurface(
        surfaceInput({ variantLeadsPath: writeLeads([{ ...LEAD_ROW, score: 'high' }]) }),
      ),
      /'score' must be a finite number/,
    )
  })
})
