/**
 * Coding-swarm surface projection + transcript rendering (hermetic, loopback only):
 *   1. `mineRepoTestRequests` mines Rails request specs, multi-line Supertest chains, and Go httptest/table tests;
 *   2. `replayMinedTemplates` runs read -> create -> update, never sends DELETE / logout, keeps `redirect: 'manual'`,
 *      and captures live 2xx vs 401/403 persona pairs;
 *   3. `projectCodingSurface` writes the secret-free `/surface/` directory in minimal, accelerated, and black-box modes;
 *   4. `readWorkerSession` renders `bash` + `kovo-prove` durable transcript rows;
 *   5. `scripts/experiment-smoke.ts` accepts the surface flags in `--dry-run --json`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  mineRepoTestRequests,
  replayMinedTemplates,
} from '../src/server/discovery/repo-test-request-miner.ts'
import { projectCodingSurface } from '../src/server/engine/coding-swarm/surface-projector.ts'
import { createV9DurableTranscriptWriter } from '../src/server/engine/index.ts'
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

before(async () => {
  server = createServer((req, res) => {
    const persona = personaOf(req)
    const path = (req.url ?? '/').split('?')[0]!
    seen.push({ method: req.method ?? '', path, persona })
    const send = (status: number, headers: Record<string, string> = {}): void => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end('{}')
    }
    if (path === '/api/accounts')
      return send(persona === 'alpha' ? 200 : persona === 'beta' ? 403 : 401)
    if (path === '/api/public') return send(200)
    if (path === '/api/items' && req.method === 'POST') return send(persona === 'anon' ? 401 : 201)
    if (path === '/api/items/7' && req.method === 'PATCH')
      return send(persona === 'alpha' ? 200 : 403)
    if (path === '/api/redirect') return send(302, { location: '/api/redirect-target' })
    return send(404)
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => new Promise<void>(r => server.close(() => r())))

const PERSONAS = [
  { name: 'alpha', tenant: 't1', role: 'admin', headers: { authorization: OWNER_TOKEN } },
  { name: 'beta', tenant: 't1', role: 'viewer', cookies: { sid: MEMBER_COOKIE } },
  { name: 'anon' },
]

describe('replayMinedTemplates', () => {
  it('replays read -> create -> update, skips DELETE / logout / unresolved params, never follows redirects', async () => {
    seen.length = 0
    const res = await replayMinedTemplates({
      baseUrl: base,
      personas: PERSONAS,
      maxRequests: 100,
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
    assert.equal(
      seen.filter(s => /log.?out|sign.?out/.test(s.path)).length,
      0,
      'logout routes are never sent',
    )
    assert.equal(
      seen.filter(s => s.path === '/api/redirect-target').length,
      0,
      "redirect: 'manual'",
    )
    const order = [...new Set(seen.map(s => s.method))]
    assert.deepEqual(order, ['GET', 'POST', 'PATCH'], 'safe phase order')
    assert.deepEqual(res.skipped, {
      destructiveMethod: 1,
      sessionDestructive: 2,
      unresolvedParam: 1,
      budgetExhausted: 0,
      offOrigin: 0,
    })
    assert.equal(res.requestsSent, 5 * PERSONAS.length)
    assert.deepEqual(
      res.working.map(w => `${w.method} ${w.path} ${w.personas.join(',')}`),
      [
        'GET /api/accounts alpha',
        'GET /api/public alpha,beta,anon',
        'POST /api/items alpha,beta',
        'PATCH /api/items/7 alpha',
      ],
    )
    const pairs = res.roleDenialPairs.map(
      p =>
        `${p.method} ${p.path} ${p.allowedPersona}=${p.allowedStatus}/${p.deniedPersona}=${p.deniedStatus}`,
    )
    assert.ok(pairs.includes('GET /api/accounts alpha=200/beta=403'), pairs.join('\n'))
    assert.ok(pairs.includes('GET /api/accounts alpha=200/anon=401'))
    assert.ok(pairs.includes('PATCH /api/items/7 alpha=200/beta=403'))
    assert.ok(!pairs.some(p => p.includes('/api/public')))
  })

  it('stops at the physical request budget and reports it', async () => {
    const res = await replayMinedTemplates({
      baseUrl: base,
      personas: PERSONAS,
      maxRequests: 4,
      templates: [
        { method: 'GET', path: '/api/public' },
        { method: 'GET', path: '/api/accounts' },
      ],
    })
    assert.equal(res.requestsSent, 3)
    assert.equal(res.skipped.budgetExhausted, 1)
  })
})

// ---- surface projection ---------------------------------------------------------------------------------------

function readSurface(dir: string): { names: string[]; bytes: string } {
  const names = readdirSync(dir).sort()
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

describe('projectCodingSurface', () => {
  it('minimal mode writes target / personas / captured templates without credentials', async () => {
    const outDir = join(tmp('kovo-c38-surface-'), 'surface')
    const res = await projectCodingSurface({
      outDir,
      targetUrl: `${base}/app?session=${MEMBER_COOKIE}`,
      allowedOrigins: [],
      personas: PERSONAS,
      repoDir: writeRepo({ 'spec/x_spec.rb': RAILS_SPEC }),
      mode: 'minimal',
      capturedWireTemplates: [{ method: 'get', pathTemplate: '/api/accounts' }],
    })
    assert.equal(res.mode, 'minimal')
    assert.equal(res.blackbox, false)
    assert.equal(res.mining, null, 'minimal mode never mines')
    assert.deepEqual(res.filesWritten.sort(), [
      'personas.json',
      'role-denials.json',
      'target.json',
      'wire-templates.json',
    ])
    assert.deepEqual(res.wireTemplates, [{ method: 'GET', pathTemplate: '/api/accounts' }])
    const { bytes } = readSurface(outDir)
    assertSecretFree(bytes)
    const personas = JSON.parse(readFileSync(join(outDir, 'personas.json'), 'utf8')) as {
      personas: unknown[]
    }
    assert.deepEqual(personas.personas, [
      { name: 'alpha', tenant: 't1', role: 'admin', authenticated: true },
      { name: 'beta', tenant: 't1', role: 'viewer', authenticated: true },
      { name: 'anon', tenant: null, role: null, authenticated: false },
    ])
  })

  it('accelerated mode mines repo tests, replays safely, and writes role denials + route-sink map', async () => {
    seen.length = 0
    const repo = writeRepo({
      'test/api.test.ts': `
        await request(app).get('/api/accounts')
        await request(app)
          .post('/api/items')
        await request(app).delete('/api/accounts')
        await request(app).post('/api/logout')
      `,
    })
    const outDir = tmp('kovo-c38-surface-acc-')
    const res = await projectCodingSurface({
      outDir,
      targetUrl: base,
      allowedOrigins: [base],
      personas: PERSONAS,
      repoDir: repo,
      mode: 'accelerated',
      replay: { maxRequests: 64 },
    })
    assert.equal(res.blackbox, false)
    assert.ok(res.filesWritten.includes('route-sink-map.json'))
    assert.equal(res.mining?.testFilesScanned, 1)
    assert.equal(res.replay?.skipped.destructiveMethod, 1)
    assert.equal(res.replay?.skipped.sessionDestructive, 1)
    assert.equal(
      res.roleDenialPairs,
      4,
      'accounts: alpha/beta + alpha/anon; items: alpha/anon + beta/anon',
    )
    assert.equal(seen.filter(s => s.method === 'DELETE' || s.path === '/api/logout').length, 0)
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
    const sinkMap = JSON.parse(readFileSync(join(outDir, 'route-sink-map.json'), 'utf8')) as {
      advisory: boolean
      routes: Array<{ path: string; testFile: string }>
    }
    assert.equal(sinkMap.advisory, true)
    assert.ok(sinkMap.routes.every(r => r.testFile === 'test/api.test.ts'))
    assertSecretFree(readSurface(outDir).bytes)
  })

  it('black-box mode (repoDir: null) projects HAR wire captures, OpenAPI ops, and JS bundle metadata', async () => {
    const outDir = tmp('kovo-c38-surface-bb-')
    const spec = JSON.stringify({
      openapi: '3.0.3',
      paths: { '/api/v2/orders/{orderId}': { get: {}, put: {} } },
    })
    const res = await projectCodingSurface({
      outDir,
      targetUrl: base,
      allowedOrigins: [],
      personas: PERSONAS,
      repoDir: null,
      mode: 'accelerated',
      roleDenials: [
        {
          method: 'GET',
          path: `/api/x?token=${MEMBER_COOKIE}`,
          allowedPersona: 'alpha',
          allowedStatus: 200,
          deniedPersona: 'beta',
          deniedStatus: 403,
        },
      ],
      blackboxHar: {
        entries: [
          {
            request: { method: 'get', url: `${base}/api/users/42?sid=${MEMBER_COOKIE}` },
            response: { status: 200 },
          },
          { request: { method: 'GET', url: `${base}/api/users/77` }, response: { status: 200 } },
          {
            request: { method: 'GET', url: `${base}/openapi.json` },
            response: { status: 200, content: { mimeType: 'application/json', text: spec } },
          },
          {
            request: { method: 'GET', url: `${base}/static/app.js` },
            response: { status: 200, content: { mimeType: 'application/javascript', size: 1234 } },
          },
          { request: { method: 'GET', url: `${base}/logo.png` }, response: { status: 200 } },
          {
            request: { method: 'GET', url: 'http://out-of-scope.invalid/api/z' },
            response: { status: 200 },
          },
        ],
      },
    })
    assert.equal(res.blackbox, true)
    assert.equal(res.mining, null)
    assert.ok(res.filesWritten.includes('blackbox-assets.json'))
    assert.ok(!res.filesWritten.includes('route-sink-map.json'))
    assert.deepEqual(res.wireTemplates.map(t => `${t.method} ${t.pathTemplate}`).sort(), [
      'GET /api/users/{id}',
      'GET /api/v2/orders/{orderId}',
      'PUT /api/v2/orders/{orderId}',
    ])
    assert.equal(res.roleDenialPairs, 1)
    const assets = JSON.parse(readFileSync(join(outDir, 'blackbox-assets.json'), 'utf8')) as {
      openapi: Array<{ path: string; operations: number }>
      jsBundles: Array<{ path: string; bytes: number }>
    }
    assert.deepEqual(assets.openapi, [{ path: '/openapi.json', version: '3.0.3', operations: 2 }])
    assert.deepEqual(assets.jsBundles, [{ path: '/static/app.js', bytes: 1234 }])
    const { bytes } = readSurface(outDir)
    assertSecretFree(bytes)
    assert.ok(!bytes.includes('out-of-scope.invalid'))
  })
})

// ---- worker-session-reader -------------------------------------------------------------------------------------

describe('readWorkerSession bash rendering', () => {
  it('renders bash + kovo-prove / kovo-http / kovo-board turns with badges, exit status, and no secrets', async () => {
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
          'Coding swarm',
          'bash render',
        )
        const writer = createV9DurableTranscriptWriter({
          directory: storage.directory,
          sessionId: assignment.sessionId,
        })
        writer.recordTurn({
          assetId: 'a',
          branchId: 'b',
          turn: 1,
          turnsExecuted: 1,
          text: 'bash loop',
          entries: [
            {
              callId: 'b1',
              tool: 'bash',
              arguments: { command: 'cat /surface/wire-templates.json | jq ".templates | length"' },
              result: '12',
            },
            {
              callId: 'b2',
              tool: 'bash',
              arguments: {
                command: `kovo-http GET /api/accounts --as alpha --cookie sid=${MEMBER_COOKIE}`,
              },
              result: '{"status":200}',
            },
            {
              callId: 'b3',
              tool: 'bash',
              arguments: {
                command: 'kovo-prove --oracle tenancy_canary --exchanges ex_1,ex_2\necho done',
              },
              result: '{"confirmed":true,"receiptId":"r1"}',
            },
            {
              callId: 'b4',
              tool: 'bash',
              arguments: { command: 'kovo-board post --lead "accounts list"' },
              result: 'boom\n\nCommand exited with code 2',
              isError: true,
            },
            {
              callId: 'b5',
              tool: 'bash',
              arguments: { command: 'kovo-prove --oracle x' },
              result: '{"confirmed":false}',
            },
          ],
        })
        await writer.close()
        const tools = readWorkerSession(storage, setup.runId, assignment.id).turns[0]!.tools
        const by = (id: string) => tools.find(t => t.id === id)!
        assert.equal(
          by('b1').argsPreview,
          '$ cat /surface/wire-templates.json | jq ".templates | length" → exit 0',
        )
        assert.equal(by('b1').status, 'ok')
        assert.equal(
          by('b2').argsPreview,
          '[kovo-http] $ kovo-http GET /api/accounts --as alpha --cookie [redacted] → exit 0',
        )
        assert.ok(!JSON.stringify(by('b2')).includes(MEMBER_COOKIE))
        assert.equal(
          by('b3').argsPreview,
          '[kovo-prove] $ kovo-prove --oracle tenancy_canary --exchanges ex_1,ex_2 (+1 lines) → exit 0',
        )
        assert.equal(
          by('b3').status,
          'finding',
          'a kernel-confirmed kovo-prove renders as a finding',
        )
        assert.equal(
          by('b4').argsPreview,
          '[kovo-board] $ kovo-board post --lead "accounts list" → exit 2',
        )
        assert.equal(by('b4').status, 'error')
        assert.equal(by('b5').status, 'ok', 'an unconfirmed kovo-prove never renders as a finding')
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
