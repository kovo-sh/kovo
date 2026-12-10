/**
 * Coding-swarm surface projection + transcript rendering (hermetic, loopback only):
 *   1. `rt.projectSurface` writes the secret-free `/surface/` directory through the runtime broker (role denials from
 *      the host ledger) in minimal and black-box modes; `rt.surface.read` feeds the engine bootstrap;
 *   2. `readWorkerSession` renders `repo_bash` durable transcript rows;
 *   3. `scripts/experiment-smoke.ts` accepts the surface flags in `--dry-run --json`;
 *   4. `projectCodingSurface` copies a validated `ghsa-variant-leads.json` summary (white-box and black-box).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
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
import { createV9DurableTranscriptWriter } from '../src/server/engine/live-transcript-writer.ts'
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
// ---- loopback fixture -----------------------------------------------------------------------------------------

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

// ---- surface projection through the runtime host -------------------------------------------------------------

/** Every projected file, recursively. */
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
      const res = await rt.projectSurface({ outDir, mode: 'minimal' })
      assert.equal(res.mode, 'minimal')
      assert.equal(res.blackbox, false)
      assert.deepEqual(res.filesWritten.sort(), [
        'personas.json',
        'repo-files.txt',
        'repo-tree.md',
        'role-denials.json',
        'target.json',
        'wire-templates.json',
      ])
      const repoTree = readFileSync(join(outDir, 'repo-tree.md'), 'utf8')
      assert.ok(repoTree.startsWith('# Repository topology'), repoTree.slice(0, 80))
      assert.deepEqual(rt.surface.read(), {
        templates: [{ method: 'GET', pathTemplate: '/api/accounts', sources: ['captured'] }],
        roleDenials: [],
        priorityHints: { variantLeads: [] },
        repoTree,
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

  it('black-box mode (repoDir: null) projects host-captured templates only', async () => {
    const outDir = tmp('kovo-c38-surface-bb-')
    const rt = createKovoScanRuntime({
      target: base,
      personas: WIRES,
      seedTemplates: [{ method: 'GET', pathTemplate: `/api/x?token=${MEMBER_COOKIE}` }],
    })
    try {
      const res = await rt.projectSurface({ outDir, mode: 'accelerated' })
      assert.equal(res.blackbox, true)
      assert.deepEqual(rt.surface.read()?.templates, [
        { method: 'GET', pathTemplate: '/api/x', sources: ['captured'] },
      ])
      assert.equal(
        rt.surface.read()?.repoTree,
        null,
        'black-box projections carry no repo topology',
      )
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
        templates: [{ method: 'GET', pathTemplate: '/x', sources: ['guessed'] }],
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

  it('--engine coding-swarm-coordinator --surface-mode accelerated --dry-run --json exits 0 with the surface plan', () => {
    const res = smoke([
      '--engine',
      'coding-swarm-coordinator',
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
        'coding-swarm-coordinator',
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
      surfaceProjection: { templatesProjected: number }
    }
    assert.equal(plan.repoDir, repo)
    assert.equal(plan.dataDir, dir)
    assert.equal(typeof plan.surfaceProjection.templatesProjected, 'number')
    assertSecretFree(readSurface(surfaceDir).bytes)
  })

  it('rejects an unknown --surface-mode as a usage error', () => {
    const res = smoke([
      '--engine',
      'coding-swarm-coordinator',
      '--surface-mode',
      'turbo',
      '--dry-run',
    ])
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
      repoDirs: { loop: repo },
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

// ---- pre-computed variant leads --------------------------------------------------------------------------------

const LEAD_REPO = {
  'src/filters/contacts-filter.ts': 'export const contacts = 1\n',
  'src/filters/conversations-filter.ts': 'export const conversations = 1\n',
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
  it('projects a validated variant-leads summary and reads it back', async () => {
    const input = surfaceInput({
      repoDir: writeRepo(LEAD_REPO),
      variantLeadsPath: writeLeads([LEAD_ROW]),
    })
    const res = await projectCodingSurface(input)
    assert.ok(res.filesWritten.includes('ghsa-variant-leads.json'))
    assert.deepEqual(res.variantLeads, { leads: 1, unpatchedLeads: 1 })

    const leads = readJson(input.outDir, 'ghsa-variant-leads.json') as {
      summary: unknown
      leads: Record<string, unknown>[]
    }
    assert.deepEqual(leads.summary, { leads: 1, unpatchedLeads: 1 })
    assert.equal(leads.leads[0]?.sibling, 'src/filters/conversations-filter.ts')
    assert.equal(leads.leads[0]?.advisoryId, 'GHSA-2c3f-4g5h-6j7m')
    assert.equal('hint' in (leads.leads[0] ?? {}), false, 'free-text hints are never projected')

    const target = readJson(input.outDir, 'target.json')
    assert.deepEqual(target.priorityHints, { ghsaVariantLeads: 1 })
    const bytes = readSurface(input.outDir).bytes
    assert.ok(!bytes.includes(MEMBER_COOKIE) && !bytes.includes('free text'))
    const snapshot = readCodingSurface(input.outDir)
    assert.deepEqual(snapshot.templates, [])
    assert.equal(snapshot.repoTree, readFileSync(join(input.outDir, 'repo-tree.md'), 'utf8'))
    assert.ok(
      snapshot.repoTree?.startsWith('# Repository topology'),
      'white-box serves the topology digest',
    )
    assert.deepEqual(snapshot.priorityHints, {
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

  it('rt.projectSurface carries variantLeadsPath, records telemetry, and reads back through rt.surface', async () => {
    const outDir = join(tmp('kovo-c38-prio-rt-'), 'surface')
    const rt = createKovoScanRuntime({
      target: base,
      personas: WIRES,
      repoDir: writeRepo(LEAD_REPO),
    })
    try {
      const res = await rt.projectSurface({
        outDir,
        mode: 'minimal',
        variantLeadsPath: writeLeads([LEAD_ROW]),
      })
      assert.deepEqual(res.variantLeads, { leads: 1, unpatchedLeads: 1 })
      const c = rt.counters()
      assert.equal(c['surface.variant_leads.projected'], 1)
      assert.equal(c['surface.variant_leads.leads'], 1)
      assert.equal(c['surface.variant_leads.unpatched'], 1)
      assert.deepEqual(rt.surface.read()?.priorityHints.variantLeads, [
        {
          sibling: 'src/filters/conversations-filter.ts',
          patchedFile: 'src/filters/contacts-filter.ts',
          status: 'unpatched',
          score: 7.5,
        },
      ])
    } finally {
      rt.dispose()
    }
  })

  it('projects no leads when none are configured and fails closed on a corrupted leads doc', async () => {
    const outDir = join(tmp('kovo-c38-prio-none-'), 'surface')
    const rt = createKovoScanRuntime({
      target: base,
      personas: WIRES,
      repoDir: writeRepo({ 'src/a.ts': 'export {}\n' }),
    })
    try {
      await rt.projectSurface({ outDir, mode: 'minimal' })
      const c = rt.counters()
      assert.equal(c['surface.variant_leads.projected'], undefined)
      assert.deepEqual(rt.surface.read()?.priorityHints, { variantLeads: [] })
    } finally {
      rt.dispose()
    }

    const input = surfaceInput({
      repoDir: writeRepo(LEAD_REPO),
      variantLeadsPath: writeLeads([LEAD_ROW]),
    })
    await projectCodingSurface(input)
    writeFileSync(join(input.outDir, 'ghsa-variant-leads.json'), JSON.stringify({ schema: 'x' }))
    assert.throws(() => readCodingSurface(input.outDir), /is not a kovo-ghsa-variant-leads\/v1/)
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

  it('reads KOVO_VARIANT_LEADS_PATH; fails closed on bad leads', async () => {
    const plain = surfaceInput({ repoDir: writeRepo({ 'src/a.ts': 'export {}\n' }) })
    const plainRes = await projectCodingSurface(plain)
    assert.equal(plainRes.variantLeads, null)
    assert.deepEqual(readJson(plain.outDir, 'target.json').priorityHints, {
      ghsaVariantLeads: null,
    })

    const bb = surfaceInput({})
    const env = withEnv({
      KOVO_VARIANT_LEADS_PATH: writeLeads([LEAD_ROW, { ...LEAD_ROW, status: 'likely-patched' }]),
    })
    try {
      const bbRes = await projectCodingSurface(bb)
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
