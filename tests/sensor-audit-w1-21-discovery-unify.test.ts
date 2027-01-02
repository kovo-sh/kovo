/**
 * Phase-0 reads the repository through the ONE memoized surface walk: a schema over 256 KiB and one in a credentials
 * folder both reach the endpoint map, each source directory is listed once, and what discovery refuses or cannot parse
 * is counted. Real files, real `Store`, real code graph; only the target's wire is scripted (`$0`, < 5s).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import fs, { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { newProject, newRun } from '../src/domain.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { isDeclaredSpecPath } from '../src/server/discovery/route-ir/walker.ts'
import { stageCodeGraph } from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { servedSpecRoutesOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { hideSecrets } from '../src/server/core/redact/hidden-text.ts'
import { StepAttempt } from '../src/server/observability/run-timeline-tracer.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { resolveDataAccessObligationScanBudgets } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const ORIGIN = 'https://app-a.example'
const APP = 'acme/app-a'

const SPEC = {
  openapi: '3.0.3',
  servers: [{ url: '/api' }],
  paths: {
    'x-owner': 'team',
    '/orders': {
      post: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  profile: { type: 'object', properties: { tier: { type: 'string' } } },
                },
              },
            },
          },
        },
      },
    },
    '/bad path': { get: {} },
  },
}

const FILES: Readonly<Record<string, string>> = {
  'api/schema.graphql': `type Query { orders: Int }\n${'#'.repeat(300 * 1024)}\ntype Mutation { addOrder: Int }\n`,
  'credentials/ext.graphql': 'type Query { vaultKeys: Int }\n',
  'docs/OpenAPI.JSON': JSON.stringify(SPEC),
}

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w1-21-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function write(root: string, files: Readonly<Record<string, string>>): string {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

function counter() {
  const counts: Record<string, number> = {}
  const bump = (name: string, delta = 1): void => {
    counts[name] = (counts[name] ?? 0) + delta
  }
  return { counts, bump }
}

/** Directory listings per path while `run` executes (the file system is the outer edge; nothing of ours is replaced). */
async function listingsDuring<T>(t: TestContext, run: () => Promise<T>) {
  const listed: string[] = []
  const real = fs.readdirSync
  const spy = t.mock.method(fs, 'readdirSync', ((...args: Parameters<typeof real>) => {
    listed.push(String(args[0]))
    return real(...args)
  }) as typeof real)
  syncBuiltinESMExports()
  try {
    return { result: await run(), listed }
  } finally {
    spy.mock.restore()
    syncBuiltinESMExports()
  }
}

async function phase0(t: TestContext, reposDir: string, importedSpec: string | null) {
  const storage = new Store(tmp(t))
  t.after(() => storage.close())
  const project = storage.createProject(
    newProject.parse({ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN] }),
  )
  if (importedSpec !== null)
    storage.importProjectSpec({
      requestId: randomUUID(),
      projectId: project.id,
      kind: 'openapi',
      name: 'api',
      content: importedSpec,
    })
  const { id: runId } = storage.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'discovery' }),
  )
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({ status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }),
  })
  const grant: Grant = {
    tier: 1,
    canRead: origin => origin === ORIGIN,
    audit: () => undefined,
    maxRpsPerOrigin: 500,
  }
  const { listed } = await listingsDuring(t, () =>
    runPhase0Recon({
      storage,
      runId,
      scopeRevision: storage.run(runId).scopeRevision,
      origins: [ORIGIN],
      budgetRequests: 0,
      reposDir,
      broker,
      timeline: new StepAttempt(storage, runId, 'surface_map', text => hideSecrets(text, [])),
      grant,
      signal: AbortSignal.timeout(4_000),
      assignmentId: 'asg-phase0',
      onExchange: () => randomUUID(),
    }),
  )
  const detailOf = (kind: string) =>
    storage.eventsAfter(runId, 0).find(e => e.kind === kind)?.detail as Record<string, unknown>
  return { storage, runId, listed, detailOf }
}

describe('Phase-0 reads the repository in one walk', () => {
  it('keeps every schema operation, whatever its size or folder, and lists each directory once', async t => {
    const reposDir = tmp(t)
    write(join(reposDir, APP), FILES)
    await sleep(150) // a tree changed within the last 100 ms is never memoized
    const { storage, runId, listed, detailOf } = await phase0(t, reposDir, null)

    const endpoints = storage.listEndpoints(runId)
    const sdl = endpoints.filter(e => e.pathTemplate.startsWith('#gql:'))
    assert.deepEqual(sdl.map(e => e.pathTemplate).sort(), [
      '#gql:mutation:addOrder',
      '#gql:query:orders',
      '#gql:query:vaultKeys',
    ])
    assert.ok(
      endpoints.some(e => e.pathTemplate === '/api/orders'),
      'OpenAPI.JSON is a spec too',
    )
    const withheld = sdl.find(e => e.pathTemplate === '#gql:query:vaultKeys')
    assert.ok(withheld && !JSON.stringify(withheld).includes('ext.graphql'), 'its path is withheld')
    assert.match(
      JSON.stringify(sdl.find(e => e.pathTemplate === '#gql:query:orders')),
      /api\/schema\.graphql/,
    )

    for (const dir of ['api', 'credentials', 'docs'])
      assert.equal(listed.filter(path => path === join(reposDir, APP, dir)).length, 1, dir)
    assert.partialDeepStrictEqual(detailOf('phase0.discovery').staticWorkspace, {
      kind: 'walked',
      files: 2,
      truncated: 0,
      mountedRepos: 1,
      unreadable: {},
    })
  })

  it('an imported spec keeps nested body fields and reports a refused path key', async t => {
    const reposDir = tmp(t)
    write(join(reposDir, APP), { 'readme.md': 'x\n' })
    const { storage, runId, detailOf } = await phase0(t, reposDir, JSON.stringify(SPEC))
    const order = storage.listEndpoints(runId).find(e => e.pathTemplate === '/api/orders')!
    const names = storage.listEndpointParams(runId, order.id).map(p => p.name)
    assert.ok(names.includes('profile.tier'), names.join())
    assert.partialDeepStrictEqual(detailOf('phase0.declared_surface').completeness, {
      kind: 'partial',
      refusedPathKeys: 1,
    })
  })
})

describe('discovery counters', () => {
  it('names the schema documents, refused joins and refused path keys', async t => {
    const repoRoot = write(tmp(t), {
      ...FILES,
      'dup/a.graphql': 'type Query { a: Int }\n',
      'dup/b.graphql': 'type Query { b: Int }\n',
    })
    const { counts, bump } = counter()
    createSeamSurface({
      timeline: UNRECORDED_TURN0,
      repoRoot,
      origins: [ORIGIN],
      externalReport: null,
      runtimeSpecRows: [],
      listTemplates: () => [],
      rolePairs: () => [],
      bump,
    })
    assert.equal(counts['surface.graphql_sdl.documents'], 4)
    assert.equal(counts['surface.graphql_sdl.grouping_conflicts'], 1)
    assert.equal(counts['surface.openapi_routes.refused_path_keys'], 1)
  })

  it('a served spec keeps its mount and its refused path keys', () => {
    const at = { served: ORIGIN, target: ORIGIN }
    const served = servedSpecRoutesOf(JSON.stringify(SPEC), '/kovo-scratch/exchanges/x.body', at)
    assert.deepEqual(
      served.rows.map(r => r.op),
      ['POST /api/orders'],
    )
    assert.equal(served.mount, '/api')
    assert.equal(served.refusedPathKeys, 1)
  })

  it('a Blade view is a template gap, never a PHP parse error; code without a grammar stays apart', async t => {
    const { maxFileBytes } = resolveDataAccessObligationScanBudgets()
    const repoRoot = write(tmp(t), {
      'app/main.php': '<?php\nfunction home() { return 1; }\n',
      'views/home.blade.php':
        '@if ($user->ok)\n<p class="{{ $a }}">{{ $b }}</p>\n@endif <?php (( ?>\n',
      'app/Orders.kt': 'class Orders\n',
      'gen/.gitignore': `#${' '.repeat(maxFileBytes)}\n`,
    })
    const { counts, bump } = counter()
    await stageCodeGraph(repoRoot, tmp(t), bump, new AbortController().signal, UNRECORDED_TURN0)
    assert.equal(counts['surface.code_graph.files'], 1)
    assert.equal(counts['surface.code_graph.skipped.no_grammar_template'], 1)
    assert.equal(counts['surface.code_graph.skipped.no_grammar'], 1)
    assert.equal(counts['surface.code_graph.skipped.oversize'], 1)
    assert.equal(counts['surface.code_graph.oversize_skipped'], undefined)
    assert.equal(counts['surface.code_graph.parse_error_files'], undefined)
  })

  it('a spec extension counts in any case', () => {
    for (const path of ['a/OpenAPI.JSON', 'a/swagger.Yaml', 'a/b.YML'])
      assert.equal(isDeclaredSpecPath(path), true, path)
    assert.equal(isDeclaredSpecPath('a/json'), false)
  })
})
