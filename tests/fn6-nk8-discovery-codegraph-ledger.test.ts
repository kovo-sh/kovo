/**
 * Surface discovery facts that used to vanish silently (Rung 1, hermetic, `$0`). Each has a TP twin (the fact now reaches
 * its reader) and a clean twin (what must stay withheld, unlisted or proved still is):
 *   1. program source under `credentials/` is admitted; its data, keys and every dot-dir stay withheld and only counted;
 *   2. a prove round no kernel judged leaves its operation unproved;
 *   3. source in a language without a grammar is a `no_grammar` gap and a frontier file; assets are neither;
 *   4. GraphQL schema fields join the surface ledger on the path the wire shows, never on a guessed one;
 *   5. every in-scope declared server of an OpenAPI route is published.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { resolveDataAccessObligationScanBudgets } from '../src/server/core/budgets/run-safety-budgets-whitebox.ts'
import { proofSettlementStateOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  isSecretWorkspaceDir,
  workspacePathCustodyOf,
} from '../src/server/core/fs/secret-workspace-path.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { extractStaticSdlRoutes } from '../src/server/discovery/providers/phase0/static-routes.ts'
import { bumpRepoTopology, buildRepoTopologyDigest } from '../src/server/discovery/repo-topology.ts'
import { buildRepoSourceIndex, sourceFileEligibilityOf } from '../src/server/discovery/repo-walk.ts'
import { readCodeGraphIndex } from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { planeDeclaredGraphqlOf } from '../src/server/engine/coding-swarm/declared-graphql-surface.ts'
import {
  RunSurfaceAdapter,
  recordProveVerdict,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import {
  createSeamSurface,
  planeOpenapiRoutesOf,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { copyTreeCow } from '../src/server/runtime/lab/lab-runner-repo-sandbox.ts'
import { assertSanitizedLabBuildContext } from '../src/server/runtime/lab/lab-build-executor.ts'
import { verdictRecorder } from './helpers/verdict-recorder.ts'
import { codeGraphSettled } from './helpers/code-graph-settled.ts'

const TARGET = 'http://app-a.test'
const SECOND = 'http://api.app-a.test'

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-nk8-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function repo(t: TestContext, files: Readonly<Record<string, string>>): string {
  const root = tmp(t)
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

function counting() {
  const counts: Record<string, number> = {}
  const bump = (name: string, delta = 1): void => void (counts[name] = (counts[name] ?? 0) + delta)
  return { counts, bump }
}

describe('credentials/ holds first-party source and secret data', () => {
  const SOURCE = ['src/credentials/service.ts', 'app/credentials/views.py', 'credentials/Store.kt']
  const WITHHELD = {
    'credentials/api-token': 'secret_data_in_credentials_dir',
    'src/credentials/prod.yaml': 'secret_data_in_credentials_dir',
    'credentials/.env.example': 'secret_data_in_credentials_dir',
    'src/credentials/schema.graphql': 'secret_data_in_credentials_dir',
    'src/credentials/server.pem': 'secret_extension',
    'src/credentials/id_rsa': 'secret_filename',
    'src/credentials/.env.local': 'secret_filename',
    '.credentials/service.ts': 'secret_dot_dir',
    '.aws/helper.py': 'secret_dot_dir',
    'src/credentials/.ssh/client.ts': 'secret_dot_dir',
    'src/credentials/../service.ts': 'malformed',
  } as const

  test('source is admitted; data, keys, dot-dirs and malformed paths are withheld with their cause', () => {
    for (const p of SOURCE) assert.deepEqual(workspacePathCustodyOf(p), { kind: 'admitted' }, p)
    for (const [p, cause] of Object.entries(WITHHELD))
      assert.deepEqual(workspacePathCustodyOf(p), { kind: 'withheld', cause }, p)
    assert.equal(isSecretWorkspaceDir('src/credentials'), false)
    for (const d of ['.ssh', 'src/credentials/.aws', '.env', 'a/../b'])
      assert.equal(isSecretWorkspaceDir(d), true, d)
  })

  test('both walks list the module, and count withheld files without naming them', t => {
    const root = repo(t, {
      'src/credentials/service.ts': 'export const x = 1\n',
      'src/credentials/prod.yaml': 'token: CANARY\n',
      'src/credentials/api-token': 'CANARY\n',
      'config/server.pem': 'CANARY\n',
    })
    const digest = buildRepoTopologyDigest(root)
    assert.equal(digest.repoFiles, 'src/credentials/service.ts\n')
    const { counts, bump } = counting()
    bumpRepoTopology(bump, digest.telemetry)
    assert.deepEqual(counts, {
      'surface.repo_topology.files': 1,
      'surface.repo_topology.withheld.secret_data_in_credentials_dir': 2,
      'surface.repo_topology.withheld.secret_extension': 1,
    })
    assert.doesNotMatch(JSON.stringify([digest, counts]), /prod\.yaml|api-token|server\.pem|CANARY/)
    const index = buildRepoSourceIndex(root, resolveDataAccessObligationScanBudgets(), {
      exts: new Set(['.ts']),
    })
    assert.deepEqual(
      index.files.map(f => f.rel),
      ['src/credentials/service.ts'],
    )
  })

  test('a sanitized staging tree keeps the module and drops its data', t => {
    const root = repo(t, {
      'credentials/service.ts': 'export {}\n',
      'credentials/prod.json': '{}',
      '.ssh/config': 'x',
    })
    const out = join(tmp(t), 'staged')
    copyTreeCow(root, out, { sanitize: true })
    assert.deepEqual(readdirSync(out), ['credentials'])
    assert.deepEqual(readdirSync(join(out, 'credentials')), ['service.ts'])
    assertSanitizedLabBuildContext(out)
    assert.throws(() => assertSanitizedLabBuildContext(root), /not a sanitized staging tree/)
  })
})

describe('only a confirmation or a refutation settles an operation', () => {
  const reject = (reasonCode: string, fact: object | null) =>
    ({
      ...{ confirmed: false, oracle: 'cross_tenant_read', reasonCode },
      ...(fact === null ? {} : { rejectionFacts: { witness: { kind: 'typed_fact', fact } } }),
    }) as Parameters<typeof recordProveVerdict>[1]
  const unprovedAfter = (reasonCode: string, fact: object | null = null): number => {
    const r = verdictRecorder({ origin: TARGET, actor: 'bob', n: 1 })
    r.ledger.recordDiscovery({
      source: 'source_attested',
      origin: TARGET,
      method: 'GET',
      path: '/api/o0/items',
    })
    r.record(reject(reasonCode, fact), 0)
    assert.equal(r.proofsOf(0).length, 1, `${reasonCode} is recorded`)
    const checkpoint = JSON.parse(JSON.stringify(surfaceCheckpointOf(r.ledger.snapshot())))
    assert.equal(parseSurfaceCheckpoint(checkpoint).kind, 'loaded')
    for (const verdict of [
      { kind: 'kernel_judged', outcome: 'confirmed' },
      { kind: 'host_unarmed', outcome: 'enforced_control' },
      { kind: 'policy_sealed', outcome: 'enforced_control' },
    ]) {
      checkpoint.operations[0].proofs[0].verdict = verdict
      assert.equal(parseSurfaceCheckpoint(checkpoint).kind, 'invalid', verdict.kind)
    }
    return adapterOver(r.ledger).coverage().unproved_source_routes.length
  }

  test('TP: an unarmed, transient or blocked round leaves the operation unproved', () => {
    for (const code of [
      'setup_rejected_non2xx',
      'throttled_429',
      'victim_canary_not_owner_sent',
      'sandbox_timeout',
      'no_attacker_tenant',
    ])
      assert.equal(unprovedAfter(code), 1, code)
  })

  test('TP: a kernel reject that refutes nothing leaves the operation unproved', () => {
    for (const code of [
      'enforced_control',
      'not_applicable',
      'terminal_oracle_rejected',
      'baseline_already_authorized',
      'effect_policy_open',
    ])
      assert.equal(unprovedAfter(code), 1, code)
  })

  test('clean twin: a refutation closes it', () => {
    for (const code of ['public_operation_veto', 'actor_role_not_below_required'])
      assert.equal(unprovedAfter(code), 0, code)
  })

  test('an open policy closes it only beside the host fact that its effect is sealed for the review', () => {
    const sealed = { kind: 'policy_effect_sealed', effect: 'disclosure' }
    const role = (wireEffectSealed: boolean) => ({ kind: 'role_premise_gap', wireEffectSealed })
    assert.equal(unprovedAfter('effect_policy_open', sealed), 0)
    assert.equal(unprovedAfter('effect_policy_open', role(true)), 0)
    assert.equal(unprovedAfter('effect_policy_open', role(false)), 1)
    assert.equal(
      unprovedAfter('enforced_control', sealed),
      1,
      'the seal speaks for an open policy alone',
    )
  })

  test('a confirmation is judged only with its receipt', () => {
    assert.deepEqual(proofSettlementStateOf({ confirmed: true, receiptId: 'rc-1' }), {
      kind: 'confirmed',
      receiptId: 'rc-1',
    })
    assert.deepEqual(proofSettlementStateOf({ confirmed: true }), {
      kind: 'host_unarmed',
      outcome: 'open',
    })
  })
})

function adapterOver(ledger: RunSurfaceLedger, bump: (name: string) => void = () => {}) {
  return new RunSurfaceAdapter({
    target: TARGET,
    ledger,
    counter: bump,
    personas: [{ id: 'bob', authenticated: true }],
    onAnomaly: () => {},
  })
}

/** The production plane seed over `files`, and the ledger adapter booted from it in the coordinator's order. */
async function booted(t: TestContext, files: Readonly<Record<string, string>>) {
  const plane = tmp(t)
  const { counts, bump } = counting()
  const surface = createSeamSurface({
    timeline: UNRECORDED_TURN0,
    runtime: liveHostRuntime,
    repoRoot: repo(t, files),
    origins: [TARGET, SECOND],
    externalReport: null,
    runtimeSpecRows: [],
    listTemplates: () => [],
    rolePairs: () => [],
    bump,
  })
  await surface.seedSharedPlane(plane, new AbortController().signal)
  await codeGraphSettled(plane)
  await surface.drainCodeGraph()
  const adapter = adapterOver(new RunSurfaceLedger(), bump)
  adapter.seedDeclaredRoutes(planeOpenapiRoutesOf(plane))
  adapter.seedDeclaredGraphql(planeDeclaredGraphqlOf(plane))
  adapter.bindCodeGraph(() => readCodeGraphIndex(plane, bump))
  let n = 0
  const answer = (path: string, status: number): void => {
    n += 1
    adapter.recordHop({
      lane: { kind: 'settled', workerId: 'w1', roundId: `r${n}` },
      isProveRound: false,
      origin: TARGET,
      method: 'POST',
      opId: `POST ${path}`,
      surfacePath: path,
      formPairs: [],
      wireRoute: path.split('#', 1)[0]!,
      persona: 'bob',
      status,
      exchangeId: `ex-${n}`,
      redirectTarget: null,
      allowedMethods: [],
      formActions: [],
      wireObservedServedIdParams: [],
      // The answer executed every root field the opId names.
      graphqlEnvelope: {
        ...{ kind: 'graphql_envelope', hasData: true, hasErrors: false, forbiddenPaths: [] },
        dataKeys: path.split(':').at(-1)!.split(','),
      },
      fork: { kind: 'canonical' },
    } as Parameters<RunSurfaceAdapter['recordHop']>[0])
  }
  const ops = (): string[] =>
    adapter.coverage().operations.map(o => `${o.op} ${o.state} ${o.sources.join('+')}`)
  const unplaced = (): string[] =>
    adapter
      .coverage()
      .unplaced_graphql_operations.map(o => `${o.declaringFile} ${o.opType}:${o.field}`)
  return { plane, counts, adapter, answer, ops, unplaced }
}

describe('source without a grammar is a gap', () => {
  test('extensions are classified without a body: source, or an asset', () => {
    const exts = new Set(['.ts'])
    assert.deepEqual(sourceFileEligibilityOf('.ts', exts), { kind: 'grammar_backed' })
    for (const ext of ['.vue', '.svelte', '.kt', '.scala', '.ex', '.swift', '.dart', '.cshtml'])
      assert.deepEqual(sourceFileEligibilityOf(ext, exts), { kind: 'unmapped_source', ext })
    for (const ext of ['.json', '.yaml', '.lock', '.css', '.svg', '.xml', '.md', ''])
      assert.deepEqual(sourceFileEligibilityOf(ext, exts), { kind: 'non_source_asset' }, ext)
  })

  test('TP: an unmapped source file is counted and sits on the unvisited frontier', async t => {
    const b = await booted(t, { 'src/a.ts': 'export {}\n', 'app/Orders.kt': 'class Orders\n' })
    assert.equal(b.counts['surface.code_graph.skipped.no_grammar'], 1)
    assert.deepEqual(b.adapter.coverage().unvisited_graph_files, ['app/Orders.kt', 'src/a.ts'])
    b.adapter.recordLeadAnchor('app/Orders.kt', 1)
    assert.deepEqual(b.adapter.coverage().unvisited_graph_files, ['src/a.ts'])
  })

  test('clean twin: config, style, test and ignored files leave the graph complete', async t => {
    const b = await booted(t, {
      'src/a.ts': 'export {}\n',
      'package.json': '{}',
      'pnpm-lock.yaml': 'x: 1\n',
      'a.css': 'a {}\n',
      'tests/Orders.kt': 'class T\n',
      'gen/Out.kt': 'class G\n',
      '.gitignore': 'gen/\n',
    })
    assert.equal(b.counts['surface.code_graph.skipped.no_grammar'], undefined)
    assert.deepEqual(b.adapter.coverage().unvisited_graph_files, ['src/a.ts'])
  })
})

describe('declared GraphQL operations wait for the path the wire shows', () => {
  const PUBLIC = 'type Query { me: User posts: [Post] }\ntype Mutation { addPost: Post }\n'
  const ADMIN = 'type Query { me: User audit: [Row] }\n'
  const FILES = { 'admin/schema.graphql': ADMIN, 'public/schema.graphql': PUBLIC }

  test('both schemas keep a shared field, and no path is guessed', async t => {
    const b = await booted(t, FILES)
    assert.deepEqual(b.unplaced(), [
      'admin/schema.graphql query:me',
      'admin/schema.graphql query:audit',
      'public/schema.graphql query:me',
      'public/schema.graphql query:posts',
      'public/schema.graphql mutation:addPost',
    ])
    assert.deepEqual(b.ops(), [])
    assert.equal(b.adapter.tally().declaredSpecOps, 5)
    const rows = extractStaticSdlRoutes(repo(t, FILES)).routes
    assert.deepEqual(
      rows.filter(r => r.pathTemplate === '#gql:query:me').map(r => r.codeLocation.file),
      ['admin/schema.graphql', 'public/schema.graphql'],
    )
  })

  test('TP: an answered field binds its schema to that path under the exact wire key', async t => {
    const b = await booted(t, FILES)
    b.answer('/api/graphql#gql:query:posts', 200)
    assert.deepEqual(b.ops(), [
      'POST /api/graphql#gql:query:posts sent declared_spec',
      'POST /api/graphql#gql:query:me unsent declared_spec',
      'POST /api/graphql#gql:mutation:addPost unsent declared_spec',
    ])
    assert.deepEqual(b.unplaced(), [
      'admin/schema.graphql query:me',
      'admin/schema.graphql query:audit',
    ])
    assert.equal(b.adapter.tally().declaredSpecOps, 5)
    b.answer('/admin/gql#gql:query:audit,me', 200)
    assert.deepEqual(b.unplaced(), [])
    assert.ok(b.ops().includes('POST /admin/gql#gql:query:audit unsent declared_spec'))
  })

  test('an emitted schema beside its modules binds once a second field singles it out', async t => {
    const b = await booted(t, {
      'schema.graphql': 'type Query { me: User posts: [Post] }\n',
      'src/post.graphql': 'extend type Query { posts: [Post] }\n',
      'src/user.graphql': 'type Query { me: User }\n',
    })
    b.answer('/graphql#gql:query:me', 200)
    assert.equal(b.unplaced().length, 4)
    b.answer('/graphql#gql:query:posts', 200)
    assert.deepEqual(b.unplaced(), ['src/post.graphql query:posts', 'src/user.graphql query:me'])
  })

  test('clean twin: a shared field, a refusal, an undeclared field or REST places nothing', async t => {
    const b = await booted(t, FILES)
    b.answer('/graphql#gql:query:me', 200)
    b.answer('/graphql#gql:query:posts', 404)
    b.answer('/graphql#gql:query:__schema', 200)
    b.answer('/posts', 200)
    assert.equal(b.unplaced().length, 5)
    assert.ok(b.ops().every(o => o.endsWith(' sent ')))
  })

  test('clean twin: a schema whose path is withheld is counted, never named; none writes no doc', async t => {
    const b = await booted(t, { 'src/credentials/schema.graphql': PUBLIC })
    assert.equal(b.counts['surface.graphql_sdl.withheld_documents'], 1)
    assert.deepEqual(b.unplaced(), [])
    assert.equal(existsSync(join(b.plane, 'graphql-operations.jsonl')), false)
  })
})

describe('every in-scope declared server is published', () => {
  const spec = (servers: string[]): Readonly<Record<string, string>> => ({
    'openapi.json': JSON.stringify({
      openapi: '3.0.0',
      servers: servers.map(url => ({ url })),
      paths: { '/items/{id}': { get: {} } },
    }),
  })

  test('TP: a second mount and a second in-scope origin each get a row', async t => {
    const b = await booted(t, spec(['/v1', '/v2', `${SECOND}/api`]))
    assert.deepEqual(
      planeOpenapiRoutesOf(b.plane).map(r => r.opKey),
      ['http:GET /v1/items/:id', 'http:GET /v2/items/:id', `http:GET ${SECOND}/api/items/:id`],
    )
    assert.deepEqual(
      b.adapter.coverage().operations.map(o => `${o.origin} ${o.op}`),
      [
        `${TARGET} GET /v1/items/:id`,
        `${TARGET} GET /v2/items/:id`,
        `${SECOND} GET /api/items/:id`,
      ],
    )
  })

  test('clean twin: an out-of-scope origin gets no row; alone, its prefix moves to the target', async t => {
    const mixed = await booted(t, spec(['/v1', 'https://prod.example.net/v9']))
    assert.deepEqual(
      planeOpenapiRoutesOf(mixed.plane).map(r => r.pathTemplate),
      ['/v1/items/:id'],
    )
    const alone = await booted(t, spec(['https://prod.example.net/v9']))
    assert.deepEqual(
      planeOpenapiRoutesOf(alone.plane).map(r => r.pathTemplate),
      ['/v9/items/:id'],
    )
  })
})

test('a file 18 directories deep is indexed; one past the walk ceiling is a named gap', t => {
  const deep = (levels: number) =>
    `${Array.from({ length: levels }, (_, i) => `d${i}`).join('/')}/handler.ts`
  const root = repo(t, { [deep(18)]: 'export const a = 1\n', [deep(30)]: 'export const b = 1\n' })
  const budgets = resolveDataAccessObligationScanBudgets({ env: {} })
  const index = buildRepoSourceIndex(root, budgets, { exts: new Set(['.ts']) })
  assert.deepEqual(
    index.files.map(f => f.rel),
    [deep(18)],
  )
  assert.deepEqual(
    index.skipped.map(s => [s.rel.split('/').length, s.reason]),
    [[budgets.maxDepth + 1, 'max_depth']],
  )
})
