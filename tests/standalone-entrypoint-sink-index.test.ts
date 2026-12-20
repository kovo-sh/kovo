/**
 * Standalone `$0` entrypoint -> sink index (`kovo index <repo-dir>`, hermetic, <5s):
 * - the CLI (stdout and `--out` modes) emits byte-identical JSONL; the live session static pass never builds, stages
 *   or publishes the index (the Turn-0 repo map is the session's ONE route / guard map);
 * - non-slash decorator routes inside decorated classes (`@Get(':id')`, `@Get()`, `@Query(() => T)`) and GraphQL
 *   resolver maps are entrypoints; a guard decorator naming a class is chain, never a route;
 * - a degraded policy model keeps the index (`policyGuards: null`, no guard rows, `policyDegraded` count);
 * - sinks are structural external calls (no API wordlist) and the transitive walk has no hop cap, bounded only by the
 *   byte budget (`reachEntriesClipped`) and the deadline probe (`reachEntriesSkipped`).
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { dispatchAgentCli } from '../src/server/app/cli/cli-dispatch.ts'
import { runtimeConfigEnv } from '../src/server/core/config/index.ts'
import { ENTRYPOINT_SINK_INDEX_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-whitebox.ts'
import {
  buildEntrypointSinkIndex,
  type EntrypointSinkIndexInput,
} from '../src/server/discovery/surface-entrypoint-sink-index.ts'
import { createPolyglotSyntaxIndex } from '../src/server/discovery/syntax/index.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
} from '../src/server/discovery/syntax/polyglot-client.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import { resolveRunScratchRoot } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import type { Run } from '../src/server/store.ts'

const roots: string[] = []
after(async () => {
  await closePolyglotParseClient()
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  roots.push(dir)
  return dir
}

function fixture(files: Record<string, string>): string {
  const root = tempDir('kovo-standalone-index-')
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  return root
}

const NEST_CONTROLLER = [
  "import { Controller, Get, Post, UseGuards } from '@nestjs/common'",
  "import { execFile } from 'node:child_process'",
  "import { AuthGuard } from './auth.guard'",
  '',
  "@Controller('users')",
  'export class UsersController {',
  "  @Get(':userId')",
  '  @UseGuards(AuthGuard)',
  '  findOne(userId: string) {',
  '    return userId',
  '  }',
  '  @Post()',
  '  create(body: { orgId: string }) {',
  '    return audit(body.orgId)',
  '  }',
  '}',
  'function audit(orgId: string) {',
  "  return execFile('logger', [orgId])",
  '}',
  '',
].join('\n')

const GQL_RESOLVER = [
  "import { Query, Resolver } from '@nestjs/graphql'",
  '',
  '@Resolver(() => Object)',
  'export class ProjectsResolver {',
  '  @Query(() => [Object], { nullable: true })',
  '  projects(projectId: string) {',
  '    return [projectId]',
  '  }',
  '}',
  'export const resolvers = { Mutation: { archive: (_p, { projectId }) => projectId } }',
  '',
].join('\n')

const REPO: Record<string, string> = {
  'src/users.controller.ts': NEST_CONTROLLER,
  'src/projects.resolver.ts': GQL_RESOLVER,
  'src/auth.guard.ts': 'export class AuthGuard {\n  canActivate() {\n    return true\n  }\n}\n',
  'app/views.py':
    'from flask import Flask\nimport subprocess\napp = Flask(__name__)\n\n' +
    "@app.route('/api/orgs/<org_id>/export')\n@login_required\ndef export_org(org_id):\n" +
    "    return subprocess.run(['tar', org_id])\n",
}

type Row = Record<string, unknown> & { kind: string; at: string; symbol: string }
const rowsOf = (text: string): Row[] =>
  text
    .trim()
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as Row)
const find = (rows: Row[], kind: string, symbol: string): Row | undefined =>
  rows.find(r => r.kind === kind && r.symbol === symbol)

function fakeGraph(directory: string): { graph: LiveRunGraph; events: string[] } {
  const events: string[] = []
  const storage = { directory, event: (_r: string, kind: string) => void events.push(kind) }
  const graph = { signal: new AbortController().signal, storage } as unknown as LiveRunGraph
  return { graph, events }
}

async function cli(argv: string[]): Promise<{ code: number | null; out: string }> {
  const chunks: string[] = []
  const io = {
    stdout: { write: (c: string) => chunks.push(c) },
    signal: new AbortController().signal,
  }
  const code = await dispatchAgentCli(argv, io)
  return { code, out: chunks.join('') }
}

describe('standalone entrypoint sink index CLI', () => {
  test('kovo index (stdout and --out) emits one doc; the live session static pass never stages it', async () => {
    const root = fixture(REPO)
    const dataDir = tempDir('kovo-standalone-index-data-')
    const run = { id: 'run_standalone_index' } as Run
    const { graph, events } = fakeGraph(dataDir)
    buildSessionStaticSurface({
      graph,
      run,
      assignmentId: 'asg_standalone',
      repoDir: root,
      runtimeServerActions: [],
      deadlineMs: Date.now() + 30_000,
    })
    // One authoritative route / guard map per live run (the Turn-0 repo map): no second in-session producer.
    assert.ok(events.includes('session.static_surface.built'), events.join(','))
    assert.equal(events.filter(e => e.startsWith('session.entrypoint_sink_index')).length, 0)
    const runRoot = resolveRunScratchRoot(dataDir, run.id, runtimeConfigEnv())
    assert.ok(runRoot, 'run id is a custody token')
    assert.ok(!existsSync(runRoot) || readdirSync(runRoot).length === 0, 'nothing staged')

    const stdout = await cli(['index', root])
    assert.equal(stdout.code, 0)
    const doc = stdout.out
    assert.ok(doc.length > 0)

    const outPath = join(tempDir('kovo-standalone-index-out-'), 'entrypoint-sink-index.jsonl')
    const written = await cli(['index', root, '--out', outPath])
    assert.equal(written.code, 0)
    assert.equal(readFileSync(outPath, 'utf8'), doc, '--out doc == stdout doc, byte for byte')
    const envelope = JSON.parse(written.out) as { status: string; data: Record<string, unknown> }
    assert.equal(envelope.status, 'ok')
    assert.equal(envelope.data.path, outPath)
    assert.equal((envelope.data.counts as Record<string, number>).policyDegraded, 0)

    // Non-slash decorator routes, GraphQL decorators and resolver maps, IR annotations: all entrypoints.
    const rows = rowsOf(doc)
    const findOne = find(rows, 'entrypoint', 'findOne')
    assert.equal(findOne?.hint, 'Get users/:userId')
    assert.deepEqual(findOne?.chain, ['UseGuards'], 'a guard decorator naming a class is chain')
    const create = find(rows, 'entrypoint', 'create')
    assert.equal(create?.hint, 'Post users')
    assert.deepEqual(create?.siblingOnlyChain, ['UseGuards'])
    assert.equal(create?.unguardedAmongGuarded, true)
    assert.equal(find(rows, 'entrypoint', 'projects')?.hint, 'Query projects')
    assert.equal(find(rows, 'entrypoint', 'Mutation.archive')?.hint, 'graphql Mutation.archive')
    assert.equal(find(rows, 'entrypoint', 'export_org')?.at, 'app/views.py:5')
    assert.equal(find(rows, 'entrypoint', 'canActivate'), undefined, 'undecorated class: no entry')
    // create -> audit -> execFile: a structural external import, no wordlist kind.
    const reach = create?.reachableSinks as { hops: number; callee: string; sinkKind: string }[]
    assert.deepEqual(
      reach.map(r => [r.hops, r.callee, r.sinkKind]),
      [[2, 'child_process.execFile', 'external_import']],
    )
  })

  test('usage errors are one envelope with exit 8', async () => {
    const missing = await cli(['index'])
    assert.equal(missing.code, 8)
    assert.equal((JSON.parse(missing.out) as { status: string }).status, 'usage')
    const notDir = await cli(['index', join(tmpdir(), 'kovo-no-such-repo-dir')])
    assert.equal(notDir.code, 8)
    const badDeadline = await cli(['index', fixture({ 'a.ts': '' }), '--deadline-ms', '0'])
    assert.equal(badDeadline.code, 8)
  })
})

const ROUTES = [
  "import express from 'express'",
  "router.get('/api/items/:itemId', requireAuth, getItem)",
  "router.post('/api/items/:itemId', putItem)",
  'function getItem(req) {\n  return req.params.itemId\n}',
  'function putItem(req) {\n  return hop1(req.body.ownerId)\n}',
  ...Array.from({ length: 30 }, (_, i) => `function hop${i + 1}(x) {\n  return hop${i + 2}(x)\n}`),
  "function hop31(x) {\n  return fetch('https://example.test/' + x)\n}",
  '',
].join('\n')
const input = (over: Partial<EntrypointSinkIndexInput>): EntrypointSinkIndexInput => ({
  files: [{ rel: 'src/routes.ts', ext: '.ts', text: ROUTES }],
  syntaxFiles: [],
  policy: null,
  maxBytes: ENTRYPOINT_SINK_INDEX_MAX_BYTES,
  shouldStop: () => false,
  ...over,
})

describe('entrypoint sink index: degraded policy and transitive bounds', () => {
  test('a degraded policy model keeps every entrypoint with unknown (null) guards', () => {
    const degraded = buildEntrypointSinkIndex(input({}))
    const rows = rowsOf(degraded.text)
    assert.equal(degraded.counts.policyDegraded, 1)
    assert.equal(degraded.counts.entrypoint, 2)
    assert.equal(find(rows, 'entrypoint', 'getItem')?.policyGuards, null)
    assert.equal(find(rows, 'entrypoint', 'putItem')?.unguardedAmongGuarded, true, 'syntax chain')
    assert.equal(rows.filter(r => r.kind === 'guard' || r.kind === 'unguarded_sibling').length, 0)
    const modeled = buildEntrypointSinkIndex(
      input({ policy: { rules: [], missingGuardLeads: [] } }),
    )
    assert.equal(modeled.counts.policyDegraded, 0)
    assert.deepEqual(find(rowsOf(modeled.text), 'entrypoint', 'getItem')?.policyGuards, [])
  })

  test('no hop cap: a 32-hop chain surfaces; bytes and deadline bound the walk with counts', () => {
    const full = buildEntrypointSinkIndex(input({}))
    const reach = find(rowsOf(full.text), 'entrypoint', 'putItem')?.reachableSinks as {
      hops: number
      callee: string
      sinkKind: string
    }[]
    assert.deepEqual(
      reach.map(r => [r.hops, r.callee, r.sinkKind]),
      [[32, 'fetch', 'external_global']],
    )
    assert.equal(full.counts.reachEntriesClipped, 0)
    // The byte budget clips the walk (counted) and the doc (truncated trailer).
    const clipped = buildEntrypointSinkIndex(input({ maxBytes: 200 }))
    assert.equal(clipped.counts.reachEntriesClipped, 1)
    assert.equal(rowsOf(clipped.text).at(-1)?.kind, 'truncated')
    // The deadline probe cuts the transitive walk mid-chain (counted, never silent).
    let probes = 0
    const files = input({}).files.length
    const cut = buildEntrypointSinkIndex(input({ shouldStop: () => ++probes > files + 5 }))
    assert.equal(cut.counts.filesSkipped, 0)
    assert.ok(Number(cut.counts.reachEntriesSkipped) >= 1, JSON.stringify(cut.counts))
    assert.equal(cut.counts.reachableSinks, 0)
  })

  test('polyglot IR: a non-slash annotation inside an annotated type is an entrypoint', () => {
    const host = createPolyglotSyntaxIndex(
      createPolyglotLowerFn({ deadlineAtMs: Date.now() + 4_000 }),
    )
    const java = [
      'package app;',
      '@RestController',
      '@RequestMapping("api/users")',
      'public class UserController {',
      '  @GetMapping("{userId}")',
      '  @PreAuthorize(Roles.ADMIN)',
      '  public String get(@PathVariable String userId) { return userId; }',
      '  @Override',
      '  public String toString() { return ""; }',
      '}',
      '',
    ].join('\n')
    let syntaxFiles: EntrypointSinkIndexInput['syntaxFiles']
    try {
      host.syntaxOf({
        rel: 'src/UserController.java',
        realpath: '/r/UserController.java',
        text: java,
      })
      syntaxFiles = host.parsedFiles()
    } finally {
      host.dispose()
    }
    const rows = rowsOf(buildEntrypointSinkIndex(input({ files: [], syntaxFiles })).text)
    const get = find(rows, 'entrypoint', 'UserController.get')
    assert.deepEqual(
      [get?.at, get?.hint],
      ['src/UserController.java:5', 'GetMapping api/users/{userId}'],
    )
    assert.deepEqual(get?.chain, ['PreAuthorize'], 'a guard annotation naming a constant is chain')
    assert.equal(find(rows, 'entrypoint', 'UserController.toString'), undefined)
  })
})
