/**
 * Framework route discovery: canonical operation route identity (GraphQL / metadata plane / Next-Action), and committed
 * source under a directory named like build output or vendored code stays in the repo topology.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { walkRepoTopology } from '../src/server/discovery/repo-topology.ts'
import { parseGraphqlSdlOperations } from '../src/server/discovery/route-ir/graphql-sdl.ts'
import type { StaticExtractedRoute } from '../src/server/discovery/providers/phase0/types.ts'
import { mintOperationKey } from '../src/server/protocol/operation-key.ts'

const route = (method: string, pathTemplate: string): StaticExtractedRoute => ({
  method,
  pathTemplate,
  framework: 'graphql',
  authRequirement: null,
  ownershipGuard: null,
  sinkKinds: [],
  params: [],
  codeLocation: { repo: 'r', file: 'f.ts', startLine: 1, endLine: 1 },
})

test('canonical operation identity: distinct GraphQL ops (incl. metadata plane) and Next-Actions never collapse', () => {
  const routes = [
    route('POST', '/graphql#gql:query:OpA'),
    route('POST', '/gql-meta#gql:query:OpB'),
    route('POST', '/api/graphql#gql:mutation:opC'),
    route('POST', '/api/graphql#gql:mutation:opD'),
    route('POST', '/metadata#gql:mutation:opE'),
    route('POST', '/app/settings#next-action:aaaa'),
    route('POST', '/app/settings#next-action:bbbb'),
    route('POST', '/app/settings'),
  ]
  const routeKey = (r: StaticExtractedRoute): string =>
    mintOperationKey({ method: r.method, endpoint: r.pathTemplate })
  const keys = routes.map(routeKey)
  assert.equal(new Set(keys).size, routes.length)
  assert.equal(
    routeKey(route('GET', '/rest/items/:id')),
    'GET /rest/items/:id',
    'REST keys stay byte-identical',
  )
  assert.deepEqual(
    parseGraphqlSdlOperations(
      '"""doc"""\ntype Query {\n  me: User\n  items(\n    first: Int\n  ): [Item]\n}\nextend type Mutation { rotateKey(id: ID!): Boolean # c\n}',
      'schema.graphql',
    ).map(({ type, field, line }) => ({ type, field, line })),
    [
      { type: 'Query', field: 'me', line: 3 },
      { type: 'Query', field: 'items', line: 4 },
      { type: 'Mutation', field: 'rotateKey', line: 8 },
    ],
  )
})

test('repo topology lists committed vendor / dist / build / out / coverage files; gitignored output and dependencies stay out', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-walker-prune-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const committed = [
    'build/tasks.ts',
    'coverage/policy.ts',
    'dist/openapi.yaml',
    'out/export.ts',
    'src/api/vendor/payouts.ts',
  ]
  const skipped = [
    '.git/config',
    'node_modules/dep/index.js',
    'packages/web/build/bundle.js',
    'packages/web/dist/bundle.js',
    'src/__pycache__/a.py',
    'venv/lib/site.py',
  ]
  for (const rel of [...committed, ...skipped]) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), 'x\n')
  }
  writeFileSync(join(root, 'packages/web/.gitignore'), 'dist/\nbuild/\n')
  const walk = walkRepoTopology(root)
  assert.ok(walk.ok)
  const { digest } = walk.value
  assert.deepEqual(digest.repoFiles.trim().split('\n'), [
    'build/tasks.ts',
    'coverage/policy.ts',
    'dist/openapi.yaml',
    'out/export.ts',
    'packages/web/.gitignore',
    'src/api/vendor/payouts.ts',
  ])
})
