/**
 * The declared GraphQL root fields no path is known to serve, as the `GQL` rows of `kovo-board open` (Rung 1, hermetic,
 * `$0`): the real SDL grouping, surface adapter, source sink, board and command; only the target's answers are stood in for.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { parseRepoRelativePath } from '../src/server/core/path/repo-relative-path.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { graphqlOpTypeOf } from '../src/server/discovery/declared-spec-operation.ts'
import { groupSdlDocuments } from '../src/server/discovery/route-ir/graphql-sdl-groups.ts'
import {
  frontierItemNamed,
  renderFrontierItem,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const B = 'http://app-b.test'
const FILE = 'schema/mutations.graphql'
const SDL = `input ItemInput { title: String, ownerId: ID }
type Query { me: String }
type Mutation { updateItem(id: ID!, input: ItemInput!): String }
type Subscription { itemChanged: String }`
const UPDATE = `mutation updateItem (${FILE}:3)`
const UPDATE_ARGS = 'unsentParams=graphql_arg:id,graphql_arg:input.{title,ownerId}'
/** A second schema of its own that declares `updateItem` too. */
const OTHER_FILE = 'admin/schema.graphql'
const OTHER_SDL = `type Query { audit: String }
type Mutation { updateItem(note: String): String }`

function rowsOf(documents: Readonly<Record<string, string>>) {
  const docs = Object.entries(documents).map(([rel, code]) => ({ rel, code }))
  return groupSdlDocuments(docs).operations.map(
    ({ type, field, args, file, line, schemaGroup }) => {
      const declaring = parseRepoRelativePath(file)
      assert.ok(declaring.kind !== 'rejected')
      return {
        ...{ opType: graphqlOpTypeOf(type), field, args, line, schemaGroup },
        declaringFile: declaring.path,
      }
    },
  )
}

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-unplaced-gql-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { board, counters } = factBoundBoard()
  const adapter = new RunSurfaceAdapter({
    target: B,
    ledger: new RunSurfaceLedger(),
    counter: () => {},
    personas: [{ id: 'ada', authenticated: true }],
    onAnomaly: () => {},
  })
  const sources = new SourceRouteSink()
  sources.bind({
    repoRoot: dir,
    plane: { hostDir: dir, mountedAt: '/kovo-shared' },
    routeLedger: adapter,
    spillRouteCoverage: () => {},
  })
  let seq = 0
  const run = (workerId: string, ...argv: string[]) =>
    runKovoBoardCommand(board, workerId, argv, undefined, sources, boardLeadHost())
  const open = (workerId = 'w1') => run(workerId, 'open').text.split('\n')
  return {
    ...{ adapter, board, counters, run, open },
    gql: (workerId?: string) => open(workerId).filter(row => row.startsWith('GQL\t')),
    names: () => open().map(row => row.split('\t')[1]),
    /** One GraphQL request `ada` sent, and its JSON answer. */
    send: (path: string, opId: string, query: string, answer: unknown, status = 200) =>
      adapter.recordHop(
        tappedHop({
          ...{ url: `${B}${path}`, method: 'POST', persona: 'ada', status },
          ...{ exchangeId: `x${++seq}`, operationKey: `POST ${path}#${opId}` },
          html: JSON.stringify(answer),
          req: {
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ query }),
          },
        }),
      ),
  }
}
type Harness = ReturnType<typeof harness>

const typename = (h: Harness, path: string, status = 200): void =>
  h.send(path, 'gql:query:__typename', '{ __typename }', { data: { __typename: 'Query' } }, status)

describe('GQL rows of kovo-board open', () => {
  it('lists mutations, then queries, then subscriptions, with leaf arguments and no path seen', t => {
    const h = harness(t)
    h.adapter.seedDeclaredGraphql(rowsOf({ [FILE]: SDL }))
    assert.deepEqual(h.gql(), [
      `GQL\t${UPDATE}\topen\tgraphqlSeenAt=none\t${UPDATE_ARGS}`,
      `GQL\tquery me (${FILE}:2)\topen\tgraphqlSeenAt=none`,
      `GQL\tsubscription itemChanged (${FILE}:4)\topen\tgraphqlSeenAt=none`,
    ])
  })

  it('names each path that answered GraphQL 2xx once, and binds nothing to it', t => {
    const h = harness(t)
    h.adapter.seedDeclaredGraphql(rowsOf({ [FILE]: SDL }))
    typename(h, '/refused', 404)
    assert.match(h.gql()[0]!, /\tgraphqlSeenAt=none\t/)
    typename(h, '/api/graphql/')
    typename(h, '/api/graphql/')
    assert.equal(h.gql().length, 3)
    assert.equal(
      h.gql()[0],
      `GQL\t${UPDATE}\topen\tgraphqlSeenAt=POST /api/graphql/ @${B}\t${UPDATE_ARGS}`,
    )
    typename(h, '/v2/graphql')
    assert.match(
      h.gql()[0]!,
      /graphqlSeenAt=POST \/api\/graphql\/ @http:\/\/app-b\.test,POST \/v2\/graphql @http:\/\/app-b\.test\t/,
    )
  })

  it('follows the operations and leaves every other row and its order as it was', t => {
    const [plain, seeded] = [harness(t), harness(t)]
    for (const h of [plain, seeded])
      h.adapter.declareSource(
        ['GET /a', 'GET /b', 'POST /c', 'POST /d'].map(op => {
          const [method, pathTemplate] = op.split(' ') as [string, string]
          return { method, pathTemplate }
        }),
      )
    seeded.adapter.seedDeclaredGraphql(rowsOf({ [FILE]: SDL }))
    assert.deepEqual(plain.gql(), [])
    assert.deepEqual(
      seeded.open().filter(row => !row.startsWith('GQL\t')),
      plain.open(),
    )
    assert.equal(seeded.names().indexOf(UPDATE), plain.open().length)
  })
})

describe('kovo-board claim on a GQL row', () => {
  it('takes the short or the full name for one worker', t => {
    const h = harness(t)
    h.adapter.seedDeclaredGraphql(rowsOf({ [FILE]: SDL }))
    const claimed = h.run('w1', 'claim', 'mutation', 'updateItem')
    assert.equal(claimed.exitCode, 0, claimed.text)
    assert.equal(
      claimed.text,
      `claimed ${UPDATE}\nGQL\t${UPDATE}\theld_by_you\tgraphqlSeenAt=none\t${UPDATE_ARGS}`,
    )
    assert.equal(h.counters.get('board.frontier_claimed_unplaced_graphql'), 1)
    const others = h.gql('w2').map(row => row.split('\t'))
    assert.equal(others.length, 3)
    assert.deepEqual(
      others.filter(([, , state]) => state !== 'open').map(([, name, state]) => [name, state]),
      [[UPDATE, 'held_by:w1']],
    )
    const contended = h.run('w2', 'claim', UPDATE)
    assert.equal(contended.exitCode, 2)
    assert.match(contended.text, / is claimed by w1$/)
    assert.deepEqual(
      h.board.leads.frontierLeases().map(l => [l.workerId, l.claim.kind]),
      [['w1', 'unplaced_graphql']],
    )
  })

  it('refuses a short name two schemas declare, and takes the full one', t => {
    const h = harness(t)
    h.adapter.seedDeclaredGraphql(rowsOf({ [FILE]: SDL, [OTHER_FILE]: OTHER_SDL }))
    const items = h.adapter.frontier()
    const short = frontierItemNamed(items, 'mutation updateItem')
    assert.ok(short.kind === 'refused')
    assert.match(short.reason, /names several rows, name one: /)
    for (const file of [FILE, OTHER_FILE]) assert.ok(short.reason.includes(`(${file}:`), file)
    const full = frontierItemNamed(items, UPDATE)
    assert.ok(full.kind === 'found')
    assert.ok(renderFrontierItem(full.item, { kind: 'open' }).startsWith(`GQL\t${UPDATE}\t`))
    assert.equal(h.run('w1', 'claim', 'mutation updateItem').exitCode, 2)
    assert.equal(h.board.leads.frontierLeases().length, 0)
  })

  it('refuses a field no row names', t => {
    const h = harness(t)
    h.adapter.seedDeclaredGraphql(rowsOf({ [FILE]: SDL }))
    const out = h.run('w1', 'claim', 'mutation nothing')
    assert.equal(out.exitCode, 2)
    assert.match(out.text, /is no row of kovo-board open: .*'<opType> <field>' of a GQL row/)
  })
})

describe('a schema whose path is known has no GQL row', () => {
  const both = rowsOf({ [FILE]: SDL, [OTHER_FILE]: OTHER_SDL })
  const filesOf = (h: Harness) => new Set(h.gql().map(row => /\((.+):\d+\)/.exec(row)?.[1]))

  it('clears once its own field is answered, and keeps the other schema', t => {
    const h = harness(t)
    h.adapter.seedDeclaredGraphql(both)
    assert.deepEqual(filesOf(h), new Set([FILE, OTHER_FILE]))
    h.send('/api/graphql', 'gql:query:me', '{ me }', { data: { me: 'ada' } })
    assert.deepEqual(filesOf(h), new Set([OTHER_FILE]))
    assert.ok(h.names().includes(`POST /api/graphql#gql:mutation:updateItem @${B}`))
    assert.match(h.run('w1', 'claim', UPDATE).text, /is no row of kovo-board open/)
  })

  it('clears once the path answers an introspection query, and keeps the other schema', t => {
    const h = harness(t)
    h.adapter.seedDeclaredGraphql(both)
    const root = (name: string, fields: readonly string[]) => ({
      ...{ kind: 'OBJECT', name },
      fields: fields.map(field => ({ name: field, args: [] })),
    })
    const schema = {
      queryType: { name: 'Query' },
      mutationType: { name: 'Mutation' },
      subscriptionType: { name: 'Subscription' },
      types: [
        root('Query', ['me']),
        root('Mutation', ['updateItem']),
        root('Subscription', ['itemChanged']),
      ],
    }
    const text = JSON.stringify({ data: { __schema: schema } })
    const origin = toCanonicalOrigin(B)!
    assert.equal(h.adapter.foldHostIntrospection({ origin, path: '/api/graphql/', text }), 3)
    const update = h.adapter
      .coverage()
      .operations.find(o => o.op === 'POST /api/graphql#gql:mutation:updateItem')
    assert.deepEqual(update?.sources, ['served_spec', 'declared_spec'])
    assert.equal(update?.liveExemplar, '/api/graphql/')
    assert.deepEqual(filesOf(h), new Set([OTHER_FILE]))
  })
})
