/**
 * An introspection answer shows only what its query selected. One that left out the arguments, or their types, is no full
 * list of inputs: the host still asks for the schema, and the input check of the operation stays open (Rung 1, `$0`, no
 * internal mock: real explore rounds, broker, introspection probe, surface adapter and ledger against a 127.0.0.1 app).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { parseGraphqlIntrospectionOperations } from '../src/server/discovery/route-ir/graphql-introspection.ts'
import { createGraphqlIntrospectionProbe } from '../src/server/engine/coding-swarm/graphql-introspection-probe.ts'
import { ParamFrontier } from '../src/server/engine/coding-swarm/param-frontier.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { paramNamesOf } from '../src/server/protocol/param-name.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realRoundLedger } from './helpers/real-scan-seam.ts'
import { rootCaller } from './helpers/route-hops.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const EDIT = '/graphql#gql:mutation:editNote'
const scalar = (name: string) => ({ kind: 'SCALAR', name, ofType: null })
const required = (ofType: object) => ({ kind: 'NON_NULL', name: null, ofType })
const NOTE_INPUT = { kind: 'INPUT_OBJECT', name: 'NoteInput', ofType: null }
const ARGS = [
  { name: 'id', type: required(scalar('ID')) },
  { name: 'input', type: required(NOTE_INPUT) },
]
const INPUT_FIELDS = [
  { name: 'title', type: scalar('String') },
  { name: 'ownerId', type: scalar('ID') },
]
/** A schema with the one mutation `editNote`, which shows `args` and the other `types` as given. */
const schemaOf = (editNote: object, types: readonly object[] = []) => ({
  data: {
    __schema: {
      queryType: { name: 'Query' },
      mutationType: { name: 'Mutation' },
      subscriptionType: null,
      types: [
        { kind: 'OBJECT', name: 'Query', fields: [{ name: 'viewer', args: [] }] },
        { kind: 'OBJECT', name: 'Mutation', fields: [{ name: 'editNote', ...editNote }] },
        ...types,
      ],
    },
  },
})
const WHOLE = schemaOf({ args: ARGS }, [{ ...NOTE_INPUT, inputFields: INPUT_FIELDS }])
const NO_ARGS_ASKED = {
  data: {
    __schema: {
      queryType: { name: 'Query', fields: [{ name: 'viewer' }] },
      mutationType: { name: 'Mutation', fields: [{ name: 'editNote' }] },
    },
  },
}
/** What the host's fallback for a schema past the response ceiling is answered. */
const rootsOf = (...args: string[]) => ({
  data: {
    __schema: {
      queryType: { name: 'Query', fields: [{ name: 'viewer', args: [] }] },
      mutationType: {
        name: 'Mutation',
        fields: [{ name: 'editNote', args: args.map(name => ({ name })) }],
      },
      subscriptionType: null,
    },
  },
})
const HUGE = { ...WHOLE, extensions: { pad: 'x'.repeat(6 * 1024 * 1024) } }
const DISABLED = { errors: [{ message: 'introspection is disabled' }] }

const WORKER_QUERY = '{ __schema { queryType { name } mutationType { name } } }'
const VIEWER_QUERY = '{ viewer { id } }'

interface Answers {
  /** The worker's own introspection query. */
  readonly worker: unknown
  /** The host's query for the whole schema, then for its root operations alone. */
  readonly host: unknown
  readonly roots?: unknown
}

/** A run whose worker sent `query` to `/graphql`. */
async function run(t: TestContext, query: string, answers: Answers) {
  let hostAsks = 0
  const { origin } = await listenDisposable(t, async (req, res) => {
    let text = ''
    for await (const chunk of req) text += String(chunk)
    const reply = (): unknown => {
      if (text.includes('IntrospectionQuery')) {
        hostAsks += 1
        return text.includes('types {') ? answers.host : answers.roots
      }
      return req.url!.includes('__schema') ? answers.worker : { data: { viewer: { id: '1' } } }
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(reply()))
  })
  const host = await createSeamScanSharedHost()
  const personas = { ada: { cookies: { sid: 'sid-ada' }, tenant: 't1', role: 'owner' } }
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: origin, personas },
  )
  t.after(() => rt.dispose().finally(() => host.dispose()))
  const dir = mkdtempSync(join(tmpdir(), 'kovo-gql-partial-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const counter = () => {}
  const ledger = rt.surfaceLedger
  const adapter = new RunSurfaceAdapter({
    ...{ target: origin, ledger, counter, personas: rt.personas, onAnomaly: () => {} },
  })
  adapter.bindIntrospection(
    createGraphqlIntrospectionProbe({
      binding: rt.hostPassiveIntrospect,
      fold: answer => adapter.foldHostIntrospection(answer),
      counter,
    }),
  )
  t.after(rt.hopTap.subscribe(hop => adapter.recordHop(hop)))
  const { rounds } = realRoundLedger(rt, origin, counter, adapter)
  const shared = { dir, containerDir: '/kovo-shared' }
  const out = await rounds.runtimeFor('w1').kernel.runExploreScript({
    script: `await kovo.user('ada').fetch('/graphql?query=${encodeURIComponent(query)}')\n`,
    archive: { scratchDir: join(dir, 'w1'), shared, runTag: 'r1' },
    caller: rootCaller(),
  })
  assert.equal(out.ok, true, JSON.stringify(out))
  await rounds.settleIntrospection()
  return { hostAsks: () => hostAsks, ...readingOf(ledger, adapter, origin) }
}

function readingOf(ledger: RunSurfaceLedger, adapter: RunSurfaceAdapter, origin: string) {
  const record = () => {
    const named = ledger.identityOf({ origin, method: 'POST', path: EDIT })
    assert.ok(named.kind === 'identified')
    return ledger.operation(named.identity.key) ?? assert.fail('editNote is on the surface')
  }
  return {
    ledger,
    origin,
    declared: () => record().declaredParams.map(p => p.name),
    contract: () => new ParamFrontier(ledger).contractOf([record()]),
    /** The kernel refuted an injection claim on each of `names`; whether the input check is still owed. */
    isOpenAfterTesting: (...names: string[]) => {
      const out = ledger.recordProve({
        ...{ origin, method: 'POST', path: EDIT, oracle: 'xss_stored', persona: 'ada' },
        ...{ attestedOwners: [], wireObservedServedIdParams: [] },
        ...{ verdict: { kind: 'kernel_judged', outcome: 'open' } },
        reasonCode: 'public_operation_veto',
        probedInput: { kind: 'params', params: paramNamesOf('graphql_arg', names) },
      })
      assert.equal(out.kind, 'recorded')
      const row = adapter.coverage().open_operations.find(r => r.pathTemplate === EDIT)
      assert.ok(row, 'access control is never judged here, so the row stays')
      return row.outstandingProofFamilies.includes('input_execution')
    },
  }
}

describe('a worker asked for the schema without its arguments', () => {
  it('TP: the host still asks, and learns every argument', async t => {
    const r = await run(t, WORKER_QUERY, { worker: NO_ARGS_ASKED, host: WHOLE })
    assert.equal(r.hostAsks(), 1)
    assert.deepEqual(r.declared(), ['id', 'input', 'input.title', 'input.ownerId'])
    assert.deepEqual(r.contract(), { kind: 'authoritative_schema', read: 'whole' })
    assert.equal(r.isOpenAfterTesting('id', 'input.title'), true)
    assert.equal(r.isOpenAfterTesting('input.ownerId'), true, 'each was tested for one sink alone')
  })

  it('TP: when the host is refused, the operation is not one that takes no input', async t => {
    const r = await run(t, WORKER_QUERY, { worker: NO_ARGS_ASKED, host: DISABLED })
    assert.deepEqual(r.contract(), { kind: 'undeclared' })
    assert.equal(r.isOpenAfterTesting('input.title'), true)
  })

  it('TP: argument names without their types leave the host something to ask too', async t => {
    const r = await run(t, WORKER_QUERY, { worker: rootsOf('id', 'input'), host: WHOLE })
    assert.equal(r.hostAsks(), 1)
    assert.ok(r.declared().includes('input.ownerId'))
    assert.deepEqual(r.contract(), { kind: 'authoritative_schema', read: 'whole' })
  })

  it('clean twin: a whole answer leaves the host nothing to ask', async t => {
    const r = await run(t, WORKER_QUERY, { worker: WHOLE, host: WHOLE })
    assert.equal(r.hostAsks(), 0)
    assert.deepEqual(r.contract(), { kind: 'authoritative_schema', read: 'whole' })
  })
})

describe('a schema past the response ceiling, read by its root operations', () => {
  it('TP: a tested input field does not close the argument it sits in, in a resumed run too', async t => {
    const answers = { worker: null, host: HUGE, roots: rootsOf('input') }
    const r = await run(t, VIEWER_QUERY, answers)
    assert.equal(r.hostAsks(), 2)
    assert.deepEqual(r.declared(), ['input'])
    assert.deepEqual(r.contract(), { kind: 'authoritative_schema', read: 'partly_unread' })
    assert.equal(r.isOpenAfterTesting('input.title'), true)

    const saved = JSON.parse(JSON.stringify(surfaceCheckpointOf(r.ledger.snapshot())))
    const read = parseSurfaceCheckpoint(saved)
    assert.ok(read.kind === 'loaded', JSON.stringify(read))
    const ledger = new RunSurfaceLedger()
    ledger.restore(read.surface)
    const adapter = new RunSurfaceAdapter({
      ...{ target: r.origin, ledger, counter: () => {}, onAnomaly: () => {} },
      personas: [{ id: 'ada', authenticated: true }],
    })
    const resumed = readingOf(ledger, adapter, r.origin)
    assert.deepEqual(resumed.contract(), { kind: 'authoritative_schema', read: 'partly_unread' })
  })

  it('clean twin: an operation it lists with zero arguments takes none', async t => {
    const answers = { worker: null, host: HUGE, roots: rootsOf() }
    const r = await run(t, VIEWER_QUERY, answers)
    assert.deepEqual(r.declared(), [])
    assert.deepEqual(r.contract(), { kind: 'authoritative_schema', read: 'whole' })
  })
})

describe('whether one answer shows every input of an operation', () => {
  const readOf = (json: unknown) =>
    parseGraphqlIntrospectionOperations(json).find(f => f.field === 'editNote')?.paramRead
  const inputOf = (inputFields?: readonly object[]) => ({ ...NOTE_INPUT, inputFields })
  const idOf = (type: object) => schemaOf({ args: [{ name: 'id', type }] })
  for (const [name, json, read] of [
    ['every type', WHOLE, 'whole'],
    ['zero arguments', schemaOf({ args: [] }), 'whole'],
    ['a scalar argument whose type is in no list', idOf(scalar('ID')), 'whole'],
    ['no `args`', schemaOf({}), 'partial'],
    ['an argument without a name', schemaOf({ args: [{ type: scalar('ID') }] }), 'partial'],
    ['a type cut short inside its wrappers', idOf({ kind: 'NON_NULL', name: null }), 'partial'],
    ['an input type that is not listed', schemaOf({ args: ARGS }), 'partial'],
    ['an input type without its fields', schemaOf({ args: ARGS }, [inputOf()]), 'partial'],
    [
      'an input field without a type',
      schemaOf({ args: ARGS }, [inputOf([{ name: 'owner' }])]),
      'partial',
    ],
    ['a batch whose second answer is whole', [schemaOf({}), WHOLE], 'whole'],
  ] as const)
    it(`${name}: ${read}`, () => assert.equal(readOf(json), read))
})
