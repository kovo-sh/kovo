/**
 * CC1802 CL-05 (Rung 1, `$0`, no internal mocks): the inputs a worker reads in a handler are inputs of its one operation,
 * never routes of their own. Drives the real `kovo-board` command, source sink, surface adapter, hop tap and ledger.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { ParamFrontier } from '../src/server/engine/coding-swarm/param-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { SOURCE_ROUTES_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { paramNamesOf } from '../src/server/protocol/param-name.ts'
import { sentParamsOf } from '../src/server/protocol/sent-params.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const APP = 'http://app-a.test'
const FILES = {
  'index.php': `<?php
$mode = $_GET['mode'];
$team = $_SERVER['HTTP_X_TEAM'];
$width = 3;
`,
  'routes.ts': `router.all('/items/new', req => {
  if (req.query.source_id) return copyItem(req)
  const { meta, title } = req.body
  return save(title, meta.locale, req.get('X-Tenant-Id'), req.get('Authorization'))
})
`,
}

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'cl05-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoRoot = join(dir, 'repo')
  mkdirSync(repoRoot)
  for (const [file, text] of Object.entries(FILES)) writeFileSync(join(repoRoot, file), text)
  const ledger = new RunSurfaceLedger()
  const counters = new Map<string, number>()
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, onAnomaly: () => {} },
    counter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    personas: [{ id: 'ada', authenticated: true }],
  })
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  const sources = new SourceRouteSink()
  sources.bind({ repoRoot, plane, routeLedger: adapter, spillRouteCoverage: () => {} })
  const { board } = factBoundBoard()
  const run = (argv: string[], stdin?: string) =>
    runKovoBoardCommand(board, 'w1', argv, stdin, sources, boardLeadHost())
  let n = 0
  const keyOf = (method: string, path: string) => {
    const named = ledger.identityOf({ origin: APP, method, path })
    assert.ok(named.kind === 'identified')
    return named.identity.key
  }
  return {
    ...{ ledger, keyOf },
    registered: () => counters.get('route_ledger.source_inputs_registered') ?? 0,
    register: (...rows: string[]) => run(['route', '-'], rows.join('\n')),
    route: (...argv: string[]) => run(['route', ...argv]),
    send: (method: string, path: string, spec: Partial<HopSpec> = {}) => {
      const exchangeId = `x${++n}`
      const hop = tappedHop({
        ...{ url: `${APP}${path}`, method, persona: 'ada', status: 200, exchangeId, round: 0 },
        ...spec,
      })
      adapter.recordHop(hop)
      const { headers = {}, body = '' } = spec.req ?? {}
      adapter.recordSentParams(hop, sentParamsOf({ origin: APP, method, path, headers, body }))
    },
    ops: () => adapter.coverage().operations.map(o => o.op),
    /** The `unsentParams=` names of the open row of `op` (`null`: the row prints none). */
    unsent: (op: string) => {
      const row = run(['open'])
        .text.split('\n')
        .find(l => l.startsWith(`OP\t${op} @`))
      assert.ok(row, `no open row of ${op}`)
      return (
        row
          .split('\t')
          .find(c => c.startsWith('unsentParams='))
          ?.slice(13) ?? null
      )
    },
    contract: (method: string, path: string) => {
      const record = ledger.operation(keyOf(method, path))
      assert.ok(record)
      return new ParamFrontier(ledger).contractOf([record])
    },
    rows: () =>
      readFileSync(join(plane.hostDir, SOURCE_ROUTES_FILE), 'utf8')
        .trimEnd()
        .split('\n')
        .map(l => JSON.parse(l)),
  }
}

describe('TP twin: an input the anchored file spells registers on its one operation', () => {
  it('a front controller takes a query and a header input, both unsent', t => {
    const h = harness(t)
    const out = h.register('GET /index.php?mode index.php:2 --param header:X-Team session')
    assert.equal(out.exitCode, 0, out.text)
    assert.deepEqual(h.ops(), ['GET /index.php'])
    assert.equal(h.unsent('GET /index.php'), 'query:mode,header:x-team')
    assert.equal(h.registered(), 2)
    assert.deepEqual(h.rows(), [
      {
        ...{ workerId: 'w1', method: 'GET', pathTemplate: '/index.php', at: 'index.php:2' },
        inputs: [
          { plane: 'query', name: 'mode' },
          { plane: 'header', name: 'x-team' },
        ],
        note: 'session',
      },
    ])
  })

  it('query, body and header inputs of a REST route stay on one row per method', t => {
    const h = harness(t)
    const inputs = ['query:source_id', 'body:title', 'body:meta.locale', 'header:x-tenant-id']
    const flags = inputs.flatMap(i => ['--param', i])
    const out = h.route('POST,PUT', '/items/new', '--at', 'routes.ts:1', ...flags, 'auth')
    assert.equal(out.exitCode, 0, out.text)
    assert.deepEqual(h.ops(), ['POST /items/new', 'PUT /items/new'])
    assert.equal(h.unsent('POST /items/new'), inputs.join(','))
    assert.deepEqual(h.rows()[0].note, 'auth')
  })

  it('sending an input takes it off the unsent list; the same name on another plane does not', t => {
    const h = harness(t)
    h.register('POST /items/new?source_id routes.ts:1 --param body:title')
    h.send('POST', '/items/new?title=a', {
      req: { body: '{"source_id":"b"}', headers: { 'content-type': 'application/json' } },
    })
    assert.equal(h.unsent('POST /items/new'), 'query:source_id,body:title')
    h.send('POST', '/items/new?source_id=b')
    assert.equal(h.unsent('POST /items/new'), 'body:title')
    assert.deepEqual(h.ops(), ['POST /items/new'])
  })

  it('a later row adds its inputs to the same operation, and a checkpoint keeps them', t => {
    const h = harness(t)
    h.register(
      'GET /items/new?source_id routes.ts:1',
      'GET /items/new routes.ts:1 --param header:x-tenant-id',
    )
    const body: unknown = JSON.parse(JSON.stringify(surfaceCheckpointOf(h.ledger.snapshot())))
    const read = parseSurfaceCheckpoint(body)
    assert.ok(read.kind === 'loaded')
    const restored = new RunSurfaceLedger()
    restored.restore(read.surface)
    assert.deepEqual(restored.paramsAt(h.keyOf('GET', '/items/new')).declaredParams, [
      { plane: 'query', name: 'source_id', sources: ['source_read_input'] },
      { plane: 'header', name: 'x-tenant-id', sources: ['source_read_input'] },
    ])
  })
})

describe('clean twin: nothing the source does not show is registered', () => {
  it('an input the anchored file never spells refuses its row by name, beside the valid one', t => {
    const h = harness(t)
    for (const [flag, named] of [
      ['query:invented', "query parameter 'invented'"],
      ['body:meta.invented', "body parameter 'meta.invented'"],
      ['header:x-invented', "header parameter 'x-invented'"],
      // `width` and `HTTP_X_TEAM` spell neither.
      ['query:wid', "query parameter 'wid'"],
      ['header:x-tea', "header parameter 'x-tea'"],
    ] as const) {
      const out = h.register('GET /ok index.php:1', `GET /index.php index.php:2 --param ${flag}`)
      assert.equal(out.exitCode, 0)
      assert.ok(out.text.includes(`row 2: index.php never spells the ${named}`), out.text)
    }
    assert.equal(h.register('GET /index.php?invented index.php:2').exitCode, 2)
    const part = h.register('GET /items/new routes.ts:1 --param header:tenant-id')
    assert.match(part.text, /never spells the header parameter 'tenant-id'/, 'part of X-Tenant-Id')
    assert.deepEqual(h.ops(), ['GET /ok'])
    assert.equal(h.registered(), 0)
  })

  it('a credential header, an unknown plane, a bare name and data are no input', t => {
    const h = harness(t)
    for (const [flag, reason] of [
      ['header:Authorization', /carries a credential or only shapes the request/],
      ['cookie:title', /is not query:name, body:name or header:name/],
      ['title', /is not query:name, body:name or header:name/],
      ['body:', /is not query:name, body:name or header:name/],
      ['body:ada@app-a.test', /reads as an id or a secret/],
    ] as const) {
      const out = h.register(`POST /items/new routes.ts:1 --param ${flag}`)
      assert.equal(out.exitCode, 2, flag)
      assert.match(out.text, reason)
    }
    assert.deepEqual(h.ops(), [])
  })

  it('a source-read input is no schema: it closes nothing, and a schema beside it still does', t => {
    const h = harness(t)
    h.register('POST /items/new routes.ts:1')
    assert.deepEqual(h.contract('POST', '/items/new'), { kind: 'undeclared' })
    h.register('POST /items/new routes.ts:1 --param body:title')
    assert.deepEqual(h.contract('POST', '/items/new'), { kind: 'ui_affordance' })
    const key = h.keyOf('POST', '/items/new')
    h.ledger.recordDeclaredParams(key, paramNamesOf('body', ['title']), ['graphql'])
    assert.deepEqual(h.contract('POST', '/items/new'), {
      kind: 'authoritative_schema',
      read: 'whole',
    })
  })
})
