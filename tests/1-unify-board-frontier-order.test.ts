/**
 * The open work is one list in first-seen order, and a write a prove round got served without judging it stays in
 * that list and in the round's hint (Rung 1, `$0`, no internal mocks): the real board command, sink, adapter and ledger,
 * and one proof over the production in-process seam against a 127.0.0.1 app.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import {
  MethodSiblingFrontier,
  type SiblingPersona,
} from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { singlePersonaOps } from './helpers/open-rows.ts'
import { rootCaller, tappedHop } from './helpers/route-hops.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const A = 'http://app-a.test'
const ADA_AND_BOB: readonly SiblingPersona[] = [
  { id: 'ada', authenticated: true },
  { id: 'bob', authenticated: true },
]

function boardOver(
  t: TestContext,
  target: string,
  ledger: RunSurfaceLedger,
  personas: readonly SiblingPersona[],
) {
  const tmp = (): string => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-frontier-order-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }
  const { board } = factBoundBoard()
  const adapter = new RunSurfaceAdapter({
    ...{ target, ledger, personas },
    counter: () => {},
    onAnomaly: () => {},
  })
  const sources = new SourceRouteSink()
  sources.bind({
    repoRoot: tmp(),
    plane: { hostDir: tmp(), mountedAt: '/kovo-shared' },
    routeLedger: adapter,
    spillRouteCoverage: () => {},
  })
  /** The cells of each `OP` row `kovo-board open` prints, its name without the origin. */
  const rows = (): string[][] =>
    runKovoBoardCommand(board, 'w1', ['open'], undefined, sources, boardLeadHost())
      .text.split('\n')
      .map(l => l.split('\t'))
      .filter(([kind]) => kind === 'OP')
      .map(([, name = '', ...facts]) => [name.replace(` @${target}`, ''), ...facts])
  return { adapter, rows }
}

function harness(t: TestContext) {
  const ledger = new RunSurfaceLedger()
  const h = boardOver(t, A, ledger, ADA_AND_BOB)
  let seq = 0
  const routeOf = (op: string) => ({ method: op.split(' ')[0]!, pathTemplate: op.split(' ')[1]! })
  return {
    ...h,
    ledger,
    declare: (...ops: string[]) => h.adapter.declareSource(ops.map(routeOf)),
    hop: (op: string, persona: string, status: number, allow?: string) => {
      const { method, pathTemplate } = routeOf(op)
      const exchangeId = `x${++seq}`
      const sent = { url: `${A}${pathTemplate}`, persona, exchangeId, method, status }
      h.adapter.recordHop(tappedHop(allow === undefined ? sent : { ...sent, allow }))
    },
    names: () => h.rows().map(([name]) => name),
  }
}

describe('the order of kovo-board open', () => {
  it('is the order the run learned the operations in, then the ones only an answer declared', t => {
    const h = harness(t)
    h.declare('GET /unsent', 'POST /alone', 'DELETE /mine/:id', 'PUT /shared/:id')
    h.hop('POST /refused', 'ada', 403)
    h.hop('GET /mine/7', 'ada', 200)
    h.hop('POST /drafts', 'ada', 201)
    h.hop('GET /declares', 'ada', 405, 'PATCH')
    h.hop('GET /shared/7', 'ada', 200)
    h.hop('GET /shared/7', 'bob', 200)
    h.declare('POST /refused')
    assert.deepEqual(h.names(), [
      ...['GET /unsent', 'POST /alone', 'DELETE /mine/:id', 'PUT /shared/:id'],
      ...['POST /refused', 'GET /mine/:id', 'POST /drafts', 'GET /declares', 'GET /shared/:id'],
      'PATCH /declares', // only an `Allow` header names it
    ])
  })

  it('a prove attempt that left a family open moves no row', t => {
    const h = harness(t)
    for (const persona of ['ada', 'bob']) h.hop('GET /shared/7', persona, 200)
    h.declare('GET /unsent')
    assert.deepEqual(h.names(), ['GET /shared/:id', 'GET /unsent'])
    h.ledger.recordProve({
      attestedOwners: [],
      wireObservedServedIdParams: [],
      ...{ origin: A, method: 'GET', path: '/shared/7', oracle: 'cross_tenant_read' },
      ...{ persona: 'bob', reasonCode: null },
      verdict: { kind: 'host_unarmed', outcome: 'open' },
    })
    assert.deepEqual(h.names(), ['GET /shared/:id', 'GET /unsent'])
  })

  it('an unsent write prints who got a 2xx on its path, and a row nothing else on the path served does not', t => {
    const h = harness(t)
    h.declare('DELETE /mine/:id', 'POST /alone')
    h.hop('GET /mine/7', 'bob', 200)
    h.hop('GET /mine/7', 'ada', 403)
    const shown = h
      .rows()
      .map(([name, ...facts]) => [name, facts.filter(f => f.startsWith('siblingActedPersonas='))])
    assert.deepEqual(shown, [
      ['DELETE /mine/:id', ['siblingActedPersonas=bob']],
      ['POST /alone', []],
      ['GET /mine/:id', []],
    ])
  })
})

describe('the sibling lists kovo-board open reads', () => {
  it('are the ones the full read has, drawn without looking at any unsent route', t => {
    const h = harness(t)
    h.declare('DELETE /mine/:id', 'GET /unsent')
    h.hop('GET /mine/7', 'ada', 200)
    h.hop('GET /declares', 'ada', 405, 'PATCH')
    const { operations, mounts } = h.ledger.snapshot()
    const siblings = new MethodSiblingFrontier()
    for (const { identity } of operations)
      if (identity.operation.template === '/declares')
        siblings.observe(
          identity,
          { allowedMethods: ['PATCH'], formActions: [], exchangeId: 'x2' },
          a => h.ledger.identityOf(a, a.formPairs),
        )
    const { unsentMutating, unsentSourceReads, ...full } = siblings.read(operations, mounts)
    assert.deepEqual(
      [...unsentMutating, ...unsentSourceReads].map(r => r.op),
      ['DELETE /mine/:id', 'GET /unsent'],
    )
    const unread = (fact: string) => (): never => assert.fail(`${fact} was read`)
    const guarded = operations.map(o =>
      Object.defineProperties(
        { ...o },
        {
          handlers: { get: unread('handlers') },
          guardNotes: { get: unread('guardNotes') },
          sources: { get: unread('sources') },
        },
      ),
    )
    assert.throws(() => siblings.read(guarded, mounts), /was read/, 'the guard trips on a scan')
    const light = siblings.frontierSiblings(guarded)
    assert.deepEqual(light, full)
    assert.deepEqual(
      light.getOnlyPaths.map(p => p.path),
      ['/mine/:id', '/declares'],
    )
    assert.deepEqual(
      light.unsentAllowed.map(a => a.methods),
      [['PATCH']],
    )
  })
})

describe('a write a prove round got served but did not judge', () => {
  const WRITE = 'POST /api/items/:id/archive'
  const READ = 'GET /api/status'

  /** One rejected proof whose probe is the plain status page every member reads; `before` runs ahead of the probe. */
  async function prove(t: TestContext, before: string) {
    const server = createServer((req, res) => {
      if (req.method === 'POST') res.writeHead(204).end()
      else res.writeHead(200, { 'content-type': 'application/json' }).end('{"status":"up"}')
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    const target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const member = (id: string) => ({ headers: { 'x-user': id }, tenant: 't1', role: 'member' })
    const rt = await createSeamScanRuntime({
      target,
      personas: { ada: member('ada'), bob: member('bob') },
    })
    t.after(() => rt.dispose())
    const h = boardOver(t, target, rt.surfaceLedger, rt.personas)
    t.after(rt.hopTap.subscribe(hop => h.adapter.recordHop(hop)))
    const out = await rt.kernel.runProofScript({
      oracle: 'intra_tenant_rbac',
      caller: rootCaller(),
      script: `
await kovo.control(() => kovo.user('ada').fetch('/api/status'))
${before}
await kovo.probe(() => kovo.user('bob').fetch('/api/status'))
`,
    })
    return { ...h, out, target }
  }

  it('stays an open row with no prove attempt, and the hint names it', async t => {
    const { out, rows, adapter, target } = await prove(
      t,
      "await kovo.user('bob').fetch('/api/items/7/archive', { method: 'POST' })",
    )
    assert.equal(out.confirmed, false, 'the served write is never confirmed for being served')
    const hint = out.hint ?? ''
    const [told = '', ...again] = hint.split('\n').filter(l => l.includes('not judged: '))
    assert.deepEqual(again, [])
    assert.ok(told.includes(`not judged: ${WRITE} @${target} (as bob). `), hint)
    assert.ok(told.includes(`only about ${READ} @${target};`), told)

    const proofsOn = (op: string) => adapter.coverage().operations.find(o => o.op === op)?.proofs
    assert.equal(proofsOn(READ)?.length, 1, 'the verdict is on the operation it judged')
    assert.deepEqual(proofsOn(WRITE), [])
    const read = rows().find(([name]) => name === READ)
    assert.ok(read !== undefined, 'a family of the judged read is still open')
    const first = rows().find(([name]) => name === WRITE) ?? []
    assert.ok(first.includes('answered=bob:204'), first.join(' '))
    assert.ok(first.includes('proveAttempts=0'), first.join(' '))
    assert.ok(
      first.some(f => f.startsWith('outstanding=authz')),
      first.join(' '),
    )
    assert.ok(singlePersonaOps(adapter.coverage().open_operations).includes(WRITE))
  })

  it('a round that sent no other write says nothing of the kind', async t => {
    const { out } = await prove(t, '')
    assert.equal(out.confirmed, false)
    assert.doesNotMatch(out.hint ?? '', /not judged: /)
  })
})
