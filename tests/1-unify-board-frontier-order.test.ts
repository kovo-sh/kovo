/**
 * The open work is one list ordered by wire state alone, and a write a prove round got served without judging it stays in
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
import type { SiblingPersona } from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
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
    spell: (op: string) => h.adapter.recordSourceSpelling(routeOf(op)),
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
  it('reads off the wire state, whatever order the run learned the operations in', t => {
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
      // Each served operation or read, then one write nobody was served.
      ...['GET /shared/:id', 'DELETE /mine/:id'], // two personas served; unsent beside a 2xx
      ...['POST /drafts', 'PUT /shared/:id'], // one persona served, the write first; beside a 2xx
      ...['GET /mine/:id', 'POST /refused'], // one persona served; refused, nothing served beside it
      ...['GET /unsent', 'POST /alone'], // neither was served nor has a served sibling
      'GET /declares', // answered `405`, and bob has not been tried
      'PATCH /declares', // only an `Allow` header names it
    ])
  })

  it('takes turns between resource families among the unsent writes beside a 2xx, spelled ones in turns with the rest', t => {
    const h = harness(t)
    const [a1, a2, b1] = ['PATCH /a/:id', 'DELETE /a/:id', 'DELETE /b/:id']
    h.declare('POST /c/:id', a1, a2, b1)
    for (const op of [a1, a2, b1]) h.spell(op)
    for (const path of ['/a/7', '/b/7', '/c/7']) h.hop(`GET ${path}`, 'ada', 200)
    const writes = h.names().filter(name => !name?.startsWith('GET '))
    assert.deepEqual(writes, [a1, 'POST /c/:id', b1, a2])
    assert.deepEqual(h.names().slice(0, 4), ['GET /a/:id', a1, 'GET /b/:id', 'POST /c/:id'])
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
      .map(([name, ...facts]) => [name, facts.filter(f => f.startsWith('sibling2xxPersonas='))])
    assert.deepEqual(shown, [
      ['GET /mine/:id', []],
      ['DELETE /mine/:id', ['sibling2xxPersonas=bob']],
      ['POST /alone', []],
    ])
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
    const [read, first = []] = rows()
    assert.equal(read?.[0], READ, 'two personas were served it, and a family is still open')
    assert.equal(first[0], WRITE, 'the served write follows in its own wire state')
    assert.ok(first.includes('answered=bob:204'), first.join(' '))
    assert.ok(first.includes('proveAttempts=0'), first.join(' '))
    assert.ok(
      first.some(f => f.startsWith('outstanding=authz')),
      first.join(' '),
    )
    const listed = adapter.coverage().unproved_single_persona_2xx.map(r => r.op)
    assert.ok(listed.includes(WRITE))
  })

  it('a round that sent no other write says nothing of the kind', async t => {
    const { out } = await prove(t, '')
    assert.equal(out.confirmed, false)
    assert.doesNotMatch(out.hint ?? '', /not judged: /)
  })
})
