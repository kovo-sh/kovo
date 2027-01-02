/**
 * CC0405-A5 (Rung 1, `$0`, no internal mocks), over the real surface ledger, adapter and `kovo-board open`:
 *   (a) an operation reads `unsent`, then `probed_unserved`, then `acted`, and a route refused as the source spells it still
 *       leaves its mounted spelling unsent;
 *   (b) a Root row of the app's acted operations says `untested=anonymous` until a signed-out request is answered there;
 *   (c) `kovo-board open` names unsent forms and unretired wire anomalies, and never an anomaly of a public read.
 */
import { NO_PROVES } from './helpers/root-surface-host.ts'
import { confirmedOn } from './helpers/attested-operation.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import type { OperationReachState } from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import {
  FRESH_OPEN_WORK,
  renderRootOpenWork,
  rootOpenWorkOf,
} from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { closingVerdictOf } from './helpers/closing-verdict.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { tappedHop, type HopSpec } from './helpers/route-hops.ts'
import { boardLeadHost } from './helpers/swarm-board-test-factory.ts'

const APP = 'http://app-a.test'
const PERSONAS = ['ada', 'bob'].map(id => ({ id, authenticated: true }))

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-a5-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [...PERSONAS, { id: 'anonymous', authenticated: false }],
  })
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  const sources = new SourceRouteSink()
  sources.bind({ repoRoot: dir, plane, routeLedger: adapter, spillRouteCoverage: () => {} })
  const board = new SwarmBoard()
  let n = 0
  const command = (...argv: string[]) =>
    runKovoBoardCommand(board, 'w1', argv, undefined, sources, boardLeadHost())
  return {
    adapter,
    command,
    source: (...ops: string[]) =>
      adapter.declareSource(
        ops.map(op => {
          const [method = '', pathTemplate = ''] = op.split(' ')
          return { method, pathTemplate }
        }),
      ),
    /** One explored exchange, tapped and folded as a round of its own; its exchange id. */
    send: (
      op: string,
      persona: string,
      status: number,
      answer: Partial<HopSpec> = {},
      facts: Partial<ExploreScriptExchange> = {},
    ): string => {
      const [method = '', path = ''] = op.split(' ')
      const exchangeId = `x${++n}`
      const sent = { method, persona, status, exchangeId }
      adapter.recordHop(tappedHop({ url: `${APP}${path}`, ...sent, round: 0, ...answer }))
      const body = {
        ...{ preview: '', bytes: 0, bodyDigest: 'sha256:0', foreignCanaryHits: [] },
        universe: { kind: 'canonical' as const },
      }
      adapter.foldExplore({
        ...{ workerId: 'w1', roundId: `r${n}`, personaCount: 3, plane: plane.hostDir },
        exchanges: [{ path, ...sent, ...body, ...facts }],
      })
      return exchangeId
    },
    /** A browser capture of a write no round sent. */
    browserFrame: (method: string, path: string) => {
      const file = join(dir, 'wire-index.jsonl')
      const frame = {
        method,
        url: `${APP}${path}`,
        persona: 'ada',
        status: 200,
        visit: 'v1',
        line: 1,
      }
      writeFileSync(file, `${JSON.stringify(frame)}\n`)
      adapter.foldWireIndex(file)
    },
    confirmAccess: (opId: string) =>
      adapter.settleProve(proveDispositionOf({ oracle: 'intra_tenant_rbac' }, confirmedOn(opId))),
    /** Every access, input, header and disclosure claim of `op` closed for `persona` (`closingVerdictOf`), its inputs declared. */
    settle: (op: string, ...personas: string[]) => {
      const [method = '', path = ''] = op.split(' ')
      declareClosedSchema(ledger, APP, op)
      for (const persona of personas)
        for (const oracle of [
          'intra_tenant_rbac',
          'xss_stored',
          'header_contract',
          'sensitive_disclosure',
        ]) {
          const out = ledger.recordProve({
            ...{ origin: APP, method, path, persona, oracle, attestedOwners: [] },
            ...{ wireObservedServedIdParams: [], ...closingVerdictOf(oracle) },
          })
          assert.equal(out.kind, 'recorded')
        }
    },
    stateOf: (op: string): OperationReachState | undefined =>
      adapter.coverage().operations.find(o => o.op === op)?.state,
    unsentWrites: () => adapter.coverage().unsent_mutating_ops.map(r => r.op),
    /** The facts of each row of the Root's acted operations, by operation. */
    rootRows: () =>
      Object.fromEntries(rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES).unproved_served_claims),
    /** The `kovo-board open` row of `op` (`''`: it has none). */
    row: (op: string): string => {
      const out = command('open')
      assert.equal(out.exitCode, 0)
      const rows = out.text.split('\n').filter(line => line.split('\t')[1] === `${op} @${APP}`)
      assert.ok(rows.length <= 1, rows.join('\n'))
      return rows[0] ?? ''
    },
  }
}

describe('(a) how far the run got on an operation', () => {
  it('moves from unsent to probed_unserved to acted', t => {
    const h = harness(t)
    const op = 'POST /orders/:id'
    h.source(op)
    assert.equal(h.stateOf(op), 'unsent')
    for (const [persona, status] of [
      ['ada', 404],
      ['bob', 403],
      ['ada', 500],
    ] as const) {
      h.send('POST /orders/7', persona, status)
      assert.equal(h.stateOf(op), 'probed_unserved', `${status}`)
    }
    const probed = h.adapter.tally()
    assert.deepEqual([probed.wireSent, probed.probedUnserved.length, probed.unsent], [1, 1, 0])
    h.send('POST /orders/7', 'ada', 200)
    assert.equal(h.stateOf(op), 'acted')
    const acted = h.adapter.tally()
    assert.deepEqual([acted.wireSent, acted.probedUnserved.length, acted.unsent], [1, 0, 0])
  })

  it('reads a write that redirects as acted, and a bounce to a sign-in as unserved', t => {
    const h = harness(t)
    h.send('POST /orders', 'ada', 303, { location: '/orders/7' })
    h.send('POST /drafts', 'anonymous', 302, { location: '/login' })
    assert.deepEqual(['POST /orders', 'POST /drafts'].map(h.stateOf), ['acted', 'probed_unserved'])
  })

  it('keeps the mounted spelling unsent when only the source spelling was refused', t => {
    const h = harness(t)
    h.adapter.seedServedSpecDocuments([{ bodyDigest: 'sha256:1', mount: '/api' }])
    h.source('GET /orders', 'POST /orders')
    for (const method of ['GET', 'POST']) h.send(`${method} /orders`, 'ada', 404)
    h.send('GET /api/orders', 'ada', 200)
    assert.deepEqual(h.unsentWrites(), ['POST /api/orders'])
    h.send('POST /api/orders', 'ada', 201)
    assert.deepEqual(h.unsentWrites(), [])
  })
})

describe('(b) untested=anonymous', () => {
  it('stands on an acted row until a signed-out request is answered there', t => {
    const h = harness(t)
    h.send('GET /orders', 'ada', 200)
    h.send('POST /orders', 'ada', 201)
    const REACH = 'coverage=single_persona_2xx served=ada'
    const UNASKED = `(authz,input_execution,header_contract) ${REACH} untested=anonymous,bob proves=0`
    const OPEN_READ = `(authz,input_execution,header_contract,disclosure) ${REACH}`
    const UNASKED_READ = `${OPEN_READ} untested=anonymous,bob proves=0`
    assert.deepEqual(h.rootRows(), {
      'POST /orders': UNASKED,
      'GET /orders': UNASKED_READ,
    })
    const shown = renderRootOpenWork(
      rootOpenWorkOf(h.adapter.tally(), [], [], NO_PROVES),
      FRESH_OPEN_WORK,
    )
    assert.ok(shown.includes(`GET /orders ${UNASKED_READ}`), shown)
    h.send('GET /orders', 'anonymous', 401)
    assert.deepEqual(h.rootRows(), {
      'POST /orders': UNASKED,
      'GET /orders': `${OPEN_READ} untested=bob proves=0`,
    })
  })
})

describe('(c) kovo-board open', () => {
  const FORMS = '<form method="post" action="/orders/7/archive"><input name="why"></form>'

  it('names an unsent form, on its own row or on the one the source opened, until it is sent', t => {
    const h = harness(t)
    const page = h.send('GET /orders/7', 'ada', 200, { html: FORMS })
    const op = 'POST /orders/:id/archive'
    assert.match(h.row(op), new RegExp(`\tanswered=none\tdeclared_by=form:${page}\t`))
    h.source(op)
    assert.match(h.row(op), new RegExp(`\tanswered=none\tdeclared_by=form:${page}\t.*outstanding=`))
    h.send('POST /orders/7/archive', 'ada', 200)
    assert.doesNotMatch(h.row(op), /declared_by=/)
  })

  it('names the anomalies of a write and of a read that asks for a sign-in, with their exchanges', t => {
    const h = harness(t)
    const writes = ['ada', 'bob'].map(persona => h.send('POST /orders', persona, 201))
    assert.ok(h.row('POST /orders').includes(`\twireAnomalies=multi_persona_write(${writes})\t`))
    const reads = [h.send('GET /orders/7', 'ada', 200), h.send('GET /orders/7', 'bob', 403)]
    h.send('GET /orders/7', 'anonymous', 401)
    assert.ok(h.row('GET /orders/:id').includes(`\twireAnomalies=principal_split(${reads})`))
  })

  it('keeps an unretired anomaly as a claimable row once nothing else holds the operation open', t => {
    const h = harness(t)
    const [id] = ['ada', 'bob'].map(persona => h.send('POST /orders', persona, 201))
    h.settle('POST /orders', 'ada', 'bob')
    const facts = h.row('POST /orders').split('\t').slice(2)
    assert.deepEqual(facts, ['open', `wireAnomalies=multi_persona_write(${id},x2)`])
    const claimed = h.command('claim', 'POST /orders')
    assert.equal(claimed.exitCode, 0, claimed.text)
    // An access confirmation is what answers a difference between personas.
    h.confirmAccess('POST /orders')
    assert.equal(h.row('POST /orders'), '')
  })

  it('names a write only a browser sent until a round sends it', t => {
    const h = harness(t)
    h.browserFrame('POST', '/exports')
    assert.match(h.row('POST /exports'), /\twireAnomalies=unexplored_template\(v1#L1\)\t/)
    h.send('POST /exports', 'ada', 200)
    assert.doesNotMatch(h.row('POST /exports'), /wireAnomalies/)
  })

  it('CLEAN: never names a status split of a public read; a canary redirect stays named', t => {
    const h = harness(t)
    h.send('GET /news', 'ada', 200)
    h.send('GET /news', 'bob', 500)
    assert.match(h.row('GET /news'), /wireAnomalies=principal_split/, 'nobody signed out asked yet')
    h.send('GET /news', 'anonymous', 200)
    assert.doesNotMatch(h.row('GET /news'), /wireAnomalies/)
    h.settle('GET /news', 'ada', 'anonymous')
    assert.equal(h.row('GET /news'), '', 'nor does the anomaly keep a settled one open')

    const off = { location: 'https://canary.test/landing' }
    const canary = { redirectCanaryOrigin: 'https://canary.test' }
    h.send('GET /go', 'anonymous', 302, off, canary)
    assert.match(h.row('GET /go'), /\twireAnomalies=redirect_canary\(x\d+\)/)
    h.browserFrame('GET', '/exports')
    assert.doesNotMatch(h.command('open').text, /unexplored_template/)
  })
})
