/**
 * A lead on a stored effect is ruled out only on a serving readback (Rung 1): a loopback app escapes the field in its answer
 * to the write and decodes it again where it serves it. Real HTTP, route ledger, `kovo-board` verbs and lead lifecycle.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { LeadAcquittal } from '../src/server/engine/coding-swarm/board-lead-lifecycle.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import {
  leadWireAnswerOf,
  wireRefutationOf,
  type LeadWireRow,
  type LeadWireUniverse,
} from '../src/server/engine/coding-swarm/lead-wire-answer.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { readLedgerRows } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { tapExchanges } from './helpers/route-hops.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const PAYLOAD = '<img src=x onerror=alert(1)>'
const encode = (s: string) => s.replaceAll('<', '&lt;').replaceAll('>', '&gt;')
const decode = (s: string) => s.replaceAll('&lt;', '<').replaceAll('&gt;', '>')

/** `POST /notes` stores and answers the body escaped; `GET /notes/1` serves it through `render`. */
async function noteApp(t: TestContext, render: (stored: string) => string): Promise<string> {
  let stored = ''
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    if (req.method === 'POST') stored = encode(Buffer.concat(chunks).toString('utf8'))
    res.writeHead(req.method === 'POST' ? 201 : 200, { 'content-type': 'text/html' })
    res.end(req.method === 'POST' ? stored : `<p>${render(stored)}</p>`)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

async function harness(t: TestContext, render: (stored: string) => string) {
  const target = await noteApp(t, render)
  const plane = mkdtempSync(join(tmpdir(), 'kovo-stored-readback-'))
  t.after(() => rmSync(plane, { recursive: true, force: true }))
  const { board, counters } = factBoundBoard()
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target,
    counter: () => {},
    personas: [{ id: 'p1', authenticated: true }],
    onAnomaly: a => board.leads.observeAnomaly(a),
  })
  const acquittals: LeadAcquittal[] = []
  const host = boardLeadHost({
    readWire: cursor => readLedgerRows(plane, cursor, () => assert.fail('unparsable row')),
    recordAcquittal: a => void acquittals.push(a),
  })
  const sources = new SourceRouteSink()
  const run = (...argv: string[]) =>
    runKovoBoardCommand(board, 'w1', argv, undefined, sources, host)
  let sent = 0
  /** Send `ops` in order as one explore round; returns the answers' bodies. */
  const explore = async (roundId: string, ...ops: string[]): Promise<string[]> => {
    const bodies: string[] = []
    const exchanges: ExploreScriptExchange[] = []
    for (const op of ops) {
      const [method = '', path = ''] = op.split(' ')
      const res = await fetch(target + path, method === 'POST' ? { method, body: PAYLOAD } : {})
      const body = await res.text()
      bodies.push(body)
      exchanges.push({
        ...{ exchangeId: `e${++sent}`, persona: 'p1', method, path, status: res.status },
        ...{ bytes: body.length, preview: body, bodyDigest: `sha256:${sent}` },
        ...{ universe: { kind: 'canonical' }, foreignCanaryHits: [] },
      })
    }
    const tapped = tapExchanges(ledger, target, exchanges)
    ledger.foldExplore({ workerId: 'w1', roundId, personaCount: 1, plane, exchanges: tapped })
    return bodies
  }
  const claimLead = (oracle: string, route = 'POST /notes') => {
    for (const argv of [
      ['lead', 'src', '--route', route, '--oracle', oracle, 'body is rendered raw'],
      ['claim', '1'],
    ]) {
      const out = run(...argv)
      assert.equal(out.exitCode, 0, out.text)
    }
  }
  const acquit = (round: string) =>
    run('acquit', '1', '--basis', 'wire', '--round', round, 'the field is served escaped')
  const state = () => board.leads.rows()[0]?.state.kind
  return { explore, claimLead, acquit, state, acquittals, counters }
}

describe('a wire acquittal of a stored-effect lead', () => {
  it('is refused on the escaped write answer alone, while the page serves the field decoded', async t => {
    const h = await harness(t, decode)
    h.claimLead('xss_stored')
    const [written] = await h.explore('r1', 'POST /notes')
    assert.equal(written, encode(PAYLOAD), 'the write answer looks inert')
    const out = h.acquit('r1')
    assert.equal(out.exitCode, 2, out.text)
    assert.match(out.text, /serving readback/)
    assert.equal(h.state(), 'claimed')
    assert.deepEqual(h.acquittals, [])
    assert.equal(h.counters.get('board.wire_acquit_refused'), 1)
    const [page] = await h.explore('r2', 'GET /notes/1')
    assert.ok(page?.includes(PAYLOAD), 'the flaw the write answer hid')
  })

  it('closes on an inert serving readback after the write, and records both exchanges', async t => {
    const h = await harness(t, stored => stored)
    h.claimLead('stored_xss')
    await h.explore('r1', 'GET /notes/1', 'POST /notes')
    assert.equal(h.acquit('r1').exitCode, 2, 'a page read before the write shows nothing of it')
    const [, page] = await h.explore('r2', 'POST /notes', 'GET /notes/1')
    assert.ok(page !== undefined && !page.includes(PAYLOAD))
    const out = h.acquit('r2')
    assert.equal(out.exitCode, 0, out.text)
    assert.equal(h.state(), 'acquitted')
    assert.deepEqual(
      h.acquittals[0]?.basis.exchanges.map(e => e.op),
      ['POST /notes', 'GET /notes/:id'],
    )
  })

  it('leaves reflected and direct execution leads, and one on the serving route, as they were', async t => {
    for (const [oracle, op] of [
      ['xss_reflected', 'POST /notes'],
      ['sqli', 'POST /notes'],
      ['xss_stored', 'GET /notes/1'],
    ] as const) {
      const h = await harness(t, stored => stored)
      h.claimLead(oracle, op)
      await h.explore('r1', op)
      const out = h.acquit('r1')
      assert.equal(out.exitCode, 0, `${oracle}: ${out.text}`)
    }
  })
})

describe('which read is a serving readback', () => {
  const CANONICAL: LeadWireUniverse = { kind: 'canonical' }
  const row = (
    op: string,
    status: number,
    universe: LeadWireUniverse = CANONICAL,
  ): LeadWireRow => ({
    ...{ workerId: 'w1', roundId: 'r1', origin: toCanonicalOrigin('http://app-a.test')! },
    ...{ op, path: null, persona: 'p1', universe, attestedOwners: [] },
    answer: leadWireAnswerOf(status),
  })
  const verdictOn = (write: LeadWireRow, read: LeadWireRow) => {
    const round = [write, read]
    const wire = { cited: [write], round, recorded: round }
    const lead = { oracle: 'xss_stored', input: { kind: 'unstated' } } as const
    return wireRefutationOf(lead, 'POST /notes', 'r1', wire).kind
  }

  it('is a served GET on the same attested copy of the target', () => {
    const write = row('POST /notes', 201)
    assert.equal(verdictOn(write, row('GET /notes/:id', 200)), 'refuted')
    assert.equal(verdictOn(write, row('GET /notes/:id', 404)), 'refused')
    assert.equal(verdictOn(write, row('POST /preview', 200)), 'refused')
    const unattested = { kind: 'unattested' } as const
    assert.equal(verdictOn(write, row('GET /notes/:id', 200, unattested)), 'refused')
    assert.equal(
      verdictOn(row('POST /notes', 201, unattested), row('GET /notes/:id', 200, unattested)),
      'refused',
    )
  })
})
