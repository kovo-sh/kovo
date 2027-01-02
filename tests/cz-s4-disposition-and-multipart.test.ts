/**
 * Three ways a real finding was written off (Rung 1, real modules): a served disclosure acquitted its own lead, a cited
 * restriction on an array element was read by its index, and one multipart body never hashed the same twice.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { encodeMultipartParts } from '../src/server/boundary/transport/broker-helpers.ts'
import {
  brokerBodyFields,
  recordedRequestBody,
  sealWireRequestBody,
  wirePayloadOf,
} from '../src/server/boundary/transport/broker-wire-body.ts'
import { stageOutboundHeaders } from '../src/server/boundary/transport/broker-types.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type {
  ExploreForeignCanaryHit,
  ExploreScriptExchange,
} from '../src/server/core/ports/kovo-scan-runtime-proof.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { agenticConfirmationOf } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { readLedgerRows } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { confirmedOracleRefs } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { resolveFieldRestrictionPremise } from '../src/server/verify/coding-prove/prove-field-restriction-premises.ts'
import { hostProofOf } from './helpers/host-proof.ts'
import { tapExchanges } from './helpers/route-hops.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const TARGET = 'http://app-a.test'
const SEARCH = 'GET /api/search'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cz-s4-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The real board verbs over the real route ledger file; only the target's answers are synthetic. */
function boardHarness(t: TestContext) {
  const plane = tempDir(t)
  const { board, counters } = factBoundBoard()
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: () => {},
    personas: [
      { id: 'p1', authenticated: true },
      { id: 'p2', authenticated: true },
    ],
    onAnomaly: a => board.leads.observeAnomaly(a),
  })
  const host = boardLeadHost({
    readWire: cursor => readLedgerRows(plane, cursor, () => assert.fail('unparsable row')),
    recordAcquittal: a => void acquittals.push(a.seq),
  })
  const acquittals: number[] = []
  const sources = new SourceRouteSink()
  const run = (...argv: string[]) =>
    runKovoBoardCommand(board, 'w1', argv, undefined, sources, host)
  const ok = (...argv: string[]) => {
    const out = run(...argv)
    assert.equal(out.exitCode, 0, out.text)
    return out.text
  }
  let n = 0
  /** One explore round of `w1`: `p2` sends the search, and its answer shows it the data planted for `owners`. */
  const explore = (roundId: string, status: number, ...owners: string[]) => {
    n += 1
    const hits = owners.map((persona): ExploreForeignCanaryHit => ({
      ...{ persona, carrier: 'body', offset: 0, snippet: '' },
      ...{ source: 'grant_seed', relation: 'foreign_canary' },
    }))
    const exchange: ExploreScriptExchange = {
      ...{ exchangeId: `e${n}`, persona: 'p2', method: 'GET', path: '/api/search', status },
      universe: { kind: 'canonical' as const },
      ...{ bytes: 2, preview: '{}', bodyDigest: `sha256:${n}`, foreignCanaryHits: hits },
    }
    ledger.foldExplore({
      ...{ workerId: 'w1', roundId, personaCount: 2, plane },
      exchanges: tapExchanges(ledger, TARGET, [exchange]),
    })
  }
  const claimed = (oracle: string) => {
    ok(
      'lead',
      'src',
      '--route',
      SEARCH,
      '--oracle',
      oracle,
      '--param',
      'q',
      'the filter reaches the query raw',
    )
    ok('claim', '1')
  }
  const acquit = (round: string) =>
    run('acquit', '1', '--basis', 'wire', '--round', round, 'the input is inert')
  const states = () => board.leads.rows().map(r => r.state.kind)
  return { board, counters, run, ok, explore, claimed, acquit, acquittals, states }
}

describe('a served answer cited against a lead on an executing input', () => {
  it("one that showed another persona's planted data reproduces the lead and never acquits it", t => {
    const h = boardHarness(t)
    h.claimed('query_differential')
    h.explore('r1', 200, 'p1')
    h.explore('r2', 200)
    const out = h.acquit('r1')
    assert.equal(out.exitCode, 2)
    assert.match(out.text, /nothing was acquitted; #1 is now reproduced_unadmitted: round w1:r1 /)
    assert.deepEqual(h.states(), ['reproduced_unadmitted'])
    assert.equal(h.counters.get('board.lead_reproduced_unadmitted'), 1)

    // No later round rules it out, and it stays in sight as unsettled work.
    assert.equal(h.acquit('r2').exitCode, 2)
    assert.match(
      h.run('claim', '1').text,
      /#1 is reproduced_unadmitted: .*prove it without a claim/,
    )
    assert.match(h.ok('leads', '--open'), /^\[reproduced_unadmitted: round w1:r1 /)
    assert.equal(h.board.leads.unsettledRows().length, 1)
    assert.deepEqual(h.acquittals, [])

    const q = { kind: 'param', name: 'q', location: 'query' } as const
    h.board.markConfirmed(
      agenticConfirmationOf(
        hostProofOf('rcpt-1', { kind: 'input', input: q }),
        'w2',
        {
          ...{ oracle: 'query_differential', subject: SEARCH, origin: null, receiptId: 'rcpt-1' },
          settles: confirmedOracleRefs('query_differential', ['sqli_boolean']),
        },
        'return 1',
      ),
    )
    assert.deepEqual(h.states(), ['settled_confirmed'])
  })

  it('an inert one still acquits', t => {
    const h = boardHarness(t)
    h.claimed('query_differential')
    h.explore('r1', 200)
    assert.match(h.ok('acquit', '1', '--basis', 'wire', '--round', 'r1', 'inert'), /^acquitted #1 /)
    assert.deepEqual([h.states(), h.acquittals], [['acquitted'], [1]])
  })

  it('a refused answer and a lead of another class keep their own rules', t => {
    const refused = boardHarness(t)
    refused.claimed('query_differential')
    refused.explore('r1', 403)
    assert.match(refused.acquit('r1').text, /rules nothing out/)
    assert.deepEqual(refused.states(), ['claimed'])

    const access = boardHarness(t)
    access.claimed('cross_tenant_read')
    access.explore('r1', 200, 'p1')
    assert.match(access.acquit('r1').text, /rules nothing out/)
    assert.deepEqual(access.states(), ['claimed'])
  })
})

describe('a cited restriction on an array element', () => {
  const resolve = (t: TestContext, fieldPath: readonly string[], line: string) => {
    const repoRoot = tempDir(t)
    mkdirSync(join(repoRoot, 'src'))
    writeFileSync(join(repoRoot, 'src/member.ts'), `${line}\n`)
    const r = resolveFieldRestrictionPremise({
      target: {
        ...{ method: 'PATCH', path: '/api/members/m-1', opId: null },
        ...{ mediaType: 'application/json', fieldPath },
      },
      evidence: {
        kind: 'whitebox_declared_restriction',
        site: { file: 'src/member.ts', line: 1 },
        restriction: 'only an owner sets it',
      },
      source: { kind: 'mounted', repoRoot },
    })
    return r.kind === 'resolved' ? r.premise.fieldPath : r.reason
  }

  it('is bound by the name of its array, and the premise keeps the full path', t => {
    const line = "if (body.roles) requireOwner(session, 'roles')"
    assert.deepEqual(resolve(t, ['roles', '0'], line), ['roles', '0'])
    assert.deepEqual(resolve(t, ['grants', 'roles', '1', '0'], line), ['grants', 'roles', '1', '0'])
  })

  it('is rejected when the line names only the index, another field or a parent further up', t => {
    for (const line of ['limits[0] = requireOwner(session)', 'requireOwner(body.title)', 'grants'])
      assert.equal(resolve(t, ['grants', 'roles', '0'], line), 'field_token_absent', line)
    assert.equal(resolve(t, ['0'], 'limits[0] = requireOwner(session)'), 'field_token_absent')
    assert.equal(resolve(t, ['roles', '0', 'name'], 'requireOwner(roles)'), 'field_token_absent')
  })
})

describe('the multipart boundary of a structured body', () => {
  const upload = (title: string) => ({
    multipartParts: [
      { name: 'title', value: title },
      {
        ...{ name: 'file', filename: 'scan.png', contentType: 'image/png' },
        contentBase64: Buffer.from([0x89, 0x50, 0xff, 0x00]).toString('base64'),
      },
    ],
  })
  /** One hop as the broker seals it: the bytes it writes and the body the host records. */
  const sent = (title: string) => {
    const headers = stageOutboundHeaders({})
    const req = upload(title)
    const wire = wirePayloadOf(sealWireRequestBody(brokerBodyFields(req), null, headers))
    assert.ok(wire !== undefined)
    const hash = createHash('sha256').update(wire).digest('hex')
    return { hash, recorded: recordedRequestBody(req, headers), type: headers['content-type'] }
  }

  it('two identical sends put identical bytes on the wire and in the record', () => {
    assert.deepEqual(sent('quarterly'), sent('quarterly'))
    assert.match(sent('quarterly').type ?? '', /^multipart\/form-data; boundary=----KovoBoundary/)
    assert.notEqual(sent('quarterly').hash, sent('annual').hash)
  })

  it('moving a character between two fields is another body', () => {
    const typeOf = (name: string, content: string) =>
      encodeMultipartParts([{ name, contentType: 'text/plain', content }]).contentType
    assert.equal(typeOf('ab', 'c'), typeOf('ab', 'c'))
    assert.notEqual(typeOf('ab', 'c'), typeOf('a', 'bc'))
  })
})
