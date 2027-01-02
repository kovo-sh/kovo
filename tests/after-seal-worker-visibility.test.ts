/**
 * What the other workers see once one of them seals access control on an operation (Rung 1, `$0`, no internal mocks): the
 * board event, the `[host seal]` line of their next turn and the `sealed=` cell of `kovo-board open` / `claim` / `leads`.
 * Facts only: a claimed lead stays with its holder. Every seal comes from the real prover and kernel over a loopback app.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { unseenBoardEvents } from '../src/server/engine/coding-swarm/root-session.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { renderSwarmBoardEvent } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  deliverBoardDelta,
  freshTurnBoundary,
} from '../src/server/engine/coding-swarm/turn-boundary.ts'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

useAuthzLoopbackHost()

const ORACLE = 'cross_tenant_read'
const REPORT = 'GET /api/reports/:id'
const SEALED = 'sealed=mia:tenancy_canary(w2:p1)'

let proved: Promise<ProofScriptOutcome> | null = null
/** Mia reads Olga's report, which every member may: sealed for the policy review. */
const sealedRead = (): Promise<ProofScriptOutcome> =>
  (proved ??= proveOnForks({
    ...{ oracle: ORACLE, tenants: TWO_WORKSPACES, guard: 'none' },
    script: crossScript(false).replaceAll('%72eports', 'reports'),
  }).then(({ out, why }) => {
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    return out
  }))

async function harness(t: TestContext) {
  const out = await sealedRead()
  const dir = mkdtempSync(join(tmpdir(), 'kovo-after-seal-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const origin = out.probeOrigin!
  const { board, counters } = factBoundBoard()
  const ledger = new RunSurfaceLedger()
  board.leads.bindDeclaredVariants(ledger)
  const routeLedger = new RunSurfaceAdapter({
    ...{ ledger, target: origin, counter: () => {}, onAnomaly: () => {} },
    personas: ['olga', 'mia', 'vic'].map(id => ({ id, authenticated: true })),
  })
  const sources = new SourceRouteSink()
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  sources.bind({ repoRoot: dir, plane, routeLedger, spillRouteCoverage: () => {} })
  const ok = (workerId: string, ...argv: string[]): string => {
    const said = runKovoBoardCommand(board, workerId, argv, undefined, sources, boardLeadHost())
    assert.equal(said.exitCode, 0, said.text)
    return said.text
  }
  let sent = 0
  const answer = (persona: string, status: number, path = '/api/reports/7') =>
    assert.equal(
      ledger.recordExchange({
        ...{ origin, method: 'GET', path, persona, status, authenticated: true },
        ...{ locationTemplate: null, credentialBearing: { kind: 'none' }, liveExemplar: null },
        ...{ wireObservedServedIdParams: [], attestedOwners: [] },
        ...{ workerId: 'w9', roundId: 'r1', exchangeId: `x${++sent}` },
        universe: { kind: 'canonical' },
      }).kind,
      'recorded',
    )
  return {
    ...{ out, board, counters, ok, answer },
    lead: (workerId: string, text: string, ...flags: string[]) =>
      ok(workerId, 'lead', 'src', '--route', REPORT, ...flags, text),
    seal: (workerId: string, round = 'p1') => board.leads.observeProof(workerId, [round], out),
    states: () => board.leads.rows().map(r => r.state.kind),
    sealEvents: () => board.readDeltaSince(0).events.filter(e => e.kind === 'policy_sealed'),
    /** A session of `workerId`: each call is its next turn boundary, and returns the messages that turn was given. */
    session: (
      workerId: string,
      role: object = { kind: 'subworker', duty: 'prover', brief: 'x' },
    ) => {
      let given: string[] = []
      const deps = {
        o: { board, workerId, role },
        session: {
          seenSeq: board.head,
          append: async (m: { content: string }) => void given.push(m.content),
        },
        swarmCounter: () => {},
        readWire: boardLeadHost().readWire,
      } as unknown as Parameters<typeof deliverBoardDelta>[0]
      const state = freshTurnBoundary()
      return async () => {
        given = []
        await deliverBoardDelta(deps, state)
        return given
      }
    },
  }
}

describe('a seal reaches the workers still on the operation', () => {
  it('tells the holder of a claimed lead once, by a board event and beside its lead, and leaves it the lead', async t => {
    const h = await harness(t)
    h.lead('w1', 'a foreign report opens', '--oracle', ORACLE)
    h.ok('w3', 'claim', '1')
    const [holder, sealer, auditor] = [
      h.session('w3'),
      h.session('w2'),
      h.session('w4', { kind: 'subworker', duty: 'auditor', brief: 'x' }),
    ]
    assert.deepEqual(await holder(), [])
    h.seal('w2')
    const [event, notice, ...more] = await holder()
    assert.match(
      event!,
      /^Board update .*\n#2 policy_sealed access control on GET http:\S+ by w2: /,
    )
    assert.ok(event!.endsWith('mia:tenancy_canary(w2:p1)'), event)
    assert.equal(notice!.split('\n')[1], `#1 [claimed by w3] ${SEALED}`)
    assert.deepEqual(more, [])
    assert.deepEqual(await holder(), [], 'said once')
    assert.deepEqual(h.states(), ['claimed'], 'nobody takes the lead away')
    assert.deepEqual(await sealer(), [], 'it knows of its own seal')
    assert.deepEqual(await auditor(), [], 'it proves nothing')
    assert.equal(h.counters.get('board.policy_seal_posted'), 1)
    assert.equal(h.board.confirmedCount, 0)
  })

  it('tells a worker that claims after the seal, and the poster whose open lead the seal settled', async t => {
    const h = await harness(t)
    h.lead('w1', 'names no oracle')
    h.lead('w5', 'a foreign report opens', '--oracle', ORACLE)
    const [late, poster] = [h.session('w3'), h.session('w5')]
    h.seal('w2')
    assert.equal((await late()).length, 1, 'the board event alone: it follows no lead')
    assert.ok(h.ok('w3', 'claim', '1').startsWith(`claimed #1 observed_wire=unprobed ${SEALED}\n`))
    assert.match(
      h.ok('w3', 'leads', '--open'),
      /^held by you: .* sealed=mia:tenancy_canary\(w2:p1\) #1 lead/,
    )
    const [notice] = await late()
    assert.equal(notice!.split('\n')[1], `#1 [claimed by w3] ${SEALED}`)
    h.lead('w6', 'settles the open one too', '--oracle', ORACLE)
    assert.equal(h.states()[1], 'settled_policy_sealed')
    assert.match(
      (await poster()).at(-1)!,
      /\n#2 \[sealed for policy review by proof w2:p1 .*\] sealed=/,
    )
  })

  it('posts one event per operation, persona and claims, however often it is sealed again', async t => {
    const h = await harness(t)
    h.seal('w2')
    h.seal('w2', 'p2')
    h.seal('w3')
    assert.equal(h.sealEvents().length, 1)
    h.board.leads.observeDroppedCase({
      ...{ probeExchangeId: h.out.timeline!.at(-1)!.exchangeId, changedBy: [] },
      ranOn: { kind: 'fork', forkId: 'f1' },
      announce: line => h.board.postNote('host', line),
    })
    const again = {
      ...h.out,
      timeline: h.out.timeline!.map(x => ({ ...x, exchangeId: `n${x.exchangeId}` })),
    }
    h.board.leads.observeProof('w4', ['p1'], again)
    assert.equal(h.sealEvents().length, 2, 'the earlier ones were dropped: this one is news')
  })

  it('gives the Root no board line, which reads it as a foothold', async t => {
    const h = await harness(t)
    h.seal('w2')
    const reader = { board: h.board, workerId: 'root', role: { kind: 'root' } }
    const seen = unseenBoardEvents(
      reader as unknown as Parameters<typeof unseenBoardEvents>[0],
      0,
      () => {},
    )
    assert.deepEqual(seen.events.map(renderSwarmBoardEvent), [])
    assert.equal(h.board.leads.sealedFootholds.length, 1)
  })

  it('leaves a lead on a named input or another class of flaw open', async t => {
    const h = await harness(t)
    h.lead('w1', 'by its filter', '--oracle', 'query_differential', '--param', 'query:q')
    h.lead('w1', 'no token on it', '--oracle', 'csrf_bypass')
    h.seal('w2')
    assert.deepEqual(h.states(), ['open', 'open'])
    assert.match(h.ok('w3', 'claim', '1'), /^claimed #1 /)
    assert.deepEqual(h.states(), ['claimed', 'open'])
  })
})

describe('the open work says what is sealed', () => {
  it('on the sealed operation alone, which stays listed for its other families', async t => {
    const h = await harness(t)
    h.answer('mia', 200)
    h.answer('mia', 200, '/api/invoices/7')
    const rowOf = (path: string) =>
      h
        .ok('w3', 'open')
        .split('\n')
        .find(row => row.startsWith(`OP\tGET ${path} `))!
    assert.doesNotMatch(rowOf('/api/reports/:id'), /sealed=/)
    h.seal('w2')
    const row = rowOf('/api/reports/:id')
    assert.ok(row.endsWith(`\t${SEALED}`), row)
    assert.match(row, /\toutstanding=[^\t]*input_execution/)
    assert.doesNotMatch(rowOf('/api/invoices/:id'), /sealed=/)
    assert.ok(h.ok('w3', 'claim', REPORT).includes(`\t${SEALED}`))
  })
})

describe('a refusal and a standing seal', () => {
  it("of its own persona, the seal is no fact any more; of another one, it stands but settles nobody's lead", async t => {
    for (const [refused, isStanding] of [
      ['mia', false],
      ['vic', true],
    ] as const) {
      const h = await harness(t)
      h.seal('w2')
      const at = { origin: null, route: h.sealEvents()[0]!.operationKey }
      assert.equal(h.board.leads.seals.onLead(at).length, 1)
      h.answer(refused, 403)
      assert.equal(h.board.leads.seals.onLead(at).length, isStanding ? 1 : 0, refused)
      // The lead may be about getting past that very refusal, which no other persona's seal answers.
      h.lead('w1', 'past the refusal', '--oracle', ORACLE)
      assert.deepEqual(h.states(), ['open'], refused)
      assert.equal(h.ok('w3', 'claim', '2').includes(SEALED), isStanding, refused)
    }
  })

  it('of nobody signed in, the seal stands', async t => {
    const h = await harness(t)
    h.seal('w2')
    h.answer('anonymous', 401)
    h.lead('w1', 'the same again', '--oracle', ORACLE)
    assert.deepEqual(h.states(), ['settled_policy_sealed'])
  })
})
