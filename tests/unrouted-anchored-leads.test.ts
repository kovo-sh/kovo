/**
 * `kovo-board lead --at file:line` without `--route`: an open lead that names code only. `attach` names its request (the
 * routed lead then stands in its place, and the stored row takes the route) and `acquit --basis source` closes it, so none is left open for good; the Tier 3
 * intake never reviews one. Real emitter, board, source sink, route ledger and SQLite store.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { parseSourceOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { verifierBoardLines } from '../src/server/engine/coding-swarm/board-lead-lifecycle.ts'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  ROUTE_LEDGER_FILE,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceLeadEmitter } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { Store } from '../src/server/store.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const ORIGIN = 'https://app-a.example'
const FILE = 'src/notes.ts'
const ROUTE = 'POST /api/notes/:id'
const LEAD = ['lead', '--at', `${FILE}:3`, '--oracle', 'stored_xss', 'body is stored raw']
const ATTACH = ['--route', 'POST /api/notes/{id}']
const GUARD = ['--basis', 'source', '--at', `${FILE}:2`, 'escape() covers the body']

async function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-t23-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(store, { seeds: [ORIGIN] })
  const repoRoot = join(dir, 'repo')
  mkdirSync(join(repoRoot, 'src'), { recursive: true })
  writeFileSync(join(repoRoot, FILE), '// notes\nconst safe = escape(body)\nsave(body)\n')
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  mkdirSync(plane.hostDir)
  const { board, counters } = factBoundBoard()
  const events: Record<string, unknown>[] = []
  const rt = {
    kernel: { postSourceLead: bindSwarmLeadPersistence(store, store.run(runId), []) },
    repo: { rootDir: repoRoot },
    telemetry: {
      recordCounter: () => {},
      recordEvent: (_kind: string, _message: string, detail: Record<string, unknown>) =>
        void events.push(detail),
    },
  } as unknown as MinimalSwarmRuntime
  const sourceRoutes = new SourceRouteSink()
  const routeLedger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: `${ORIGIN}/`,
    counter: () => {},
    personas: [],
    onAnomaly: () => {},
  })
  sourceRoutes.bind({ repoRoot, plane, routeLedger, spillRouteCoverage: () => {} })
  const emitters = new Map<string, SourceLeadEmitter>()
  const run = (workerId: string, ...argv: string[]) => {
    const role = { kind: 'subworker', brief: 'verify leads' } as const
    const emitter =
      emitters.get(workerId) ??
      new SourceLeadEmitter({
        ...{ rt, board, workerId, area: 'src', role, plane },
        ledger: { sourceRoutes },
      })
    emitters.set(workerId, emitter)
    return emitter.runBoardCommand(argv, undefined)
  }
  return {
    board,
    counters,
    events,
    ok: (workerId: string, ...argv: string[]) => {
      const out = run(workerId, ...argv)
      assert.equal(out.exitCode, 0, out.text)
      return out.text
    },
    refused: (workerId: string, reason: RegExp, ...argv: string[]) => {
      const out = run(workerId, ...argv)
      assert.equal(out.exitCode, 2, out.text)
      assert.match(out.text, reason)
    },
    /** One recorded exchange of `workerId` on the route ledger. */
    sent: (workerId: string, roundId: string) =>
      writeFileSync(
        join(plane.hostDir, ROUTE_LEDGER_FILE),
        `${JSON.stringify({
          ...{ workerId, roundId, origin: ORIGIN, persona: 'p2', status: 403 },
          ...{ method: 'POST', pathTemplate: '/api/notes/:id' },
        })}\n`,
        { flag: 'a' },
      ),
    states: () => board.leads.rows().map(r => r.state.kind),
    openSeqs: () => board.leads.openRows().map(r => r.lead.seq),
    stored: () => store.listBoardLeads(runId),
    /** What the Tier 3 intake decides on every stored post. */
    intake: () =>
      selectUnifiedReviewCandidates(
        {
          leads: [],
          witnessesOf: () => ({ readable: [], complete: true }),
          observedDenialsOf: () => [],
          authority: NO_RUN_AUTHORITY,
          effects: WIRE_ONLY,
          secrets: [],
          source: {
            ...NO_SOURCE_FACTS,
            approvedOrigins: [ORIGIN],
            boardLeads: store.listBoardLeads(runId),
          },
        },
        hostDrawOf({ kind: 'seeded', seed: 1 }),
      ).map(d => {
        if (d.kind === 'excluded') return d.reason
        assert.ok(d.kind === 'source_review')
        return `${d.case.subject.operationKey} ${d.case.vulnClass}`
      }),
  }
}

describe('an unrouted anchored lead', () => {
  it('posts open, reaches Root and the provers, and the intake excludes it', async t => {
    const h = await harness(t)
    assert.equal(
      h.ok('w1', ...LEAD),
      `posted lead #1 for area ${FILE} (${FILE}:3 verified); reviewed_as=not_access_control; no route yet: ` +
        "name its request with kovo-board attach 1 --route 'METHOD /path'",
    )
    const { openLeadCount, opened } = h.board.leads.openSnapshot({ delivered: 0, read: 0 })
    assert.deepEqual([openLeadCount, opened.map(l => l.route)], [1, [null]])
    assert.match(h.ok('w2', 'leads', '--open'), /^\[open\] #1 lead \(w1\) .*at src\/notes\.ts:3: /)
    assert.match(h.ok('w2', 'claim', '1'), /save\(body\)[^]*\n#1 names no route yet: .*attach 1 /)
    assert.deepEqual(h.intake(), ['unrouted_board_lead'])
  })

  it('still needs a real line, and one of --route and --at', async t => {
    const h = await harness(t)
    h.refused('w1', /line out of range.*nothing was posted/, 'lead', '--at', `${FILE}:99`, 'x')
    h.refused('w1', /missing --route.*or anchor the lead with --at/, 'lead', 'src', 'x')
    assert.equal(h.board.head, 0)
  })

  it('a spawned prover holding one is told how to move it on', async t => {
    const h = await harness(t)
    h.ok('w1', ...LEAD)
    const claim = h.board.leads.claim(1, 'w2', { readWire: cursor => ({ rows: [], cursor }) })
    assert.match(
      verifierBoardLines({ mode: 'prover' }, claim)[0]!,
      /^\[board\] You hold the claim on lead #1\. #1 names no route yet: .*attach 1 .*`kovo-board leads --open`/,
    )
  })
})

describe('kovo-board attach', () => {
  it('replaces the lead with its routed post, which the intake reviews', async t => {
    const h = await harness(t)
    h.ok('w1', ...LEAD)
    assert.equal(h.ok('w2', 'attach', '#1', ...ATTACH), `#1 is now lead #2 on [${ROUTE}] (open)`)
    assert.deepEqual(h.states(), ['routed', 'open'])
    assert.deepEqual(h.openSeqs(), [2])
    assert.equal(h.counters.get('board.lead_route_attached'), 1)
    assert.match(
      h.ok('w3', 'claim', '2'),
      /at src\/notes\.ts:3: body is stored raw\n[^]*save\(body\)/,
    )
    h.refused('w3', /#1 is already settled: routed as #2/, 'claim', '1')
    // One durable row throughout: the unrouted post took the route.
    const [stored, ...others] = h.stored()
    assert.deepEqual(others, [])
    assert.deepEqual(
      [stored?.route, stored?.routePath, stored?.oracle],
      [ROUTE, '/api/notes/{id}', 'stored_xss'],
    )
    assert.deepEqual(h.intake(), [`${ROUTE} stored_xss`])
  })

  it("carries the holder's claim and its wire cursor, so the round it sent rules the lead out", async t => {
    const h = await harness(t)
    h.ok('w1', ...LEAD)
    h.sent('w2', 'r1')
    h.ok('w2', 'claim', '1')
    h.sent('w2', 'r2')
    const wire = (round: string) => [
      '--basis',
      'wire',
      '--round',
      round,
      'the other org is refused',
    ]
    h.refused('w2', /names no route.*attach its route first/, 'acquit', '1', ...wire('r2'))
    assert.match(h.ok('w2', 'attach', '1', ...ATTACH), /\(claimed by w2\)$/)
    h.refused('w2', /recorded no exchange of your explore round r1/, 'acquit', '2', ...wire('r1'))
    h.ok('w2', 'acquit', '2', ...wire('r2'))
    assert.deepEqual(h.states(), ['routed', 'acquitted'])
    // The acquittal is board-local: the routed post is still the review's to check.
    assert.equal(h.events[0]?.['scope'], 'board_local')
    assert.deepEqual(h.intake(), [`${ROUTE} stored_xss`])
  })

  it("another worker's attach leaves the claim with its holder, who is told the new number", async t => {
    const h = await harness(t)
    h.ok('w1', ...LEAD)
    h.ok('w2', 'claim', '1')
    h.sent('w2', 'r1')
    assert.match(h.ok('w3', 'attach', '1', ...ATTACH), /\(claimed by w2\)$/)
    const told = h.board.readScopedDeltaFor('w2', 0).events.at(-1)
    assert.ok(told?.kind === 'note' && told.audience === 'worker')
    assert.equal(told.text, `#1 is now lead #2 on [${ROUTE}]; you hold the claim on #2`)
    h.refused('w3', /#2 is claimed by w2/, 'claim', '2')
    h.ok('w2', 'acquit', '2', '--basis', 'wire', '--round', 'r1', 'the other org is refused')
  })

  it('a confirmation boarded earlier settles the routed lead at once', async t => {
    const h = await harness(t)
    h.ok('w1', ...LEAD)
    h.board.markConfirmed({
      ...{ kind: 'floor', workerId: 'w3', oracle: 'stored_xss', receiptId: 'rcpt-1' },
      ...{ operationKey: parseSourceOperationKey(ROUTE)!, origin: toCanonicalOrigin(ORIGIN) },
    })
    assert.deepEqual(h.openSeqs(), [1])
    assert.match(
      h.ok('w2', 'attach', '1', ...ATTACH),
      /\(confirmed stored_xss \(receipt rcpt-1\)\)$/,
    )
    assert.deepEqual(h.openSeqs(), [])
  })

  it('an identical routed lead takes over instead of a second post', async t => {
    const h = await harness(t)
    h.ok('w1', ...LEAD.slice(0, 5), ...ATTACH, LEAD[5]!)
    h.ok('w1', ...LEAD)
    assert.match(h.ok('w2', 'attach', '2', ...ATTACH), /^#2 is now lead #1 on /)
    assert.deepEqual(h.states(), ['open', 'routed'])
  })

  it('refuses a routed lead, a wildcard, a missing route or loose text and changes nothing', async t => {
    const h = await harness(t)
    h.ok('w1', ...LEAD)
    h.refused('w2', /missing --route/, 'attach', '1')
    h.refused('w2', /not one endpoint/, 'attach', '1', '--route', 'GET /api/*')
    h.refused('w2', /takes only --route and --oracle/, 'attach', '1', ...ATTACH, 'more')
    h.refused('w2', /#9 is not a lead/, 'attach', '9', ...ATTACH)
    h.refused('w2', /name one lead number/, 'attach', 'first', ...ATTACH)
    assert.deepEqual(h.states(), ['open'])
    h.ok('w2', 'attach', '1', ...ATTACH)
    h.refused('w2', /#2 already names POST/, 'attach', '2', ...ATTACH)
  })

  it('#14 is a lead number in a direct bash call, never a comment', () => {
    const parsed = parseCodingSwarmCommand(
      `kovo-board attach #14 --route '${ROUTE}'`,
      undefined,
      'execute',
    )
    assert.ok(JSON.stringify(parsed).includes('"#14"'), JSON.stringify(parsed))
  })
})

describe('kovo-board acquit of an unrouted lead', () => {
  it('closes on a live source line; its post stays out of review', async t => {
    const h = await harness(t)
    h.ok('w1', ...LEAD)
    h.ok('w2', 'claim', '1')
    h.refused('w2', /not executable source/, 'acquit', '1', ...GUARD.slice(0, 3), `${FILE}:1`, 'x')
    assert.match(
      h.ok('w2', 'acquit', '1', ...GUARD),
      /^acquitted #1 for \[no route stored_xss\] on source evidence/,
    )
    assert.deepEqual([h.states(), h.openSeqs()], [['acquitted'], []])
    assert.equal(h.events[0]?.['route'], null)
    assert.deepEqual(h.intake(), ['unrouted_board_lead'])
  })
})
