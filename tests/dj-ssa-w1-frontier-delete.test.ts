/**
 * The open work without its ranking, its directory rows and its leftover-work counts (Rung 1, `$0`, < 5s, no internal mocks),
 * over the real surface ledger, adapter, verdict recorder, source-route sink, board command and Root footer:
 *   - an operation a spec or schema declares without a parameter, and one with a single id in its path, leave the open work
 *     once their verdicts settle, confirmed or refuted alike; nothing closes where no spec speaks, the spec declares an input
 *     the host could not read, several path ids share rounds that name none, or the attempt was at fault;
 *   - a row, its lease and the lead on it share one name (`board-claim-names.ts`), which imports neither of its readers;
 *   - rows stand in first-seen order, and the footer states an unchanged count once;
 *   - the run still has one surface ledger, and the deleted modules stay deleted.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant as singleSurfaceLedger } from '../scripts/static-invariants/single-surface-ledger.mts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SurfaceProof } from '../src/server/core/coverage/surface-ledger-types.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { parseCanonicalOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import {
  claimNameOf,
  leadNamesOperation,
} from '../src/server/engine/coding-swarm/board-claim-names.ts'
import { claimOf } from '../src/server/engine/coding-swarm/board-frontier.ts'
import { ROOT_FOOTER_KEYS } from '../src/server/engine/coding-swarm/host-facts.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooterDelta,
  rootFooterSegments,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { rootFooterFactsOf } from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import {
  recordProveVerdict,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { servedSpecRoutesOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const SWARM = 'src/server/engine/coding-swarm'
const A = 'http://app-a.test'
const ORIGIN = toCanonicalOrigin(A)!

/** How a round ended: the vulnerable build confirms, its hardened twin refutes, and a faulty attempt says nothing. */
type Ending = 'confirmed' | 'refuted' | 'attempt_defect'
const REASON = {
  refuted: 'public_operation_veto',
  attempt_defect: 'probe_not_ok_or_empty_data',
} as const

function surface(t: TestContext, ledger = new RunSurfaceLedger()) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dj-ssa-w1-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoRoot = join(dir, 'repo')
  mkdirSync(repoRoot)
  writeFileSync(join(repoRoot, 'routes.ts'), "router.post('/items', save)\n")
  const adapter = new RunSurfaceAdapter({
    ...{ target: A, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'ada', authenticated: true }],
  })
  const sources = new SourceRouteSink()
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  sources.bind({ repoRoot, plane, routeLedger: adapter, spillRouteCoverage: () => {} })
  const { board } = factBoundBoard()
  const factLog = new HostFactLog()
  let n = 0
  const open = () => adapter.coverage().open_operations
  const footerSegments = () =>
    rootFooterSegments(
      rootFooterFactsOf(
        {
          host: {
            ...emptySurfaceHost(),
            surfaceTally: () => adapter.tally(),
            ...{ activeChildren: () => 0, uncollectedReports: () => 0 },
            provesRun: () => ({ authz: 0, nonAuthz: 0 }),
            confirmed: () => ({ authz: 0, nonAuthz: 0 }),
            unresolvedTransportErrorProves: () => 0,
            proveRejects: () => ({
              split: {
                policySealed: 0,
                notApplicable: 0,
                noRound: 0,
                hostUnarmed: 0,
                kernelOpen: 0,
                transient: 0,
              },
            }),
            forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
            ...{ authenticatedPersonaSends: () => [], personaExchanges: () => [] },
            ...{ spendUsd: () => 0, elapsedSec: () => 0, counter: () => {} },
            mainPartMoney: () => moneyLeft(10, 0),
          },
          ...{
            board,
            activeAuditors: 0,
            maxChildren: 1,
            secondsLeft: null,
            routeCoverageFile: null,
          },
        },
        [],
        adapter.tally(),
      ),
    )
  return {
    ...{ adapter, ledger, board, plane, open, footerSegments },
    run: (...argv: string[]) =>
      runKovoBoardCommand(board, 'w1', argv, undefined, sources, boardLeadHost()),
    answer: (method: string, path: string, status = 200) =>
      adapter.recordHop(
        tappedHop({ url: `${A}${path}`, method, persona: 'ada', status, exchangeId: `x${++n}` }),
      ),
    /** One round whose decisive probe is `GET path` (with `body` as JSON), through the production verdict recorder. */
    prove: (path: string, oracle: string, ending: Ending, body?: unknown): SurfaceProof[] => {
      const exchangeId = `p${++n}`
      factLog.recordExchange({
        ...{ exchangeId, origin: A, url: `${A}${path}`, pathAndQuery: path, method: 'GET' },
        ...{ actor: 'ada', status: 200, responseHeaders: {}, rawResponseBody: '{}' },
        ...(body === undefined
          ? { requestHeaders: {}, rawRequestBody: null }
          : {
              requestHeaders: { 'content-type': 'application/json' },
              rawRequestBody: JSON.stringify(body),
            }),
      })
      const wireRoute = path.split('?', 1)[0]!
      const probe = {
        ...({ probeAnchor: 'tagged', accessDecision: 'observed' } as const),
        ...{ probeMethod: 'GET', dispatch: '', wireRoute, persona: 'ada', protocolOp: null },
      }
      const outcome: ProofScriptOutcome =
        ending === 'confirmed'
          ? {
              ...({ confirmed: true } as const),
              ...{ oracle, round: 2, receiptId: `rc-${exchangeId}` },
              ...{ probeMethod: 'GET', pathTemplate: wireRoute, probeOrigin: A },
            }
          : {
              ...({ confirmed: false } as const),
              ...{ oracle, round: 1, failedStage: 'kernel_prove' },
              ...{ reasonCode: REASON[ending], decisive: { probe } },
            }
      const bumps: string[] = []
      const bump = (name: string) => void bumps.push(name)
      recordProveVerdict({ ledger, factLog, servedIdParamsOf: () => [], bump }, outcome, exchangeId)
      assert.match(bumps.join(), /^surface\.prove_outcome\./)
      return ledger.snapshot().operations.flatMap(o => o.proofs)
    },
    /** The declared parameters of `GET template` an input verdict tested, each with the oracles of those verdicts. */
    testedBy: (template: string): Readonly<Record<string, readonly string[]>> => {
      const row = open().find(r => r.method === 'GET' && r.pathTemplate === template)
      assert.ok(row?.params.kind === 'declared', template)
      return Object.fromEntries(row.params.tested.map(p => [p.name, p.testedBy]))
    },
    /** The families still open on `GET template`; `null` once it left the open work. */
    owed: (template: string): readonly string[] | null =>
      open().find(r => r.method === 'GET' && r.pathTemplate === template)
        ?.outstandingProofFamilies ?? null,
  }
}
type Surface = ReturnType<typeof surface>

const param = (name: string, location: 'path' | 'query') => ({ name, location })
const declare = (s: Surface, pathTemplate: string, ...slots: ReturnType<typeof param>[]) =>
  s.adapter.seedDeclaredRoutes([
    { method: 'GET', pathTemplate, paramSlots: slots, paramRead: 'whole' },
  ])

describe('an operation its spec declares without a parameter', () => {
  const PATH = '/api/status'

  for (const ending of ['confirmed', 'refuted'] as const)
    it(`leaves the open work once every family is ${ending}, its input once confirmed`, t => {
      const s = surface(t)
      declare(s, PATH)
      s.answer('GET', PATH)
      assert.deepEqual(s.owed(PATH), ['authz', 'input_execution', 'header_contract'])
      const [proof] = s.prove(PATH, 'xss_stored', ending)
      assert.equal(proof?.verdict.kind, ending === 'confirmed' ? 'confirmed' : 'kernel_judged')
      if (ending === 'refuted') assert.equal(proof?.reasonCode, 'public_operation_veto')
      // A refutation rules out one sink, so the input stays owed until a confirmation.
      const left = ending === 'confirmed' ? [] : ['input_execution']
      assert.deepEqual(s.owed(PATH), ['authz', ...left, 'header_contract'])
      for (const oracle of ['intra_tenant_rbac', 'header_contract']) s.prove(PATH, oracle, ending)
      assert.deepEqual(s.owed(PATH), left.length === 0 ? null : left)
      if (ending === 'refuted') s.prove(PATH, 'query_differential', 'confirmed')
      assert.equal(s.owed(PATH), null)
      assert.equal(s.run('open').text, 'no open work')
    })

  it('stays open after a defect of the attempt', t => {
    const s = surface(t)
    declare(s, PATH)
    const [proof] = s.prove(PATH, 'xss_stored', 'attempt_defect')
    assert.equal(proof?.reasonCode, 'probe_not_ok_or_empty_data')
    assert.ok(s.owed(PATH)?.includes('input_execution'))
  })

  it('stays open where no spec says so: source alone, a row without a list, or a write', t => {
    const s = surface(t)
    s.adapter.declareSource([{ method: 'GET', pathTemplate: '/api/source' }])
    s.adapter.seedDeclaredRoutes([
      { method: 'GET', pathTemplate: '/api/silent' },
      { method: 'POST', pathTemplate: '/api/write', paramSlots: [], paramRead: 'whole' }, // its body may be undescribed
    ])
    for (const path of ['/api/source', '/api/silent']) {
      s.prove(path, 'xss_stored', 'refuted')
      assert.ok(s.owed(path)?.includes('input_execution'), path)
    }
    const settled = s.ledger.recordProve({
      ...{ origin: A, method: 'POST', path: '/api/write', oracle: 'xss_stored', persona: 'ada' },
      ...{ attestedOwners: [], wireObservedServedIdParams: [], reasonCode: REASON.refuted },
      verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
    })
    assert.equal(settled.kind, 'recorded')
    const write = s.open().find(r => r.pathTemplate === '/api/write')
    assert.ok(write?.outstandingProofFamilies.includes('input_execution'))
  })

  it('stays open while an undeclared parameter a request sent is untested', t => {
    const s = surface(t)
    declare(s, PATH)
    const { key } = s.ledger.snapshot().operations[0]!.identity
    const names = ['debug', 'trace'].map(name => ({ plane: 'query', name }) as const)
    s.ledger.recordSentParams(key, { names, unread: false }, true)
    s.prove(PATH, 'xss_stored', 'refuted')
    assert.ok(s.owed(PATH)?.includes('input_execution'))
  })

  it('a confirmation closes its input, and still does in a resumed run that has read no spec', t => {
    const first = surface(t)
    declare(first, PATH)
    first.prove(PATH, 'xss_stored', 'confirmed')
    assert.deepEqual(first.owed(PATH), ['authz', 'header_contract'])
    const saved: unknown = JSON.parse(JSON.stringify(surfaceCheckpointOf(first.ledger.snapshot())))
    const read = parseSurfaceCheckpoint(saved)
    assert.ok(read.kind === 'loaded')
    const ledger = new RunSurfaceLedger()
    ledger.restore(read.surface)
    const resumed = surface(t, ledger)
    assert.deepEqual(resumed.owed(PATH), ['authz', 'header_contract'])
    declare(resumed, PATH)
    assert.deepEqual(resumed.owed(PATH), ['authz', 'header_contract'])
  })
})

describe('an operation whose served spec declares an input the host could not read', () => {
  const PATH = '/api/status'
  const MISSING = { $ref: './params.yaml#/Tenant' }
  const Q = { name: 'q', in: 'query' }
  /** Seed the rows a served document with this path item yields, through the production reader. */
  const serve = (s: Surface, pathItem: Record<string, unknown>) => {
    const spec = JSON.stringify({ openapi: '3.0.3', paths: { [PATH]: pathItem } })
    const { rows } = servedSpecRoutesOf(spec, `${A}/openapi.json`, { served: A, target: A })
    assert.equal(rows.length, 1)
    s.adapter.seedDeclaredRoutes(rows.map(r => r.row))
    return rows[0]!.row
  }
  const json = (schema: unknown) => ({ content: { 'application/json': { schema } } })

  const UNREAD: Readonly<Record<string, Record<string, unknown>>> = {
    'a parameter $ref': { get: { parameters: [MISSING] } },
    'a parameter $ref of the path item': { parameters: [MISSING], get: {} },
    'a parameter list $ref': { get: { parameters: MISSING } },
    'an operation $ref': { get: MISSING },
    'a path item $ref beside the operation': { ...MISSING, get: {} },
    'a parameter in an unknown location': { get: { parameters: [{ name: 'q', in: 'elsewhere' }] } },
    'an entry that is no object': { get: { parameters: ['q'] } },
    'a request body $ref': { get: { requestBody: MISSING } },
    'a body schema $ref': { get: { requestBody: json(MISSING) } },
    'a body that names no key': { get: { requestBody: json({ type: 'object' }) } },
  }
  for (const [what, pathItem] of Object.entries(UNREAD))
    it(`stays open: ${what}`, t => {
      const s = surface(t)
      const row = serve(s, pathItem)
      assert.deepEqual([row.paramSlots, row.paramRead], [[], 'partial'])
      s.prove(PATH, 'xss_stored', 'refuted')
      assert.ok(s.owed(PATH)?.includes('input_execution'))
      declare(s, PATH) // another spec's empty list does not name the unread input either
      assert.ok(s.owed(PATH)?.includes('input_execution'))
    })

  it('stays open after a verdict on the one parameter that was read', t => {
    const s = surface(t)
    assert.equal(serve(s, { get: { parameters: [Q, MISSING] } }).paramRead, 'partial')
    const [proof] = s.prove(`${PATH}?q=1`, 'xss_stored', 'refuted')
    assert.equal(proof?.probedInput?.kind, 'params')
    assert.ok(s.owed(PATH)?.includes('input_execution'))
  })

  const objectOf = (properties: unknown) => ({ type: 'object', properties })
  const bodyOf = (properties: unknown, beside: Record<string, unknown> = {}) => ({
    get: { ...beside, requestBody: json(objectOf(properties)) },
  })
  const TIER = objectOf({ tier: { type: 'string' } })
  /** Each names `profile` or `profile.tier`, and declares something more that nobody could read. */
  const PARTLY_READ: Readonly<Record<string, Record<string, unknown>>> = {
    'a nested $ref': bodyOf({ profile: MISSING }),
    'a $ref two levels down': bodyOf({ profile: objectOf({ tier: MISSING }) }),
    'a $ref for the entries of a nested array': bodyOf({ profile: { items: MISSING } }),
    'a $ref in a nested composition': bodyOf({ profile: { allOf: [TIER, MISSING] } }),
    'a nested key that is no wire name': bodyOf({ profile: objectOf({ tier: {}, 'a\nb': {} }) }),
    'a nested value that is no schema': bodyOf({ profile: { allOf: [TIER], items: [TIER] } }),
    'a nested composition that is no list': bodyOf({ profile: { ...TIER, oneOf: TIER } }),
    'a nested property list that is no object': bodyOf({ profile: { properties: ['tier'] } }),
    'a request body $ref beside its content': {
      get: { requestBody: { ...MISSING, ...json(objectOf({ profile: TIER })) } },
    },
    'a parameter $ref beside the body': bodyOf({ profile: TIER }, { parameters: [MISSING] }),
    'a parameter $ref beside its name': bodyOf(
      { profile: TIER },
      { parameters: [{ ...MISSING, name: 'profile', in: 'path' }] },
    ),
  }
  /** Settles the one body field any of them lists. */
  const proveTier = (s: Surface) => {
    const [proof] = s.prove(PATH, 'xss_stored', 'refuted', { profile: { tier: 'x' } })
    assert.equal(proof?.probedInput?.kind, 'params')
  }
  for (const [what, pathItem] of Object.entries(PARTLY_READ))
    it(`stays open after a verdict on the field that was read: ${what}`, t => {
      const s = surface(t)
      const row = serve(s, pathItem)
      assert.ok(row.paramSlots.some(slot => slot.name === 'profile'))
      assert.equal(row.paramRead, 'partial')
      proveTier(s)
      assert.ok(s.owed(PATH)?.includes('input_execution'))
    })

  it('clean twin: every nested field was read, each kind of schema included, and the verdict names its oracle', t => {
    const node = { ...TIER, allOf: [{ $ref: '#/paths/~1api~1status/x-node' }] }
    for (const profile of [
      TIER,
      { type: 'array', items: TIER },
      { allOf: [TIER, true], items: null },
      { $ref: '#/paths/~1api~1status/x-node' },
    ]) {
      const s = surface(t)
      const row = serve(s, { ...bodyOf({ profile }), 'x-node': node })
      assert.equal(row.paramRead, 'whole')
      proveTier(s)
      assert.deepEqual(s.testedBy(PATH), { 'profile.tier': ['xss_stored'] })
      assert.ok(s.owed(PATH)?.includes('input_execution'), 'its other sinks are untried')
    }
  })

  it('clean twin: every declaration was read, and only a confirmation closes the input', t => {
    const none = surface(t)
    assert.equal(serve(none, { get: { parameters: [] } }).paramRead, 'whole')
    none.prove(PATH, 'xss_stored', 'refuted')
    assert.deepEqual(none.testedBy(PATH), {})
    assert.ok(none.owed(PATH)?.includes('input_execution'))
    none.prove(PATH, 'xss_stored', 'confirmed')
    assert.deepEqual(none.owed(PATH), ['authz', 'header_contract'])
    const one = surface(t)
    assert.equal(serve(one, { get: { parameters: [Q] } }).paramRead, 'whole')
    one.prove(`${PATH}?q=1`, 'xss_stored', 'refuted')
    assert.deepEqual(one.testedBy(PATH), { q: ['xss_stored'] })
    assert.ok(one.owed(PATH)?.includes('input_execution'))
    one.prove(`${PATH}?q=1`, 'query_differential', 'confirmed')
    assert.deepEqual(one.owed(PATH), ['authz', 'header_contract'])
  })
})

describe('an operation with ids in its path', () => {
  const [PATH, TEMPLATE] = ['/api/orgs/7/notes/9', '/api/orgs/:id/notes/:id']
  const IDS = [param('org', 'path'), param('note', 'path')]

  it('closes its input once a round on its only id is confirmed, never refuted, then leaves the open work', t => {
    const s = surface(t)
    declare(s, '/api/notes/{note}', param('note', 'path'))
    s.answer('GET', '/api/notes/9')
    s.prove('/api/notes/9', 'xss_stored', 'refuted')
    assert.deepEqual(s.owed('/api/notes/:id'), ['authz', 'input_execution', 'header_contract'])
    s.prove('/api/notes/9', 'file_boundary', 'confirmed')
    assert.deepEqual(s.owed('/api/notes/:id'), ['authz', 'header_contract'])
    for (const oracle of ['intra_tenant_rbac', 'header_contract'])
      s.prove('/api/notes/9', oracle, 'refuted')
    assert.equal(s.owed('/api/notes/:id'), null)
  })

  it('stays open with two ids however many rounds are refuted, and closes on a confirmation', t => {
    const s = surface(t)
    declare(s, '/api/orgs/{org}/notes/{note}', ...IDS)
    s.answer('GET', PATH)
    for (let round = 0; round < 3; round += 1) {
      const proofs = s.prove(PATH, 'xss_stored', 'refuted')
      assert.ok(proofs.every(p => p.probedInput?.kind === 'unattributed'))
      assert.ok(s.owed(TEMPLATE)?.includes('input_execution'), `round ${round + 1}`)
    }
    s.prove(PATH, 'xss_stored', 'confirmed')
    assert.deepEqual(s.owed(TEMPLATE), ['authz', 'header_contract'])
  })

  it('stays open while a declared parameter beside the ids has no verdict of its own', t => {
    const s = surface(t)
    declare(s, '/api/orgs/{org}/notes/{note}', ...IDS, param('q', 'query'))
    for (let round = 0; round < 3; round += 1) s.prove(PATH, 'xss_stored', 'refuted')
    assert.ok(s.owed(TEMPLATE)?.includes('input_execution'))
  })
})

describe('board claim names', () => {
  it('are what open prints, claim takes back and the lease keys by', t => {
    const s = surface(t)
    s.answer('GET', '/api/items/7')
    const [item] = s.adapter.frontier()
    assert.ok(item !== undefined)
    const name = claimNameOf(claimOf(item))
    assert.equal(name, `GET /api/items/:id @${A}`)
    assert.ok(s.run('open').text.startsWith(`OP\t${name}\topen\t`))
    assert.equal(s.run('claim', name).exitCode, 0)
    assert.deepEqual(
      s.board.leads.frontierLeases().map(l => claimNameOf(l.claim)),
      [name],
    )
  })

  it('tell a lead on an operation from one on its literal sibling or another origin', () => {
    const key = parseCanonicalOperationKey('GET /orders/:id')!
    const lead = (routePath: string, origin = ORIGIN) =>
      leadNamesOperation(
        { origin, route: parseCanonicalOperationKey(`GET ${routePath}`), routePath },
        { origin: ORIGIN, key },
      )
    assert.equal(lead('/orders/42'), true)
    assert.equal(lead('/orders/export'), false)
    assert.equal(lead('/orders/42', toCanonicalOrigin('http://app-b.test')!), false)
    const unrouted = { origin: null, route: null, routePath: null }
    assert.equal(leadNamesOperation(unrouted, { origin: ORIGIN, key }), false)
  })

  it('import neither the open list nor the board, at any depth', () => {
    const seen = new Set<string>()
    const visit = (file: string): void => {
      if (seen.has(file)) return
      seen.add(file)
      const text = readFileSync(file, 'utf8')
      for (const [statement, from] of text.matchAll(/^(?:im|ex)port [^;]*?from '(\.[^']+)'/gm))
        if (!statement.startsWith('import type')) visit(resolve(dirname(file), from!))
    }
    visit(join(ROOT, SWARM, 'board-claim-names.ts'))
    assert.ok(seen.size > 1, 'the walk follows imports')
    for (const reader of ['board-frontier.ts', 'swarm-board.ts', 'board-lead-lifecycle.ts'])
      assert.ok(!seen.has(join(ROOT, SWARM, reader)), reader)
  })
})

describe('raw facts, stated once', () => {
  it('rows keep first-seen order, whatever the wire answered', t => {
    const s = surface(t)
    s.answer('GET', '/plain')
    s.adapter.declareSource([{ method: 'DELETE', pathTemplate: '/items/{id}' }])
    s.answer('POST', '/drafts', 201)
    const names = s.adapter.frontier().map(i => claimNameOf(claimOf(i)).split(' @')[0])
    assert.deepEqual(names, ['GET /plain', 'DELETE /items/:id', 'POST /drafts'])
  })

  it('the footer repeats no unchanged count but the worker and open work ones, and has no key for a deleted list', t => {
    const s = surface(t)
    s.answer('POST', '/drafts', 201)
    const first = renderRootFooterDelta(s.footerSegments(), FRESH_ROOT_FOOTER)
    const work = / (open_work\(untried_2xx_writes=1 .*\))$/.exec(first.text)?.[1]
    assert.ok(work !== undefined, first.text)
    const again = renderRootFooterDelta(s.footerSegments(), first.state)
    assert.equal(
      again.text,
      `left=$10.00 (100%) / none active_children=0 idle_worker_slots=1 ${work}`,
    )
    for (const key of ROOT_FOOTER_KEYS) assert.doesNotMatch(key, /^(unproved_|unvisited_graph_)/)
  })

  it('a row with the retired --params flag is refused by name, and nothing is written', t => {
    const s = surface(t)
    const row = ['route', 'POST', '/items', '--at', 'routes.ts:1']
    const out = s.run(...row, '--params', 'body:title')
    assert.equal(out.exitCode, 2)
    assert.match(out.text, /'--params' in the guard note: a row takes only --at and --origin/)
    assert.equal(existsSync(s.plane.hostDir), false)
    assert.equal(s.run(...row, 'session', 'check').exitCode, 0)
  })
})

describe('what stays deleted', () => {
  it('one surface ledger, and none of the deleted modules', () => {
    assert.deepEqual(singleSurfaceLedger.check(createRepoContext(ROOT)), [])
    for (const name of ['code-graph-frontier', 'worker-open-work', 'source-param-verifier'])
      assert.equal(existsSync(join(ROOT, SWARM, `${name}.ts`)), false, name)
  })
})
