/**
 * What the Root and its sub-workers are told is still open (Rung 1, `$0`, < 5s, no LLM), over the real surface ledger, hop
 * tap, source-route sink, code graph, board and orchestrator. Every fact here is passive: `finish_scan` is accepted on its
 * first call and a sub-worker's second text-only reply ends it, whatever is open.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import { wireStateOf } from '../src/server/engine/coding-swarm/board-frontier.ts'
import { FINISH_SCAN_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { namedSourcePathsOf } from '../src/server/engine/coding-swarm/named-source-paths.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooterDelta,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { renderWorkerEvents } from '../src/server/engine/coding-swarm/root-session.ts'
import type { PendingWorkerEventBatch } from '../src/server/engine/coding-swarm/root-worker-events.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  ROOT_RUNWAY_FRAMING,
  ROUND_TARGET_FACT,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/swarm-run-ledger.ts'
import { ownOpenWorkOf } from '../src/server/engine/coding-swarm/worker-open-work.ts'
import { WorkerTurnShape } from '../src/server/engine/coding-swarm/worker-turn-shape.ts'
import { readyCodeGraph } from './helpers/ready-code-graph.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { tappedHop, type HopSpec } from './helpers/route-hops.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'

const A = 'http://app-a.test'
const FILES = ['src/orders/a.ts', 'src/orders/b.ts', 'src/users/c.ts']
const LINES = 'one()\ntwo()\nthree()\n'
const FINISH = { disposition: 'verified', summary: 'done' }

function run(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w1d-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [repoRoot, hostDir] = [join(dir, 'repo'), join(dir, 'shared')]
  mkdirSync(hostDir)
  for (const path of FILES) {
    mkdirSync(dirname(join(repoRoot, path)), { recursive: true })
    writeFileSync(join(repoRoot, path), LINES)
  }
  const surface = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: A, ledger: surface, counter: () => {}, onAnomaly: () => {} },
    personas: [
      { id: 'mia', authenticated: true, role: 'member' },
      { id: 'anonymous', authenticated: false },
    ],
  })
  adapter.bindCodeGraph(() => readyCodeGraph(FILES))
  const ledger = createSwarmRunLedger()
  const { sourceRoutes } = ledger
  const plane = { hostDir, mountedAt: '/kovo-shared' }
  sourceRoutes.bind({ repoRoot, plane, routeLedger: adapter, spillRouteCoverage: () => {} })
  const board = new SwarmBoard(() => {})
  let n = 0
  const send = (op: string, status: number, spec: Partial<HopSpec> = {}, workerId = 'w1') => {
    const [method = '', path = ''] = op.split(' ')
    const exchangeId = `x${++n}`
    const hop = tappedHop({
      ...{ url: `${A}${path}`, method, persona: 'mia', status, exchangeId },
      ...spec,
    })
    adapter.recordHop({ ...hop, lane: { kind: 'settled', workerId, roundId: `r${n}` } })
  }
  const settle = (
    op: string,
    verdict: ProofSettlementState,
    reasonCode: string,
    oracle = 'intra_tenant_rbac',
  ) => {
    const [method = '', path = ''] = op.split(' ')
    const by = { oracle, persona: 'mia', attestedOwners: [], reasonCode }
    const at = { origin: A, method, path, wireObservedServedIdParams: [] }
    assert.equal(surface.recordProve({ ...at, ...by, verdict }).kind, 'recorded')
  }
  let active = 0
  const none = { authz: 0, nonAuthz: 0 }
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('the host starts no worker'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => active,
    uncollectedReports: () => 0,
    ...{ provesRun: () => none, confirmed: () => none },
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    ...{ authenticatedPersonaSends: () => [], personaExchanges: () => [] },
    ...emptySurfaceHost(),
    surfaceTally: () => adapter.tally(),
    ...{
      spendUsd: () => 1,
      mainPartMoney: () => moneyLeft(10, 1),
      elapsedSec: () => 60,
      counter: () => {},
    },
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 10, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 2 } },
    ...{ board, host, rootId: 'root', leadPacket: () => null, now: () => 0 },
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
  })
  const counters = { turns: 1, wireHops: 1, proves: 0, confirmed: 0, elapsedSec: 1 }
  const facts = (workerId: string) => ({ workerId, area: 'src', ...counters })
  /** The push formed with `settled` reports in it while `running` workers are left. */
  const push = (settled: readonly string[], running: readonly string[]) => {
    active = running.length
    const batch: PendingWorkerEventBatch = {
      batchId: 'e1',
      reports: settled.map(id => ({ ...facts(id), status: 'finished', summary: 'ok' })),
      workers: running.map(id => ({ ...facts(id), status: 'running' })),
      ...{ openLeads: [], quietWorkers: [] },
    }
    root.bindWorkerEvents({
      peekEvents: () => batch,
      ackEvents: () => {},
      parkUntilEvent: async () => {},
      hasActiveChildren: () => running.length > 0,
      hasUncollectedEvents: () => true,
    })
    return root.workerEvents.peekEvents() ?? assert.fail('a batch is pending')
  }
  return {
    ...{ surface, adapter, ledger, sourceRoutes, board, root, send, settle, push },
    finish: () =>
      root.dispatch({
        ...{ id: 'f', type: 'function' },
        function: { name: 'finish_scan', arguments: JSON.stringify(FINISH) },
      }),
    states: () =>
      adapter
        .frontier()
        .flatMap(i => (i.kind === 'operation' ? [`${i.op.route} ${wireStateOf(i)}`] : [])),
    redirectOnly: () => adapter.coverage().unproved_redirect_only.map(r => r.op),
  }
}

describe('1. finish wording and the open-work counts', () => {
  it('no prompt says that finishing early is expected', () => {
    for (const text of [ROOT_RUNWAY_FRAMING, FINISH_SCAN_PI_TOOL.description]) {
      assert.doesNotMatch(text, /finishing at once|With open_work empty|no live session/i)
      assert.match(text, /open_work/)
    }
  })

  it('counts every open kind, on every delta while it lasts, and never holds finish_scan', async t => {
    const s = run(t)
    s.adapter.seedDeclaredRoutes([{ method: 'DELETE', pathTemplate: '/orders/{id}' }])
    s.adapter.seedDeclaredGraphql([
      {
        opType: 'mutation',
        field: 'pay',
        args: [],
        declaringFile: 'src/orders/a.ts' as never,
        line: 2,
        schemaGroup: 'sdl-1' as never,
      },
    ])
    s.send('POST /orders', 201)
    s.send('GET /orders', 200)
    s.send('GET /old', 302, { location: '/new' })
    s.board.postLead('w1', 'src', 'no owner check', { kind: 'model_authored' })
    const first = renderRootFooterDelta(s.root.footerSegments(), FRESH_ROOT_FOOTER)
    const again = renderRootFooterDelta(s.root.footerSegments(), first.state)
    const work =
      'open_work(untried_2xx_writes=1 unsent_mutating_ops=1 unsettled_2xx_writes=1 unproved_2xx_reads=1 ' +
      'unproved_3xx_ops=1 unproved_input_execution=2 unproved_header_contract=3 ' +
      'untried_input_execution_writes=1 untried_header_contract_writes=1 unplaced_graphql_ops=1 unread_dirs=2 open_leads=1)'
    const standing = [
      'unproved_single_persona_2xx=2 (reads=1 writes=1 untried_by_others=2)',
      'unproved_redirect_only=1 (reads=1 writes=0)',
      'unsent_mutating_ops=1 (sibling_2xx=0)',
      work,
    ]
    for (const { text } of [first, again])
      for (const segment of standing) assert.ok(text.includes(` ${segment}`), text)
    assert.ok(!again.text.includes('verbs_sent'), 'an unchanged fact that is no open work')
    assert.deepEqual(await s.finish(), { kind: 'finished', ...FINISH })
  })
})

describe('2. redirects', () => {
  it('a signed-out hand-off is redirect-only: off-origin, with a value, or to an object it made', t => {
    const s = run(t)
    const signedOut = { persona: 'anonymous' }
    s.send('GET /share', 302, { ...signedOut, location: 'https://files.test/raw' })
    s.send('GET /callback', 302, { ...signedOut, location: '/done?code=abc' })
    s.send('GET /implicit', 302, { ...signedOut, location: '/done#access_token=abc' })
    s.send('POST /orders', 303, { ...signedOut, location: '/orders/7' })
    const telling = ['GET /share', 'GET /callback', 'GET /implicit', 'POST /orders']
    assert.deepEqual(s.redirectOnly(), telling)
    const spilled = JSON.stringify(s.adapter.coverage())
    assert.ok(!spilled.includes('abc'), 'the value itself never surfaces')
  })

  it('clean twin: a sign-in bounce, a plain path and a redirect back to the same path are not', t => {
    const s = run(t)
    const signedOut = { persona: 'anonymous' }
    s.send('GET /a', 302, { ...signedOut, location: '/login' })
    s.send('GET /b', 302, { ...signedOut, location: '/login?next=/b' })
    s.send('GET /c', 302, { ...signedOut, location: '/welcome' })
    s.send('GET /d?x=1', 301, { ...signedOut, location: '/d/?x=1' })
    s.send('GET /e/7', 302, { ...signedOut, location: '/f/7' })
    assert.deepEqual(s.redirectOnly(), [])
  })

  it('a hand-off survives a checkpoint, and an answer without the value keeps its own row', t => {
    const s = run(t)
    s.send('GET /callback', 302, { persona: 'anonymous', location: '/done' })
    assert.deepEqual(s.redirectOnly(), [])
    s.send('GET /callback', 302, { persona: 'anonymous', location: '/done?code=abc' })
    assert.deepEqual(s.redirectOnly(), ['GET /callback'])
    const body: unknown = JSON.parse(JSON.stringify(surfaceCheckpointOf(s.surface.snapshot())))
    const read = parseSurfaceCheckpoint(body)
    assert.ok(read.kind === 'loaded')
    const flags = read.surface.operations[0]?.answers.map(a => a.locationCarriesValue)
    assert.deepEqual(flags, [undefined, true])
  })

  it('a redirected read stands beside the reads served to one persona, ahead of unsent reads, in turns with unsent writes', t => {
    const s = run(t)
    s.adapter.declareSource(['GET', 'POST'].map(method => ({ method, pathTemplate: '/unsent' })))
    s.send('GET /moved', 302, { location: '/new' })
    s.send('GET /served', 200)
    assert.deepEqual(s.states(), [
      'GET /served single_persona_read_unproved',
      'POST /unsent unsent_write',
      'GET /moved redirected_read_unproved',
      'GET /unsent unsent_read',
    ])
  })
})

it('3. a [prove-only] persona is refused in explore only where the round reaches the live target', () => {
  assert.match(ROUND_TARGET_FACT, /on a forkable lab .* \(any persona, writes discarded\)/)
  assert.match(
    ROUND_TARGET_FACT,
    /cannot fork, .*only there is a \[prove-only\] persona \(exploreSendable: false\)/,
  )
})

describe('4. the named frontier and the declared parameters', () => {
  it('names the unsent writes, the redirected operations and the unplaced GraphQL fields', t => {
    const s = run(t)
    s.adapter.seedDeclaredRoutes([{ method: 'PUT', pathTemplate: '/orders/{id}' }])
    s.adapter.seedDeclaredGraphql([
      {
        ...{ opType: 'query', field: 'me', args: [], line: 4 },
        ...{ declaringFile: 'schema.graphql' as never, schemaGroup: 'sdl-1' as never },
      },
    ])
    s.send('POST /gate', 303, { location: '/orders' })
    const { frontier } = s.push([], [])
    assert.deepEqual(frontier.unsentMutatingOps, ['PUT /orders/:id'])
    assert.deepEqual(frontier.unprovedRedirectOps, ['POST /gate'])
    assert.deepEqual(frontier.unplacedGraphqlOps, ['query me (schema.graphql:4)'])
  })

  it('keeps the parameters each spec declares on an operation, merged over its rows', t => {
    const s = run(t)
    const route = { method: 'GET', pathTemplate: '/orders' }
    const [status, page] = ['status', 'page'].map(name => ({ name, location: 'query' as const }))
    s.adapter.seedDeclaredRoutes([
      { ...route, paramSlots: [status!] },
      { ...route, paramSlots: [status!, page!] },
      { method: 'GET', pathTemplate: '/plain' },
    ])
    assert.deepEqual(
      s.adapter.coverage().operations.map(o => [o.op, o.paramSlots]),
      [
        ['GET /orders', [status, page]],
        ['GET /plain', []],
      ],
    )
  })

  it('a round the host never armed leaves a served write untried; the first verdict retires it', t => {
    const s = run(t)
    s.send('POST /orders', 201)
    const untried = () => s.push([], []).frontier.untriedServedWrites
    s.settle('POST /orders', { kind: 'host_unarmed', outcome: 'open' }, 'fork_unavailable')
    s.settle('POST /orders', { kind: 'host_unarmed', outcome: 'transient_error' }, 'http_error')
    assert.deepEqual(untried(), ['POST /orders'])
    s.settle('POST /orders', { kind: 'kernel_judged', outcome: 'open' }, 'canary_absent')
    assert.deepEqual(untried(), [])
  })
})

describe('5. source routes', () => {
  it('registers the valid rows of a batch and names each refused one', t => {
    const s = run(t)
    const batch = [`GET /orders ${FILES[0]}:1`, 'GET /x missing.ts:1', `PUT /orders ${FILES[0]}:9`]
    const out = s.sourceRoutes.registerRoutes('w1', batch.join('\n'))
    assert.ok(out.kind === 'registered')
    assert.equal(out.added, 1)
    assert.deepEqual(
      out.refusedRows.map(r => r.slice(0, 6)),
      ['row 2:', 'row 3:'],
    )
    assert.deepEqual(
      s.adapter.coverage().operations.map(o => o.op),
      ['GET /orders'],
    )
    assert.equal(s.sourceRoutes.registerRoutes('w1', batch[1]!).kind, 'refused')
  })

  const [ORDERS, , USERS] = FILES as [string, string, string]
  /** `GET /orders`, `GET /drafts` and `DELETE /orders/:id` of one handler file (`second`: the file of `/drafts`). */
  const mounted = (t: TestContext, second = ORDERS) => {
    const s = run(t)
    const rows = [`GET,DELETE /orders ${ORDERS}:1`, `GET /drafts ${second}:2`]
    assert.equal(s.sourceRoutes.registerRoutes('w1', rows.join('\n')).kind, 'registered')
    s.send('GET /orders', 404)
    s.send('GET /drafts', 404)
    s.send('GET /gw/v9/orders', 200)
    return { ...s, unsent: () => s.adapter.coverage().unsent_mutating_ops.map(r => r.op) }
  }

  it('two routes of one file answered 2xx under one prefix name the mount of that file', t => {
    const s = mounted(t)
    assert.deepEqual(s.unsent(), ['DELETE /orders'], 'one shared suffix names no mount')
    s.send('GET /gw/v9/drafts', 200)
    assert.deepEqual(s.unsent(), ['DELETE /gw/v9/orders'])
  })

  it('clean twin: routes of two files, a refused twin, and a path served as spelled infer nothing', t => {
    const twoFiles = mounted(t, USERS)
    twoFiles.send('GET /gw/v9/drafts', 200)
    assert.deepEqual(twoFiles.unsent(), ['DELETE /orders'])
    const refused = mounted(t)
    refused.send('GET /gw/v9/drafts', 403)
    assert.deepEqual(refused.unsent(), ['DELETE /orders'])
    const both = mounted(t)
    both.send('GET /gw/v9/drafts', 200)
    both.send('GET /orders', 200)
    assert.deepEqual(both.unsent(), ['DELETE /orders'])
  })

  it('clean twin: a live path another file registered is not this file route mounted', t => {
    const s = mounted(t)
    s.send('GET /gw/v9/drafts', 200)
    const other = [`GET /gw/v9/orders ${USERS}:1`, `GET /gw/v9/drafts ${USERS}:2`]
    s.sourceRoutes.registerRoutes('w1', other.join('\n'))
    assert.deepEqual(s.unsent(), ['DELETE /orders'])
  })
})

describe('6. what a sub-worker is told and what counts as read', () => {
  const noticeOf = (s: ReturnType<typeof run>, workerId: string, area: string) => {
    const shape = new WorkerTurnShape()
    const own = () => ownOpenWorkOf({ board: s.board, ledger: s.ledger, workerId, area })
    const notice = shape.endWarning(own)
    assert.equal(shape.endWarning(own), null, 'given once: the next text-only reply ends it')
    return notice ?? assert.fail('the first text-only reply is warned')
  }

  it('the end notice counts its own open work alone', t => {
    const s = run(t)
    s.sourceRoutes.registerRoutes('w1', `PATCH /orders ${FILES[0]}:1`)
    s.send('POST /orders', 201, {}, 'w1')
    s.send('GET /users', 200, {}, 'w2')
    s.board.postLead('w1', 'src/orders', 'no owner check', { kind: 'model_authored' })
    assert.match(
      noticeOf(s, 'w1', 'src/orders'),
      / Your open_work: untried_2xx_writes=1 unsent_mutating_ops=1 unsettled_2xx_writes=1 unproved_input_execution=1 unproved_header_contract=1 untried_input_execution_writes=1 untried_header_contract_writes=1 unread_siblings=1 in 1 dirs partly_read_dirs=1 open_leads=1\.$/,
    )
    assert.match(
      noticeOf(s, 'w2', 'src/users'),
      / Your open_work: unproved_2xx_reads=1 unproved_input_execution=1 unproved_header_contract=1 unread_dirs=1\.$/,
    )
    assert.match(noticeOf(s, 'w3', 'a label'), / Your open_work: none\.$/)
  })

  it('says nothing of open work while no run surface is bound', () => {
    const board = new SwarmBoard(() => {})
    const unbound = { board, ledger: createSwarmRunLedger(), workerId: 'w1', area: 'src' }
    assert.equal(ownOpenWorkOf(unbound), null)
    const notice = new WorkerTurnShape().endWarning(() => null)
    assert.match(notice ?? '', /reply again to finish\.$/)
  })

  it('a command that lists, sizes or counts files has read none of them', () => {
    const read = (command: string) =>
      namedSourcePathsOf(command.split(' ')).filter(p => FILES.includes(p))
    for (const name of ['ls -l', 'find', 'stat', 'wc -l', '/usr/bin/wc -l'])
      assert.deepEqual(read(`${name} ${FILES[0]}`), [], name)
    assert.deepEqual(read(`ls ${FILES[0]} && cat ${FILES[1]} | wc -l ${FILES[2]}`), [FILES[1]])
    assert.deepEqual(read(`cd src && wc -l orders/a.ts ; sed -n 1p users/c.ts`), [FILES[2]])
    assert.deepEqual(read(`if stat ${FILES[0]} ; then cat ${FILES[1]} ; fi`), [FILES[1]])
  })

  it('so a listed directory stays unread until one of its files is', t => {
    const s = run(t)
    const unread = () => s.adapter.tally().openWork.unreadDirsCount
    s.sourceRoutes.noteShellCommand(['wc', '-l', ...FILES])
    assert.equal(unread(), 2)
    s.sourceRoutes.noteShellCommand(['cat', FILES[2]!])
    assert.equal(unread(), 1)
  })
})

describe('7. the surface gap digest', () => {
  const DIGEST = '[surface gap digest]'

  it('closes the push of the last settled worker while something is open, and holds nothing', async t => {
    const s = run(t)
    s.send('POST /orders', 201)
    const rows = renderWorkerEvents(s.push(['w1'], [])).split('\n')
    assert.equal(
      rows.at(-1),
      `${DIGEST} active_children=0 open_work(untried_2xx_writes=1 unsettled_2xx_writes=1 ` +
        'unproved_input_execution=1 unproved_header_contract=1 untried_input_execution_writes=1 ' +
        'untried_header_contract_writes=1 unread_dirs=2)',
    )
    assert.ok(rows.at(-2)?.startsWith('frontier '), 'the names stand right above it')
    assert.deepEqual(await s.finish(), { kind: 'finished', ...FINISH }, 'accepted on call #1')
  })

  it('is absent while a worker runs, when none settled, and when nothing is open', t => {
    const s = run(t)
    s.send('POST /orders', 201)
    for (const batch of [s.push(['w1'], ['w2']), s.push([], [])])
      assert.ok(!renderWorkerEvents(batch).includes(DIGEST))
    s.settle('POST /orders', { kind: 'policy_sealed', outcome: 'open' }, 'effect_policy_open')
    s.sourceRoutes.noteShellCommand(['cat', ...FILES])
    assert.equal(
      renderWorkerEvents(s.push(['w1'], []))
        .split('\n')
        .at(-1),
      `${DIGEST} active_children=0 open_work(unproved_input_execution=1 unproved_header_contract=1 ` +
        'untried_input_execution_writes=1 untried_header_contract_writes=1)',
      'an access seal settles no other family',
    )
    declareClosedSchema(s.surface, A, 'POST /orders')
    const refuted = { kind: 'kernel_judged', outcome: 'enforced_control' } as const
    for (const oracle of ['xss_stored', 'header_contract'])
      s.settle('POST /orders', refuted, 'public_operation_veto', oracle)
    assert.ok(!renderWorkerEvents(s.push(['w1'], [])).includes(DIGEST))
  })
})
