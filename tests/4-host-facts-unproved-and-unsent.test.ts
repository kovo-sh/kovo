/**
 * The Root footer names what one persona alone reached and which unsent writes sit on a served path (< 5s, `$0`), over
 * the real surface ledger, adapter, footer renderer and `finish_scan` dispatch.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { SightingUniverse } from '../src/server/core/coverage/surface-ledger-types.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SiblingPersona } from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { crossPersonaOps, singlePersonaOps } from './helpers/open-rows.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const A = 'http://app-a.test'
const NOW = 1_000_000
const LIVE: SightingUniverse = { kind: 'canonical' }

const ROSTER: readonly SiblingPersona[] = [
  { id: 'mia', authenticated: true, role: 'member' },
  { id: 'max', authenticated: true, role: 'member' },
  { id: 'ada', authenticated: true, role: 'admin' },
  // Typed vault facts rank a persona whatever its label says.
  { id: 'tess', authenticated: true, role: 'Team Lead', privilege: 'admin' },
  { id: 'root', authenticated: true, role: null, platformScope: true },
  { id: 'odd', authenticated: true, role: 'clinical_reviewer' },
]

function rootOver(dirs: readonly string[] = []) {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: ROSTER,
    onAnomaly: () => {},
  })
  let n = 0
  const answer = (op: string, persona: string, status: number, universe = LIVE): void => {
    const [method, path] = op.split(' ') as [string, string]
    const id = `ex-${++n}`
    const by = {
      exchangeId: id,
      persona,
      authenticated: true,
      status,
      locationTemplate: null,
      credentialBearing: { kind: 'none' } as const,
      wireObservedServedIdParams: [],
      attestedOwners: [],
    }
    const round = { workerId: 'w1', roundId: id, liveExemplar: null, universe }
    assert.equal(
      ledger.recordExchange({ origin: A, method, path, ...by, ...round }).kind,
      'recorded',
    )
  }
  const prove = (op: string, persona = 'mia', reasonCode = 'public_operation_veto'): void => {
    const [method, path] = op.split(' ') as [string, string]
    const verdict = { kind: 'kernel_judged', outcome: 'open' } as const
    const by = { oracle: 'intra_tenant_rbac', persona, verdict, reasonCode }
    assert.equal(
      ledger.recordProve({
        attestedOwners: [],
        wireObservedServedIdParams: [],
        origin: A,
        method,
        path,
        ...by,
      }).kind,
      'recorded',
    )
  }
  const declare = (...ops: string[]): void =>
    adapter.seedDeclaredRoutes(
      ops.map(op => {
        const [method, pathTemplate] = op.split(' ') as [string, string]
        return { method, pathTemplate }
      }),
    )
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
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
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    liveSourceDirs: () => ({ kind: 'listed', dirs: new Set(dirs) }),
    surfaceTally: () => adapter.tally(),
    spendUsd: () => 4,
    mainPartMoney: () => moneyLeft(10, 4),
    elapsedSec: () => 60,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 10,
      deadlineMs: NOW + 1_260_000,
      concurrencyTopology: { explicitOverride: 2 },
    },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => NOW,
  })
  return { adapter, answer, prove, declare, root }
}

/** Letters only: a digit-bearing segment could template to `:id`. */
const word = (i: number): string =>
  `area-${[...String(i).padStart(4, '0')].map(d => 'bcdfghjklm'[Number(d)]).join('')}`

describe('operations served to one persona', () => {
  it('are open until a kernel settles them for that persona', () => {
    const { adapter, answer, prove, root } = rootOver()
    const single = () => singlePersonaOps(adapter.coverage().open_operations)
    answer('GET /reports', 'mia', 200)
    answer('GET /reports', 'max', 403)
    answer('PATCH /orders/7', 'ada', 204)
    answer('GET /denied', 'mia', 403)
    for (const persona of ['mia', 'max']) answer('GET /both', persona, 200)
    assert.match(root.hostFacts(), / unsettled_2xx_writes=1 unproved_2xx_reads=2 /)
    assert.deepEqual(crossPersonaOps(adapter.coverage().open_operations), ['GET /both'])
    assert.deepEqual(single(), ['GET /reports', 'PATCH /orders/:id'])
    const reports = adapter.tally().open.find(r => r.pathTemplate === '/reports')
    assert.deepEqual(reports?.answeringPersonas, { mia: [200], max: [403] })
    prove('PATCH /orders/7')
    assert.equal(single().length, 2, 'ada was served and never judged')
    prove('PATCH /orders/7', 'ada', 'baseline_already_authorized')
    assert.equal(single().length, 2, 'a defect of the attempt settles nothing')
    prove('PATCH /orders/7', 'ada')
    prove('GET /reports')
    assert.deepEqual(single(), [])
  })

  it('a second persona makes the row cross-persona; a fork answer never pairs with a live one', () => {
    const { adapter, answer } = rootOver()
    const coverage = () => adapter.coverage().open_operations.map(r => r.personaCoverage)
    answer('GET /reports', 'mia', 200)
    assert.deepEqual(coverage(), ['single_persona_2xx'])
    answer('GET /reports', 'max', 200, {
      kind: 'fork',
      forkId: 'f1',
      baselineEpoch: { kind: 'unread' },
    })
    assert.deepEqual(coverage(), ['single_persona_2xx'])
    answer('GET /reports', 'max', 200)
    assert.deepEqual(coverage(), ['cross_persona_2xx'])
  })
})

describe('unsent_mutating_ops', () => {
  it('names who its path already served, an admin included, in first-seen order', () => {
    const { adapter, answer, declare, root } = rootOver()
    declare(
      ...[
        'POST /plain',
        'POST /refused',
        'DELETE /by-admin',
        'DELETE /by-tier',
        'DELETE /by-scope',
      ],
      ...['PUT /items/{id}', 'DELETE /by-odd'],
    )
    answer('GET /refused', 'mia', 403)
    answer('GET /by-admin', 'ada', 200)
    answer('GET /by-tier', 'tess', 200)
    answer('GET /by-scope', 'root', 200)
    answer('GET /items/7', 'mia', 200)
    answer('GET /by-odd', 'odd', 200)
    const rows = adapter.coverage().unsent_mutating_ops
    assert.deepEqual(
      rows.map(r => [r.op, r.sibling2xxPersonas]),
      [
        ['POST /plain', []],
        ['POST /refused', []],
        ['DELETE /by-admin', ['ada']],
        ['DELETE /by-tier', ['tess']],
        ['DELETE /by-scope', ['root']],
        ['PUT /items/:id', ['mia']],
        ['DELETE /by-odd', ['odd']],
      ],
    )
    const text = ' unsent_mutating_ops=7 (sibling_2xx=5) '
    assert.ok(root.hostFacts().includes(text), root.hostFacts())
    answer('PUT /items/7', 'mia', 403)
    assert.ok(root.hostFacts().includes(' unsent_mutating_ops=6 (sibling_2xx=4) '))
  })
})

describe('the footer stays compact', () => {
  it('ten times the operations and directories add digits only; route-coverage.json keeps every row', () => {
    const over = (count: number) => {
      const names = Array.from({ length: count }, (_, i) => word(i))
      const { adapter, answer, declare, root } = rootOver(names.map(name => `src/${name}/`))
      declare(...names.map(name => `POST /${name}`))
      for (const name of names) answer(`GET /${name}`, 'mia', 200)
      const coverage = adapter.coverage()
      assert.equal(coverage.unsent_mutating_ops.length, count)
      assert.equal(singlePersonaOps(coverage.open_operations).length, count)
      const footer = root.hostFacts()
      assert.match(footer, new RegExp(` anchored_dirs=0/${count} `))
      assert.ok(!footer.includes('src/'), footer)
      assert.ok(!footer.includes('POST /'), footer)
      assert.ok(footer.includes(` unsent_mutating_ops=${count} (sibling_2xx=${count}) `), footer)
      return footer.replaceAll(/\d+/g, 'N')
    }
    assert.equal(over(400), over(40))
  })
})

describe('finish_scan', () => {
  it('is accepted on call #1 with both lists open', async () => {
    const { answer, declare, root } = rootOver(['src/'])
    declare('POST /reports')
    answer('GET /reports', 'mia', 200)
    assert.match(root.hostFacts(), / unsent_mutating_ops=1 .* unproved_2xx_reads=1 /)
    const args = { disposition: 'inconclusive', summary: 'done' }
    const call = { name: 'finish_scan', arguments: JSON.stringify(args) }
    const answered = await root.dispatch({ id: 'f', type: 'function', function: call })
    assert.deepEqual(answered, { kind: 'finished', ...args })
  })
})
