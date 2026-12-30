/**
 * The Root footer names what one persona alone reached and which unsent writes sit on a served path (< 5s, `$0`), over
 * the real surface ledger, adapter, footer renderer and `finish_scan` dispatch.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { SightingUniverse } from '../src/server/core/coverage/surface-ledger-types.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import type { SiblingPersona } from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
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
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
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
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  return { adapter, answer, prove, declare, root }
}

/** Letters only: a digit-bearing segment could template to `:id`. */
const word = (i: number): string =>
  `area-${[...String(i).padStart(4, '0')].map(d => 'bcdfghjklm'[Number(d)]).join('')}`

describe('unproved_single_persona_2xx', () => {
  const KEY = 'unproved_single_persona_2xx'

  it('names what one persona was served and no kernel judged, a 2xx beside a 403 first', () => {
    const { adapter, answer, prove, root } = rootOver()
    assert.ok(!root.hostFacts().includes(KEY), root.hostFacts())
    answer('GET /reports', 'mia', 200)
    answer('GET /reports', 'max', 403)
    answer('PATCH /orders/7', 'ada', 204)
    answer('GET /denied', 'mia', 403)
    for (const persona of ['mia', 'max']) answer('GET /both', persona, 200)
    assert.ok(
      root
        .hostFacts()
        .includes(
          ` unproved_cross_persona_2xx=1 (reads=1 writes=0) ` +
            `${KEY}=2 (reads=1 writes=1 untried_by_others=1) `,
        ),
      root.hostFacts(),
    )
    assert.deepEqual(adapter.coverage().unproved_single_persona_2xx, [
      {
        op: 'GET /reports',
        origin: A,
        wireObservedServedIdParams: [],
        access: 'read',
        personas: ['mia'],
        otherPersonas: ['max'],
        refusedElsewhere: ['mia'],
      },
      {
        op: 'PATCH /orders/:id',
        origin: A,
        wireObservedServedIdParams: [],
        access: 'write',
        personas: ['ada'],
        otherPersonas: [],
        refusedElsewhere: [],
      },
    ])
    prove('PATCH /orders/7')
    assert.match(
      root.hostFacts(),
      / unproved_single_persona_2xx=2 /,
      'ada was served and never judged',
    )
    prove('PATCH /orders/7', 'ada', 'baseline_already_authorized')
    assert.match(
      root.hostFacts(),
      / unproved_single_persona_2xx=2 /,
      'a defect of the attempt settles nothing',
    )
    prove('PATCH /orders/7', 'ada')
    prove('GET /reports')
    assert.ok(!root.hostFacts().includes(KEY), root.hostFacts())
  })

  it('a second persona moves the row to the cross-persona list; a fork answer never pairs with a live one', () => {
    const { adapter, answer } = rootOver()
    const lists = () => {
      const { unproved_single_persona_2xx: single, unproved_cross_persona_2xx: cross } =
        adapter.coverage()
      return [single.map(r => r.personas), cross.map(r => r.personas)]
    }
    answer('GET /reports', 'mia', 200)
    assert.deepEqual(lists(), [[['mia']], []])
    answer('GET /reports', 'max', 200, { kind: 'fork', forkId: 'f1' })
    assert.deepEqual(lists(), [[['mia', 'max']], []])
    answer('GET /reports', 'max', 200)
    assert.deepEqual(lists(), [[], [['mia', 'max']]])
  })

  it('the Root legend explains it', () => {
    assert.match(
      renderRootProgressLegend(),
      /; unproved_single_persona_2xx: [^;]+; untried_by_others: /,
    )
  })
})

describe('unsent_mutating_ops', () => {
  it('ranks a write whose path already served a persona, an admin included, ahead of the rest', () => {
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
        ['PUT /items/:id', ['mia']],
        ['DELETE /by-admin', ['ada']],
        ['DELETE /by-tier', ['tess']],
        ['DELETE /by-scope', ['root']],
        ['DELETE /by-odd', ['odd']],
        ['POST /plain', []],
        ['POST /refused', []],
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
      assert.equal(coverage.unproved_single_persona_2xx.length, count)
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
    assert.match(root.hostFacts(), / unproved_single_persona_2xx=1 .* unsent_mutating_ops=1 /)
    const args = { disposition: 'inconclusive', summary: 'done' }
    const call = { name: 'finish_scan', arguments: JSON.stringify(args) }
    const answered = await root.dispatch({ id: 'f', type: 'function', function: call })
    assert.deepEqual(answered, { kind: 'finished', ...args })
  })
})
