/**
 * The Root's open-work list names every served operation with an open claim (Rung 1, `$0`, no internal mocks: real
 * ledger, adapter and orchestrator):
 *   - a read served to one persona alone is named like a write;
 *   - a route already judged on one object-selecting parameter is still named for another one;
 *   - a refused read and a settled one are not named, and no row holds a `finish_scan`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  FRESH_OPEN_WORK,
  renderRootOpenWork,
} from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { closingVerdictOf } from './helpers/closing-verdict.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'

const ORIGIN = 'http://app-a.test'
const REACH = 'coverage=single_persona_2xx served=alice untested=anonymous,bob'
const ALL = `(authz,input_execution,header_contract,disclosure) ${REACH} proves=0`

function run() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: ['alice', 'bob'].map(id => ({ id, authenticated: true })),
  })
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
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
        ...{ policySealed: 0, notApplicable: 0, noRound: 0 },
        ...{ hostUnarmed: 0, kernelOpen: 0, transient: 0 },
      },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    surfaceTally: () => adapter.tally(),
    spendUsd: () => 1,
    mainPartMoney: () => moneyLeft(10, 1),
    elapsedSec: () => 60,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 10, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 2 } },
    board: new SwarmBoard(),
    ...{ host, rootId: 'root', leadPacket: () => null, now: () => 0 },
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
  })
  let n = 0
  return {
    /** One answer to a `GET` that sent a served object id in each of `idParams`. */
    answer(path: string, persona: string, status: number, idParams: readonly string[] = []) {
      const id = `x${++n}`
      const sent = ledger.recordExchange({
        ...{ origin: ORIGIN, method: 'GET', path, exchangeId: id, persona, status },
        ...{ authenticated: true, locationTemplate: null, attestedOwners: [] },
        ...{ credentialBearing: { kind: 'none' }, wireObservedServedIdParams: idParams },
        ...{ universe: { kind: 'canonical' }, workerId: 'w1', roundId: id, liveExemplar: null },
      })
      assert.equal(sent.kind, 'recorded')
    },
    /** Each of `oracles` closed its family on a `GET` for `persona` (`closingVerdictOf`). */
    judge(path: string, persona: string, idParams: readonly string[], ...oracles: string[]) {
      for (const oracle of oracles) {
        const out = ledger.recordProve({
          ...{ origin: ORIGIN, method: 'GET', path, oracle, persona, attestedOwners: [] },
          ...{ wireObservedServedIdParams: idParams, ...closingVerdictOf(oracle) },
        })
        assert.equal(out.kind, 'recorded')
      }
    },
    bound: (path: string) => declareClosedSchema(ledger, ORIGIN, `GET ${path}`),
    /** The rows a fresh session reads (`null`: no line). */
    claims: (): string | null =>
      /unproved_served_claims=(.*)$/m.exec(
        renderRootOpenWork(root.openWork(), FRESH_OPEN_WORK),
      )?.[1] ?? null,
    finish: () =>
      root.dispatch({
        ...{ id: 'f', type: 'function' },
        function: {
          name: 'finish_scan',
          arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
        },
      }),
    holds: () => counters.filter(c => /held|refused/.test(c)),
  }
}

describe('the open-work list of served reads', () => {
  it('TP: names a read served to one persona, and holds no finish_scan for it', async () => {
    const r = run()
    r.answer('/profile', 'alice', 200)
    assert.equal(r.claims(), `1 [GET /profile ${ALL}]`)
    assert.equal((await r.finish()).kind, 'finished')
    assert.deepEqual(r.holds(), [])
  })

  it('TP: names a second id parameter of a route already judged on the first', async () => {
    const r = run()
    r.answer('/reports', 'alice', 200, ['accountId'])
    r.judge('/reports', 'alice', ['accountId'], 'intra_tenant_rbac')
    r.answer('/reports', 'alice', 200, ['ownerId'])
    assert.equal(
      r.claims(),
      `2 [GET /reports?accountId=:id (input_execution,header_contract,disclosure) ${REACH} proves=1; ` +
        `GET /reports?ownerId=:id ${ALL}]`,
      'the verdict on one parameter closes nothing on the other',
    )
    assert.equal((await r.finish()).kind, 'finished')
    assert.deepEqual(r.holds(), [])
  })

  it('clean twin: a refused read is never named, and a settled one leaves the list', () => {
    const r = run()
    r.answer('/admin', 'bob', 403)
    assert.equal(r.claims(), null)
    r.answer('/profile', 'alice', 200)
    r.bound('/profile')
    const oracles = ['intra_tenant_rbac', 'xss_stored', 'header_contract', 'sensitive_disclosure']
    r.judge('/profile', 'alice', [], ...oracles)
    assert.equal(r.claims(), null)
  })
})
