/**
 * Who reads a written record back, and which claims stay open on a served operation (rung 1, `<5s`, `$0`, 127.0.0.1 only):
 *   A. the readback a tenant-wide round is advised to send reads as the record's owner first, then as a superior;
 *   B. a held `finish_scan` names each open `(operation, claim class)`, reads included, and those names
 *      hold nothing.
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
import type { ProveRbacPersona } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import {
  rbacReadbackAdvice,
  readbackAdviceLines,
} from '../src/server/verify/coding-prove/prove-rbac-next-witness.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { closingVerdictOf } from './helpers/closing-verdict.ts'
import { ONE_WORKSPACE, proveOnForks, useAuthzLoopbackHost } from './helpers/authz-core-loopback.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'

useAuthzLoopbackHost()

const ORIGIN = 'http://app-a.test'

describe('A. a tenant-wide readback reads as the owner, then as a superior', () => {
  const persona = (id: string, role: string): ProveRbacPersona => ({ id, role, tenant: null })
  const [MIA, MAX, ROOT] = [
    persona('mia', 'member'),
    persona('max', 'member'),
    persona('root', 'admin'),
  ]

  /** One hop of a single-tenant app, in host order. */
  const hop = (
    seq: number,
    who: string,
    method: string,
    path: string,
    status: number,
    roleTag?: string,
  ): RecordedProveExchange =>
    ({
      ...{ exchangeId: `x${seq}`, seq, origin: ORIGIN, method, path, pathAndQuery: path, status },
      ...{ query: {}, rawRequestUrl: path, rawRequestHeaders: {}, requestHeaders: {} },
      ...{ rawRequestBody: undefined, requestBody: undefined, requestJson: undefined },
      responseHeaders: { 'content-type': 'application/json' },
      ...{ responseBody: '{"id":7}', responseJson: { id: 7 } },
      ...{ actorPersona: who, actorTenant: null, actorRole: null, usedHandles: [] },
      credentialFingerprint: `fp-${who}`,
      ...(roleTag === undefined ? {} : { roleTag }),
    }) as RecordedProveExchange

  const lines = (...exchanges: RecordedProveExchange[]): string => {
    const personas = [ROOT, MIA, MAX]
    const deps = {
      personas,
      personaInfoOf: (id: string) => personas.find(p => p.id === id) ?? assert.fail(id),
      roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
      onCounter: () => {},
    } as const
    return readbackAdviceLines(rbacReadbackAdvice(deps, exchanges, () => ({})))
  }
  const probe = hop(3, 'mia', 'PATCH', '/notes/7', 200, 'probe')
  const superiorRead = hop(2, 'root', 'GET', '/me', 200)
  const names = (text: string, relation: string, reader: string) => {
    assert.ok(text.startsWith(`\nmissing_${relation}_readback: `), text)
    assert.ok(text.includes(`{ observe: () => kovo.user("${reader}").fetch(readUrl) }`), text)
  }

  it('TP: the owner of a single-tenant record reads it, though a superior was served in the round', () => {
    for (const status of [201, 303])
      names(
        lines(hop(1, 'max', 'POST', '/notes', status, 'victimSetup'), superiorRead, probe),
        'owner',
        'max',
      )
  })

  it('CLEAN: a refused, untagged or own setup shows no other owner, so a superior reads', () => {
    for (const setup of [
      hop(1, 'max', 'POST', '/notes', 403, 'victimSetup'),
      hop(1, 'max', 'POST', '/notes', 201),
      hop(1, 'mia', 'POST', '/notes', 201, 'victimSetup'),
    ])
      names(lines(setup, superiorRead, probe), 'superior', 'root')
  })

  it('TP: the production settlement prints it for a record its owner planted', async () => {
    const { out, why } = await proveOnForks({
      ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
      script: `
const note = String(kovo.mint('victimCanary'))
await kovo.setup(() => kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note, slug: 'rep_plan' } }))
await kovo.probe(() => kovo.user('mia').fetch('/api/reports/rep_plan', { method: 'PATCH', json: { note: 'edited' } }))`,
    })
    assert.equal(out.confirmed, false, why)
    assert.ok(out.hint?.includes('missing_owner_readback'), why)
    assert.ok(out.hint?.includes('no read by anyone but mia shows'), why)
    assert.ok(out.hint?.includes('{ observe: () => kovo.user("olga").fetch(readUrl) }'), why)
  })
})

describe('B. a held finish_scan names each open claim of a served operation', () => {
  function run() {
    const ledger = new RunSurfaceLedger()
    const adapter = new RunSurfaceAdapter({
      ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
      personas: ['alice', 'bob'].map(id => ({ id, authenticated: true })),
    })
    let n = 0
    const answer = (
      op: string,
      persona: string,
      status: number,
      attestedOwners: string[] = [],
    ): void => {
      const [method = '', path = ''] = op.split(' ')
      const id = `x${++n}`
      const sent = ledger.recordExchange({
        ...{ origin: ORIGIN, method, path, exchangeId: id, persona, authenticated: true, status },
        ...{
          locationTemplate: null,
          credentialBearing: { kind: 'none' } as const,
          wireObservedServedIdParams: [],
          attestedOwners,
        },
        ...{ universe: { kind: 'canonical' }, workerId: 'w1', roundId: id, liveExemplar: null },
      })
      assert.equal(sent.kind, 'recorded')
    }
    const judge = (op: string, persona: string, oracle: string, reasonCode: string): void => {
      const [method = '', path = ''] = op.split(' ')
      const out = ledger.recordProve({
        ...{ origin: ORIGIN, method, path, oracle, persona, reasonCode },
        ...{ attestedOwners: [], wireObservedServedIdParams: [] },
        verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
      })
      assert.equal(out.kind, 'recorded')
    }
    const counters: string[] = []
    let children = 1
    const host: RootOrchestrationHost = {
      launch: () => assert.fail('no launch expected'),
      isRunning: () => false,
      stopWorker: () => 'not_running',
      activeChildren: () => children,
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
      surfaceTally: () => adapter.tally(),
      spendUsd: () => 1,
      mainPartMoney: () => moneyLeft(10, 1),
      elapsedSec: () => 60,
      counter: name => void counters.push(name),
    }
    const root = new RootOrchestrator({
      cfg: { budgetUsd: 10, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 2 } },
      board: new SwarmBoard(),
      host,
      rootId: 'root',
      hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
      leadPacket: () => null,
      now: () => 0,
    })
    const finish = () =>
      root.dispatch({
        id: 'f',
        type: 'function',
        function: {
          name: 'finish_scan',
          arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
        },
      })
    /** The claims a turn names while a worker runs (`null`: no such line). */
    const claims = async (): Promise<string | null> => {
      children = 1
      assert.equal((await finish()).kind, 'output')
      const shown = renderRootOpenWork(root.openWork(), FRESH_OPEN_WORK)
      return /unproved_served_claims=(.*)$/m.exec(shown)?.[1] ?? null
    }
    const finishAlone = () => {
      children = 0
      counters.length = 0
      return finish()
    }
    return { ledger, adapter, answer, judge, claims, finishAlone, counters }
  }

  it('TP: an upload only a browser claim was tried on keeps its access claim open', async () => {
    const { adapter, answer, judge, claims } = run()
    answer('POST /uploads', 'alice', 201)
    judge('POST /uploads', 'alice', 'browser_exec', 'public_operation_veto')
    const [row] = adapter.tally().open
    assert.deepEqual(row?.untriedProofFamilies, ['authz', 'header_contract'], 'it was tried')
    judge('POST /uploads', 'alice', 'cors', 'public_operation_veto')
    // Nothing declares the upload's inputs, so one tested input does not close them.
    const REACH = 'coverage=single_persona_2xx served=alice untested=anonymous,bob'
    const TRIED = 'triedInputOracles=browser_exec'
    assert.equal(
      await claims(),
      `1 [POST /uploads (authz,input_execution) ${REACH} proves=2 ${TRIED}]`,
    )
    judge('POST /uploads', 'alice', 'intra_tenant_rbac', 'public_operation_veto')
    assert.equal(
      await claims(),
      `1 [POST /uploads (input_execution) ${REACH} proves=3 ${TRIED}]`,
      'an access verdict clears that claim alone',
    )
  })

  it('TP: a served read names its access claim until the first verdict, then whom none judged', async () => {
    const { ledger, answer, judge, claims } = run()
    for (const persona of ['alice', 'bob']) answer('GET /orders/7', persona, 200)
    answer('GET /drafts/7', 'bob', 200, ['alice'])
    answer('GET /profile', 'alice', 200)
    const FAMILIES = '(authz,input_execution,header_contract,disclosure)'
    const BOTH = 'coverage=cross_persona_2xx served=alice,bob untested=anonymous'
    const BOB = 'coverage=single_persona_2xx served=bob untested=anonymous,alice'
    const PROFILE = `GET /profile ${FAMILIES} coverage=single_persona_2xx served=alice untested=anonymous,bob proves=0`
    assert.equal(
      await claims(),
      `3 [GET /orders/:id ${FAMILIES} ${BOTH} proves=0; ` +
        `GET /drafts/:id ${FAMILIES} servedOwners=(bob,alice) ${BOB} proves=0; ${PROFILE}]`,
    )
    judge('GET /orders/7', 'alice', 'intra_tenant_rbac', 'public_operation_veto')
    assert.match(
      (await claims()) ?? '',
      /GET \/orders\/:id \(input_execution,header_contract,disclosure\) [^;]* accessOpen=bob:unjudged;/,
      'the other persona stays a fact',
    )
    judge('GET /orders/7', 'bob', 'intra_tenant_rbac', 'public_operation_veto')
    const LEFT = '(input_execution,header_contract,disclosure)'
    judge('GET /drafts/7', 'bob', 'intra_tenant_rbac', 'public_operation_veto')
    assert.equal(
      await claims(),
      `3 [GET /orders/:id ${LEFT} ${BOTH} proves=2; GET /drafts/:id ${LEFT} ${BOB} proves=1; ${PROFILE}]`,
    )
    judge('GET /orders/7', 'bob', 'cors', 'public_operation_veto')
    judge('GET /orders/7', 'bob', 'sensitive_disclosure', 'public_operation_veto')
    declareClosedSchema(ledger, ORIGIN, 'GET /orders/7')
    const input = ledger.recordProve({
      ...{ origin: ORIGIN, method: 'GET', path: '/orders/7', oracle: 'xss_stored', persona: 'bob' },
      ...{ attestedOwners: [], wireObservedServedIdParams: [], ...closingVerdictOf('xss_stored') },
    })
    assert.equal(input.kind, 'recorded')
    assert.equal(
      await claims(),
      `2 [GET /drafts/:id ${LEFT} ${BOB} proves=1; ${PROFILE}]`,
      'its last verdict clears the row',
    )
  })

  it('CLEAN: a route that answers the other persona 403 is no cross-persona read', async () => {
    const { adapter, answer, claims } = run()
    answer('GET /orders/7', 'alice', 200)
    answer('GET /orders/7', 'bob', 403)
    for (const persona of ['alice', 'bob']) answer('DELETE /orders/7', persona, 403)
    const read = adapter.tally().open.find(r => r.method === 'GET')
    assert.equal(read?.personaCoverage, 'single_persona_2xx')
    assert.equal(
      await claims(),
      '1 [GET /orders/:id (authz,input_execution,header_contract,disclosure) ' +
        'coverage=single_persona_2xx served=alice untested=anonymous proves=0]',
      'the read is named for the persona it served, the refused write for none',
    )
  })

  it('CLEAN: open claims hold no finish_scan', async () => {
    const { answer, claims, finishAlone, counters } = run()
    for (const persona of ['alice', 'bob']) answer('GET /orders/7', persona, 200)
    answer('POST /uploads', 'alice', 201)
    assert.match((await claims()) ?? '', /^2 /)
    assert.equal((await finishAlone()).kind, 'finished')
    assert.deepEqual(
      counters.filter(c => /held|refused/.test(c)),
      [],
    )
  })
})
