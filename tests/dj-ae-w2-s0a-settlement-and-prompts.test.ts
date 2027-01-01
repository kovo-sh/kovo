/**
 * One sealed effect stops further access proofs of whoever ranks above the sealing persona, and of another worker's lead on the
 * same operation and claim (Rung 1, `$0`, no internal mocks). Real tap projection, surface ledger, adapter and board; the lead
 * half takes its seal from the real prover and kernel over a loopback app.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProbedInput } from '../src/server/core/coverage/surface-ledger-types.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { accessOpenFactsOf } from '../src/server/engine/coding-swarm/access-settlement.ts'
import { renderFrontierItem } from '../src/server/engine/coding-swarm/board-frontier.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import {
  replayPolicySealToLead,
  type SealedOpRecord,
} from '../src/server/engine/coding-swarm/policy-sealed-leads.ts'
import {
  FRESH_OPEN_WORK,
  renderRootOpenWork,
  rootOpenWorkOf,
} from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { recordProveVerdict } from '../src/server/engine/coding-swarm/prove-verdict-record.ts'
import { servedIdParamsReader } from '../src/server/engine/coding-swarm/served-id-params.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SESSION_STATIC_HEAD } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { workerDutyLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import {
  crossScript,
  openAuthzLab,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { boardLeadHost, FINISHED, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

useAuthzLoopbackHost()

const ORIGIN = 'http://app-a.test'
const ITEMS = '/api/items'
const ORACLE = 'cross_tenant_read'
const REPORT = 'GET /api/reports/:id'
const TENANT_A = { authenticated: true, tenant: 'tenant-a' }
const TENANT_B = { authenticated: true, tenant: 'tenant-b' }

interface Hop {
  readonly status?: number
  readonly servedIdParams?: readonly string[]
}

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [
      ...['admin', 'member', 'viewer'].map(role => ({ ...TENANT_A, id: role, role })),
      { ...TENANT_A, id: 'member2', role: 'member' },
      { ...TENANT_A, id: 'opaque', role: 'clinical_reviewer' },
      { ...TENANT_A, id: 'principal_a', role: 'member' },
      { ...TENANT_B, id: 'principal_b', role: 'member' },
      { ...TENANT_B, id: 'admin_b', role: 'admin' },
      { id: 'unplaced_admin', authenticated: true, tenant: 'unresolved', role: 'admin' },
      { id: 'unplaced_member', authenticated: true, tenant: 'unresolved', role: 'member' },
      { id: 'anonymous', authenticated: false },
    ],
  })
  let n = 0
  const row = () => adapter.tally().open.find(r => r.pathTemplate === ITEMS)!
  return {
    ...{ adapter, ledger, row },
    send: (path: string, persona: string, { status = 200, servedIdParams = [] }: Hop = {}) =>
      adapter.recordHop(
        tappedHop({
          ...{ url: `${ORIGIN}${path}`, method: 'GET', persona, status },
          ...{ exchangeId: `x${++n}`, servedIdParamsOf: () => servedIdParams },
        }),
      ),
    /** An explored answer that showed `owner`'s canary to `persona`. */
    sendShowing: (path: string, persona: string, owner: string) =>
      assert.equal(
        ledger.recordExchange({
          ...{ origin: ORIGIN, method: 'GET', path, persona, status: 200, authenticated: true },
          ...{ locationTemplate: null, credentialBearing: { kind: 'none' }, liveExemplar: null },
          ...{ wireObservedServedIdParams: [], attestedOwners: [owner] },
          ...{ workerId: 'w1', roundId: 'r1', exchangeId: `x${++n}` },
          universe: { kind: 'canonical' },
        }).kind,
        'recorded',
      ),
    settle: (
      persona: string,
      {
        servedIdParams = [],
        varied,
        confirmed = false,
      }: {
        readonly servedIdParams?: readonly string[]
        readonly varied?: string
        readonly confirmed?: boolean
      } = {},
    ) => {
      const probedInput: ProbedInput =
        varied === undefined
          ? { kind: 'unattributed' }
          : { kind: 'params', params: [{ plane: 'query', name: varied }] }
      const out = ledger.recordProve({
        ...{ origin: ORIGIN, method: 'GET', path: ITEMS, oracle: 'intra_tenant_rbac', persona },
        ...{ attestedOwners: [], wireObservedServedIdParams: servedIdParams, probedInput },
        verdict: confirmed
          ? { kind: 'confirmed', receiptId: 'rc' }
          : {
              ...{ kind: 'policy_sealed', outcome: 'open', rounds: [] },
              sealed: { kind: 'named', claims: ['intra_tenant_rbac'] },
            },
        reasonCode: confirmed ? 'confirmed' : 'effect_policy_open',
      })
      assert.equal(out.kind, 'recorded')
    },
    access: () => {
      const { accessOpen = [], outstandingProofFamilies, servedOwners } = row()
      return {
        open: accessOpen.map(f => `${f.persona}:${f.reason}`),
        owing: servedOwners.map(o => o.prober),
        isOwed: outstandingProofFamilies.includes('authz'),
      }
    },
  }
}

describe('a seal covers whoever ranks above the sealing persona', () => {
  it('TP: the admin owes nothing once the member sealed, and stays listed as a fact', () => {
    const s = surface()
    for (const persona of ['admin', 'member']) s.send(ITEMS, persona)
    assert.deepEqual(s.access(), { open: [], owing: ['admin', 'member'], isOwed: true })
    s.settle('member')
    assert.deepEqual(s.access(), { open: ['admin:unjudged'], owing: [], isOwed: false })
    const item = s.adapter.frontier().find(i => i.kind === 'operation')!
    assert.match(renderFrontierItem(item, 'open'), /\taccessOpen=admin:unjudged\t/)
    assert.equal(s.adapter.coverage().open_operations[0]!.accessOpen?.length, 1)
  })

  it('a viewer below the member stays owed until its own verdict', () => {
    const s = surface()
    for (const persona of ['admin', 'member', 'viewer']) s.send(ITEMS, persona)
    s.settle('member')
    const open = ['admin:unjudged', 'viewer:unjudged']
    assert.deepEqual(s.access(), { open, owing: ['viewer'], isOwed: true })
    s.settle('viewer')
    assert.deepEqual(s.access(), { open: ['admin:unjudged'], owing: [], isOwed: false })
  })

  it('an admin seal covers nobody below it, and an equal or undeclared rank is never covered', () => {
    const above = surface()
    for (const persona of ['admin', 'member']) above.send(ITEMS, persona)
    above.settle('admin')
    assert.deepEqual(above.access().owing, ['member'])
    const beside = surface()
    for (const persona of ['member', 'member2', 'opaque']) beside.send(ITEMS, persona)
    beside.settle('member')
    assert.deepEqual(beside.access().owing, ['member2', 'opaque'])
  })

  it("reverse direction: principal_a's seal on principal_b's object leaves principal_b, its peer in another tenant, owed", () => {
    const s = surface()
    s.sendShowing(ITEMS, 'principal_a', 'principal_b')
    s.send(ITEMS, 'principal_b')
    s.settle('principal_a')
    const open = ['principal_b:unjudged']
    assert.deepEqual(s.access(), { open, owing: ['principal_b'], isOwed: true })
    s.settle('principal_b')
    assert.deepEqual(s.access(), { open: [], owing: [], isOwed: false })
  })

  it('a seal covers a higher rank of its own attested tenant alone', () => {
    const s = surface()
    for (const persona of ['principal_a', 'admin', 'admin_b', 'unplaced_admin'])
      s.send(ITEMS, persona)
    s.settle('principal_a')
    assert.deepEqual(s.access().owing, ['admin_b', 'unplaced_admin'])
    const unplaced = surface()
    for (const persona of ['unplaced_member', 'unplaced_admin']) unplaced.send(ITEMS, persona)
    unplaced.settle('unplaced_member')
    assert.deepEqual(unplaced.access().owing, ['unplaced_admin'])
  })

  it('a signed-out 2xx stays owed', () => {
    const s = surface()
    for (const persona of ['admin', 'member', 'anonymous']) s.send(ITEMS, persona)
    s.settle('member')
    const open = ['admin:unjudged', 'anonymous:anonymous_untested']
    assert.deepEqual(s.access(), { open, owing: ['anonymous'], isOwed: true })
  })

  it('a seal on one of two served ids covers nobody', () => {
    const servedIdParams = ['order', 'warehouse']
    const s = surface()
    for (const persona of ['admin', 'member'])
      s.send(`${ITEMS}?order=7&warehouse=9`, persona, { servedIdParams })
    s.settle('member', { servedIdParams, varied: 'order' })
    assert.deepEqual(s.access().owing, ['admin', 'member'])
    s.settle('member', { servedIdParams, varied: 'warehouse' })
    assert.deepEqual(s.access(), { open: ['admin:unjudged'], owing: [], isOwed: false })
  })

  for (const refused of ['admin', 'member'])
    for (const status of [401, 403])
      it(`a ${status} of the ${refused} on an encoded spelling keeps access owed`, () => {
        const s = surface()
        for (const persona of ['admin', 'member']) s.send(ITEMS, persona)
        s.send('/api/%69tems', refused, { status })
        s.settle('member')
        const { open, isOwed } = s.access()
        assert.equal(isOwed, true)
        assert.ok(open.includes(`${refused}:refusal_recorded`), open.join())
      })

  it("the real prover's seal closes the operation beside an owner it was served to, and leaves less open work", async () => {
    const script = crossScript(false).replaceAll('%72eports', 'reports')
    const lab = await openAuthzLab({ guard: 'none', tenants: TWO_WORKSPACES })
    try {
      const out = await lab.rt.kernel.runProofScript({ oracle: ORACLE, script })
      assert.equal(out.reasonCode, 'effect_policy_open')
      const factLog = lab.rt.cell.seam.swarmRuntime?.factLog
      assert.ok(factLog)
      const proved = new RunSurfaceLedger()
      recordProveVerdict(
        {
          ledger: proved,
          factLog,
          servedIdParamsOf: servedIdParamsReader(factLog),
          bump: () => {},
        },
        out,
        out.timeline!.at(-1)!.exchangeId,
      )
      const sealed = proved.snapshot().operations.find(o => o.proofs.length > 0)!
      const readsLeft = (ledger: RunSurfaceLedger): number => {
        const { origin, operation } = sealed.identity
        for (const persona of ['olga', 'mia'])
          ledger.recordExchange({
            ...{ origin, method: 'GET', path: operation.template, persona, status: 200 },
            ...{ authenticated: true, locationTemplate: null, liveExemplar: null },
            ...{ credentialBearing: { kind: 'none' }, wireObservedServedIdParams: [] },
            ...{ attestedOwners: [], workerId: 'w1', roundId: 'r1', exchangeId: `s-${persona}` },
            universe: { kind: 'canonical' },
          })
        const personas = [
          { ...TENANT_A, id: 'olga', role: 'owner' },
          { ...TENANT_A, id: 'mia', role: 'member' },
        ]
        const adapter = new RunSurfaceAdapter({
          ...{ target: origin, ledger, personas, counter: () => {}, onAnomaly: () => {} },
        })
        return adapter.tally().openWork.unprovedReadsCount
      }
      assert.deepEqual([readsLeft(new RunSurfaceLedger()), readsLeft(proved)], [1, 0])
    } finally {
      await lab.close()
    }
  })

  it("another persona's canary served to the admin keeps it owed; a confirmation covers nobody", () => {
    const canary = surface()
    canary.sendShowing(ITEMS, 'admin', 'member')
    canary.send(ITEMS, 'member')
    canary.settle('member')
    assert.deepEqual(canary.access().owing, ['admin'])
    const confirmed = surface()
    for (const persona of ['admin', 'member']) confirmed.send(ITEMS, persona)
    confirmed.settle('member', { confirmed: true })
    assert.deepEqual(confirmed.access().owing, ['admin'])
  })

  it('accessOpenFactsOf names a refusal first and leaves a judged persona out', () => {
    const acted = (persona: string) => ({
      persona,
      rank: 1,
      tenant: 'tenant-a',
      servedForeignCanary: false,
    })
    assert.deepEqual(
      accessOpenFactsOf({
        actedPersonas: ['a', 'b', 'c'].map(acted),
        settledByPersona: new Map([
          ['a', 'policy_sealed'],
          ['b', 'judged'],
        ]),
        refusedPersonas: new Set(['a', 'b']),
        ...{ anonymousActed: true, anonymousJudged: true },
      }),
      [
        { persona: 'a', reason: 'refusal_recorded' },
        { persona: 'c', reason: 'unjudged' },
      ],
    )
  })
})

/** A foreign report every member reads, sealed for the policy review by the real prover. */
async function sealedReport(): Promise<ProofScriptOutcome> {
  const script = crossScript(false).replaceAll('%72eports', 'reports')
  const { out, why } = await proveOnForks({
    ...{ oracle: ORACLE, tenants: TWO_WORKSPACES, script, guard: 'none', universe: 'forks' },
  })
  assert.equal(out.reasonCode, 'effect_policy_open', why)
  return out
}

function boarded() {
  const { board, counters } = factBoundBoard()
  const ledger = new RunSurfaceLedger()
  board.leads.bindDeclaredVariants(ledger)
  const run = (workerId: string, ...argv: string[]) =>
    runKovoBoardCommand(board, workerId, argv, undefined, new SourceRouteSink(), boardLeadHost())
  return {
    ...{ board, counters, ledger, run },
    lead: (workerId: string, text: string, ...flags: string[]) => {
      const out = run(workerId, 'lead', 'src', '--route', REPORT, ...flags, text)
      assert.equal(out.exitCode, 0, out.text)
    },
    states: () => board.leads.rows().map(r => r.state.kind),
  }
}

describe("a seal answers another worker's lead on the same operation and claim", () => {
  it('TP: a later lead is settled as it is posted, and an open one before anybody claims it', async () => {
    const h = boarded()
    const out = await sealedReport()
    h.lead('w1', 'open before the seal', '--oracle', ORACLE)
    h.board.leads.observeProof('w2', ['p1'], out)
    const claim = h.run('w3', 'claim', '1')
    assert.equal(claim.exitCode, 2)
    assert.match(claim.text, /already settled: sealed for policy review by proof w2:p1/)
    h.lead('w3', 'posted after it', '--oracle', ORACLE)
    assert.deepEqual(h.states(), ['settled_policy_sealed', 'settled_policy_sealed'])
    assert.equal(h.counters.get('board.lead_policy_seal_replayed'), 2)
    assert.equal(h.board.confirmedCount, 0)
  })

  it('a claim its holder left is settled too', async () => {
    const h = boarded()
    h.lead('w1', 'held during the seal', '--oracle', ORACLE)
    h.run('w1', 'claim', '1')
    h.board.leads.observeProof('w2', ['p1'], await sealedReport())
    assert.deepEqual(h.states(), ['claimed'])
    h.board.recordWorkerLifecycle('w1', { phase: 'stopped', cause: FINISHED })
    assert.deepEqual(h.states(), ['settled_policy_sealed'])
  })

  it('no lead without an oracle, on another class of flaw, or of the sealing worker is settled', async () => {
    const h = boarded()
    h.board.leads.observeProof('w2', ['p1'], await sealedReport())
    h.lead('w1', 'names no oracle')
    for (const oracle of ['query_differential', 'xss_stored', 'oob_custody', 'file_boundary'])
      h.lead('w1', `may be ${oracle}`, '--oracle', oracle)
    h.lead('w2', 'another hypothesis of its own', '--oracle', ORACLE)
    assert.deepEqual(new Set(h.states()), new Set(['open']))
    assert.equal(h.states().length, 6)
  })

  it('a refusal of a signed-in persona there, or a dropped review, leaves the lead open', async () => {
    const out = await sealedReport()
    const refused = boarded()
    refused.ledger.recordExchange({
      ...{ origin: out.probeOrigin!, method: 'GET', path: '/api/%72eports/7', persona: 'mia' },
      ...{ status: 403, authenticated: true, locationTemplate: null, liveExemplar: null },
      ...{
        credentialBearing: { kind: 'none' },
        wireObservedServedIdParams: [],
        attestedOwners: [],
      },
      ...{ workerId: 'w1', roundId: 'r1', exchangeId: 'x1', universe: { kind: 'canonical' } },
    })
    refused.board.leads.observeProof('w2', ['p1'], out)
    refused.lead('w1', 'past that refusal', '--oracle', ORACLE)
    assert.deepEqual(refused.states(), ['open'])
    for (const ranOn of [{ kind: 'fork', forkId: 'f1' }, { kind: 'canonical' }] as const) {
      const dropped = boarded()
      dropped.board.leads.observeProof('w2', ['p1'], out)
      dropped.board.leads.observeDroppedCase({
        ...{ probeExchangeId: out.timeline!.at(-1)!.exchangeId, ranOn, changedBy: [] },
        announce: line => dropped.board.postNote('host', line),
      })
      dropped.lead('w1', 'still to prove', '--oracle', ORACLE)
      assert.deepEqual(dropped.states(), ['open'], ranOn.kind)
    }
  })

  it('replayPolicySealToLead never settles a lead on a named input, nor a held one', async () => {
    const h = boarded()
    h.lead('w1', 'plain', '--oracle', ORACLE)
    const { lead, state } = h.board.leads.rows()[0]!
    const seal: SealedOpRecord = {
      ...{ roundId: 'w2:p1', workerId: 'w2', exchangeIds: [], oracle: ORACLE },
      seals: () => true,
    }
    const sealed = new Map([[REPORT, [seal]]])
    assert.equal(replayPolicySealToLead({ lead, state }, sealed), seal)
    const input = { kind: 'named', input: { plane: 'query', name: 'q' } } as unknown
    const named = { ...lead, input: input as typeof lead.input }
    assert.equal(replayPolicySealToLead({ lead: named, state }, sealed), null)
    const held = { kind: 'claimed', workerId: 'w3', wireCursor: 0 } as const
    assert.equal(replayPolicySealToLead({ lead, state: held }, sealed), null)
  })
})

describe('what the Root and a prover read', () => {
  it('the open-work line names the declared inputs nobody tested, as inert text', () => {
    const s = surface()
    const paramSlots = ['q', 'sort', 'a]; [x'].map(name => ({ name, location: 'query' as const }))
    s.adapter.seedDeclaredRoutes([{ method: 'GET', pathTemplate: ITEMS, paramSlots }])
    for (const persona of ['admin', 'member']) s.send(ITEMS, persona)
    s.settle('member')
    s.ledger.recordProve({
      ...{ origin: ORIGIN, method: 'GET', path: ITEMS, oracle: 'query_differential' },
      ...{ persona: 'member', attestedOwners: [], wireObservedServedIdParams: [] },
      probedInput: { kind: 'params', params: [{ plane: 'query', name: 'sort' }] },
      verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
      reasonCode: 'public_operation_veto',
    })
    const line = renderRootOpenWork(rootOpenWorkOf(s.adapter.tally(), null), FRESH_OPEN_WORK)
    assert.match(line, / accessOpen=admin:unjudged unsentParams=query:q,/)
    assert.match(line, / testedBy=query_differential\(query:sort\)/)
    assert.ok(!line.includes('a]; [x'), line)
  })

  it('no prompt asks for a seal per role or a proof of every 2xx', () => {
    const prover = workerDutyLine('prover')
    for (const head of [SESSION_STATIC_HEAD.root, SESSION_STATIC_HEAD.child_prover]) {
      assert.doesNotMatch(head, /once per owner role/)
      assert.match(head, /once sealed, never re-prove the same, higher or owner role/)
    }
    assert.doesNotMatch(prover, /As soon as you observe a live/)
    assert.match(prover, /needs no AuthZ round/)
    const brief = renderRootBrief({ target: ORIGIN, maxChildren: 1, wireIndex: { path: '/w' } })
    assert.match(brief, /test its unsentParams= \/ explored_only= inputs too/)
  })
})
