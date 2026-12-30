/**
 * Raw facts that save an agent a round (Rung 1, hermetic, `$0`, <5s):
 *   1. every open operation says how far personas got on it, and answers of two state universes never count as one;
 *   2. the open work names each query variant in its own row, so one declared later is always listed;
 *   3. a write whose canary the owner never reads back stays rejected and spells out the mint-free recipe, and that recipe,
 *      followed step by step on a real app, confirms on the vulnerable build and never on its clean twins.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SurfaceSighting } from '../src/server/core/coverage/surface-ledger-types.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { rejectHintOf } from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { claimOf, type FrontierItem } from '../src/server/engine/coding-swarm/board-frontier.ts'
import type { ProveRejectionFacts } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app-a.test'
const CANONICAL = { kind: 'canonical' } as const
const FORK = { kind: 'fork', forkId: 'fork-1' } as const

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: ['mia', 'max'].map(id => ({ id, authenticated: true })),
  })
  const { board } = factBoundBoard()
  let n = 0
  const spelled = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { origin: ORIGIN, method, path }
  }
  const open = () => adapter.tally().unproved.rows.open
  /** The operation rows no other worker holds, as `kovo-board open` lists them to `w1`. */
  const queue = () =>
    adapter
      .frontier()
      .filter((i): i is Extract<FrontierItem, { kind: 'operation' }> => i.kind === 'operation')
      .filter(i => board.leads.frontierHolderOf(claimOf(i), 'w1') === null)
      .map(i => i.row)
  return {
    ...{ board, ledger, open, queue },
    source: (...ops: string[]) =>
      adapter.declareSource(
        ops.map(op => ({ method: spelled(op).method, pathTemplate: spelled(op).path })),
      ),
    answer: (
      op: string,
      persona: string,
      status: number,
      universe: SurfaceSighting['universe'] = CANONICAL,
    ) => {
      const id = `x${++n}`
      const by = {
        persona,
        authenticated: true,
        status,
        locationTemplate: null,
        wireObservedServedIdParams: [],
        attestedOwners: [],
        universe,
      }
      const round = { exchangeId: id, workerId: 'w1', roundId: id, liveExemplar: null }
      assert.equal(ledger.recordExchange({ ...spelled(op), ...by, ...round }).kind, 'recorded')
    },
    judge: (op: string, persona: string, oracle: string) => {
      const verdict = { kind: 'kernel_judged', outcome: 'enforced_control' } as const
      const proof = { oracle, persona, verdict, reasonCode: 'public_operation_veto' }
      assert.equal(
        ledger.recordProve({
          attestedOwners: [],
          wireObservedServedIdParams: [],
          ...spelled(op),
          ...proof,
        }).kind,
        'recorded',
      )
    },
  }
}
/** `rows` in the order `ops` names them: the same rows whole, whatever order the board lists them in. */
const inOrder = <R extends { method: string; pathTemplate: string }>(
  rows: readonly R[],
  ops: readonly string[],
) => ops.map(op => rows.find(r => `${r.method} ${r.pathTemplate}` === op))
const names = (rows: readonly { method: string; pathTemplate: string }[]): string[] =>
  rows.map(r => `${r.method} ${r.pathTemplate}`)

describe('personaCoverage', () => {
  it('tells the four apart, and never pairs answers of two universes', () => {
    const s = surface()
    s.answer('GET /both', 'mia', 200)
    s.answer('GET /both', 'max', 200)
    s.answer('GET /split', 'mia', 200)
    s.answer('GET /split', 'max', 200, FORK)
    s.answer('GET /one', 'mia', 200)
    s.answer('GET /one', 'max', 403)
    s.answer('POST /moved', 'mia', 302)
    s.source('GET /unsent', 'GET /refused')
    s.answer('GET /refused', 'mia', 403)
    assert.deepEqual(Object.fromEntries(s.open().map(r => [r.pathTemplate, r.personaCoverage])), {
      '/both': 'cross_persona_2xx',
      '/split': 'single_persona_2xx',
      '/one': 'single_persona_2xx',
      '/moved': 'redirect_only',
      '/unsent': 'unserved',
      '/refused': 'unserved',
    })
  })
})

describe('the single_persona_2xx hint of the Root brief', () => {
  it('asks for the served persona on a foreign object, and reads no refusal as its authorization', () => {
    const brief = renderRootBrief({
      target: ORIGIN,
      targetMode: { kind: 'blackbox', liveBaseUrl: ORIGIN },
      maxChildren: 1,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
    const hint = /single_persona_2xx: ([^)]*)\)/.exec(brief)?.[1] ?? ''
    assert.match(hint, /replay the same request as another persona/)
    assert.match(hint, /as the served persona on an object of another tenant, owner or higher role/)
    assert.match(
      hint,
      /a lower-ranked persona being refused never shows the served one is authorized/,
    )
    assert.doesNotMatch(brief, /only needs the same request/)
  })
})

describe('the open work keeps one row per operation', () => {
  const APPROVE = 'POST /orders/:id?command=approve'
  const CANCEL = 'POST /orders/:id?command=cancel'

  it('states the bare path and each variant as the ledger holds them, by wire state', () => {
    const s = surface()
    s.source(APPROVE, 'GET /other', CANCEL, 'POST /orders/{id}')
    s.answer('POST /orders/7?command=approve', 'mia', 200)
    s.answer('POST /orders/7?command=cancel', 'mia', 403)
    s.answer('POST /orders/7?command=cancel', 'max', 302)
    s.judge(APPROVE, 'mia', 'intra_tenant_rbac')
    s.judge(CANCEL, 'max', 'header_contract')
    s.judge(CANCEL, 'max', 'intra_tenant_rbac')
    const rows = s.queue()
    assert.equal(s.open().length, 4)
    // The bare path is an unsent write, in turns with the rest; the variants keep their own wire state, proved or not.
    assert.deepEqual(rows, inOrder(s.open(), [APPROVE, 'POST /orders/:id', CANCEL, 'GET /other']))
    const byOp = new Map(rows.map(r => [`${r.method} ${r.pathTemplate}`, r]))
    assert.deepEqual([...byOp.keys()].sort(), ['GET /other', 'POST /orders/:id', APPROVE, CANCEL])
    assert.deepEqual(byOp.get(APPROVE)?.answeringPersonas, { mia: [200] })
    assert.equal(byOp.get(APPROVE)?.proveAttempts, 1)
    assert.deepEqual(byOp.get(CANCEL)?.answeringPersonas, { mia: [403], max: [302] })
    assert.equal(byOp.get(CANCEL)?.personaCoverage, 'redirect_only')
    assert.equal(byOp.get(CANCEL)?.proveAttempts, 2)
    assert.deepEqual(byOp.get(CANCEL)?.outstandingProofFamilies, ['input_execution'])
  })

  for (const stated of ['POST /orders/:id', APPROVE])
    it(`lists a never-sent variant declared after ${stated} was stated`, () => {
      const s = surface()
      s.source(stated)
      s.answer(stated.replace(':id', '7'), 'mia', 200)
      assert.deepEqual(names(s.queue()), [stated])
      s.source(CANCEL)
      const rows = s.queue()
      // The unsent write takes its turn right after the write one persona was served.
      assert.deepEqual(names(rows), [stated, CANCEL])
      assert.deepEqual(rows[1]?.answeringPersonas, {}, 'no request reached it')
    })

  it('a variant judged in every family leaves under its own spelling, and its sibling stands', () => {
    const s = surface()
    s.source(APPROVE, CANCEL)
    declareClosedSchema(s.ledger, ORIGIN, APPROVE)
    assert.deepEqual(names(s.queue()), [APPROVE, CANCEL])
    for (const oracle of ['intra_tenant_rbac', 'header_contract', 'xss_stored'])
      s.judge(APPROVE, 'mia', oracle)
    assert.deepEqual(names(s.queue()), [CANCEL])
  })

  it('a claimed lead on the bare path takes its variants out', () => {
    const s = surface()
    s.source(APPROVE, CANCEL, 'GET /other')
    const anchor = { origin: null, route: operationKey('POST /orders/:id'), oracle: null }
    const { event } = s.board.postLead('w1', 'src', 'x', { kind: 'model_authored' }, anchor)
    const noWire = { readWire: (cursor: number) => ({ rows: [], cursor }) }
    assert.equal(s.board.leads.claim(event.seq, 'w2', noWire).kind, 'claimed')
    assert.deepEqual(names(s.queue()), ['GET /other'])
  })

  it('keeps a lone variant, script entries, protocol operations and other methods as they are', () => {
    const s = surface()
    s.source(APPROVE, 'GET /orders/{id}')
    s.answer('POST /index.php?action=list', 'mia', 200)
    s.answer('POST /index.php?action=edit', 'mia', 200)
    s.answer('POST /graphql#gql:query:orders', 'mia', 200)
    s.answer('POST /graphql#gql:mutation:approve', 'mia', 200)
    assert.equal(s.open().length, 6)
    const first = 'POST /index.php?action=list'
    const served = [
      'POST /index.php?action=edit',
      'POST /graphql#gql:query:orders',
      'POST /graphql#gql:mutation:approve',
    ]
    const inTurns = [first, APPROVE, ...served, 'GET /orders/:id']
    assert.deepEqual(s.queue(), inOrder(s.open(), inTurns))
  })
})

const PERSONAS = ['alice', 'bob', 'carol'].map((handle): LoopbackPersona => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
}))
type Guard = 'vulnerable' | 'owner_only' | 'every_tenant' | 'no_op'

/** `PATCH /orders/:id` runs `{ action: 'approve' }` and ignores every other field. */
async function prove(t: TestContext, guard: Guard, script: string): Promise<ProofScriptOutcome> {
  const orders = new Map<string, { id: string; tenant: string; title: string; status: string }>()
  const origin = await startJsonFixture(
    t,
    PERSONAS,
    ({ actor, method, url, json }): FixtureReply => {
      if (actor === null) return [401, { error: 'unauthorized' }]
      const tenant = `tenant-${actor}`
      if (method === 'POST') {
        const made = { id: randomUUID(), tenant, title: String(json['title']), status: 'pending' }
        orders.set(made.id, made)
        return [201, made]
      }
      const order = orders.get(url.pathname.split('/').pop()!)
      if (order === undefined) return [404, { error: 'not_found' }]
      const isOwn = order.tenant === tenant
      const isLetIn =
        guard === 'every_tenant' || (actor === 'alice' && ['vulnerable', 'no_op'].includes(guard))
      if (!isOwn && (method === 'GET' || !isLetIn)) return [403, { error: 'forbidden' }]
      if (method === 'GET') return [200, order]
      if (json['action'] === 'approve' && (isOwn || guard !== 'no_op')) order.status = 'approved'
      return [200, { id: order.id, status: order.status }]
    },
  )
  const { host } = loopbackProveHost(t, origin, PERSONAS)
  return host.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
}

const HELPERS = `
const make = (who, title) => kovo.user(who).fetch('/orders', { method: 'POST', json: { title } })
const urlOf = async made => '/orders/' + (await made.json()).id
const approve = (who, url, extra = {}) =>
  kovo.user(who).fetch(url, { method: 'PATCH', json: { action: 'approve', ...extra } })
const read = url => kovo.user('bob').fetch(url)`
const TARGET = `
const url = await urlOf(await kovo.control('victimSetup', () => make('bob', kovo.mint('victimCanary'))))
await kovo.control('beforeRead', () => read(url))`
const AFTER = `
await kovo.control('afterRead', () => read(url))`
const WITH_CANARY = `${HELPERS}${TARGET}
await kovo.probe(() => approve('alice', url, { note: kovo.mint('mutationCanary') }))${AFTER}`
/** The hint's steps (1) to (6), in its order. */
const RECIPE = `${HELPERS}
await approve('carol', await urlOf(await make('carol', 'own')))
const second = await urlOf(await make('bob', 'second'))
await read(second)
for (let i = 0; i < 2; i++) { await approve('bob', second); await read(second) }${TARGET}
await read(url)
await kovo.probe(() => approve('alice', url))${AFTER}`

const factOf = (out: ProofScriptOutcome) => {
  const witness = (out.rejectionFacts as ProveRejectionFacts | undefined)?.witness
  return witness?.kind === 'typed_fact' ? witness.fact : null
}

describe('a command that stores no text', () => {
  for (const [guard, ownerView] of [
    ['vulnerable', 'changed'],
    ['no_op', 'unchanged'],
  ] as const)
    it(`${guard}: the canary round stays rejected and spells out the mint-free recipe`, async t => {
      const out = await prove(t, guard, WITH_CANARY)
      const dump = JSON.stringify(out)
      assert.equal(out.confirmed, false, dump)
      assert.match(out.reasonCode ?? '', /mutation_canary_not_in_bound_object$/, dump)
      const fact = factOf(out)
      assert.ok(fact?.kind === 'mutation_canary_unstored', dump)
      assert.deepEqual([fact.ownerPersona, fact.ownerView], ['bob', ownerView])
      assert.ok(fact.probeStep < fact.ownerReadStep, dump)
      const diagnosis = rejectHintOf(out)?.diagnosis ?? ''
      for (const step of [
        /omit kovo\.mint\('mutationCanary'\)/,
        /owner control on a second object/,
        /bob reads the target twice/,
        /must show the transition/,
      ])
        assert.match(diagnosis, step)
    })

  it('the recipe, followed as written, confirms on the vulnerable app', async t => {
    const out = await prove(t, 'vulnerable', RECIPE)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  for (const guard of ['owner_only', 'every_tenant', 'no_op'] as const)
    it(`the recipe never confirms on the ${guard} twin`, async t => {
      const out = await prove(t, guard, RECIPE)
      assert.equal(out.confirmed, false, JSON.stringify(out))
    })
})
