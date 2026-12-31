/**
 * A REST write that dispatches on a query nothing declared (`?command=approve`) has one open row per action the app acted
 * on (Rung 1, hermetic, `$0`): a verdict on one action leaves the next one open, across a resume too. Real loopback app,
 * accounts, broker, egress, fact log, seam send, hop tap, surface ledger and open list; no internal mock.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import { parseVariantOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  asPriorRun,
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { servedLeadRowsOf } from '../src/server/engine/coding-swarm/served-lead-rows.ts'
import { openOpOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { accessOpenOps } from './helpers/open-rows.ts'
import { realSeamRun } from './helpers/real-seam-run.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { watchedRun } from './helpers/watched-run.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORDER = 'POST /orders/7'
const BARE = 'POST /orders/:id'
const SUBMIT = `${BARE}?command=submit`
const APPROVE = `${BARE}?command=approve`

/** SYNTHETIC accounts of two offices; order 7 is the north office's. */
const NORA = { handle: 'nora', authKind: 'cookie', secret: 'sid=synthetic-nora-1' } as const
const SAM = { handle: 'sam', authKind: 'cookie', secret: 'sid=synthetic-sam-1' } as const
const ACCOUNTS = [NORA, SAM]

/** `/orders/7` checks the office on `submit` alone, `/scoped/7` on every action; any other action is a `400`. */
const server = createServer((req, res) => {
  req.resume()
  req.on('end', () => {
    const { pathname, searchParams } = new URL(req.url ?? '/', 'http://app.test')
    const action = searchParams.get('command')
    const isOwnOffice = req.headers.cookie?.includes(NORA.secret) === true
    const isChecked = pathname.startsWith('/scoped/') || action === 'submit'
    const isKnown = action === null || action === 'submit' || action === 'approve'
    const refused = isChecked && !isOwnOffice ? 403 : 200
    res.writeHead(isKnown ? refused : 400, { 'content-type': 'application/json' })
    res.end('{"ok":true}')
  })
})
let origin = ''
before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

const adapterOf = (ledger: RunSurfaceLedger) =>
  new RunSurfaceAdapter({
    ...{ target: origin, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: ACCOUNTS.map(({ handle }) => ({ id: handle, authenticated: true })),
  })

const partsOf = (op: string) => {
  const [method = '', path = ''] = op.split(' ')
  return { method, path }
}

/** One settled access-control round of `persona` on `op`. */
function judge(ledger: RunSurfaceLedger, op: string, persona: string, isConfirmed = false) {
  const verdict: ProofSettlementState = isConfirmed
    ? { kind: 'confirmed', receiptId: 'rc-1' }
    : { kind: 'kernel_judged', outcome: 'enforced_control' }
  const out = ledger.recordProve({
    ...{ origin, ...partsOf(op), persona, verdict, oracle: 'intra_tenant_rbac' },
    ...{ attestedOwners: [], wireObservedServedIdParams: [] },
    reasonCode: isConfirmed ? null : 'public_operation_veto',
  })
  assert.equal(out.kind, 'recorded')
}

function run(t: TestContext) {
  const { transport, st } = realSeamRun(
    watchedRun(t, { origins: [origin], personas: ACCOUNTS, maxRpsPerOrigin: 200 }),
  )
  const ledger = new RunSurfaceLedger()
  const adapter = adapterOf(ledger)
  const { send } = createSeamSend(
    st,
    new Set(ACCOUNTS.map(({ handle }) => handle)),
    hop => adapter.recordHop(hop),
    transport,
  )
  return {
    ledger,
    adapter,
    send: async (persona: string, op: string, status: number) => {
      const { method, path } = partsOf(op)
      const round = { kind: 'no_round', reason: 'test' } as const
      const res = await send(persona, { method, url: `${origin}${path}`, round, body: 'a=1' })
      assert.equal(res.status, status, op)
    },
    rows: () => adapter.tally().open.map(openOpOf),
    accessOpen: () => accessOpenOps(adapter.tally().open),
  }
}

/** Both offices send both actions of order 7. */
async function sendBoth(s: ReturnType<typeof run>) {
  await s.send(NORA.handle, `${ORDER}?command=submit`, 200)
  await s.send(SAM.handle, `${ORDER}?command=submit`, 403)
  await s.send(NORA.handle, `${ORDER}?command=approve`, 200)
  await s.send(SAM.handle, `${ORDER}?command=approve`, 200)
}

const savedOf = (ledger: RunSurfaceLedger) =>
  JSON.parse(JSON.stringify(surfaceCheckpointOf(ledger.snapshot())))

describe('a REST write that dispatches on an undeclared query', () => {
  it('TP twin: settling the scoped action leaves the unscoped one open until its own verdict', async t => {
    const s = run(t)
    await sendBoth(s)
    assert.deepEqual(s.rows(), [SUBMIT, APPROVE])
    const answered = s.adapter.tally().open.map(r => r.answeringPersonas)
    assert.deepEqual(answered, [
      { nora: [200], sam: [403] },
      { nora: [200], sam: [200] },
    ])
    for (const { handle } of ACCOUNTS) judge(s.ledger, `${ORDER}?command=submit`, handle)
    assert.deepEqual(s.accessOpen(), [APPROVE])
    for (const { handle } of ACCOUNTS) judge(s.ledger, `${ORDER}?command=approve`, handle, true)
    assert.deepEqual(s.accessOpen(), [])
  })

  it('clean twin: with both actions scoped, one verdict on each leaves nothing open', async t => {
    const s = run(t)
    for (const action of ['submit', 'approve']) {
      await s.send(NORA.handle, `POST /scoped/7?command=${action}`, 200)
      await s.send(SAM.handle, `POST /scoped/7?command=${action}`, 403)
    }
    for (const action of ['submit', 'approve'])
      for (const { handle } of ACCOUNTS) judge(s.ledger, `POST /scoped/7?command=${action}`, handle)
    assert.deepEqual(s.accessOpen(), [])
  })

  it('clean twin: cache-busters, ids and refused guesses add no row, and a read never splits', async t => {
    const s = run(t)
    for (const query of ['', '?t=12345', '?t=12346', '?ref=550e8400-e29b-41d4-a716-446655440000'])
      await s.send(NORA.handle, `${ORDER}${query}`, 200)
    for (const guess of ['recount', 'reindex'])
      await s.send(NORA.handle, `${ORDER}?command=${guess}`, 400)
    assert.deepEqual(s.rows(), [BARE])
    await s.send(NORA.handle, `${ORDER}?t=12347&command=approve`, 200)
    await s.send(NORA.handle, `${ORDER}?command=approve&t=12348`, 200)
    assert.deepEqual(s.rows(), [BARE, APPROVE])
    s.ledger.recordExchange({
      ...{ origin, method: 'GET', path: '/orders?sort=name', persona: NORA.handle, status: 200 },
      ...{
        authenticated: true,
        locationTemplate: null,
        credentialBearing: { kind: 'none' } as const,
        liveExemplar: null,
        exchangeId: 'r1',
      },
      ...{ workerId: 'w1', roundId: 'r1', universe: { kind: 'canonical' } },
      ...{ wireObservedServedIdParams: [], attestedOwners: [] },
    })
    assert.deepEqual(s.rows(), [BARE, APPROVE, 'GET /orders'])
  })

  it('the only query ever sent is told apart from nothing, so its row stays the bare path', async t => {
    const s = run(t)
    await s.send(NORA.handle, `${ORDER}?command=approve`, 200)
    assert.deepEqual(s.rows(), [BARE])
    await s.send(NORA.handle, `${ORDER}?command=submit`, 200)
    assert.deepEqual(s.rows(), [APPROVE, SUBMIT])
  })

  it('clean twin: the values of a query parameter a spec declares are inputs, never actions', async t => {
    const s = run(t)
    const spec = { source: 'declared_spec', origin, method: 'POST', path: '/orders/{id}' } as const
    const out = s.ledger.recordDiscovery(spec)
    assert.ok(out.kind === 'recorded')
    s.ledger.recordParamSlots(out.key, [{ name: 'sort', location: 'query' }])
    for (const query of ['?sort=asc', '?sort=desc']) await s.send(NORA.handle, ORDER + query, 200)
    assert.deepEqual(s.rows(), [BARE])
    for (const command of ['submit', 'approve'])
      await s.send(NORA.handle, `${ORDER}?command=${command}&sort=asc`, 200)
    assert.deepEqual(s.rows(), [BARE, SUBMIT, APPROVE])
  })

  it('a verdict on the bare path settles no action; one on an action covers the bare path', async t => {
    const s = run(t)
    await s.send(NORA.handle, ORDER, 200)
    await s.send(NORA.handle, `${ORDER}?command=approve`, 200)
    judge(s.ledger, ORDER, NORA.handle)
    assert.deepEqual(s.accessOpen(), [APPROVE])

    const other = run(t)
    await other.send(NORA.handle, ORDER, 200)
    await other.send(NORA.handle, `${ORDER}?command=approve`, 200)
    judge(other.ledger, `${ORDER}?command=approve`, NORA.handle)
    assert.deepEqual(other.accessOpen(), [])
  })

  it('an action keeps the served-id parameters its request sent', () => {
    const ledger = new RunSurfaceLedger()
    const sent = [
      ['approve', ['item_id']],
      ['approve', ['owner_id']],
      ['submit', ['item_id']],
    ] as const
    for (const [i, [action, params]] of sent.entries())
      ledger.recordExchange({
        ...{ origin, ...partsOf(`${ORDER}?command=${action}`), persona: NORA.handle, status: 200 },
        ...{
          authenticated: true,
          locationTemplate: null,
          credentialBearing: { kind: 'none' } as const,
          liveExemplar: null,
        },
        ...{ exchangeId: `x${i}`, workerId: 'w1', roundId: 'r1', attestedOwners: [] },
        ...{ universe: { kind: 'canonical' }, wireObservedServedIdParams: params },
      })
    const rows = adapterOf(ledger).tally().open
    assert.deepEqual(
      rows.map(r => [openOpOf(r), r.wireObservedServedIdParams]),
      [
        [APPROVE, ['item_id']],
        [APPROVE, ['owner_id']],
        [SUBMIT, ['item_id']],
      ],
    )
  })
})

describe('an undeclared action over the life of a run', () => {
  it('a checkpoint carries it: the resumed run still owes the open action alone', async t => {
    const s = run(t)
    await sendBoth(s)
    for (const { handle } of ACCOUNTS) judge(s.ledger, `${ORDER}?command=submit`, handle)
    const read = parseSurfaceCheckpoint(savedOf(s.ledger))
    assert.ok(read.kind === 'loaded')
    const resumed = new RunSurfaceLedger()
    resumed.restore(read.surface)
    assert.deepEqual(accessOpenOps(adapterOf(resumed).tally().open), [APPROVE])
    // Another run's facts are none of this run's own: they open no row.
    const next = new RunSurfaceLedger()
    next.restore(asPriorRun(read.surface))
    assert.deepEqual(adapterOf(next).tally().open.map(openOpOf), [])
  })

  it('an older row names none, and one that is no canonical action refuses the checkpoint', async t => {
    const s = run(t)
    await s.send(NORA.handle, `${ORDER}?command=approve`, 200)
    const saved = savedOf(s.ledger)
    const answer = saved.operations[0].answers[0]
    assert.equal(answer.undeclaredAction, 'command=approve')
    for (const forged of ['command=42', 'command=approve&b=c&a=d', 'x y', '#gql:query:me']) {
      answer.undeclaredAction = forged
      const read = parseSurfaceCheckpoint(saved)
      assert.deepEqual(read, { kind: 'invalid', reason: 'action_not_canonical' }, forged)
    }
    delete answer.undeclaredAction
    assert.equal(parseSurfaceCheckpoint(saved).kind, 'loaded')
  })

  it('once source declares it, its answers and verdicts move to its own operation', async t => {
    for (const mount of ['', '/api']) {
      const s = run(t)
      const sent = `POST ${mount}/orders/7`
      // As the source spells it, the app serves no route: the mounted spelling stands for it.
      if (mount !== '')
        s.ledger.recordExchange({
          ...{ origin, ...partsOf(`${ORDER}?command=approve`), persona: NORA.handle, status: 404 },
          ...{
            authenticated: true,
            locationTemplate: null,
            credentialBearing: { kind: 'none' } as const,
            liveExemplar: null,
            exchangeId: 'm1',
          },
          ...{ workerId: 'w1', roundId: 'r1', universe: { kind: 'canonical' } },
          ...{ wireObservedServedIdParams: [], attestedOwners: [] },
        })
      await s.send(NORA.handle, `${sent}?command=submit`, 200)
      await s.send(NORA.handle, `${sent}?command=approve`, 200)
      judge(s.ledger, `${sent}?command=approve`, NORA.handle)
      s.ledger.recordMount({ kind: 'served_spec', origin, path: mount || '/' })
      const path = '/orders/:id?command=approve'
      s.ledger.recordDiscovery({ source: 'source_attested', origin, method: 'POST', path })
      const at = `POST ${mount}/orders/:id`
      const facts = s.ledger
        .snapshot()
        .operations.filter(o => o.answers.some(a => a.status === 200))
        .map(o => [o.identity.operation.key, o.answers.length, o.proofs.length])
      assert.deepEqual(facts, [
        [at, 1, 0],
        [`${at}?command=approve`, 1, 1],
      ])
      assert.deepEqual(s.accessOpen(), [at], 'the one action left is told apart from nothing')
    }
  })

  /** The rows holding a fact, after `path` was answered and proved with `form` and source then declared `later`. */
  const factsAfter = (first: string, path: string, form: readonly string[], later: string) => {
    const declare = (ledger: RunSurfaceLedger, op: string) =>
      ledger.recordDiscovery({ source: 'source_attested', origin, ...partsOf(op) })
    const factsOf = (ledger: RunSurfaceLedger) =>
      ledger
        .snapshot()
        .operations.filter(o => o.answers.length + o.proofs.length > 0)
        .map(o => [o.identity.operation.key, o.answers.length, o.proofs.length])
    const ledger = new RunSurfaceLedger()
    declare(ledger, first)
    const sent = { origin, ...partsOf(path), persona: NORA.handle }
    const ids = { wireObservedServedIdParams: [], attestedOwners: [] }
    ledger.recordExchange(
      {
        ...{ ...sent, ...ids, status: 200, authenticated: true, locationTemplate: null },
        ...{ liveExemplar: null, exchangeId: 'f1', workerId: 'w1', roundId: 'r1' },
        universe: { kind: 'canonical' },
        credentialBearing: { kind: 'none' },
      },
      form,
    )
    const verdict = { kind: 'confirmed', receiptId: 'rc-1' } as const
    ledger.recordProve(
      { ...sent, ...ids, verdict, oracle: 'intra_tenant_rbac', reasonCode: null },
      form,
    )
    const read = parseSurfaceCheckpoint(savedOf(ledger))
    assert.ok(read.kind === 'loaded')
    declare(ledger, later)
    const resumed = new RunSurfaceLedger()
    resumed.restore(read.surface)
    declare(resumed, later)
    assert.deepEqual(factsOf(resumed), factsOf(ledger), 'a resumed run reads them alike')
    return factsOf(ledger)
  }

  it('a fact keyed by its body or a branch parameter stays there when another variant is declared', () => {
    const body = ['command=approve']
    const branch = `${BARE}?command`
    for (const later of ['POST /other?kind=x', `${BARE}?mode=fast`]) {
      assert.deepEqual(factsAfter(APPROVE, `${ORDER}?mode=fast`, body, later), [[APPROVE, 1, 1]])
      const onBranch = factsAfter(branch, `${ORDER}?command=42&mode=fast`, [], later)
      assert.deepEqual(onBranch, [[branch, 1, 1]])
    }
  })

  it('a fact on a variant moves to a later one that names all of it and more', () => {
    const both = `${APPROVE}&mode=fast`
    const cases = [
      [APPROVE, `${ORDER}?mode=fast`, ['command=approve'], both],
      [APPROVE, `${ORDER}?command=approve&mode=fast`, [], both],
      [`${BARE}?command`, `${ORDER}?command=approve`, [], APPROVE],
    ] as const
    for (const [first, path, form, later] of cases)
      assert.deepEqual(factsAfter(first, path, form, later), [[later, 1, 1]])
  })

  it('a lead on the action finds the row whose requests sent it, and one on another action none', async t => {
    const s = run(t)
    await s.send(NORA.handle, `${ORDER}?command=approve`, 200)
    await s.send(SAM.handle, `${ORDER}?command=submit`, 403)
    const { board } = factBoundBoard()
    for (const op of [APPROVE, SUBMIT]) {
      const route = parseVariantOperationKey(op)
      assert.ok(route !== null)
      const names = { origin: null, route, oracle: 'intra_tenant_rbac' } as const
      board.postLead('w1', 'src', `no guard on ${op}`, { kind: 'model_authored' }, names)
    }
    const operations = () => s.ledger.snapshot().operations
    const rows = servedLeadRowsOf(board.leads.openRows(), () => true, operations)
    assert.deepEqual(
      rows.map(r => r.op),
      [APPROVE],
    )
  })
})
