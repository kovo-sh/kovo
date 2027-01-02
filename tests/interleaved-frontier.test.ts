/**
 * The open work over the real surface ledger (Rung 1, `$0`, no internal mocks): an object path only `GET` was sent to keeps a
 * row until a write is sent or named there, rows stay in first-seen order, and two personas served in two forks never count
 * as one state's evidence.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SurfaceSighting } from '../src/server/core/coverage/surface-ledger-types.ts'
import { claimNameOf } from '../src/server/engine/coding-swarm/board-claim-names.ts'
import {
  claimOf,
  frontierItemNamed,
  renderFrontierItem,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { closingVerdictOf } from './helpers/closing-verdict.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { accessFactsOn, crossPersonaOps, unjudgedPersonasOn } from './helpers/open-rows.ts'

const ORIGIN = 'https://app-a.test'
const CANONICAL = { kind: 'canonical' } as const
const fork = (forkId: string) =>
  ({ kind: 'fork', forkId, baselineEpoch: { kind: 'unread' } }) as const

const ADMIN = { id: 'root', authenticated: true, role: 'admin' }

/** Letters only: a digit-bearing segment could template to `:id`. */
const word = (i: number): string =>
  [...String(i).padStart(3, '0')].map(d => 'bcdfghjklm'[Number(d)]).join('')

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [...['mia', 'max'].map(id => ({ id, authenticated: true })), ADMIN],
  })
  let n = 0
  const spelled = (op: string) => {
    const [method = '', path = ''] = op.split(' ')
    return { origin: ORIGIN, method, path }
  }
  return {
    adapter,
    ledger,
    source: (...ops: string[]) =>
      adapter.declareSource(
        ops.map(spelled).map(({ method, path }) => ({ method, pathTemplate: path })),
      ),
    /** Operations a served OpenAPI document names. */
    spec: (...ops: string[]) => {
      for (const op of ops) {
        const out = ledger.recordDiscovery({ source: 'served_spec', ...spelled(op) })
        assert.equal(out.kind, 'recorded')
      }
    },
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
        credentialBearing: { kind: 'none' } as const,
        wireObservedServedIdParams: [],
        attestedOwners: [],
        universe,
      }
      const round = { exchangeId: id, workerId: 'w1', roundId: id, liveExemplar: null }
      assert.equal(ledger.recordExchange({ ...spelled(op), ...by, ...round }).kind, 'recorded')
    },
    judge: (op: string, persona: string, oracle: string) => {
      const proof = { oracle, persona, ...closingVerdictOf(oracle) }
      const out = ledger.recordProve({
        attestedOwners: [],
        wireObservedServedIdParams: [],
        ...spelled(op),
        ...proof,
      })
      assert.equal(out.kind, 'recorded')
    },
    /** An `OPTIONS` answer whose `Allow` header names `methods` on `path`. */
    allow: (path: string, methods: readonly string[]) =>
      adapter.recordHop(
        tappedHop({
          ...{ url: `${ORIGIN}${path}`, persona: 'mia', exchangeId: `x${++n}`, method: 'OPTIONS' },
          ...{ status: 204, allow: methods.join(', ') },
        }),
      ),
    names: () => adapter.frontier().map(i => claimNameOf(claimOf(i)).replace(` @${ORIGIN}`, '')),
    line: (op: string) => {
      const found = frontierItemNamed(adapter.frontier(), op)
      assert.equal(found.kind, 'found', op)
      return found.kind === 'found' ? renderFrontierItem(found.item, { kind: 'open' }) : ''
    },
  }
}

describe('the open work', () => {
  it('prints that no write was sent, until one is', () => {
    const s = surface()
    s.answer('GET /items/7', 'mia', 200)
    // No refusal of a persona, and nobody is left to try: no operation row of its own.
    s.answer('GET /notes/7', 'mia', 500)
    for (const persona of ['max', ADMIN.id]) s.answer('GET /notes/7', persona, 404)
    s.answer('GET /plain', 'mia', 200)
    assert.match(
      s.line('GET /items/:id'),
      /\tanswered=mia:200\t.*\tstateChangingSent=none\tparams=undeclared$/,
    )
    assert.equal(
      s.line('GET /notes/:id'),
      `OP\tGET /notes/:id @${ORIGIN}\topen\tgetStatuses=500/404\tstateChangingSent=none`,
    )
    assert.match(
      s.line('GET /plain'),
      /\tstateChangingSent=none\t/,
      'a path with no id is no exception',
    )
    for (const path of ['/items/7', '/notes/7']) s.answer(`DELETE ${path}`, 'mia', 405)
    assert.doesNotMatch(s.line('GET /items/:id'), /stateChangingSent/)
    assert.ok(!s.names().includes('GET /notes/:id'))
  })

  it('keeps an object path whose GET is settled in every family while no write was sent there', () => {
    const s = surface()
    s.answer('GET /items/7', 'mia', 200)
    declareClosedSchema(s.ledger, ORIGIN, 'GET /items/7')
    for (const oracle of [
      'intra_tenant_rbac',
      'xss_stored',
      'header_contract',
      'sensitive_disclosure',
    ])
      s.judge('GET /items/7', 'mia', oracle)
    assert.deepEqual(
      s.adapter.frontier().map(i => i.kind),
      ['get_only_path'],
    )
  })

  it('adds no row for a path whose write another row already names, and keeps first-seen order', () => {
    const s = surface()
    s.source('DELETE /items/:id')
    s.answer('POST /drafts', 'mia', 201)
    s.answer('GET /items/7', 'mia', 200)
    assert.deepEqual(s.names(), ['DELETE /items/:id', 'POST /drafts', 'GET /items/:id'])
  })

  it('names every unsent write once beside a hundred served reads, whoever declared it', () => {
    const SPEC = ['PUT /settings', 'POST /invites', 'PUT /items/:id']
    const s = surface()
    for (let i = 0; i < 100; i += 1) s.answer(`GET /${word(i)}`, 'mia', 200)
    s.spec(...SPEC)
    s.answer('GET /settings', ADMIN.id, 200) // only the admin is served there
    s.allow('/uploads', ['GET', 'DELETE'])
    const names = s.names()
    for (const op of [...SPEC, 'GET /uploads', 'DELETE /uploads']) assert.ok(names.includes(op), op)
    assert.match(s.line('PUT /settings'), /\tsiblingActedPersonas=root(\t|$)/)
    assert.equal(new Set(names).size, names.length, 'every row has a name of its own')
    // The reads, the admin's read, the spec's writes, `OPTIONS /uploads` and the two methods it allows.
    assert.equal(names.length, 100 + 1 + SPEC.length + 3, 'nothing is clipped')
  })
})

describe('personas served the same operation in separate forks', () => {
  it('merge nothing', () => {
    const s = surface()
    s.answer('GET /apart', 'mia', 200, fork('f1'))
    s.answer('GET /apart', 'max', 200, fork('f2'))
    const apart = s.adapter
      .frontier()
      .flatMap(i => (i.kind === 'operation' && i.row.pathTemplate === '/apart' ? [i] : []))
    assert.deepEqual(
      apart.map(i => [i.row.personaCoverage, i.row.answeringPersonas]),
      [['single_persona_2xx', { mia: [200], max: [200] }]],
    )
    const coverage = s.adapter.coverage()
    assert.ok(!crossPersonaOps(coverage.open_operations).includes('GET /apart'))
    const evidence = coverage.operations.find(o => o.op === 'GET /apart')?.authEvidence
    assert.deepEqual(
      evidence?.map(a => [a.persona, a.universe]),
      [
        ['mia', fork('f1')],
        ['max', fork('f2')],
      ],
      'each answer keeps its own fork',
    )
  })

  it('a verdict on one persona closes the row and leaves the other one a fact', () => {
    const s = surface()
    s.answer('GET /apart', 'mia', 200, fork('f1'))
    s.answer('GET /apart', 'max', 200, fork('f2'))
    s.judge('GET /apart', 'mia', 'intra_tenant_rbac')
    const { open } = s.adapter.tally()
    assert.deepEqual(unjudgedPersonasOn(open, 'GET /apart'), [])
    assert.deepEqual(accessFactsOn(open, 'GET /apart'), ['max:unjudged'])
  })
})
