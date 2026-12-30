/**
 * The open work is one interleaved list (Rung 1, `$0`, no internal mocks): directories nobody read and object paths only
 * `GET` was sent to take turns with the operations however many there are, and two personas served in two forks move an
 * operation up without ever counting as one state's evidence. The writes nobody was served take turns too, so any number
 * of served reads leaves them near the top.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SurfaceSighting } from '../src/server/core/coverage/surface-ledger-types.ts'
import {
  claimNameOf,
  claimOf,
  frontierItemNamed,
  renderFrontierItem,
  wireStateOf,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { readyCodeGraph } from './helpers/ready-code-graph.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'

const ORIGIN = 'https://app-a.test'
const CANONICAL = { kind: 'canonical' } as const
const fork = (forkId: string) => ({ kind: 'fork', forkId }) as const

const ADMIN = { id: 'root', authenticated: true, role: 'admin' }

/** Letters only: a digit-bearing segment could template to `:id`. */
const word = (i: number): string =>
  [...String(i).padStart(3, '0')].map(d => 'bcdfghjklm'[Number(d)]).join('')

function surface(files: readonly string[] = []) {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [...['mia', 'max'].map(id => ({ id, authenticated: true })), ADMIN],
  })
  if (files.length > 0) adapter.bindCodeGraph(() => readyCodeGraph(files))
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
    /** A write the host read in the source file it was anchored at. */
    spell: (op: string) => {
      const { method, path } = spelled(op)
      adapter.declareSource([{ method, pathTemplate: path }])
      adapter.recordSourceSpelling({ method, pathTemplate: path })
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
      return found.kind === 'found' ? renderFrontierItem(found.item, 'open') : ''
    },
  }
}

describe('the interleaved frontier', () => {
  it('lists unread directories and get-only object paths beside the first of hundreds of operations', () => {
    const s = surface(['src/aa/read.ts', 'src/bb/b.ts', 'src/cc/c.ts'])
    s.adapter.noteNamedSource(['src/aa/read.ts'])
    const reads = Array.from({ length: 300 }, (_, i) => `GET /${word(i)}`)
    for (const op of reads) s.answer(op, 'mia', 200)
    s.answer('GET /items/7', 'mia', 200)
    s.answer('GET /notes/7', 'mia', 403) // no source names it and nobody was served
    const names = s.names()
    assert.deepEqual(names.slice(0, 7), [
      ...[reads[0], 'src/bb/', 'GET /items/:id'],
      ...[reads[1], 'src/cc/', 'GET /notes/:id'],
      reads[2],
    ])
    assert.equal(names.at(-1), 'src/aa/', 'a directory some file of which was read follows')
    assert.equal(names.length, 305, 'nothing is clipped')
    assert.equal(new Set(names).size, names.length, 'every row has a name of its own')
  })

  it('prints that no write was sent, until one is', () => {
    const s = surface()
    s.answer('GET /items/7', 'mia', 200)
    // No refusal of a persona, and nobody is left to try: no operation row of its own.
    s.answer('GET /notes/7', 'mia', 500)
    for (const persona of ['max', ADMIN.id]) s.answer('GET /notes/7', persona, 404)
    s.answer('GET /plain', 'mia', 200)
    assert.match(s.line('GET /items/:id'), /\tanswered=mia:200\t.*\tstateChangingSent=none$/)
    assert.equal(
      s.line('GET /notes/:id'),
      `OP\tGET /notes/:id @${ORIGIN}\topen\tgetStatuses=500/404\tstateChangingSent=none`,
    )
    assert.doesNotMatch(s.line('GET /plain'), /stateChangingSent/)
    for (const path of ['/items/7', '/notes/7']) s.answer(`DELETE ${path}`, 'mia', 405)
    assert.doesNotMatch(s.line('GET /items/:id'), /stateChangingSent/)
    assert.ok(!s.names().includes('GET /notes/:id'))
  })

  it('keeps an object path whose GET is settled in every family while no write was sent there', () => {
    const s = surface()
    s.answer('GET /items/7', 'mia', 200)
    declareClosedSchema(s.ledger, ORIGIN, 'GET /items/7')
    for (const oracle of ['intra_tenant_rbac', 'header_contract', 'xss_stored'])
      s.judge('GET /items/7', 'mia', oracle)
    assert.deepEqual(
      s.adapter.frontier().map(i => i.kind),
      ['get_only_path'],
    )
  })

  it('leaves the place to a write another row already names', () => {
    const s = surface()
    s.source('DELETE /items/:id')
    s.answer('POST /drafts', 'mia', 201)
    s.answer('GET /items/7', 'mia', 200)
    assert.deepEqual(s.names(), ['POST /drafts', 'DELETE /items/:id', 'GET /items/:id'])
  })
})

describe('unsent writes beside many served reads', () => {
  const SPEC = ['PUT /settings', 'POST /invites', 'PUT /items/:id']

  for (const readers of [['mia'], ['mia', 'max']])
    it(`stand in the top ten under 100 GETs served to ${readers.join(' and ')}`, () => {
      const s = surface(['src/aa/a.ts', 'src/bb/b.ts', 'src/cc/c.ts'])
      for (let i = 0; i < 100; i += 1)
        for (const persona of readers) s.answer(`GET /${word(i)}`, persona, 200)
      s.spec(...SPEC)
      s.answer('GET /settings', ADMIN.id, 200) // only the admin is served there
      const names = s.names()
      const top = names.slice(0, 10)
      for (const op of SPEC) assert.ok(top.includes(op), `${op}: ${top.join()}`)
      assert.ok(top.indexOf('PUT /settings') < top.indexOf('POST /invites'), 'a live path leads')
      assert.match(s.line('PUT /settings'), /\tsibling2xxPersonas=root(\t|$)/)
      assert.equal(names.length, 100 + 1 + SPEC.length + 3, 'nothing is clipped')
      assert.equal(new Set(names).size, names.length)
    })

  it('that only an Allow header declares stand there too', () => {
    const s = surface()
    for (let i = 0; i < 100; i += 1) s.answer(`GET /${word(i)}`, 'mia', 200)
    s.allow('/uploads', ['GET', 'DELETE'])
    const names = s.names()
    assert.equal(names.indexOf('DELETE /uploads'), 1)
    assert.equal(
      names.at(-1),
      'GET /uploads',
      'an unsent read keeps its place after the served ones',
    )
  })

  it('from source and from a spec take turns, however many families either names', () => {
    for (const [many, one] of [
      ['spell', 'spec'],
      ['spec', 'spell'],
    ] as const) {
      const s = surface()
      for (let i = 0; i < 50; i += 1) s[many](`POST /${word(i)}`)
      s[one]('PUT /settings')
      const at = s.names().indexOf('PUT /settings')
      assert.ok(at === 0 || at === 1, `${one} beside 50 ${many}: ${at}`)
    }
  })
})

describe('personas served the same operation in separate forks', () => {
  it('move it up and merge nothing', () => {
    const s = surface()
    s.answer('POST /solo', 'mia', 201)
    s.answer('GET /solo-read', 'mia', 200)
    s.answer('GET /split', 'mia', 200, fork('f1'))
    assert.equal(s.names().at(-1), 'GET /split', 'one persona is no hint')
    s.answer('GET /split', 'mia', 200, fork('f2'))
    assert.equal(s.names().at(-1), 'GET /split', 'nor is the same one in two forks')
    s.answer('GET /split', 'max', 403, fork('f2'))
    assert.equal(s.names().at(-1), 'GET /split', 'nor a refusal')
    s.answer('GET /split', 'max', 200, fork('f2'))
    s.answer('GET /split', 'mia', 200, fork('f1'))
    s.answer('GET /both', 'mia', 200)
    s.answer('GET /both', 'max', 200)
    // `mia` and `max` now share `f2`: that is one state's coverage, so a second operation keeps them apart.
    s.answer('GET /apart', 'mia', 200, fork('f1'))
    s.answer('GET /apart', 'max', 200, fork('f2'))
    assert.deepEqual(s.names(), [
      ...['GET /split', 'GET /both', 'GET /apart'],
      ...['POST /solo', 'GET /solo-read'],
    ])
    const apart = s.adapter
      .frontier()
      .flatMap(i => (i.kind === 'operation' && i.row.pathTemplate === '/apart' ? [i] : []))
    assert.deepEqual(
      apart.map(i => [wireStateOf(i), i.row.personaCoverage]),
      [['cross_universe_read_unproved', 'single_persona_2xx']],
    )
    const coverage = s.adapter.coverage()
    assert.ok(!coverage.unproved_cross_persona_2xx.some(r => r.op === 'GET /apart'))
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

  it('a verdict on one persona leaves the other one owed', () => {
    const s = surface()
    s.answer('GET /apart', 'mia', 200, fork('f1'))
    s.answer('GET /apart', 'max', 200, fork('f2'))
    s.judge('GET /apart', 'mia', 'intra_tenant_rbac')
    assert.deepEqual(
      s.adapter.coverage().partly_judged.map(r => r.unjudgedPersonas),
      [['max']],
    )
  })
})
