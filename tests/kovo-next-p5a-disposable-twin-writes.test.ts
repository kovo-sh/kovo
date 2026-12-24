/**
 * KOVO-NEXT-P5A (Rung 1, <1s, `$0`): the non-destructive write auto-replay matrix (`write-replay-matrix.ts`) on its
 * production entrypoint `planWriteReplays`, plus the host-authored proof its `write_replay` rows settle through
 * (`settleExploreAutoMatrix`). Paired true positives and clean twins: candidate capture + dedup, pk remap onto an
 * untouched sibling / disposable twin row with a fresh `mutationCanary` slot, `DELETE` never replayed (CE-7: the
 * bracket can never arm an autonomous row disappearance), and the secondary-FK swap of ONLY the declared parent edge.
 * Canonical small-int keys (host-sealed rows only) address by exact segment / JSON leaf, their planned bytes sent to
 * paired vulnerable and clean-twin loopback handlers; an own key named without a unique address is `pk_unaddressable`.
 * Defensive QA verification only: synthetic personas, synthetic rows, no network.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { PlantedReadbackExchange } from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import { settleExploreAutoMatrix } from '../src/server/verify/coding-prove/prove-explore-auto-matrix.ts'
import { ExploreReplayLedger } from '../src/server/verify/coding-prove/wire-replay-matrix.ts'
import type { AutoReplaySessionVeto } from '../src/server/verify/coding-prove/wire-replay-custody.ts'
import {
  planWriteReplays,
  type WriteReplayPlanInput,
} from '../src/server/verify/coding-prove/write-replay-matrix.ts'

const ORIGIN = 'http://127.0.0.1:4310'
const CANARY = 'kovo_mc_9f1e2d3c4b5a69788796a5b4c3d2e1f0'
const PK = {
  alice: '3f2a9c41-7b1e-4d2a-9e6f-0a1b2c3d4e51',
  bob: '8c4d1e72-2a9f-4b3c-8d5e-1f2a3b4c5d62',
  pool: 'b17e5a93-6c2d-4e8f-a1b0-2c3d4e5f6a73',
} as const
const PARENT = {
  alice: 'd1a2b3c4-e5f6-4a7b-8c9d-0e1f2a3b4c81',
  bob: 'e2b3c4d5-f6a7-4b8c-9d0e-1f2a3b4c5d92',
  pool: 'f3c4d5e6-a7b8-4c9d-0e1f-2a3b4c5d6ea3',
} as const

const sealed = (owner: keyof typeof PK, table = 'notes'): PersonaPlantedRow => ({
  plaintext: `kovo_tc_${owner}_0a1b2c3d4e5f60718293a4b5c6d7e8f9`,
  table,
  pkCol: 'id',
  markerCol: 'body',
  pk: PK[owner],
  fkParents: [
    { fkCol: 'project_id', parentTable: 'projects', parentPkCol: 'id', parentPk: PARENT[owner] },
  ],
  ownerFkWalk: 'owned',
})

const persona = (
  id: string,
  tenant: string,
  rows: readonly PersonaPlantedRow[],
  over: Partial<CodingProvePersonaInfo> = {},
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: 'member',
  authenticated: true,
  privilege: 'member',
  credentialFingerprint: `fp-${id}`,
  routingHeaders: {},
  seedRows: rows,
  ...over,
})

const ALICE = persona('alice', 'tenant-a', [sealed('alice')])
const BOB = persona('bob', 'tenant-b', [sealed('bob')])
const POOL = persona('pool1', 'tenant-p', [sealed('pool')], { lifecycle: 'round_owned_disposable' })

const write = (
  method: string,
  path: string,
  body: string | undefined,
  over: Partial<PlantedReadbackExchange> = {},
): PlantedReadbackExchange => ({
  exchangeId: `ex-${method}-${path}`,
  seq: 1,
  origin: ORIGIN,
  method,
  path,
  pathAndQuery: path,
  rawRequestUrl: `${ORIGIN}${path}`,
  rawRequestHeaders: { 'content-type': 'application/json' },
  rawRequestBody: body,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: body,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '{}',
  responseJson: undefined,
  actorPersona: 'alice',
  actorTenant: 'tenant-a',
  actorRole: 'member',
  credentialFingerprint: 'fp-alice',
  usedHandles: [],
  ...over,
})

const ADMITTED = (): AutoReplaySessionVeto => ({ kind: 'admitted' })
const plan = (over: Partial<WriteReplayPlanInput>) =>
  planWriteReplays({
    personas: [ALICE, BOB],
    wire: [],
    run: [],
    canaries: [CANARY],
    sessionVeto: ADMITTED,
    ...over,
  })

const PATCH_OWN = write('PATCH', `/api/notes/${PK.alice}`, `{"title":"${CANARY}"}`)

describe('P5A WriteReplayCandidate capture, dedup and pk remap', () => {
  it('true positive: alice`s 2xx PATCH on her own sealed row remaps onto bob`s untouched sibling row', () => {
    const out = plan({ wire: [PATCH_OWN] })
    assert.deepEqual(out.refused, [])
    assert.equal(out.rows.length, 1)
    const [row] = out.rows
    assert.equal(row!.owner.id, 'bob')
    assert.equal(row!.url, `${ORIGIN}/api/notes/${PK.bob}`)
    assert.equal(row!.endpoint, `PATCH ${ORIGIN}/api/notes/:id`)
    assert.deepEqual(row!.replay, {
      trigger: 'write_replay',
      remap: 'sibling_replay',
      prober: 'alice',
      controlPeer: null,
      method: 'PATCH',
      body: {
        kind: 'canary_swap',
        contentType: 'application/json',
        before: '{"title":"',
        after: '"}',
      },
    })
  })

  it('clean seats: two equal-rank personas that wrote nothing send the replay and its control', () => {
    const carol = persona('carol', 'tenant-c', [sealed('pool')])
    const dave = persona('dave', 'tenant-d', [])
    const seats = (
      extra: readonly CodingProvePersonaInfo[],
      over: Partial<WriteReplayPlanInput> = {},
    ) => {
      const { replay } = plan({ personas: [ALICE, BOB, ...extra], wire: [PATCH_OWN], ...over })
        .rows[0]!
      return [replay.prober, replay.controlPeer]
    }
    const wrote = (actor: string, actorTenant: string, status = 200) => ({
      run: [{ actor, actorTenant, method: 'POST', status }],
    })
    const fallback = ['alice', null]
    assert.deepEqual(seats([carol, dave]), ['dave', 'carol'])
    assert.deepEqual(seats([carol]), fallback, 'the control seat needs the only clean persona')
    assert.deepEqual(seats([carol, dave], wrote('dave', 'tenant-d')), fallback)
    assert.deepEqual(seats([carol, dave], wrote('erin', 'tenant-d')), fallback, 'a co-tenant wrote')
    assert.deepEqual(seats([carol, dave], wrote('dave', 'tenant-d', 403)), ['dave', 'carol'])
    const as = (over: Partial<CodingProvePersonaInfo>) => persona('dave', 'tenant-d', [], over)
    assert.deepEqual(seats([carol, as({ role: 'admin', privilege: 'admin' })]), fallback)
    assert.deepEqual(seats([carol, as({ tenant: 'tenant-a' })]), fallback, 'the writer`s tenant')
    assert.deepEqual(seats([carol, as({ lifecycle: 'round_owned_disposable' })]), fallback)
  })

  it('dedup: the same (actor, METHOD, template, address) captured twice is ONE candidate', () => {
    const out = plan({ wire: [PATCH_OWN, { ...PATCH_OWN, exchangeId: 'ex-2', seq: 2 }] })
    assert.equal(out.rows.length, 1)
  })

  it('disposable twin preferred: a round-owned pool row wins over a shared sibling', () => {
    const out = plan({ personas: [ALICE, BOB, POOL], wire: [PATCH_OWN] })
    assert.equal(out.rows[0]!.owner.id, 'pool1')
    assert.equal(out.rows[0]!.replay.remap, 'disposable_twin_write')
    assert.equal(out.rows[0]!.url, `${ORIGIN}/api/notes/${PK.pool}`)
  })

  it('clean twin: a peer row the wire already touched is never a shadow target', () => {
    const bobOwn = write('GET', `/api/notes/${PK.bob}`, undefined, { actorPersona: 'bob' })
    const out = plan({ wire: [PATCH_OWN, bobOwn] })
    assert.deepEqual(out.rows, [])
    assert.deepEqual(out.refused, ['no_untouched_peer_row'])
  })

  it('clean twin: no explore canary and no writable string leaf is no candidate (no slot to inject)', () => {
    const out = plan({ wire: [write('PATCH', `/api/notes/${PK.alice}`, '{"done":true,"rank":3}')] })
    assert.deepEqual(out.rows, [])
    assert.deepEqual(out.refused, ['no_mutation_canary_slot'])
  })

  it('clean twin: a non-2xx write, a read, and a write on no own sealed row are never captured', () => {
    const out = plan({
      wire: [
        { ...PATCH_OWN, status: 403 },
        write('GET', `/api/notes/${PK.alice}`, undefined),
        write('PATCH', `/api/notes/${PK.bob}`, `{"title":"${CANARY}"}`),
      ],
    })
    assert.deepEqual(out, { rows: [], refused: [], unaddressable: [] })
  })

  it('clean twin: the session custody veto refuses the remapped write (ironclad)', () => {
    const out = plan({
      wire: [PATCH_OWN],
      sessionVeto: () => ({ kind: 'vetoed', reason: 'shared_principal_addressed' }),
    })
    assert.deepEqual(out.rows, [])
    assert.deepEqual(out.refused, ['custody_own_session_veto'])
  })
})

describe('P5A DELETE is never autonomously replayed (pmr-444540360684 / CE-7)', () => {
  const DELETE_OWN = write('DELETE', `/api/notes/${PK.alice}`, undefined)

  it('clean twin: DELETE onto a disposable pool row is never planned (the bracket could never arm it)', () => {
    // The CE-7 window guard refuses any host-autonomous row disappearance, so a planned DELETE would be a real
    // destructive send whose proof is unarmed by construction: never a candidate, counted, never silent.
    const out = plan({ personas: [ALICE, POOL], wire: [DELETE_OWN] })
    assert.deepEqual(out.rows, [])
    assert.deepEqual(out.refused, ['delete_never_autonomous'])
  })

  it('clean twin: DELETE onto a shared (non-disposable) sibling row is refused', () => {
    const out = plan({ personas: [ALICE, BOB], wire: [DELETE_OWN] })
    assert.deepEqual(out.rows, [])
    assert.deepEqual(out.refused, ['delete_never_autonomous'])
  })

  it('clean twin: a disposable row another sealed row anchors by FK (a tenant root / org row) is refused', () => {
    // pool1's row is the parent another sealed row hangs under: never a replay target.
    const child: PersonaPlantedRow = {
      ...sealed('bob', 'tasks'),
      fkParents: [{ fkCol: 'note_id', parentTable: 'notes', parentPkCol: 'id', parentPk: PK.pool }],
    }
    const out = plan({
      personas: [ALICE, POOL, persona('bob', 'tenant-b', [child])],
      wire: [PATCH_OWN],
    })
    assert.deepEqual(out.rows, [])
    assert.deepEqual(out.refused, ['parent_anchor_row'])
  })
})

describe('P5A secondary-FK swap: ONLY the declared parent edge value is remapped', () => {
  it('true positive: a JSON body parent FK leaf is swapped for bob`s parent on the same edge', () => {
    const body = `{"project":"${PARENT.alice}","title":"${CANARY}"}`
    const out = plan({ wire: [write('POST', '/api/tasks', body)] })
    assert.deepEqual(out.refused, [])
    const replay = out.rows[0]!.replay
    assert.equal(replay.remap, 'secondary_fk_swap')
    assert.equal(out.rows[0]!.owner.id, 'bob')
    assert.deepEqual(replay.body, {
      kind: 'canary_swap',
      contentType: 'application/json',
      before: `{"project":"${PARENT.bob}","title":"`,
      after: '"}',
    })
  })

  it('true positive: a path-segment parent FK is swapped, every other byte kept', () => {
    const out = plan({
      wire: [write('POST', `/api/projects/${PARENT.alice}/tasks`, `{"title":"${CANARY}"}`)],
    })
    assert.equal(out.rows[0]!.url, `${ORIGIN}/api/projects/${PARENT.bob}/tasks`)
  })

  it('clean twin: a peer row lacking the declared FK edge is refused (fk_edge_undeclared)', () => {
    const bobNoEdge = persona('bob', 'tenant-b', [{ ...sealed('bob'), fkParents: [] }])
    const out = plan({
      personas: [ALICE, bobNoEdge],
      wire: [write('POST', '/api/tasks', `{"project":"${PARENT.alice}","title":"${CANARY}"}`)],
    })
    assert.deepEqual(out.rows, [])
    assert.deepEqual(out.refused, ['fk_edge_undeclared'])
  })

  it('clean twin: a JSON body with a repeated key carries no FK leaf slot (lossless decode, fail closed)', () => {
    const body = `{"project":"${PARENT.alice}","project":"${PARENT.alice}","title":"${CANARY}"}`
    assert.deepEqual(plan({ wire: [write('POST', '/api/tasks', body)] }), {
      rows: [],
      refused: [],
      unaddressable: [],
    })
  })

  it('clean twin: an ambiguous address (parent value repeated in path and body) is refused pk_unaddressable', () => {
    const out = plan({
      wire: [
        write(
          'POST',
          `/api/projects/${PARENT.alice}/tasks`,
          `{"project":"${PARENT.alice}","title":"${CANARY}"}`,
        ),
      ],
    })
    assert.deepEqual(out, {
      rows: [],
      refused: ['pk_unaddressable'],
      unaddressable: [{ table: 'notes', pkCol: 'id' }],
    })
  })
})

describe('P5A settlement: a write_replay row settles through ONE host-authored tenancy write proof', () => {
  it('the proof is a kovo.diff probe as the prober with a freshly minted mutation canary in the slot', async () => {
    const [row] = plan({ wire: [PATCH_OWN] }).rows
    const sent: ProofScriptInput[] = []
    const ledger = new ExploreReplayLedger(() => new Map([['bob', BOB]]))
    const out = await settleExploreAutoMatrix(
      {
        ok: true,
        exchanges: [],
        consoleLines: [],
        notes: [],
        cleanupWarnings: [],
        autoMatrix: [
          {
            owner: row!.owner.id,
            url: row!.url,
            endpoint: row!.endpoint,
            replay: row!.replay,
            verdict: { kind: 'pending' },
          },
        ],
      } as unknown as Parameters<typeof settleExploreAutoMatrix>[0],
      { kind: 'ungated', reason: 'no_engine_stop_gate' },
      async input => {
        sent.push(input)
        return { confirmed: false, oracle: 'tenancy_canary', reasonCode: 'not_confirmed' } as never
      },
      () => assert.fail('ungated admission never refuses'),
      ledger,
      () => {},
    )
    assert.equal(sent.length, 1)
    const [input] = sent
    assert.equal(input!.mode, 'write')
    assert.equal(input!.settlementSource, 'explore_auto_matrix')
    assert.match(input!.script, /kovo\.mint\.canary\(\{ kind: 'mutation' \}\)/)
    const request = input!.args?.['request'] as Readonly<Record<string, unknown>>
    assert.equal(request['kind'], 'canary_write')
    assert.deepEqual(
      [request['persona'], request['method'], request['url']],
      ['alice', 'PATCH', row!.url],
    )
    assert.ok(!input!.script.includes(row!.url), 'every value rides kovo.args, never the source')
    assert.ok(!JSON.stringify(input).includes(CANARY), 'the explore canary is never re-sent')
    assert.equal(out.autoMatrix?.[0]?.verdict.kind, 'rejected')
    assert.equal(ledger.settledKeys.size, 1)
  })
})

/** A host-sealed row with a canonical small-int pk (and optionally one small-int parent FK edge). */
const intRow = (
  owner: string,
  table: string,
  pk: string,
  parentPk?: string,
): PersonaPlantedRow => ({
  plaintext: `kovo_tc_${owner}_${table}_0a1b2c3d4e5f60718293a4b5c6d7e8f9`,
  table,
  pkCol: 'id',
  markerCol: 'body',
  pk,
  fkParents:
    parentPk === undefined
      ? []
      : [{ fkCol: 'project_id', parentTable: 'projects', parentPkCol: 'id', parentPk }],
  ownerFkWalk: 'owned',
})

const ALICE_I = persona('alice', 'tenant-a', [
  intRow('alice', 'items', '2', '11'),
  intRow('alice', 'accounts', '4'),
])
const BOB_I = persona('bob', 'tenant-b', [
  intRow('bob', 'items', '5', '12'),
  intRow('bob', 'accounts', '7'),
])
const planI = (over: Partial<WriteReplayPlanInput>) => plan({ personas: [ALICE_I, BOB_I], ...over })

/** One loopback app: `vulnerable` writes any row by its path id; the clean twin writes only the caller's own row. */
async function withLoopbackApp<T>(
  kind: 'vulnerable' | 'clean_twin',
  run: (origin: string, db: Map<string, { owner: string; body: string }>) => Promise<T>,
): Promise<T> {
  const db = new Map([
    ['items/2', { owner: 'alice', body: '' }],
    ['items/5', { owner: 'bob', body: '' }],
    ['accounts/4', { owner: 'alice', body: '' }],
    ['accounts/7', { owner: 'bob', body: '' }],
  ])
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const key = (req.url ?? '').replace('/api/', '')
      const row = db.get(key)
      const caller = req.headers['x-persona']
      if (row === undefined || (kind === 'clean_twin' && row.owner !== caller)) {
        res.writeHead(404).end('{}')
        return
      }
      row.body = raw
      res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  try {
    return await run(`http://127.0.0.1:${(server.address() as AddressInfo).port}`, db)
  } finally {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
}

/** Send one planned write replay as its prober with a fresh canary in the slot (the settlement's wire shape). */
async function sendReplay(
  origin: string,
  row: ReturnType<typeof plan>['rows'][number],
  fresh: string,
): Promise<number> {
  const { body } = row.replay
  assert.ok(body !== undefined && body.kind === 'canary_swap')
  const url = new URL(row.url)
  const res = await fetch(`${origin}${url.pathname}${url.search}`, {
    method: row.replay.method,
    headers: {
      'content-type': body.contentType ?? 'application/json',
      'x-persona': row.replay.prober,
    },
    body: `${body.before}${fresh}${body.after}`,
  })
  await res.arrayBuffer()
  return res.status
}

describe('F3 canonical small-int pk: host-sealed rows address by exact slot, paired loopback twins', () => {
  const FRESH = 'kovo_mc_00112233445566778899aabbccddeeff'
  const cases = [
    { method: 'PATCH', table: 'items', own: '2', peer: '5', body: `{"title":"${CANARY}"}` },
    { method: 'PUT', table: 'accounts', own: '4', peer: '7', body: `{"name":"${CANARY}"}` },
  ] as const

  for (const c of cases) {
    it(`true positive: ${c.method} /api/${c.table}/${c.own} remaps onto bob\`s row ${c.peer}`, async () => {
      const out = planI({ wire: [write(c.method, `/api/${c.table}/${c.own}`, c.body)] })
      assert.deepEqual(out.refused, [])
      assert.deepEqual(out.unaddressable, [])
      assert.equal(out.rows.length, 1)
      const [row] = out.rows
      assert.equal(row!.owner.id, 'bob')
      assert.equal(row!.url, `${ORIGIN}/api/${c.table}/${c.peer}`)
      assert.equal(row!.endpoint, `${c.method} ${ORIGIN}/api/${c.table}/:id`)
      assert.equal(row!.replay.remap, 'sibling_replay')
      await withLoopbackApp('vulnerable', async (origin, db) => {
        assert.equal(await sendReplay(origin, row!, FRESH), 200)
        assert.ok(
          db.get(`${c.table}/${c.peer}`)!.body.includes(FRESH),
          'the canary lands in bob`s row',
        )
        assert.equal(db.get(`${c.table}/${c.own}`)!.body, '', 'alice`s own row is never re-sent')
      })
    })

    it(`clean twin: the same planned ${c.method} bytes leave bob\`s row ${c.peer} untouched (0 FP)`, async () => {
      const [row] = planI({ wire: [write(c.method, `/api/${c.table}/${c.own}`, c.body)] }).rows
      await withLoopbackApp('clean_twin', async (origin, db) => {
        assert.equal(await sendReplay(origin, row!, FRESH), 404)
        assert.ok(
          [...db.values()].every(r => !r.body.includes(FRESH)),
          'no row carries the canary',
        )
      })
    })
  }

  it('true positive: an integer JSON parent FK leaf is swapped for bob`s parent and stays a JSON number', () => {
    const out = planI({
      wire: [write('POST', '/api/tasks', `{"project_id":11,"title":"${CANARY}"}`)],
    })
    assert.deepEqual(out.refused, [])
    assert.equal(out.rows[0]!.replay.remap, 'secondary_fk_swap')
    assert.deepEqual(out.rows[0]!.replay.body, {
      kind: 'canary_swap',
      contentType: 'application/json',
      before: '{"project_id":12,"title":"',
      after: '"}',
    })
  })

  it('a small-int key inside the hex canary never marks bob`s row touched; a real read of it does', () => {
    const patch = write('PATCH', '/api/items/2', `{"title":"${CANARY}"}`)
    assert.ok(CANARY.includes('5'))
    assert.equal(planI({ wire: [patch] }).rows.length, 1)
    const bobRead = write('GET', '/api/items/5', undefined, { actorPersona: 'bob' })
    const out = planI({ wire: [patch, bobRead] })
    assert.deepEqual(out.rows, [])
    assert.deepEqual(out.refused, ['no_untouched_peer_row'])
  })

  it('clean twin: a write naming no own sealed key is never captured (no refusal)', () => {
    assert.deepEqual(planI({ wire: [write('PATCH', '/api/items/9', `{"title":"${CANARY}"}`)] }), {
      rows: [],
      refused: [],
      unaddressable: [],
    })
  })
})

describe('F3 pk_unaddressable: an own key named without a unique address is refused, never silently dropped', () => {
  const unaddressable = (table: string) => ({
    rows: [],
    refused: ['pk_unaddressable'],
    unaddressable: [{ table, pkCol: 'id' }],
  })

  it('the own small-int pk in two path segments', () => {
    const out = planI({ wire: [write('PATCH', '/api/items/2/copies/2', `{"title":"${CANARY}"}`)] })
    assert.deepEqual(out, unaddressable('items'))
  })

  it('a non-canonical own pk (leading zero) is never an address key', () => {
    const alice = persona('alice', 'tenant-a', [intRow('alice', 'items', '02')])
    const out = plan({
      personas: [alice, BOB_I],
      wire: [write('PATCH', '/api/items/02', `{"title":"${CANARY}"}`)],
    })
    assert.deepEqual(out, unaddressable('items'))
  })

  it('a small-int pk another sealed row of the same table shares never addresses', () => {
    const bob = persona('bob', 'tenant-b', [
      intRow('bob', 'items', '5'),
      intRow('bob', 'items', '2'),
    ])
    const out = plan({
      personas: [ALICE_I, bob],
      wire: [write('PATCH', '/api/items/2', `{"title":"${CANARY}"}`)],
    })
    assert.deepEqual(out, unaddressable('items'))
  })

  it('the own pk and its parent key both in the path: two addresses, refused once per template', () => {
    const w = write('PATCH', '/api/projects/11/items/2', `{"title":"${CANARY}"}`)
    const out = planI({ wire: [w, { ...w, exchangeId: 'ex-2', seq: 2 }] })
    assert.deepEqual(out, unaddressable('items'))
  })
})

describe('S4 leaf canary: a plain explore write (no explore canary) takes the fresh canary in one string leaf', () => {
  const FRESH = 'kovo_mc_ffeeddccbbaa99887766554433221100'
  const NOTE = write('PUT', '/api/items/2', '{"note":"hello"}')

  it('true positive: PUT /api/items/2 {"note":"hello"} remaps onto bob`s row 5, the leaf value cut out', async () => {
    const out = planI({ wire: [NOTE] })
    assert.deepEqual(out.refused, [])
    assert.equal(out.rows.length, 1)
    const [row] = out.rows
    assert.equal(row!.owner.id, 'bob')
    assert.equal(row!.url, `${ORIGIN}/api/items/5`)
    assert.equal(row!.replay.remap, 'sibling_replay')
    assert.deepEqual(row!.replay.body, {
      kind: 'canary_swap',
      contentType: 'application/json',
      before: '{"note":"',
      after: '"}',
    })
    await withLoopbackApp('vulnerable', async (origin, db) => {
      assert.equal(await sendReplay(origin, row!, FRESH), 200)
      assert.equal(
        db.get('items/5')!.body,
        `{"note":"${FRESH}"}`,
        'the fresh canary lands in bob`s row',
      )
      assert.equal(db.get('items/2')!.body, '', 'alice`s own row is never re-sent')
    })
  })

  it('clean twin: the same planned PUT bytes leave every row without the fresh canary (0 FP)', async () => {
    const [row] = planI({ wire: [NOTE] }).rows
    await withLoopbackApp('clean_twin', async (origin, db) => {
      assert.equal(await sendReplay(origin, row!, FRESH), 404)
      assert.ok(
        [...db.values()].every(r => !r.body.includes(FRESH)),
        'no row carries the canary',
      )
    })
  })

  it('clean twin: DELETE stays delete_never_autonomous even with a writable leaf in its body', () => {
    const out = planI({ wire: [write('DELETE', '/api/items/2', '{"note":"hello"}')] })
    assert.deepEqual(out.rows, [])
    assert.deepEqual(out.refused, ['delete_never_autonomous'])
  })

  it('key leaves are never the slot: the own pk leaf is kept, the first non-key leaf takes the canary', () => {
    const out = planI({
      wire: [write('PUT', '/api/items/2', '{"id":"2","note":"hello","tag":"x"}')],
    })
    assert.deepEqual(out.rows[0]!.replay.body, {
      kind: 'canary_swap',
      contentType: 'application/json',
      before: '{"id":"2","note":"',
      after: '","tag":"x"}',
    })
  })

  it('a form body keeps every other raw byte: only the first non-key field value is the slot', () => {
    const form = { 'content-type': 'application/x-www-form-urlencoded' }
    const w = write('PUT', '/api/items/2', 'rank=1&note=hello+there&tag=x', {
      requestHeaders: form,
      rawRequestHeaders: form,
    })
    assert.deepEqual(planI({ wire: [w] }).rows[0]!.replay.body, {
      kind: 'canary_swap',
      contentType: 'application/x-www-form-urlencoded',
      before: 'rank=1&note=',
      after: '&tag=x',
    })
  })

  it('clean twin: an explore canary carried twice is no slot (never re-sent beside a leaf slot)', () => {
    const out = planI({
      wire: [write('PUT', '/api/items/2', `{"a":"${CANARY}","b":"${CANARY}","c":"x"}`)],
    })
    assert.deepEqual(out.rows, [])
    assert.deepEqual(out.refused, ['no_mutation_canary_slot'])
  })

  it('clean twin: a repeated-key JSON body or a duplicate-key form body carries no leaf slot', () => {
    const form = { 'content-type': 'application/x-www-form-urlencoded' }
    const out = planI({
      wire: [
        write('PUT', '/api/items/2', '{"note":"a","note":"b"}'),
        write('PATCH', '/api/items/2', 'note=a&note=b', { requestHeaders: form }),
      ],
    })
    assert.deepEqual(out.rows, [])
    assert.deepEqual(out.refused, ['no_mutation_canary_slot', 'no_mutation_canary_slot'])
  })
})
