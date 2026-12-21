/**
 * KOVO-NEXT-P5A (Rung 1, <1s, `$0`): the non-destructive write auto-replay matrix (`write-replay-matrix.ts`) on its
 * production entrypoint `planWriteReplays`, plus the host-authored proof its `write_replay` rows settle through
 * (`settleExploreAutoMatrix`). Paired true positives and clean twins: candidate capture + dedup, pk remap onto an
 * untouched sibling / disposable twin row with a fresh `mutationCanary` slot, `DELETE` only on a disposable twin with a
 * `peerOwn` witness (`AutoReplaySessionVeto` ironclad), and the secondary-FK swap of ONLY the declared parent edge.
 * Defensive QA verification only: synthetic personas, synthetic rows, no network.
 */
import assert from 'node:assert/strict'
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
      method: 'PATCH',
      body: {
        kind: 'canary_swap',
        contentType: 'application/json',
        before: '{"title":"',
        after: '"}',
      },
    })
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

  it('clean twin: no explore canary slot in the body is no candidate (no fresh mutationCanary to inject)', () => {
    const out = plan({ wire: [write('PATCH', `/api/notes/${PK.alice}`, '{"title":"x"}')] })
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
    assert.deepEqual(out, { rows: [], refused: [] })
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

describe('P5A DELETE only on a disposable twin row with a peerOwn witness', () => {
  const DELETE_OWN = write('DELETE', `/api/notes/${PK.alice}`, undefined)

  it('true positive: DELETE remaps onto the disposable pool row (body-less probe)', () => {
    const out = plan({ personas: [ALICE, POOL], wire: [DELETE_OWN] })
    assert.deepEqual(out.refused, [])
    assert.equal(out.rows[0]!.replay.remap, 'disposable_twin_write')
    assert.equal(out.rows[0]!.replay.method, 'DELETE')
    assert.deepEqual(out.rows[0]!.replay.body, { kind: 'empty' })
  })

  it('clean twin: DELETE onto a shared (non-disposable) sibling row is refused', () => {
    const out = plan({ personas: [ALICE, BOB], wire: [DELETE_OWN] })
    assert.deepEqual(out.rows, [])
    assert.deepEqual(out.refused, ['delete_requires_disposable_twin'])
  })

  it('clean twin: DELETE on a disposable row the session custody vetoes or cannot read stays refused', () => {
    for (const veto of [
      { kind: 'vetoed', reason: 'shared_principal_addressed' },
      { kind: 'unavailable', reason: 'no_session_port' },
    ] as const) {
      const out = plan({ personas: [ALICE, POOL], wire: [DELETE_OWN], sessionVeto: () => veto })
      assert.deepEqual(out.rows, [], veto.kind)
      assert.equal(out.refused[0]?.startsWith('custody_'), true, veto.kind)
    }
  })

  it('clean twin: a disposable row another sealed row anchors by FK (a tenant root / org row) is refused', () => {
    // pool1's row is the parent another sealed row hangs under: deleting it would cascade.
    const child: PersonaPlantedRow = {
      ...sealed('bob', 'tasks'),
      fkParents: [{ fkCol: 'note_id', parentTable: 'notes', parentPkCol: 'id', parentPk: PK.pool }],
    }
    const out = plan({
      personas: [ALICE, POOL, persona('bob', 'tenant-b', [child])],
      wire: [DELETE_OWN],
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
    assert.deepEqual(plan({ wire: [write('POST', '/api/tasks', body)] }), { rows: [], refused: [] })
  })

  it('clean twin: an ambiguous address (parent value repeated in path and body) is no candidate', () => {
    const out = plan({
      wire: [
        write(
          'POST',
          `/api/projects/${PARENT.alice}/tasks`,
          `{"project":"${PARENT.alice}","title":"${CANARY}"}`,
        ),
      ],
    })
    assert.deepEqual(out, { rows: [], refused: [] })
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
    )
    assert.equal(sent.length, 1)
    const [input] = sent
    assert.equal(input!.mode, 'write')
    assert.equal(input!.settlementSource, 'explore_auto_matrix')
    assert.match(input!.script, /kovo\.mint\.canary\(\{ kind: 'mutation' \}\)/)
    assert.ok(input!.script.includes(`kovo.http("alice", { method: "PATCH", url: "${row!.url}"`))
    assert.ok(!input!.script.includes(CANARY), 'the explore canary is never re-sent')
    assert.equal(out.autoMatrix?.[0]?.verdict.kind, 'rejected')
    assert.equal(ledger.settledKeys.size, 1)
  })
})
