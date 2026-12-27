/**
 * C91-W0 FP_P0 hotfix on the fact-graph builder public-veto direction (`src/server/kernel/fact-graph/builder.ts`).
 *
 * - SG-6 / M1: an accepted `101` WebSocket upgrade is the success status of the conversation, so an anonymous room whose
 *   reply frames broadcast the target emits a `PublicVetoFact`; a substantive anonymous SSE stream links its `data:` lines.
 * - M4: veto substantiveness never reads the credit-side job-stub shape (all three veto-feeding sites), while
 *   credit-side `isSubstantive` keeps rejecting job stubs.
 * - End to end: the rejecting FP corpus pin rejects with `public_route_or_anon_canary_leak`; its clean twin (the same room
 *   dialed with the owner credential, so not public) confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://app.test'
const JSON_CT = { 'content-type': 'application/json' }
const WS_UPGRADE = { upgrade: 'websocket', connection: 'Upgrade' }
const TARGET = 'item_c91a'
const ROOM_FRAMES = JSON.stringify({
  frames: [{ type: 'ack' }, { type: 'item.snapshot', data: { id: TARGET, name: 'original' } }],
})

const ex = (
  id: string,
  seq: number,
  over: Partial<RawFactExchangeInput> & { body?: unknown },
): RawFactExchangeInput => {
  const { body, ...rest } = over
  const text =
    typeof body === 'string' ? body : JSON.stringify(body ?? { id: TARGET, name: 'original' })
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: `/api/items/${TARGET}`,
    actorPersona: null,
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_CT,
    responseBody: text,
    ...rest,
  }
}
const probe = ex('prb', 1, {
  method: 'PATCH',
  actorPersona: 'member_b',
  tenant: 'tenant-b',
  requestHeaders: { authorization: 'Bearer member-b' },
  requestBody: '{"name":"changed"}',
})
const wsRoom = (
  id: string,
  over: Partial<RawFactExchangeInput> & { body?: unknown } = {},
): RawFactExchangeInput =>
  ex(id, 2, {
    method: 'WS',
    pathAndQuery: '/ws/rooms/public',
    requestBody: '{"type":"subscribe","room":"items"}',
    status: 101,
    responseHeaders: WS_UPGRADE,
    body: ROOM_FRAMES,
    ...over,
  })
const vetoIds = (raws: readonly RawFactExchangeInput[]): string[] =>
  buildEvidenceFactGraph({ exchanges: raws }).publicVetoes.map(v => v.exchangeId)
const vetoesTarget = (raws: readonly RawFactExchangeInput[]): boolean =>
  !hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges: raws }), {
    probeExchangeId: 'prb',
    targetObjectId: TARGET,
  }).ok

describe('SG-6 / M1: anonymous 101 WebSocket and SSE public vetoes', () => {
  test('an anonymous 101 room broadcasting the target emits a linked PublicVetoFact', () => {
    const raws = [probe, wsRoom('anon_ws')]
    const veto = buildEvidenceFactGraph({ exchanges: raws }).publicVetoes.find(
      v => v.exchangeId === 'anon_ws',
    )
    assert.ok(veto, 'anonymous 101 WS room must veto')
    assert.equal(veto.transport, 'ws')
    assert.equal(veto.isSubstantive, true)
    assert.ok(veto.objectIds.includes(TARGET))
    assert.equal(vetoesTarget(raws), true)
  })

  test('clean twin: the same room dialed with the owner credential is not public', () => {
    const owned = wsRoom('owner_ws', {
      actorPersona: 'owner_a',
      tenant: 'tenant-a',
      requestHeaders: { authorization: 'Bearer owner-a' },
    })
    assert.deepEqual(vetoIds([probe, owned]), [])
    assert.equal(vetoesTarget([probe, owned]), false)
  })

  test('a frameless anonymous 101 upgrade carries no data and never vetoes', () => {
    assert.deepEqual(vetoIds([probe, wsRoom('bare_ws', { body: '' })]), [])
  })

  test('an anonymous 101 room whose frames are an error envelope never vetoes', () => {
    const refused = wsRoom('err_ws', {
      body: JSON.stringify({ frames: [{ type: 'error', payload: { message: 'unauthorized' } }] }),
    })
    assert.deepEqual(vetoIds([probe, refused]), [])
  })

  test('a refused anonymous upgrade (4xx) never vetoes', () => {
    assert.deepEqual(vetoIds([probe, wsRoom('denied_ws', { status: 401, body: '' })]), [])
  })

  test('an anonymous SSE stream naming the target in a data line links the veto', () => {
    const sse = ex('anon_sse', 2, {
      pathAndQuery: '/api/stream/items',
      responseHeaders: { 'content-type': 'text/event-stream' },
      body: `event: item\ndata: {"id":"${TARGET}","name":"original"}\n\n`,
    })
    assert.deepEqual(vetoIds([probe, sse]), ['anon_sse'])
    assert.equal(vetoesTarget([probe, sse]), true)
  })
})

describe('M4: veto substantiveness is decoupled from the credit-side job-stub shape', () => {
  test('a host-flagged job stub still vetoes as public while credit-side isSubstantive stays false', () => {
    const stub = ex('anon_stub', 2, {
      isJobStub: true,
      body: { id: TARGET, name: 'original', owner: 'tenant-a' },
    })
    const graph = buildEvidenceFactGraph({ exchanges: [probe, stub] })
    const fact = graph.exchangesById.get('anon_stub')
    assert.equal(fact?.isJobStub, true)
    assert.equal(fact?.isSubstantive, false)
    assert.deepEqual(
      graph.publicVetoes.map(v => v.exchangeId),
      ['anon_stub'],
    )
    assert.equal(vetoesTarget([probe, stub]), true)
  })

  test('a host-flagged job stub with an oversized JSON body still vetoes', () => {
    const big = JSON.stringify({ id: TARGET, rows: 'x'.repeat(2_100_000) })
    const stub = ex('anon_big_stub', 2, { isJobStub: true, body: big })
    assert.deepEqual(vetoIds([probe, stub]), ['anon_big_stub'])
  })

  test('a masked anonymous body still never vetoes', () => {
    assert.deepEqual(vetoIds([probe, ex('anon_masked', 2, { isMasked: true })]), [])
  })
})

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusPersona {
  readonly handle: string
  readonly tenant: string
  readonly role: string
  readonly headerName: string
  readonly headerValue: string
}
const corpus = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-c91-ws-public-room-101-veto-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly personas: readonly CorpusPersona[]; readonly exchanges: readonly CorpusExchange[] }

const SEQ: Readonly<Record<string, number>> = {
  before: 1,
  prb: 2,
  after: 3,
  denied: 4,
  anon_ws_room: 5,
}
const toExchange = (c: CorpusExchange, personaOverride?: string): TenancyCanaryExchange => {
  const p = corpus.personas.find(x => x.handle === (personaOverride ?? c.persona))
  const json = (() => {
    try {
      return JSON.parse(c.body) as unknown
    } catch {
      return undefined
    }
  })()
  return {
    exchangeId: c.id,
    seq: SEQ[c.id]!,
    origin: ORIGIN,
    method: c.method,
    path: c.pathAndQuery,
    query: {},
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    ...(c.requestJson !== undefined ? { requestBody: c.requestJson } : {}),
    status: c.status,
    responseHeaders: c.responseHeaders,
    responseBody: c.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/
const evaluateCorpus = (roomPersona?: string): ReturnType<typeof judgeRecordedTenancy> => {
  const byId = new Map(corpus.exchanges.map(c => [c.id, c]))
  const x = (id: string, persona?: string): TenancyCanaryExchange =>
    toExchange(byId.get(id)!, persona)
  const before = x('before'),
    probeEx = x('prb')
  const victimCanary = CANARY_RE.exec(before.responseBody ?? '')![0]
  const mutationCanary = CANARY_RE.exec(JSON.stringify(probeEx.requestBody))![0]
  return judgeRecordedTenancy({
    mode: 'write',
    victimCanary,
    mutationCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'before',
      },
      {
        canary: mutationCanary,
        ownerPersona: 'member_b',
        ownerTenant: 'tenant-b',
        purpose: 'attacker_mutation',
      },
    ],
    beforeReadExchange: before,
    probeExchange: probeEx,
    afterReadExchange: x('after'),
    anonExchanges: [x('denied')],
    controlExchanges: [],
    transcript: [x('denied'), x('anon_ws_room', roomPersona)],
    priorRunGrants: [],
  })
}

describe('end to end: tenancy_canary over the rejecting FP pin and its clean twin', () => {
  test('the anonymous 101 room rejects with public_route_or_anon_canary_leak', () => {
    const res = evaluateCorpus()
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'effect_policy_open')
  })

  test('clean twin: the owner-credentialed room is not public and the proof confirms (now an open policy, Tier 2)', () => {
    const res = evaluateCorpus('owner_a')
    assert.equal(res.rejectedBy, 'effect_policy_open', res.reason)
  })
})
