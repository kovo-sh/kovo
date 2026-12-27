/**
 * DISTILLED-V7-CANONICAL-201-LOCATION @kernel: a nested create (`POST /api/v1/workspaces/ws_boreal/records`) answering
 * `201` with the collection's canonical route (`Location: /api/v1/records/rec_991`) names a server-minted object id.
 * `extractServerMintedLocationId` binds it only when the `Location` is a leading prefix of the `POST` path, then the `POST`'s
 * trailing static collection segment, then the id, and the id passes every non-reflection and custody check; a mismatched
 * collection, a `302` / `303`, a reflected or already-seen id never binds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { extractServerMintedLocationId } from '../src/server/kernel/support/created-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const CANARY = 'kovo_tc_7d2a91c4e6b84f03a5c1d7e9b0f2a4c6'
const REC = 'rec_991'
const POST_PATH = '/api/v1/workspaces/ws_boreal/records'

interface Spec {
  readonly id: string
  readonly seq: number
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly location?: string
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: string
  readonly responseJson?: unknown
  readonly persona?: string | null
}

function ex(s: Spec): OracleExchangeLike {
  const anon = s.persona === null
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'POST',
    path: s.path,
    requestHeaders: anon
      ? {}
      : {
          'content-type': 'application/json',
          authorization: `Bearer ${s.persona ?? 'owner_a'}`,
          ...s.requestHeaders,
        },
    requestBody: s.requestBody ?? JSON.stringify({ title: CANARY }),
    status: s.status,
    responseHeaders: s.location === undefined ? {} : { location: s.location },
    ...(s.responseJson === undefined ? {} : { responseJson: s.responseJson }),
    actorPersona: anon ? null : (s.persona ?? 'owner_a'),
    actorTenant: anon ? null : s.persona === 'member_b' ? 'tenant-b' : 'tenant-a',
    actorRole: anon ? null : 'owner',
  }
}

const CREATE: Spec = {
  id: 'setup',
  seq: 2,
  path: POST_PATH,
  status: 201,
  location: `/api/v1/records/${REC}`,
}

function mint(create: Spec, earlier: readonly Spec[] = []): string | null {
  const c = ex(create),
    graph = buildOracleFactGraph([...earlier.map(ex), c], [])
  const f: FactExchange = graph.exchangesById.get(oracleFactId(c))!
  return extractServerMintedLocationId(f, graph.exchanges)
}

describe('extractServerMintedLocationId: canonical 201 Location (DV7)', () => {
  it('TP: binds the canonical-route id of a nested create (absolute path, absolute URL, no shared prefix)', () => {
    assert.equal(mint(CREATE), REC)
    assert.equal(mint({ ...CREATE, location: `${ORIGIN}/api/v1/records/${REC}` }), REC)
    assert.equal(mint({ ...CREATE, location: `/records/${REC}` }), REC)
    assert.equal(mint({ ...CREATE, location: `/api/v1/workspaces/records/${REC}` }), REC)
  })
  it('keeps the direct-child shape unchanged', () => {
    assert.equal(mint({ ...CREATE, location: `${POST_PATH}/${REC}` }), REC)
    assert.equal(mint({ ...CREATE, location: `${POST_PATH}/${REC}/x` }), null)
  })
  it('FP twin 1: a mismatched collection segment never binds', () => {
    assert.equal(mint({ ...CREATE, location: `/api/v1/other_collection/${REC}` }), null)
    assert.equal(mint({ ...CREATE, location: `/api/v1/workspaces/${REC}` }), null)
    assert.equal(mint({ ...CREATE, location: `/api/v1/records/${REC}/history` }), null)
    assert.equal(mint({ ...CREATE, location: `/api/v2/records/${REC}` }), null)
    assert.equal(mint({ ...CREATE, location: `/v1/records/${REC}` }), null)
    assert.equal(mint({ ...CREATE, location: `/api/v1/records` }), null)
  })
  it('FP twin 2: an id echoed by the create request never binds (body, header, encoded)', () => {
    assert.equal(mint({ ...CREATE, requestBody: JSON.stringify({ title: CANARY, id: REC }) }), null)
    assert.equal(mint({ ...CREATE, requestHeaders: { slug: REC } }), null)
    assert.equal(mint({ ...CREATE, requestBody: `title=${CANARY}&id=%72ec_991` }), null)
  })
  it('rejects an already-seen id, off-origin, non-201, query, trailing slash, empty segment or escaped id', () => {
    const list: Spec = {
      id: 'list',
      seq: 1,
      method: 'GET',
      path: '/api/v1/records',
      status: 200,
      requestBody: '',
      responseJson: [{ id: REC }],
    }
    assert.equal(mint(CREATE, [list]), null)
    assert.equal(mint({ ...CREATE, location: `http://127.0.0.1:4412/api/v1/records/${REC}` }), null)
    assert.equal(mint({ ...CREATE, status: 303 }), null)
    assert.equal(mint({ ...CREATE, status: 302 }), null)
    assert.equal(mint({ ...CREATE, location: `/api/v1/records/${REC}?v=1` }), null)
    assert.equal(mint({ ...CREATE, location: `/api/v1/records/${REC}/` }), null)
    assert.equal(mint({ ...CREATE, location: `/api/v1//records/${REC}` }), null)
    assert.equal(mint({ ...CREATE, location: '/api/v1/records/rec%5F991' }), null)
  })
  it('requires a digit-free static trailing collection segment on the POST path', () => {
    assert.equal(
      mint({ ...CREATE, path: '/api/v1/records/r_1', location: `/api/v1/r_1/${REC}` }),
      null,
    )
    assert.equal(
      mint({ ...CREATE, path: '/api/v1/ws/items2', location: `/api/v1/items2/${REC}` }),
      null,
    )
  })
})

describe('evaluateTenancyCanary: canonical 201 Location victim object (read mode)', () => {
  const verdict = (location: string, probePath: string, probeId = REC): string | null => {
    const setup = ex({ ...CREATE, location })
    const probe = ex({
      id: 'prb',
      seq: 3,
      method: 'GET',
      path: probePath,
      status: 200,
      persona: 'member_b',
      requestBody: '',
      responseJson: { id: probeId, workspace_id: 'ws_boreal', title: CANARY },
    })
    const anon = ex({
      id: 'anon',
      seq: 4,
      method: 'GET',
      path: probePath,
      status: 401,
      persona: null,
      requestBody: '',
      responseJson: { error: 'authentication_required' },
    })
    const r = judgeRecordedTenancy({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [anon],
    })
    return r.confirmed ? null : r.rejectedBy
  }
  it('TP: confirms a cross-tenant read of the canonical-route object', () => {
    assert.equal(verdict(`/api/v1/records/${REC}`, `/api/v1/records/${REC}`), 'effect_policy_open')
  })
  it('FP twin: a mismatched collection Location leaves the victim object unbound', () => {
    assert.equal(
      verdict(`/api/v1/other_collection/${REC}`, `/api/v1/other_collection/${REC}`),
      'effect_policy_open',
    )
  })
})
