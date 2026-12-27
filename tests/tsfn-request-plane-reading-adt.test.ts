// @kernel
/**
 * The tenancy handle veto reads each request as one closed `RequestPlaneReading`, so "no body", "readable", "only hashed" and
 * "not observed" are four states, never one `null`. A bodyless or readable request that carries no principal_b token vetoes
 * nothing; one that carries it anywhere (the URL of a bodyless request included), and every blind one, vetoes. Pure, zero LLM.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { EgressUniverse } from '../src/server/core/ids/exchange-universe.ts'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  classifyOwnCredOnly,
  readablePlanes,
  requestPlaneOf,
  type RequestPlaneReading,
} from '../src/server/kernel/support/handle-veto-own-cred.ts'
import type { HostUniverseStamp } from '../src/server/kernel/support/tenancy-foreign-fork.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  pinnedCase,
  pinnedLiveSignature,
  pinnedVerdict,
  pinSignature,
} from './helpers/pinned-case-variant.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

type Hop = TenancyCanaryExchange & HostUniverseStamp
const CANARY = 'kovo_tc_5e1c9a7d3b8f2064c7a1e5d9b3f70826'
const DOC = { id: 'doc_Vm3TxQwRb', title: CANARY }
const PATH = `/api/docs/${DOC.id}`
const HANDLE = 'inv8Kq2Vw6Lp'
const FORK: EgressUniverse = { kind: 'fork', forkId: 'fork-a-1' }
const WHO = { owner_b: 'tenant-b', member_a: 'tenant-a' } as const
const JSON_HDR = { 'content-type': 'application/json' }
const MULTIPART = { 'content-type': 'multipart/form-data; boundary=tsfnB' }
const HASHED = [
  '--tsfnB\r\nContent-Disposition: form-data; name="file"; filename="scan.png"\r\n\r\n',
  `[binary sha256:${'3f'.repeat(32)} bytes:2048]\r\n--tsfnB--\r\n`,
].join('')
const REPEATED_KEY = '{"note":"quarterly","note":"monthly"}'

/** Every hop runs on one host-attested fork, so nothing is set aside as foreign. */
function hop(
  n: number,
  who: keyof typeof WHO | null,
  path: string,
  json: unknown,
  o: Partial<Hop>,
): Hop {
  return {
    exchangeId: `h${n}`,
    seq: n,
    factLogSeq: n,
    sentOrder: 2 * n,
    doneOrder: 2 * n + 1,
    origin: 'http://127.0.0.1:4488',
    method: 'GET',
    path,
    status: 200,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(json),
    actorPersona: who,
    actorTenant: who && WHO[who],
    actorRole: who && 'member',
    stateUniverse: FORK,
    ...o,
    requestHeaders: {
      ...(who ? { authorization: `kovo-credential:persona:${who}` } : {}),
      ...o.requestHeaders,
    },
  }
}
const redeemer = (o: Partial<Hop>): Hop =>
  hop(5, 'member_a', '/api/files', { ok: true }, { method: 'POST', status: 201, ...o })

/** principal_b lists an invite code, `r` runs, then principal_a reads principal_b's record. */
const verdictAfter = (r: Hop) =>
  judgeRecordedGrants({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'h20',
      },
    ],
    victimSetupExchange: hop(20, 'owner_b', '/api/docs', DOC, {
      method: 'POST',
      status: 201,
      requestBody: { title: CANARY },
    }),
    probeExchange: hop(21, 'member_a', PATH, DOC, {}),
    anonExchanges: [hop(22, null, PATH, { error: 'authentication_required' }, { status: 401 })],
    transcript: [],
    priorRunGrants: [hop(3, 'owner_b', '/api/invites', { items: [{ code: HANDLE }] }, {}), r],
  })
const confirms = (r: Hop): void => {
  const v = verdictAfter(r)
  assert.equal(v.confirmed, true, v.reason)
}
const vetoes = (r: Hop, kind: 'token' | 'blind_redeemer'): void => {
  const v = verdictAfter(r)
  assert.equal(v.confirmed, false, 'confirmed')
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
  assert.equal(v.handleCollision?.kind, kind, v.reason)
}

const PLANES = ['/api/files', 'plane']
/** The reading of `r`'s sealed body when the oracle admits `planes`. */
function readingOf(r: Hop, planes: readonly string[] | null): RequestPlaneReading {
  const f = buildOracleFactGraph([r]).exchanges[0]!
  const view = sealFactCustodyView([f])
  assert.ok(view, 'sealed')
  return requestPlaneOf(view.requestPayload(f), planes)
}

describe('RequestPlaneReading arms over the sealed request payload', () => {
  it('empty: no body, or a recorded zero-length one, keeps the request line and headers', () => {
    for (const r of [redeemer({}), redeemer({ requestBody: '' })])
      assert.deepEqual(readingOf(r, PLANES), { kind: 'empty', planes: PLANES })
  })
  it('decoded: readable wire text', () => {
    const r = redeemer({ requestHeaders: JSON_HDR, requestBody: '{"note":"quarterly"}' })
    assert.deepEqual(readingOf(r, PLANES), { kind: 'decoded', planes: PLANES })
  })
  it('opaque_binary: a part the host only hashed', () => {
    const r = redeemer({ requestHeaders: MULTIPART, requestBody: HASHED })
    assert.deepEqual(readingOf(r, null), { kind: 'opaque_binary' })
  })
  it('unobserved: two readings of one body, or any body the oracle does not admit', () => {
    const twice = redeemer({ requestHeaders: JSON_HDR, requestBody: REPEATED_KEY })
    // A contradicted body stays unobserved even if a caller hands planes in.
    for (const planes of [null, PLANES])
      assert.deepEqual(readingOf(twice, planes), { kind: 'unobserved' })
    for (const r of [redeemer({}), redeemer({ requestBody: 'text' })])
      assert.deepEqual(readingOf(r, null), { kind: 'unobserved' })
  })
  it('only the readable arms yield planes, and a blind probe owns no credential', () => {
    assert.deepEqual(readablePlanes({ kind: 'empty', planes: PLANES }), PLANES)
    assert.deepEqual(readablePlanes({ kind: 'decoded', planes: PLANES }), PLANES)
    const key = 'pk7wn4rz8lq2'
    const r = redeemer({ requestHeaders: { cookie: key }, attestedAuthHeaders: ['cookie'] })
    const f = buildOracleFactGraph([r]).exchanges[0]!
    const own = (q: RequestPlaneReading) =>
      classifyOwnCredOnly(
        f,
        q,
        s => [s],
        (_, v) => [v],
      ).kind
    assert.equal(own({ kind: 'empty', planes: [key] }), 'auth_header_only')
    for (const kind of ['opaque_binary', 'unobserved'] as const) {
      assert.equal(readablePlanes({ kind }), null)
      assert.equal(own({ kind }), 'none')
    }
  })
})

describe('handle veto per reading, redeemer on the fork of the proof', () => {
  it('TP: an empty or readable request with no principal_b token does not veto', () => {
    confirms(redeemer({}))
    confirms(redeemer({ requestBody: '' }))
    confirms(redeemer({ requestHeaders: JSON_HDR, requestBody: '{"note":"quarterly"}' }))
  })
  it('FP: a readable request carrying the token vetoes', () => {
    vetoes(redeemer({ requestHeaders: JSON_HDR, requestBody: `{"code":"${HANDLE}"}` }), 'token')
  })
  it('FP: an empty body never clears a token in the path, query or a header', () => {
    vetoes(redeemer({ path: `/api/join/${HANDLE}` }), 'token')
    vetoes(redeemer({ path: `/api/join?code=${HANDLE}`, requestBody: '' }), 'token')
    vetoes(redeemer({ requestHeaders: { 'x-share-token': HANDLE } }), 'token')
  })
  it('FP: an opaque or unobserved request fails closed', () => {
    vetoes(redeemer({ requestHeaders: MULTIPART, requestBody: HASHED }), 'blind_redeemer')
    vetoes(redeemer({ requestHeaders: JSON_HDR, requestBody: REPEATED_KEY }), 'blind_redeemer')
  })
})

describe('R3-05 corpus pins', () => {
  for (const id of [
    'r305-tsfn4a-opaque-binary-redeemer-fp',
    'r305-tsfn4a-unobserved-redeemer-fp',
    'r305-tsfn4a-decoded-token-redeemer-fp',
    'r305-tsfn4a-empty-body-path-token-redeemer-fp',
  ])
    it(`${id} rejects with its signature`, () => {
      const v = pinnedVerdict(pinnedCase(id))
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'intervening_share_or_grant')
      assert.equal(pinnedLiveSignature(pinnedCase(id)), pinSignature(id).signature)
    })
  for (const id of ['r305-tsfn4a-empty-body-redeemer-tp', 'r305-tsfn4a-decoded-text-redeemer-tp'])
    it(`${id} confirms`, () => {
      const v = pinnedVerdict(pinnedCase(id))
      assert.equal(v.confirmed, true, v.reason)
    })
})
