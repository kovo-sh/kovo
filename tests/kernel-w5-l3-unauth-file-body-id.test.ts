/**
 * @kernel W5-L3-UNAUTH-FILE-BODY-ID: CWE-306 `unauthenticated_private_canary` file-body anchor binding
 * (`tenancy-file-body-anchor.ts`). When the canary rides inside uploaded file bytes, the upload anchor's own sub-floor record
 * id binds the downloaded object only beside an authenticated non-owner `403` on the probe's exact request, sealed after
 * the anchor. Capability-sized / composite capability ids, public downloads and every weaker control still reject (0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { assessUnauthClaim } from '../src/server/kernel/oracles/tenancy-peer-unauth.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const CANARY = 'kovo_tc_3e7a91c4d2b8f06a5c1e9d7b4f2a8c60'
const WHO = {
  owner: { tenant: 'tenant-a', auth: 'Bearer w5l3-owner', fp: 'kis-fp:w5l3-owner' },
  peer: { tenant: 'tenant-b', auth: 'Bearer w5l3-peer', fp: 'kis-fp:w5l3-peer' },
  // The owner's own credential under another persona label never counts as a distinct principal.
  alias: { tenant: 'tenant-b', auth: 'Bearer w5l3-owner', fp: 'kis-fp:w5l3-owner' },
} as const
type Who = keyof typeof WHO

interface Spec {
  id?: string
  /** Anchor response body (default: `{ id, filename }`). */
  anchorBody?: string
  probePath?: string
  /** Non-owner download control: status, persona and path; `null` drops it. */
  peer?: { status: number; who?: Who; path?: string; beforeAnchor?: boolean } | null
}

function exchange(
  id: string,
  seq: number,
  method: string,
  path: string,
  who: Who | null,
  status: number,
  body: string,
  requestBody?: unknown,
): TenancyCanaryExchange {
  const p = who ? WHO[who] : undefined
  let json: unknown
  try {
    json = JSON.parse(body)
  } catch {
    json = undefined
  }
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: p ? { authorization: p.auth } : {},
    ...(requestBody !== undefined ? { requestBody } : {}),
    status,
    responseHeaders: { 'content-type': json === undefined ? 'text/plain' : 'application/json' },
    responseBody: body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: who,
    actorTenant: p?.tenant ?? null,
    actorRole: p ? 'member' : null,
    ...(p ? { credentialFingerprint: p.fp } : {}),
  }
}

function inputOf(s: Spec = {}): TenancyCanaryInput {
  const id = s.id ?? '42'
  const dl = s.probePath ?? `/api/files/${id}/download`
  const peer = s.peer === undefined ? { status: 403 } : s.peer
  const anchorBody = s.anchorBody ?? JSON.stringify({ id, filename: 'notes.txt' })
  const peerEx = peer
    ? exchange(
        'peer_download',
        peer.beforeAnchor ? 0 : 4,
        'GET',
        peer.path ?? dl,
        peer.who ?? 'peer',
        peer.status,
        peer.status === 200 ? CANARY : '{"error":"forbidden"}',
      )
    : null
  const setup = exchange('setup', 1, 'POST', '/api/files', 'owner', 201, anchorBody, {
    filename: 'notes.txt',
    content: CANARY,
  })
  const probe = exchange('prb', 5, 'GET', dl, null, 200, CANARY)
  const rest = [
    exchange('own_download', 2, 'GET', dl, 'owner', 200, CANARY),
    exchange('anon_setup', 3, 'POST', '/api/files', null, 401, '{"error":"auth"}', { f: 'x' }),
    ...(peerEx ? [peerEx] : []),
  ]
  return {
    mode: 'read',
    priorRunGrants: [],
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: rest.filter(e => e.actorPersona === null),
    transcript: rest,
  }
}
const sig = (s?: Spec): string => {
  const v = judgeRecordedTenancy(inputOf(s))
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}
const REJECT = 'tenancy_canary/unauth_capability_provenance_unproven'
const claim = (s?: Spec) => {
  const input = inputOf(s),
    anchor = input.victimSetupExchange!,
    probe = input.probeExchange
  const g = buildOracleFactGraph([anchor, probe])
  const [af, pf] = [anchor, probe].map(e => g.exchangesById.get(oracleFactId(e))!)
  return assessUnauthClaim(anchor, af!, probe, pf!, input, { kind: 'served' })
}

test('W5-L3 TP: a path-bound uploaded-file download, peer 403 and anonymous canary read, confirms CWE-306', () => {
  const v = judgeRecordedTenancy(inputOf())
  assert.equal(v.confirmed, true, v.reason)
  assert.match(v.reason, /^Confirmed unauthenticated read/)
  assert.deepEqual(claim(), { kind: 'accept', id: '42' })
  assert.deepEqual(claim({ peer: { status: 200 } }), {
    kind: 'reject',
    code: 'unauth_capability_provenance_unproven',
  })
})

test('W5-L3 FP: capability-sized ids and composite capability segments still reject (Rule 1)', () => {
  assert.equal(sig({ id: 'f7Qk2Lx9' }), REJECT)
  assert.equal(sig({ id: '4f1c2b9e-3a7d-4e21-9b0c-8d5e6f7a1b2c' }), REJECT)
  // `/<appId>_<assetId>_0`: the anchor's id is only a piece of a served capability segment.
  assert.equal(sig({ probePath: '/api/images/app7_42_0' }), REJECT)
  assert.equal(sig({ probePath: '/api/images/app7_42_0', peer: { status: 403 } }), REJECT)
})

test('W5-L3 FP: public downloads without an authenticated non-owner 403 still reject', () => {
  assert.equal(sig({ peer: null }), REJECT)
  assert.equal(sig({ peer: { status: 200 } }), REJECT)
  assert.equal(sig({ peer: { status: 404 } }), REJECT)
  assert.equal(sig({ peer: { status: 401 } }), REJECT)
  assert.equal(sig({ peer: { status: 403, who: 'alias' } }), REJECT)
  assert.equal(sig({ peer: { status: 403, beforeAnchor: true } }), REJECT)
  assert.equal(sig({ peer: { status: 403, path: '/api/files/43/download' } }), REJECT)
})

test('W5-L3 FP: an anchor naming several ids, or one echoing the canary, never takes the file-body binding', () => {
  assert.equal(
    sig({ anchorBody: JSON.stringify({ id: '42', fileId: '7', filename: 'n' }) }),
    REJECT,
  )
  assert.equal(sig({ anchorBody: JSON.stringify([{ id: '42' }]) }), REJECT)
  // A canary-echoing anchor binds through its canary record (unchanged path); the file-body id stays unused.
  assert.deepEqual(claim({ anchorBody: JSON.stringify({ id: '42', preview: CANARY }) }), {
    kind: 'accept',
    id: null,
  })
})
