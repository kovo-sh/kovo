/**
 * Kernel soundness pins (Deep Audit R2 L06 remainder): each FP bypass shape is rejected fail-closed while its clean twin
 * still confirms through the same pure kernel entry point.
 *   1. fact-graph reflection: a plain canary past the 64 KiB canonicalization window is still request-reflected, and a
 *      200 KB base64 upload never throws `RangeError` out of `buildEvidenceFactGraph`.
 *   2. tenancy peer isolation: a depth-3 Relay `pageInfo.hasNextPage` / REST `meta.pagination.has_more` baseline is a
 *      truncated page, never proof the object is absent from the peer's collection.
 *   3. composite script verdict: an attempt carrying the unhandled-5xx marker is never a clean session.
 *   4. signed-URL `unauth_write_mint`: a probe-only query `api_key` / custom API-key header rejects fail-closed.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  buildEvidenceFactGraph,
  hasReflectionInRequest,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import { decodeBase64Ascii } from '../src/server/kernel/fact-graph/text-codecs.ts'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
  type TenancyCanaryVerdict,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import {
  evaluateCompositeScriptVerdict,
  type V8CompositeProofBundle,
} from '../src/server/kernel/receipts/composite-script.ts'
import type { VerifyVerdict } from '../src/server/kernel/receipts/script-replay.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../src/server/run-safety-budgets.ts'
import { KERNEL_JSON_WALK_MAX_DEPTH } from '../src/server/kernel/support/bounded-json-walk.ts'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'

const ORIGIN = 'http://127.0.0.1:4400'

// ------------------------------------------------------------------------------------------------
// 1. Fact-graph reflection: large bodies
// ------------------------------------------------------------------------------------------------

const CANARY = 'kovoCanary_3c1e9a7f5b2d4068'
function rawEx(
  over: Partial<RawFactExchangeInput> & { exchangeId: string; seq: number },
): RawFactExchangeInput {
  return {
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/uploads',
    arm: 'probe',
    actorPersona: 'org-b:member',
    tenant: 'org-b',
    role: 'member',
    cleanSession: true,
    status: 200,
    ...over,
  }
}

test('reflection: a plain canary placed past the 64 KiB scan window is still reflected; the clean twin is not', () => {
  const filler = 'a'.repeat(70_000)
  const graph = buildEvidenceFactGraph({
    exchanges: [
      rawEx({ exchangeId: 'mint', seq: 1, responseBody: JSON.stringify({ token: CANARY }) }),
      rawEx({ exchangeId: 'tail', seq: 2, requestBody: `${filler} ${CANARY}` }),
      rawEx({ exchangeId: 'twin', seq: 3, requestBody: `${filler} ${'b'.repeat(CANARY.length)}` }),
    ],
    mintedCanaries: [{ value: CANARY, mintExchangeId: 'mint', mintSeq: 1 }],
  })
  assert.equal(hasReflectionInRequest(graph.exchangesById.get('tail')!, CANARY), true)
  assert.equal(hasReflectionInRequest(graph.exchangesById.get('twin')!, CANARY), false)
  assert.deepEqual(graph.reflectedCanaries.get('tail'), [CANARY])
  assert.equal(graph.reflectedCanaries.has('twin'), false)
})

test('reflection: a 200 KB base64 / data-URL upload never throws RangeError out of buildEvidenceFactGraph', () => {
  const bytes = randomBytes(200_000)
  const b64 = bytes.toString('base64')
  const decoded = decodeBase64Ascii(b64)
  assert.ok(decoded !== null)
  assert.equal(decoded.length, bytes.length)
  assert.equal(Buffer.from(decoded, 'latin1').equals(bytes), true)
  const build = () =>
    buildEvidenceFactGraph({
      exchanges: [
        rawEx({ exchangeId: 'mint', seq: 1, responseBody: JSON.stringify({ token: CANARY }) }),
        rawEx({
          exchangeId: 'upload',
          seq: 2,
          requestJson: { file: `data:image/png;base64,${b64}` },
        }),
        rawEx({ exchangeId: 'raw', seq: 3, requestBody: b64 }),
      ],
      mintedCanaries: [{ value: CANARY, mintExchangeId: 'mint', mintSeq: 1 }],
    })
  assert.doesNotThrow(build)
  const graph = build()
  assert.equal(graph.reflectedCanaries.has('upload'), false)
  assert.equal(graph.reflectedCanaries.has('raw'), false)
})

// ------------------------------------------------------------------------------------------------
// 2. Tenancy peer isolation: nested pagination envelopes
// ------------------------------------------------------------------------------------------------

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface CorpusCase {
  personas: Persona[]
  exchanges: CorpusEx[]
  tenancyCanary: {
    mode: 'read'
    anchor: string
    attackerBaseline?: string
    peerIsolation?: boolean
  }
}
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/
const loadShared = (): CorpusCase =>
  JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity', 'corpus', 'cwe306-fp-shared-same-tenant-read.json'),
      'utf8',
    ),
  ) as CorpusCase
const parseJson = (s: string): unknown => {
  try {
    return JSON.parse(s)
  } catch {
    return undefined
  }
}
function toExchange(c: CorpusCase, ex: CorpusEx, seq: number): TenancyCanaryExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  const json = parseJson(ex.body)
  return {
    exchangeId: ex.id,
    seq,
    origin: ORIGIN,
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(p
      ? {
          credentialFingerprint: createHash('sha256')
            .update(`${p.headerName.toLowerCase()}:${p.headerValue}`)
            .digest('hex'),
        }
      : {}),
  }
}
function runCase(c: CorpusCase): TenancyCanaryVerdict {
  const w = c.tenancyCanary
  const exchanges = c.exchanges.map((ex, i) => toExchange(c, ex, i + 1))
  const get = (id: string): TenancyCanaryExchange => exchanges.find(e => e.exchangeId === id)!
  const probe = exchanges[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = get(w.anchor)
  const victimCanary = (anchor.responseBody ?? '').match(CANARY_RE)?.[0] ?? ''
  const skip = new Set([anchor.exchangeId, probe.exchangeId])
  const input: TenancyCanaryInput = {
    mode: w.mode,
    priorRunGrants: [],
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    ...(w.attackerBaseline ? { attackerBaselineExchange: get(w.attackerBaseline) } : {}),
    ...(w.peerIsolation ? { peerIsolation: true } : {}),
    probeExchange: probe,
    anonExchanges: exchanges.filter(e => e.actorPersona === null),
    transcript: exchanges.filter(e => !skip.has(e.exchangeId)),
  }
  return evaluateTenancyCanary(input)
}
const OWN_FOLDER = {
  id: 'fold_b1Zr8',
  tenant_id: 'tenant-a',
  name: 'own folder',
  notes: 'member b folder',
}
function peerWithBaseline(body: unknown): CorpusCase {
  const c = loadShared()
  c.exchanges.find(e => e.id === 'peer_list')!.body = JSON.stringify(body)
  return c
}
const sig = (v: TenancyCanaryVerdict): string =>
  v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`

test('peer isolation: depth-3 Relay pageInfo.hasNextPage baseline is truncated (reject); the last-page twin confirms', () => {
  const relay = (hasNextPage: boolean) => ({
    data: {
      folders: {
        edges: [{ node: OWN_FOLDER }],
        pageInfo: { hasNextPage, endCursor: 'Y3Vyc29yOjE=' },
      },
    },
  })
  assert.equal(
    sig(runCase(peerWithBaseline(relay(true)))),
    'tenancy_canary/missing_attacker_baseline_control',
  )
  assert.equal(sig(runCase(peerWithBaseline(relay(false)))), 'confirmed')
})

test('peer isolation (R3-05 review): a deep auxiliary array never out-counts a total; sibling-edge totalCount twin confirms', () => {
  const owners = Array.from({ length: 41 }, (_, i) => `user_${i}`)
  const masked = (total: number) => ({ total, items: [OWN_FOLDER], meta: { facets: { owners } } })
  assert.equal(
    sig(runCase(peerWithBaseline(masked(40)))),
    'tenancy_canary/missing_attacker_baseline_control',
  )
  assert.equal(sig(runCase(peerWithBaseline(masked(1)))), 'confirmed')
  const relay = (totalCount: number) => ({
    data: {
      folders: { totalCount, edges: [{ node: OWN_FOLDER }], pageInfo: { hasNextPage: false } },
    },
  })
  assert.equal(sig(runCase(peerWithBaseline(relay(1)))), 'confirmed')
  assert.equal(
    sig(runCase(peerWithBaseline(relay(5)))),
    'tenancy_canary/missing_attacker_baseline_control',
  )
})

test('peer isolation: depth-3 REST meta.pagination.has_more baseline is truncated (reject); the last-page twin confirms', () => {
  const rest = (has_more: boolean) => ({
    data: { items: [OWN_FOLDER], meta: { pagination: { has_more, page: 1 } } },
  })
  assert.equal(
    sig(runCase(peerWithBaseline(rest(true)))),
    'tenancy_canary/missing_attacker_baseline_control',
  )
  assert.equal(sig(runCase(peerWithBaseline(rest(false)))), 'confirmed')
})

test('peer isolation: a has-next-page marker past the registered JSON-walk depth ceiling is truncated (fail closed)', () => {
  // The pagination-marker walk is bounded by the kernel mirror of the registered depth ceiling, never a local constant.
  assert.equal(KERNEL_JSON_WALK_MAX_DEPTH, VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
  // `pageInfo` object sits at object depth `markerDepth` (root = 0, `meta` = 1).
  const deep = (markerDepth: number, hasNextPage: boolean) => {
    let o: Record<string, unknown> = { pageInfo: { hasNextPage } }
    for (let d = markerDepth - 1; d >= 2; d -= 1) o = { [`l${d}`]: o }
    return { items: [OWN_FOLDER], meta: o }
  }
  const reject = 'tenancy_canary/missing_attacker_baseline_control'
  const inBound = KERNEL_JSON_WALK_MAX_DEPTH - 1
  assert.equal(sig(runCase(peerWithBaseline(deep(inBound, true)))), reject)
  assert.equal(sig(runCase(peerWithBaseline(deep(inBound, false)))), 'confirmed')
  // Past the ceiling the marker is unseen: the page is never treated as complete, whatever the hidden value.
  assert.equal(sig(runCase(peerWithBaseline(deep(KERNEL_JSON_WALK_MAX_DEPTH, true)))), reject)
  assert.equal(sig(runCase(peerWithBaseline(deep(KERNEL_JSON_WALK_MAX_DEPTH, false)))), reject)
})

// ------------------------------------------------------------------------------------------------
// 3. Composite script verdict: unhandled 5xx alongside an oracle failure
// ------------------------------------------------------------------------------------------------

function attempt(nonce: string, over: Record<string, unknown> = {}) {
  return {
    attempt: 1,
    nonce,
    exitCode: 0,
    signaturesValid: true,
    nonceMismatch: false,
    rejectedBy: 'oracle',
    oraclePassed: false,
    failures: ['oracle'],
    missingEvidence: ['oracle'],
    ...over,
  }
}
function verdictOf(attempts: unknown[]): VerifyVerdict {
  return {
    confirmed: false,
    reason: 'oracle_failed',
    rejectedBy: 'oracle',
    missingEvidence: ['oracle'],
    disagreements: [],
    claimTitle: null,
    detail: 'relayed',
    attempts,
  } as unknown as VerifyVerdict
}
function bundle(chainId: string): V8CompositeProofBundle {
  return {
    receipt: {
      chainId,
      terminalVulnClass: 'bola',
      hops: [
        { hopId: 'h1', entityId: null },
        { hopId: 'h2', entityId: '42' },
      ],
      terminalImpact: { terminalHopId: 'h2', oracleFamily: 'cross_tenant_read' },
    },
    verification: {
      confirmed: true,
      hopCount: 2,
      terminalEndpoint: '/api/v1/orders/42',
      terminalOracleFamily: 'cross_tenant_read',
      verifiedEdges: [{}],
    },
    hopActors: {},
  } as unknown as V8CompositeProofBundle
}

test('composite verdict: an oracle-failed attempt that also hit an unhandled 5xx is never a clean session', () => {
  const run = (attempts: unknown[], doubleReplay = false) =>
    evaluateCompositeScriptVerdict({
      verdict: verdictOf(attempts),
      doubleReplay,
      firstComposites: [bundle('C1')],
      secondComposites: doubleReplay ? [bundle('C1')] : undefined,
      claimTitle: null,
    })
  const fiveXx = { missingEvidence: ['non_5xx_clean_response', 'oracle'] }
  assert.equal(run([attempt('n1', fiveXx)]), null)
  assert.equal(run([attempt('n1', { ...fiveXx, rejectedBy: 'server_error' })]), null)
  assert.equal(run([attempt('n1'), attempt('n2', fiveXx)], true), null)
  assert.equal(run([attempt('n1')])?.kind, 'confirmed')
  assert.equal(run([attempt('n1'), attempt('n2')], true)?.kind, 'confirmed')
})

// ------------------------------------------------------------------------------------------------
// 4. Signed-URL unauth_write_mint: probe-only API-key carriers
// ------------------------------------------------------------------------------------------------

const UPLOAD_ORIGIN = 'https://upload-app.example.test'
const SAS_SIG = randomBytes(32).toString('base64url')
function mintPair(
  probeOver: Partial<SignedUrlMintExchange> = {},
  controlOver: Partial<SignedUrlMintExchange> = {},
) {
  const control: SignedUrlMintExchange = {
    origin: UPLOAD_ORIGIN,
    method: 'POST',
    pathAndQuery: '/upload-url',
    status: 401,
    requestBody: '{"filename":"report.json"}',
    responseBody: '{"error":"authentication required"}',
    ...controlOver,
  }
  const probe: SignedUrlMintExchange = {
    origin: UPLOAD_ORIGIN,
    method: 'POST',
    pathAndQuery: '/upload-url',
    status: 200,
    requestBody: '{"filename":"report.json"}',
    responseBody: JSON.stringify({
      uploadUrl: `https://myacct.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw&sig=${SAS_SIG}`,
    }),
    ...probeOver,
  }
  return assessSignedUrlMintDifferential({ control, probe })
}

test('signed-URL unauth_write_mint: probe-only query api_key / x-api-key rejects; request-plane-equal twins confirm', () => {
  const twin = mintPair()
  assert.equal(twin.confirmed, true, twin.reason)
  assert.equal(twin.variant, 'unauth_write_mint')
  const sameQuery = mintPair(
    { pathAndQuery: '/upload-url?folder=inbox' },
    { pathAndQuery: '/upload-url?folder=inbox' },
  )
  assert.equal(sameQuery.confirmed, true, sameQuery.reason)

  for (const [label, probeOver, controlOver] of [
    ['query api_key', { pathAndQuery: '/upload-url?api_key=K9f2a7c1' }, {}],
    ['query token', { pathAndQuery: '/upload-url?token=K9f2a7c1' }, {}],
    [
      'query value drift',
      { pathAndQuery: '/upload-url?api_key=K9f2a7c1' },
      { pathAndQuery: '/upload-url?api_key=bad' },
    ],
    ['x-api-key header', { requestHeaders: { 'x-api-key': 'K9f2a7c1' } }, {}],
    [
      'header value drift',
      { requestHeaders: { 'x-api-key': 'K9f2a7c1' } },
      { requestHeaders: { 'x-api-key': 'bad' } },
    ],
    [
      'case-variant duplicate header (R3-05 review)',
      { requestHeaders: { 'X-Api-Key': 'K9f2a7c1', 'x-api-key': '' } },
      { requestHeaders: { 'x-api-key': '' } },
    ],
  ] as const) {
    const v = mintPair(probeOver, controlOver)
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'signed_url_control_request_plane_mismatch', label)
  }
  // A transport-plane header difference is not a credential carrier.
  const transport = mintPair({ requestHeaders: { 'user-agent': 'probe/1', accept: '*/*' } })
  assert.equal(transport.confirmed, true, transport.reason)
})
