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
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateTenancyCanary,
  isCanonicalUnfilteredReadSingle,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
  type TenancyCanaryVerdict,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import {
  evaluateCompositeScriptVerdict,
  type V8CompositeProofBundle,
} from '../src/server/kernel/receipts/composite-script.ts'
import type { VerifyVerdict } from '../src/server/kernel/receipts/script-replay.ts'
import {
  dataPayloadContainsCanary,
  stripErrorSubtrees,
} from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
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

// ------------------------------------------------------------------------------------------------
// 5. secondary_fk_write: C47 proof-window soundness + fail-closed depth walks
// ------------------------------------------------------------------------------------------------

const TEAM_A = 'c74a0d4e-55cd-4a0a-a92e-cd25179bb229'
const TEAM_B = 'd85b1e5f-66de-4b1b-ba3f-de3628acc330'
const SFK_MUT = 'kovo_tc_9f8e7d6c5b4a39281726354453627180'
const SFK_JSON = { 'content-type': 'application/json' }
const SFK_RB = `/tasks?team_id=${TEAM_A}`
const SFK_ACTORS = {
  a: { actorPersona: 'org_a_owner', actorTenant: 'org-a', auth: 'Bearer sfk-org-a' },
  b: { actorPersona: 'org_b_owner', actorTenant: 'org-b', auth: 'Bearer sfk-org-b' },
} as const
const sfkVictimRow = {
  id: 'tsk_seed_a_0001',
  organization_id: 'org-a',
  team_id: TEAM_A,
  title: 'Q',
}
const sfkInjected = {
  id: 'tsk_new_0002',
  organization_id: 'org-b',
  team_id: TEAM_A,
  title: SFK_MUT,
}

function sfkEx(
  id: string,
  seq: number,
  who: 'a' | 'b' | null,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  const actor = who ? SFK_ACTORS[who] : null
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    status,
    responseHeaders: SFK_JSON,
    responseJson,
    responseBody: JSON.stringify(responseJson),
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody !== undefined ? SFK_JSON : {}),
    },
    ...(requestBody !== undefined ? { requestBody } : {}),
    actorPersona: actor?.actorPersona ?? null,
    actorTenant: actor?.actorTenant ?? null,
  }
}

interface SfkOver {
  readonly victimTeamRow?: Record<string, unknown>
  readonly stale?: ReadonlySet<string>
  /** Extra transcript exchanges (window probes). */
  readonly extra?: readonly TenancyCanaryExchange[]
  /** Extra caller-split control exchanges (never copied into the transcript). */
  readonly controls?: readonly TenancyCanaryExchange[]
}
/** Victim-readback `secondary_fk_write` (attacker attaches a task to the victim team): confirms with no overrides. */
function sfkInput(over: SfkOver = {}): TenancyCanaryInput {
  const tag = (e: TenancyCanaryExchange): TenancyCanaryExchange =>
    over.stale?.has(e.exchangeId) ? { ...e, evidenceInvalid: 'stale_generation' } : e
  const vTeams = tag(
    sfkEx('v_teams', 10, 'a', 'GET', '/teams', 200, [
      over.victimTeamRow ?? { id: TEAM_A, organization_id: 'org-a', name: 'Team A' },
    ]),
  )
  const bTeams = tag(
    sfkEx('b_teams', 20, 'b', 'GET', '/teams', 200, [
      { id: TEAM_B, organization_id: 'org-b', name: 'Team B' },
    ]),
  )
  const before = tag(sfkEx('v_before', 30, 'a', 'GET', SFK_RB, 200, [sfkVictimRow]))
  const probe = tag(
    sfkEx('b_probe', 40, 'b', 'POST', '/tasks', 201, sfkInjected, {
      task: { title: SFK_MUT, team_id: TEAM_A },
    }),
  )
  const after = tag(sfkEx('v_after', 50, 'a', 'GET', SFK_RB, 200, [sfkVictimRow, sfkInjected]))
  const anon = tag(
    sfkEx(
      'anon',
      60,
      null,
      'POST',
      '/tasks',
      401,
      { error: 'unauthenticated' },
      {
        task: { title: 'anon', team_id: TEAM_A },
      },
    ),
  )
  return {
    mode: 'secondary_fk_write',
    victimCanary: TEAM_A,
    mutationCanary: SFK_MUT,
    secondaryFkField: 'team_id',
    hostMintLedger: [
      {
        canary: TEAM_A,
        ownerPersona: 'org_a_owner',
        ownerTenant: 'org-a',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'v_teams',
        mintedSeq: 10,
      },
      {
        canary: SFK_MUT,
        ownerPersona: 'org_b_owner',
        ownerTenant: 'org-b',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: vTeams,
    attackerBaselineExchange: bTeams,
    beforeReadExchange: before,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    controlExchanges: over.controls ?? [],
    transcript: [vTeams, bTeams, before, probe, after, anon, ...(over.extra ?? [])],
    priorRunGrants: [],
  }
}
const sfk = (over?: SfkOver): string => {
  const v = evaluateTenancyCanary(sfkInput(over))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

test('secondary_fk_write clean baseline: the victim-readback attach confirms through the kernel', () => {
  assert.equal(sfk(), 'confirmed')
})

test('secondary_fk_write C47 window: a may-have-committed mutation (5xx / caller-split control) rejects; a clean refusal confirms', () => {
  const victimPatch = (status: number) =>
    sfkEx('v_patch', 35, 'a', 'PATCH', `/teams/${TEAM_A}`, status, { error: 'x' }, { name: 'n' })
  const otherWrite = (status: number) =>
    sfkEx('x_write', 45, 'a', 'POST', '/tasks', status, { error: 'x' }, { task: { title: 't' } })
  // Partial-commit 5xx touching the victim FK between anchor and probe.
  assert.equal(sfk({ extra: [victimPatch(500)] }), 'intervening_victim_mutation')
  // Partial-commit 5xx between the readbacks.
  assert.equal(sfk({ extra: [otherWrite(500)] }), 'intervening_mutation')
  assert.equal(sfk({ extra: [otherWrite(502)] }), 'intervening_mutation')
  // A committed write handed over only in the caller-split control pool stays in the window.
  assert.equal(sfk({ controls: [otherWrite(201)] }), 'intervening_mutation')
  assert.equal(sfk({ controls: [victimPatch(500)] }), 'intervening_victim_mutation')
  // Clean twins: a clean 4xx refusal leaves the window (0 FN on the refusal class).
  assert.equal(sfk({ extra: [victimPatch(403), otherWrite(409)] }), 'confirmed')
  assert.equal(sfk({ controls: [otherWrite(403)] }), 'confirmed')
})

test('secondary_fk_write C47 evidence validity: stale-generation exchanges never earn positive credit', () => {
  for (const id of ['v_teams', 'b_teams', 'v_before', 'b_probe'])
    assert.equal(sfk({ stale: new Set([id]) }), 'stale_generation_evidence', id)
  assert.equal(sfk({ stale: new Set(['v_after']) }), 'after_readback_session_unverified')
  // The only anon control ran under a superseded generation: no publicness / denied-control credit.
  assert.equal(sfk({ stale: new Set(['anon']) }), 'missing_publicness_control')
  // A fresh-generation anon denial alongside the stale one restores the control.
  const fresh = sfkEx(
    'anon_fresh',
    70,
    null,
    'POST',
    '/tasks',
    401,
    { error: 'unauthenticated' },
    {
      task: { title: 'anon', team_id: TEAM_A },
    },
  )
  assert.equal(sfk({ stale: new Set(['anon']), extra: [fresh] }), 'confirmed')
})

test('secondary_fk_write depth walks: deep attacker tenant markers and overflowing victim rows veto fail-closed', () => {
  let deep: Record<string, unknown> = { owner_tenant: 'org-b' }
  for (let i = 0; i < 6; i++) deep = { [`n${i}`]: deep }
  const row = { id: TEAM_A, organization_id: 'org-a', name: 'Team A', meta: deep }
  // Depth-7 attacker marker (past the old depth-5 veto walk).
  assert.equal(sfk({ victimTeamRow: row }), 'baseline_object_belongs_to_attacker')
  // Leaf-count overflow of the victim row (each array within bounds): unprovable ownership vetoes.
  const tags = (p: string) => Array.from({ length: 2100 }, (_, i) => `${p}${i}`)
  assert.equal(
    sfk({ victimTeamRow: { id: TEAM_A, organization_id: 'org-a', a: tags('a'), b: tags('b') } }),
    'baseline_object_belongs_to_attacker',
  )
  // Clean twins: the same deep marker naming the victim tenant, and a bounded row, still confirm.
  let own: Record<string, unknown> = { owner_tenant: 'org-a' }
  for (let i = 0; i < 6; i++) own = { [`n${i}`]: own }
  assert.equal(sfk({ victimTeamRow: { ...row, meta: own } }), 'confirmed')
  assert.equal(
    sfk({ victimTeamRow: { id: TEAM_A, organization_id: 'org-a', a: tags('a') } }),
    'confirmed',
  )
})

test('stripErrorSubtrees: exact data view at every depth / width (dual-use: positive credit AND presence veto)', () => {
  let n: unknown = { ok: 'keep', errors: [{ message: SFK_MUT }] }
  for (let i = 0; i < 12; i++) n = { [`d${i}`]: n }
  const s = JSON.stringify(stripErrorSubtrees(n))
  assert.ok(s.includes('keep'))
  assert.ok(!s.includes(SFK_MUT), 'depth-12 error subtree must not survive as data')
  // Deep data stays in the view (presence vetoes stay closed); deep errors still vanish.
  let tooDeep: unknown = { data: SFK_MUT, error: 'drop' }
  for (let i = 0; i < 40; i++) tooDeep = { [`d${i}`]: tooDeep }
  assert.ok(JSON.stringify(stripErrorSubtrees(tooDeep)).includes(SFK_MUT))
  assert.ok(!JSON.stringify(stripErrorSubtrees(tooDeep)).includes('drop'))
  const ex = sfkEx('deep', 1, 'b', 'GET', '/deep', 200, tooDeep)
  const fact = (j: unknown) => ({ responseJson: j }) as unknown as FactExchange
  assert.equal(dataPayloadContainsCanary(ex, fact(tooDeep), SFK_MUT), true)
  let deepErr: unknown = { x: 1 }
  for (let i = 0; i < 40; i++) deepErr = { e: deepErr }
  assert.deepEqual(stripErrorSubtrees({ data: { v: 1 }, errors: [deepErr] }), { data: { v: 1 } })
  // R3-05 bypass: an over-wide / over-deep data sibling never turns an error-only canary into data credit.
  const wide = { rows: Array.from({ length: 4097 }, (_, i) => ({ i })), sync: { error: SFK_MUT } }
  assert.equal(dataPayloadContainsCanary(ex, fact(wide), SFK_MUT), false)
  assert.equal(
    dataPayloadContainsCanary(ex, fact({ meta: tooDeep, e: { error: 'x' } }), 'drop'),
    false,
  )
  // R3-05: an own `__proto__` key stays an own data key (never re-parents the copy out of the veto view).
  const proto = JSON.parse(`{"row":{"__proto__":{"org_id":"${SFK_MUT}"}}}`) as unknown
  assert.ok(JSON.stringify(stripErrorSubtrees(proto)).includes(SFK_MUT))
  assert.equal(dataPayloadContainsCanary(ex, fact(proto), SFK_MUT), true)
  // Shared / cyclic nodes terminate and are stripped once.
  const cyc: Record<string, unknown> = { v: 1, error: SFK_MUT }
  cyc['self'] = cyc
  const out = stripErrorSubtrees({ a: cyc, b: cyc }) as Record<string, Record<string, unknown>>
  assert.equal(out['a'], out['b'])
  assert.equal(out['a']!['self'], out['a'])
  assert.equal('error' in out['a']!, false)
})

test('canonical unfiltered read: a pagination / filter argument is never an unfiltered collection read (narrowing veto is live)', () => {
  const gql = (variables: Record<string, unknown>): RawFactExchangeInput =>
    rawEx({
      exchangeId: 'g',
      seq: 1,
      method: 'POST',
      pathAndQuery: '/graphql',
      requestHeaders: SFK_JSON,
      requestBody: JSON.stringify({
        query:
          'query T($first: Int, $where: TeamWhere) { teams(first: $first, where: $where) { id } }',
        variables,
      }),
      responseHeaders: SFK_JSON,
      responseJson: { data: { teams: [{ id: TEAM_B }] } },
    })
  const single = (variables: Record<string, unknown>): boolean => {
    const raw = gql(variables)
    const f = buildEvidenceFactGraph({ exchanges: [raw] }).exchangesById.get('g')!
    const ex = sfkEx('g', 1, 'b', 'POST', '/graphql', 200, raw.responseJson, raw.requestBody)
    return isCanonicalUnfilteredReadSingle(ex, f, [TEAM_A])
  }
  assert.equal(single({}), true)
  assert.equal(single({ first: 10 }), false)
  assert.equal(single({ where: { name: 'x' } }), false)
})
