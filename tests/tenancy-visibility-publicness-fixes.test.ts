/**
 * JUDGE-C-PUBLIC (R3-05 kernel): the anchor publicness veto must not fire on an event timestamp (`published_at`), must read
 * GraphQL uppercase `PRIVATE` as private, and keep one read veto for every probe mode. Genuine public-read
 * markers (`isPublic: true`, uppercase `PUBLIC`) still veto reads, and explicit write/grant markers still veto writes.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  buildOracleFactGraph,
  isShareOrGrantFact,
  objectHasPublicShareIntent,
  objectHasShareKey,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const flagged = (node: unknown): boolean =>
  objectHasShareKey(node) || objectHasPublicShareIntent(node)

test('event timestamps on visibility-stem keys are never public flags', () => {
  for (const v of [
    '2026-12-12T00:00:00Z',
    '2026-12-12',
    '2026-12-12T00:00:00.123456',
    '2026-12-12 08:30:00+02:00',
  ]) {
    assert.equal(flagged({ published_at: v }), false, `published_at=${JSON.stringify(v)}`)
    assert.equal(flagged({ published: v }), false, `published=${JSON.stringify(v)}`)
  }
  for (const v of [1797079304, 1797079304356]) {
    assert.equal(flagged({ published_at: v }), false, `published_at=${v}`)
    assert.equal(flagged({ publishedOn: v }), false, `publishedOn=${v}`)
    // R3-05 review: an epoch-scale integer off a time-token key is an audience/group reference, never a time.
    for (const k of ['published', 'audience', 'audience_id', 'publishedTo', 'discoverable_by'])
      assert.equal(flagged({ [k]: v }), true, `${k}=${v}`)
  }
  // Booleans and non-time values keep their polarity.
  assert.equal(flagged({ published: true }), true)
  assert.equal(flagged({ published_at: 'yes' }), true)
  assert.equal(flagged({ visibility_level: 20 }), true, 'small enum numbers are not epoch times')
  assert.equal(flagged({ isPublic: true, published_at: '2026-12-12T00:00:00Z' }), true)
})

test('uppercase and mixed-case PRIVATE reads private; PUBLIC still reads public', () => {
  for (const v of ['PRIVATE', 'Private', 'private'])
    assert.equal(flagged({ visibility: v }), false, v)
  for (const v of ['PUBLIC', 'Public', 'public']) assert.equal(flagged({ visibility: v }), true, v)
  // Non-private enums stay fail-closed regardless of case.
  for (const v of ['INTERNAL', 'internal', 'Restricted'])
    assert.equal(flagged({ visibility: v }), true, v)
})

const fact = (responseJson: unknown, requestJson: unknown = { title: 't' }): FactExchange => {
  const ex: OracleExchangeLike = {
    exchangeId: 'setup',
    seq: 1,
    origin: 'http://127.0.0.1:4400',
    method: 'POST',
    path: '/api/v1/posts',
    requestHeaders: { authorization: 'Bearer a', 'content-type': 'application/json' },
    requestBody: JSON.stringify(requestJson),
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(responseJson),
    responseJson,
    actorPersona: 'owner_a',
    actorTenant: 'tenant-a',
  }
  return buildOracleFactGraph([ex]).exchangesById.get(oracleFactId(ex))!
}
const veto = (f: FactExchange): boolean => isShareOrGrantFact(f, false, true, 'p1')

// pmr-b0d32e6c9335: the hollow write-mode option is deleted; every probe keeps the read veto (fail closed).
test('read publicness and write/grant markers veto the anchor (single read semantics)', () => {
  for (const marker of [
    { isPublic: true },
    { visibility: 'PUBLIC' },
    { public: true },
    { isPrivate: false },
    { privacy: 'everyone' },
    { publicWritable: true },
    { visibility: 'public_edit' },
    { visibility: 'community' },
    { sharedWith: ['user_b'] },
    { collaborators: ['user_b'] },
    { publicAccess: true },
    { acl: [{ who: '*', can: 'edit' }] },
  ]) {
    const f = fact({ id: 'p1', title: 't', ...marker }, { title: 't', ...marker })
    assert.equal(veto(f), true, JSON.stringify(marker))
  }
  const form: OracleExchangeLike = {
    exchangeId: 'setup',
    seq: 1,
    origin: 'http://127.0.0.1:4400',
    method: 'POST',
    path: '/api/v1/posts',
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: 'title=t&visibility=public',
    status: 201,
    responseJson: { id: 'p1' },
    actorPersona: 'owner_a',
    actorTenant: 'tenant-a',
  }
  assert.equal(veto(buildOracleFactGraph([form]).exchangesById.get(oracleFactId(form))!), true)
})

interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  responseHeaders: Record<string, string>
  requestJson?: unknown
}
const CASE = JSON.parse(
  readFileSync(
    join(
      import.meta.dirname,
      'parity/corpus/r305-tenancy-visibility-public-enum-and-bool-read-fp.json',
    ),
    'utf8',
  ),
) as {
  personas: Array<{
    handle: string
    tenant: string
    role: string
    headerName: string
    headerValue: string
  }>
  exchanges: CorpusEx[]
}
function toEx(ex: CorpusEx, seq: number, rewrite: (b: string) => string): TenancyCanaryExchange {
  const p = CASE.personas.find(x => x.handle === ex.persona)
  const body = rewrite(ex.body)
  return {
    exchangeId: ex.id,
    seq,
    origin: 'http://127.0.0.1:4400',
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: body,
    responseJson: JSON.parse(body),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}
function readVerdict(rewrite: (b: string) => string): ReturnType<typeof judgeRecordedTenancy> {
  const [setup, prb, anon] = CASE.exchanges.map((ex, i) => toEx(ex, i + 1, rewrite)) as [
    TenancyCanaryExchange,
    TenancyCanaryExchange,
    TenancyCanaryExchange,
  ]
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(setup.responseBody ?? '')![0]
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [anon],
  })
}

test('end to end read: isPublic:true or uppercase PUBLIC each veto; published_at + PRIVATE confirms (now an open policy, Tier 2)', () => {
  const fp = readVerdict(b => b)
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'effect_policy_open')
  const boolOnly = readVerdict(b => b.replace('"visibility":"PUBLIC"', '"visibility":"PRIVATE"'))
  assert.equal(boolOnly.rejectedBy, 'effect_policy_open', 'isPublic:true alone vetoes')
  const enumOnly = readVerdict(b => b.replace('"isPublic":true', '"isPublic":false'))
  assert.equal(
    enumOnly.rejectedBy,
    'effect_policy_open',
    'uppercase PUBLIC alone vetoes',
  )
  const tp = readVerdict(b =>
    b
      .replace('"visibility":"PUBLIC"', '"visibility":"PRIVATE"')
      .replace('"isPublic":true', '"isPublic":false'),
  )
  assert.equal(
    tp.rejectedBy,
    'effect_policy_open',
    `published_at + PRIVATE must not veto: ${tp.rejectedBy ?? ''} ${tp.reason}`,
  )
})

test('R3-05 review pin: epoch-scale audience id beside published_at still vetoes the read (now an open policy, Tier 2)', () => {
  const pin = JSON.parse(
    readFileSync(
      join(
        import.meta.dirname,
        'parity/corpus/r305-review-tenancy-visibility-epoch-scale-audience-id-read-fp.json',
      ),
      'utf8',
    ),
  ) as typeof CASE
  const [setup, prb, anon] = pin.exchanges.map((ex, i) => toEx(ex, i + 1, b => b)) as [
    TenancyCanaryExchange,
    TenancyCanaryExchange,
    TenancyCanaryExchange,
  ]
  const canary = /kovo_tc_[0-9a-f]{32}/.exec(setup.responseBody ?? '')![0]
  const run = (s: TenancyCanaryExchange) =>
    judgeRecordedTenancy({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: canary,
      hostMintLedger: [
        {
          canary,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: s,
      probeExchange: prb,
      anonExchanges: [anon],
      controlExchanges: [],
      transcript: [anon],
    })
  const fp = run(setup)
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'effect_policy_open')
  // Clean twin: drop the audience reference, keep the event time -> confirms.
  const body = (setup.responseBody ?? '').replace(',"audience_id":4200000001', '')
  const tp = run({
    ...setup,
    requestBody: { title: 'Launch notes', body: canary },
    responseBody: body,
    responseJson: JSON.parse(body),
  })
  assert.equal(tp.rejectedBy, 'effect_policy_open', `${tp.rejectedBy ?? ''} ${tp.reason}`)
})
