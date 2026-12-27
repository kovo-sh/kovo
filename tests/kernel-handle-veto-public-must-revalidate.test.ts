/**
 * FIX-C10V10-HANDLE-VETO-PUBLIC-MUST-REVALIDATE: `isPublicStaticSubresource` admits `must-revalidate` / `proxy-revalidate` (RFC
 * 9111 §5.2.2.2 / §5.2.2.8 bind a STALE copy only) ONLY beside an explicit `public` and a present, strictly positive `max-age`, and
 * never beside `private` / `no-store` / `no-cache` / a zero `max-age` / `s-maxage=0`. Static issuer + static chunk hop shape.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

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
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  personas: {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  exchanges: CorpusEx[]
}
const load = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'))
const ZERO_CASE = load('r305-handle-veto-private-or-zero-maxage-revalidate-fp')
const IMMUTABLE_CASE = load('r305-handle-veto-private-or-zero-immutable-revalidate-fp')
const STALE_AGE_CASE = load('r305-handle-veto-stale-age-must-revalidate-fp')
const QUOTED_COMMA_CASE = load('r305-handle-veto-quoted-comma-revalidate-fp')
const REVAL = 'public, max-age=3600, must-revalidate'

function fromCorpus(c: CorpusCase, id: string, fl: number): TenancyCanaryExchange {
  const e = c.exchanges.find(x => x.id === id)!
  const p = c.personas.find(x => x.handle === e.persona)
  // A script body is text, not JSON.
  const json: unknown = e.body.startsWith('{') ? JSON.parse(e.body) : undefined
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: 'http://127.0.0.1:4462',
    method: e.method,
    path: e.pathAndQuery,
    status: e.status,
    responseHeaders: e.responseHeaders,
    responseBody: e.body,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(json === undefined ? {} : { responseJson: json }),
    ...(e.requestJson === undefined ? {} : { requestBody: e.requestJson }),
  }
}
const withHdrs = (
  e: TenancyCanaryExchange,
  extra: Record<string, string>,
): TenancyCanaryExchange => ({
  ...e,
  responseHeaders: { ...e.responseHeaders, ...extra },
})
const withCc = (e: TenancyCanaryExchange, cc: string): TenancyCanaryExchange =>
  withHdrs(e, { 'cache-control': cc })
function verdict(
  c: CorpusCase,
  issuerCc?: string,
  chunkCc?: string,
  issuerExtra?: Record<string, string>,
  chunkExtra?: Record<string, string>,
) {
  const setup = fromCorpus(c, 'setup', 1)
  const canary = (setup.responseJson as { title: string }).title
  let issuer = fromCorpus(c, 'owner_entry', 2)
  let chunk = fromCorpus(c, 'chunk', 3)
  if (issuerCc !== undefined) issuer = withCc(issuer, issuerCc)
  if (issuerExtra) issuer = withHdrs(issuer, issuerExtra)
  if (chunkCc !== undefined) chunk = withCc(chunk, chunkCc)
  if (chunkExtra) chunk = withHdrs(chunk, chunkExtra)
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: fromCorpus(c, 'prb', 4),
    anonExchanges: [fromCorpus(c, 'anon', 5)],
    transcript: [issuer, chunk],
    priorRunGrants: [],
  })
}
const assertRejects = (v: ReturnType<typeof verdict>, label: string) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
}

describe('isPublicStaticSubresource: `public, max-age>0, must-revalidate`', () => {
  it('a public positive-max-age must-/proxy-revalidate JS asset is a public static subresource (now an open policy, Tier 2)', () => {
    for (const cc of [
      REVAL,
      'must-revalidate, max-age=3600, public',
      'Public, Max-Age=3600, Must-Revalidate',
      'public, max-age=3600, proxy-revalidate',
      'public, max-age=3600, s-maxage=600, must-revalidate',
      'public, max-age="3600", must-revalidate',
    ]) {
      const v = verdict(ZERO_CASE, cc, REVAL)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${cc}: ${v.rejectedBy} (${v.reason})`)
    }
  })

  it('corpus pins reject as intervening_share_or_grant', () => {
    for (const c of [ZERO_CASE, IMMUTABLE_CASE, STALE_AGE_CASE, QUOTED_COMMA_CASE]) {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.deepEqual(c.covers.files, ['src/server/kernel/oracles/tenancy-handle-veto.ts'])
      assertRejects(verdict(c), `corpus ${c.id}`)
    }
  })

  it('private / zero / no-store / no-cache / non-public / max-age-less revalidate stays non-static (0% FP)', () => {
    for (const cc of [
      'private, max-age=3600, must-revalidate',
      'public, private, max-age=3600, must-revalidate',
      'public, max-age=0, must-revalidate',
      'public, max-age=0, proxy-revalidate',
      'public, max-age=3600, max-age=0, must-revalidate',
      'public, no-store, max-age=3600, must-revalidate',
      'public, no-cache, max-age=3600, must-revalidate',
      'public, max-age=3600, s-maxage=0, must-revalidate',
      'max-age=3600, must-revalidate',
      'immutable, max-age=3600, must-revalidate',
      'immutable, max-age=3600, proxy-revalidate',
      'public, must-revalidate',
      'public, s-maxage=3600, must-revalidate',
      'public, max-age=03600, must-revalidate',
      'public, max-age=-1, must-revalidate',
      'public, max-age=36e2, must-revalidate',
      'public, max-age, must-revalidate',
      'public, must-understand, max-age=3600, must-revalidate',
      'x-policy="a, public, max-age=3600", must-revalidate',
      'x-policy="a\\", public, max-age=3600", must-revalidate',
      'public, max-age="3600, must-revalidate',
      'public, max-age=3600", must-revalidate',
      'public, max-age=3600, must-revalidate\nprivate',
      'public, max-age=3600, must-revalidate\nno-store',
      'public, max-age=0, immutable\nmust-revalidate',
      'public, max-age=3600, must-revalidate; private',
      'public, max-age=0, immutable; must-revalidate',
      'public, max-age=3600, private no-store',
      'public=false, max-age=3600, must-revalidate',
      'public, public=false, max-age=3600, must-revalidate',
    ]) {
      assertRejects(verdict(ZERO_CASE, cc, REVAL), `issuer cache-control ${cc}`)
      assertRejects(verdict(ZERO_CASE, REVAL, cc), `chunk hop cache-control ${cc}`)
    }
  })

  it('R3-05 review: stale Age (>= shared freshness) or malformed Age rejects beside must-/proxy-revalidate; fresh Age confirms (now an open policy, Tier 2)', () => {
    for (const [cc, age] of [
      [REVAL, '0'],
      [REVAL, '120'],
      ['public, max-age=60, s-maxage=3600, must-revalidate', '120'],
      ['public, max-age=3600\nmust-revalidate', '120'],
    ] as const) {
      const v = verdict(ZERO_CASE, cc, REVAL, { age })
      assert.equal(v.rejectedBy, 'effect_policy_open', `fresh ${cc} Age=${age}: ${v.rejectedBy} (${v.reason})`)
    }
    for (const [cc, age] of [
      [REVAL, '3600'],
      [REVAL, '7200'],
      ['public, max-age=3600, proxy-revalidate', '3600'],
      ['public, max-age=3600, s-maxage=60, must-revalidate', '60'],
      ['public, max-age=3600, max-age=60, must-revalidate', '60'],
      [REVAL, '10, 3600'],
      [REVAL, '10\n3600'],
      [REVAL, '-1'],
      [REVAL, '00'],
      [REVAL, 'invalid'],
      [REVAL, ''],
    ] as const) {
      assertRejects(verdict(ZERO_CASE, cc, REVAL, { age }), `issuer ${cc} Age=${age}`)
      assertRejects(verdict(ZERO_CASE, REVAL, cc, undefined, { age }), `chunk ${cc} Age=${age}`)
    }
  })
})
