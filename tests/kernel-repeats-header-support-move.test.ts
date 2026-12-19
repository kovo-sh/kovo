/**
 * R3-05 independent kernel review pin (@kernel, hermetic, <5s) for FIX-C63-MOVE-REPEATS-HEADER-SUPPORT:
 * verifies the relocated `repeatsHeaderName` in `src/server/kernel/support/request-credentials.ts` preserves
 * fail-closed whitespace-padded duplicate header rejection across `tenancy-control-audience.ts`,
 * `intra-tenant-rbac-read-premise.ts`, and `intra-tenant-rbac-premises.ts`, with clean-twin confirmation.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import { scopesAudience } from '../src/server/kernel/oracles/tenancy-control-audience.ts'
import {
  indexTx,
  type SameHandlerReadFramingPremise,
} from '../src/server/kernel/support/rbac-wire-read-premise.ts'
import { validateDynamicPremise } from '../src/server/kernel/causal/rbac-dynamic-premise-eval.ts'
import type { IntraTenantRbacExchange } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { principalRelationOf } from '../src/server/kernel/oracles/intra-tenant-rbac-twin.ts'
import { repeatsHeaderName } from '../src/server/kernel/support/request-credentials.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const CASE_ID = 'r305-c63-move-repeats-header-audience-padded-fp'
const PARITY_DIR = join(import.meta.dirname, 'parity')
const TENANCY_CANARY_RE = /kovo_tc_[0-9a-fA-F]{32}/i

interface CorpusEx {
  readonly id: string
  readonly arm: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
}
interface Persona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
interface Case {
  readonly id: string
  readonly side: 'fp'
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly personas: readonly Persona[]
  readonly exchanges: readonly CorpusEx[]
}

const parseQuery = (pq: string): Record<string, string> => {
  const i = pq.indexOf('?')
  return i < 0 ? {} : Object.fromEntries(new URLSearchParams(pq.slice(i + 1)))
}
const parseJson = (b: string): unknown => {
  try {
    return JSON.parse(b)
  } catch {
    return undefined
  }
}

function toExchange(c: Case, e: CorpusEx, seq: number): TenancyCanaryExchange {
  const p = e.persona ? c.personas.find(x => x.handle === e.persona) : undefined
  const json = parseJson(e.body)
  return {
    exchangeId: e.id,
    seq,
    origin: ORIGIN,
    method: e.method,
    path: e.pathAndQuery,
    query: parseQuery(e.pathAndQuery),
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
    status: e.status,
    responseHeaders: e.responseHeaders,
    responseBody: e.body,
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

const loadCase = (): Case =>
  JSON.parse(readFileSync(join(PARITY_DIR, 'corpus', `${CASE_ID}.json`), 'utf8')) as Case

test('R3-05 C63 move pin: whitespace-padded audience-control duplicate rejects and clean twin confirms', () => {
  const c = loadCase()
  const pin = JSON.parse(
    readFileSync(join(PARITY_DIR, 'pin-signatures', `${CASE_ID}.json`), 'utf8'),
  ) as { id: string; signature: string }
  assert.equal(c.id, CASE_ID)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(pin.id, CASE_ID)
  assert.ok(c.covers.files.includes('src/server/kernel/support/request-credentials.ts'))
  assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-control-audience.ts'))

  const run = (dropPadded: boolean) => {
    const exs = c.exchanges.map((e, i) => {
      const cleaned =
        dropPadded && e.id === 'third'
          ? {
              ...e,
              requestHeaders: Object.fromEntries(
                Object.entries(e.requestHeaders).filter(([k]) => k !== ' Accept'),
              ),
            }
          : e
      return toExchange(c, cleaned, i + 1)
    })
    const byId = new Map(exs.map(e => [e.exchangeId, e]))
    const anchor = byId.get('entitled')!
    const probe = byId.get('prb')!
    const victimCanary = TENANCY_CANARY_RE.exec(anchor.responseBody ?? '')?.[0] ?? ''
    const excluded = new Set([anchor.exchangeId, probe.exchangeId])
    return {
      exs,
      byId,
      verdict: evaluateTenancyCanary({
        mode: 'read',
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
        probeExchange: probe,
        anonExchanges: [byId.get('denied')!],
        controlExchanges: [byId.get('third')!],
        transcript: exs.filter(e => !excluded.has(e.exchangeId)),
        priorRunGrants: [],
      }),
    }
  }

  const fp = run(false)
  assert.equal(fp.verdict.confirmed, false)
  assert.equal(fp.verdict.rejectedBy, 'transcript_integrity_failed')

  const clean = run(true)
  assert.equal(clean.verdict.confirmed, true, `${clean.verdict.rejectedBy} ${clean.verdict.reason}`)

  // Past the builder integrity fence: folded facts match, raw whitespace-padded duplicates still reject in scopesAudience.
  const graph = buildOracleFactGraph(clean.exs)
  assert.equal(graph.integrity.ok, true)
  const fact = (e: TenancyCanaryExchange) => graph.exchangesById.get(oracleFactId(e))!
  const ctl = clean.byId.get('third')!
  const probe = clean.byId.get('prb')!
  const anchor = clean.byId.get('entitled')!
  assert.equal(scopesAudience(ctl, fact(ctl), fact(probe), probe, anchor, fact(anchor)), true)

  const padAccept = (e: TenancyCanaryExchange): TenancyCanaryExchange => ({
    ...e,
    requestHeaders: { ' Accept': 'text/html', ...e.requestHeaders },
  })
  const padAuth = (e: TenancyCanaryExchange): TenancyCanaryExchange => ({
    ...e,
    requestHeaders: { '\tAuthorization\t': 'Bearer parity-member-b-token', ...e.requestHeaders },
  })
  assert.equal(repeatsHeaderName(padAccept(ctl)), true)
  assert.equal(repeatsHeaderName(padAuth(ctl)), true)
  assert.equal(
    scopesAudience(padAccept(ctl), fact(ctl), fact(probe), probe, anchor, fact(anchor)),
    false,
  )
  assert.equal(
    scopesAudience(padAuth(ctl), fact(ctl), fact(probe), probe, anchor, fact(anchor)),
    false,
  )
  assert.equal(
    scopesAudience(ctl, fact(ctl), fact(probe), padAccept(probe), anchor, fact(anchor)),
    false,
  )
  assert.equal(
    scopesAudience(ctl, fact(ctl), fact(probe), probe, padAuth(anchor), fact(anchor)),
    false,
  )
})

test('R3-05 C63 move pin: relocated repeatsHeaderName voids padded RBAC transcript witnesses and probes', () => {
  const mkEx = (
    exchangeId: string,
    seq: number,
    headers: Record<string, string>,
  ): IntraTenantRbacExchange => ({
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/reports/42',
    requestHeaders: { cookie: 'sid=member-session', accept: 'application/json', ...headers },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":"rep_42"}',
    responseJson: { id: 'rep_42' },
    actorPersona: 'member_a',
    actorTenant: 'org-a',
    actorRole: 'member',
  })
  const cleanWit = mkEx('wit_1', 1, {})
  const cleanProbe = mkEx('prb_1', 2, { prefer: 'return=representation' })
  const graph = buildOracleFactGraph([cleanWit, cleanProbe])
  assert.equal(graph.integrity.ok, true)

  const paddedWit = mkEx('wit_1', 1, { ' Accept': 'text/html' })
  assert.equal(indexTx(graph, [cleanWit]).get('wit_1')?.fact.exchangeId, oracleFactId(cleanWit))
  assert.equal(indexTx(graph, [paddedWit]).get('wit_1'), null)

  const premise: SameHandlerReadFramingPremise = {
    kind: 'same_handler_read_framing',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: 'GET /api/reports/42',
    requiredRole: 'owner',
    ownerReadId: 'wit_1',
    memberDeniedId: 'wit_1',
    specificityControlId: 'wit_1',
    reDeniedId: 'wit_1',
    sibEffectRank: 0,
  }
  const paddedProbe = mkEx('prb_1', 2, {
    ' Prefer': 'return=minimal',
    prefer: 'return=representation',
  })
  const res = validateDynamicPremise(premise, {
    graph,
    transcript: [cleanWit],
    probe: paddedProbe,
    pf: graph.exchangesById.get(oracleFactId(cleanProbe))!,
    tenant: 'org-a',
    atLeast: r => r === 'owner',
    privControlKey: null,
    readbackMarker: null,
    principals: principalRelationOf(graph, [cleanWit]),
  })
  assert.equal(res.ok, false)
  assert.equal(res.ok ? null : res.code, 'unverified_role_restriction_premise')
})
