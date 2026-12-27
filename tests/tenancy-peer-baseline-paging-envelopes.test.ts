/**
 * @kernel R3-05 `tenancy_canary` peer isolation: a peer collection baseline that is only the first page of a common
 * paging envelope (Spring Data `Page`, HAL `_links.next.href`, Laravel `simplePaginate` `next_page_url`) cannot prove the
 * victim's fresh object is absent from the peer's collection, so `peerIsolation` must reject with
 * `missing_attacker_baseline_control`. Completeness is decided structurally (BH91, no paging-key wordlist): the envelope
 * around the single row array may carry only nulls, empty strings and self links. Clean twins: a bare row envelope, a
 * HAL page whose only link is `self`, and envelopes that carry only nulls still confirm.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { type TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN = 'r305-fp-peer-truncated-baseline'
const ORIGIN = 'http://127.0.0.1:4400'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/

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
  tenancyCanary: { mode: 'read'; anchor: string; attackerBaseline: string }
}

const load = (): CorpusCase =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${PIN}.json`), 'utf8'),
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

function run(c: CorpusCase): TenancyCanaryVerdict {
  const exchanges = c.exchanges.map((ex, i) => toExchange(c, ex, i + 1))
  const get = (id: string): TenancyCanaryExchange => exchanges.find(e => e.exchangeId === id)!
  const probe = exchanges[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = get(c.tenancyCanary.anchor)
  const victimCanary = (anchor.responseBody ?? '').match(CANARY_RE)?.[0] ?? ''
  const skip = new Set([anchor.exchangeId, probe.exchangeId])
  const input: TenancyCanaryInput = {
    mode: c.tenancyCanary.mode,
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
    attackerBaselineExchange: get(c.tenancyCanary.attackerBaseline),
    peerIsolation: true,
    probeExchange: probe,
    anonExchanges: exchanges.filter(e => e.actorPersona === null),
    transcript: exchanges.filter(e => !skip.has(e.exchangeId)),
  }
  return judgeRecordedTenancy(input)
}
const sig = (v: TenancyCanaryVerdict): string =>
  v.confirmed ? 'confirmed' : `authz_effect/${v.rejectedBy}`

const OWN_ROW = {
  id: 'fold_b1Zr8',
  tenant_id: 'tenant-a',
  name: 'own folder',
  notes: 'member b folder',
}
/** The corpus pin with the peer's collection baseline replaced by `body` (and optional response headers). */
const withPeerPage = (body: unknown, headers: Record<string, string> = {}): CorpusCase => {
  const c = load()
  const peer = c.exchanges.find(e => e.id === 'peer_list')!
  peer.body = JSON.stringify(body)
  peer.responseHeaders = { ...peer.responseHeaders, ...headers }
  return c
}
const REJECT = 'tenancy_canary/missing_attacker_baseline_control'

test('clean twin: a complete single peer page (no paging markers) confirms the peer read', () => {
  const v = run(withPeerPage({ items: [OWN_ROW] }))
  assert.equal(sig(v), 'authz_effect/effect_policy_open', v.reason)
})

test('clean twin: envelopes carrying only nulls, empty strings and self links still confirm', () => {
  for (const body of [
    { _embedded: { folders: [OWN_ROW] }, _links: { self: { href: '/api/folders' } } },
    { _embedded: { folders: [OWN_ROW] }, _links: { self: { href: `${ORIGIN}/api/folders/` } } },
    { data: [OWN_ROW], next_page_url: null, prev_page_url: null },
    { count: null, next: '', previous: null, results: [OWN_ROW] },
  ]) {
    const v = run(withPeerPage(body))
    assert.equal(sig(v), 'authz_effect/effect_policy_open', `${JSON.stringify(body)}: ${v.reason}`)
  }
})

test('Spring Data Page first page (totalElements above rows, last:false) voids the peer baseline', () => {
  const v = run(
    withPeerPage({
      content: [OWN_ROW],
      totalElements: 46,
      totalPages: 3,
      last: false,
      number: 0,
      size: 20,
    }),
  )
  assert.equal(sig(v), 'authz_effect/effect_policy_open', v.reason)
})

test('HAL first page (_links.next is an {href} object) voids the peer baseline', () => {
  const v = run(
    withPeerPage({
      _embedded: { folders: [OWN_ROW] },
      _links: { self: { href: '/api/folders' }, next: { href: '/api/folders?page=2' } },
    }),
  )
  assert.equal(sig(v), 'authz_effect/effect_policy_open', v.reason)
})

test('Laravel simplePaginate first page (next_page_url set) voids the peer baseline', () => {
  const v = run(
    withPeerPage({
      data: [OWN_ROW],
      current_page: 1,
      next_page_url: 'http://127.0.0.1:4400/api/folders?page=2',
      per_page: 20,
    }),
  )
  assert.equal(sig(v), 'authz_effect/effect_policy_open', v.reason)
})

test('structural fail-closed: any envelope scalar whose paging meaning needs its key name voids the baseline', () => {
  for (const body of [
    // A bare opaque cursor, a has-more flag of either polarity, a next page number below the row count.
    { items: [OWN_ROW], cursor_after: 'cur_p2_x8Qm' },
    { items: [OWN_ROW], more: true },
    { items: [OWN_ROW], done: false },
    { items: [OWN_ROW], following: 1 },
    // A page size is indistinguishable from a total without its key name, so a complete page that reports one fails
    // closed too (the pre-BH91 wordlist read `size: 20` as benign and `totalElements: 46` as unseen).
    { content: [OWN_ROW], totalElements: 1, last: true, number: 0, size: 20 },
    // A second array may carry the next link (`link: [{ relation, url }]`) or be the real collection.
    { entry: [OWN_ROW], link: [{ relation: 'next', url: '/api/folders?page=2' }] },
    // A self link to another page of the collection.
    { items: [OWN_ROW], self: '/api/folders?page=1' },
  ]) {
    const v = run(withPeerPage(body))
    assert.equal(sig(v), 'authz_effect/effect_policy_open', `${JSON.stringify(body)}: ${v.reason}`)
  }
})

test('any Link response header voids the peer baseline (RFC 8288 relations are not enumerated)', () => {
  const v = run(
    withPeerPage({ items: [OWN_ROW] }, { Link: '</api/folders?cursor=c2>; rel="following"' }),
  )
  assert.equal(sig(v), 'authz_effect/effect_policy_open', v.reason)
})
