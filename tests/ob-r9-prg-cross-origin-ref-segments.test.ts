/**
 * @kernel
 * OB R9 (<1s, $0): a PRG create's freshness veto reads every served URI reference by its decoded path segments,
 * whatever its origin (`refSegments`, `freshPrgMint`, `object-binding-controls.ts`).
 *
 * The owner first loads the create form `GET /en/123/records/item/add/`, then `POST`s it and is answered
 * `302 Location: /en/123/records/item/3/change/`; the owner reads it back and a peer reads it.
 *   - TP: the form page carries benign external links (a CDN stylesheet, a docs link, query variants `q=id3` and
 *     `copy_request=3`). None names `item/3` as path segments, so the create still minted 3. Before R9 every
 *     cross-origin reference resolved to `null` and vetoed as a mention, rejecting every real HTML app with a CDN link.
 *   - FP twins (stay `victim_object_binding_missing`): a cross-origin alias link naming `item/%33` (decodes to the id);
 *     an unparseable reference (`http://[::1`) or a malformed escape (`%ZZ`) stays an undecidable mention.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const HOST = '127.0.0.1:4419'
const CANARY = 'kovo_tc_9c2e4a7b1d3f48e6a0b5c8d1e4f7a2b3'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner' }
const PEER = { persona: 'principal_a', tenant: 'tenant-a', role: 'owner' }
const UNBOUND = 'victim_object_binding_missing'
const POST = '/en/123/records/item/add/'
const SHOW = '/en/123/records/item/3/change/'

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: typeof OWNER | null
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly html?: string
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>
}
function ex(s: Spec): TenancyCanaryExchange {
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      host: HOST,
      ...(s.actor ? { cookie: `sessionid=${s.actor.persona}` } : {}),
      ...s.requestHeaders,
    },
    ...(s.body !== undefined ? { requestBody: s.body } : {}),
    status: s.status,
    responseHeaders: {
      ...(s.html !== undefined ? { 'content-type': 'text/html; charset=utf-8' } : {}),
      ...s.headers,
    },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor?.role ?? null,
    credentialFingerprint: s.actor ? `fp-${s.actor.persona}` : null,
  }
}
const page = (title: string): string =>
  `<html><body><h1>Record</h1><form><input name="title" value="${title}"></form></body></html>`
const formPage = (links: readonly string[]): string =>
  `<html><head>${links.map(l => `<link rel="stylesheet" href="${l}">`).join('')}</head><body>` +
  `${links.map(l => `<a href="${l}">More</a>`).join('')}<form method="post" action="${POST}">` +
  `<input name="title"></form></body></html>`

/** The verdict of the PRG round whose create form page (`seq` 5, before the create) carries `links`; `null`: no page. */
function verdict(links: readonly string[] | null): string {
  const form = ex({
    id: 'form',
    seq: 5,
    actor: OWNER,
    path: POST,
    status: 200,
    html: formPage(links ?? []),
  })
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: POST,
    status: 302,
    body: `title=${CANARY}`,
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    headers: { location: SHOW },
  })
  const read = (id: string, seq: number) =>
    ex({ id, seq, actor: OWNER, path: SHOW, status: 200, html: page(CANARY) })
  const probe = ex({ id: 'prb', seq: 14, actor: PEER, path: SHOW, status: 200, html: page(CANARY) })
  const anon = ex({
    id: 'anon',
    seq: 20,
    actor: null,
    path: SHOW,
    status: 302,
    headers: { location: `/login/?next=${SHOW}` },
  })
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: create,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [
      ...(links === null ? [] : [form]),
      create,
      read('follow', 11),
      read('readback', 12),
      anon,
    ],
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('OB R9: a benign cross-origin reference on a pre-create page never vetoes the PRG mint', () => {
  it('TP is non-vacuous: with no form page the round confirms', () => {
    assert.equal(verdict(null), 'effect_policy_open')
  })
  it('TP: a form page with only a same-origin form target confirms', () => {
    assert.equal(verdict([]), 'effect_policy_open')
  })
  it('TP: external CDN / docs links (and their `q=id3` / `copy_request=3` query variants) confirm', () => {
    for (const links of [
      ['https://cdn.example/icon?family=Icons', 'https://docs.example/info/'],
      ['https://docs.example/info/?q=id3', 'https://cdn.example/icon?family=Icons&copy_request=3'],
      ['https://cdn.example/icon?family=Icons&amp;copy_request=3'],
      ['//cdn.example/icon?copy_request=3'],
    ])
      assert.equal(verdict(links), 'effect_policy_open', links.join(' '))
  })
})

describe('OB R9: a cross-origin reference naming the id, or an unreadable one, still vetoes', () => {
  it('FP twin: a cross-origin alias link naming `item/<id>` (percent-encoded or plain) rejects', () => {
    for (const link of [
      'https://alias.example/en/123/records/item/%33/change/',
      'https://alias.example/en/123/records/item/3/change/',
      '//alias.example/records/item/%33/',
    ])
      assert.equal(verdict([link]), 'effect_policy_open', link)
  })
  it('FP twin: an unparseable reference or a malformed escape stays an undecidable mention', () => {
    for (const link of ['http://[::1', 'https://cdn.example/a%ZZb'])
      assert.equal(verdict([link]), 'effect_policy_open', link)
  })
})
