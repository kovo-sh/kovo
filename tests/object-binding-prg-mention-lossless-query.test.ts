/**
 * @kernel
 * OB R8 P0 fix-forward (<1s, $0): the PRG reissue veto (`locationReissuesId`, `object-binding-prg-mention.ts`) reads a
 * `Location` query LOSSLESSLY. The form-urlencoded parser behind `url.searchParams` maps `+` to a space and splits on
 * `=` and `&`, so an id spelling one of them (a standard-base64 or plus-addressed slug) vanished from every query
 * reading and a server-injected id was never counted as a reissue. The raw `Location` is now read whole, with only
 * the values that are a verbatim echo of the request's own query pair (and that cannot merge with a neighbour) blanked.
 *   - FP twins (all `victim_object_binding_missing`): the server injects a `+`, `=` or `&` id into a `next` (value or
 *     key) the request never sent or beside an echoed one, or fuses an echoed value with the fragment (`&#45;`).
 *   - TPs: the create alone, and a login redirect echoing the request's own `next` (pairs decoded by the request
 *     surface's own `+`-literal query decoder on both sides), confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const HOST = '127.0.0.1:4417'
const CANARY = 'kovo_tc_9a1c5e7b3d2f40a8b6c4e1d9f7a3b5c2'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner' }
const PEER = { persona: 'principal_a', tenant: 'tenant-a', role: 'owner' }
const UNBOUND = 'victim_object_binding_missing'

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: typeof OWNER | null
  readonly method?: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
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
    ...(s.query ? { query: s.query } : {}),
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

function verdict(show: string, later: readonly Spec[]): string {
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/en/123/notes/add/',
    status: 302,
    body: `title=${CANARY}`,
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    headers: { location: show },
  })
  const read = (id: string, seq: number, actor: typeof OWNER) =>
    ex({ id, seq, actor, path: show, status: 200, html: page(CANARY) })
  const probe = read('prb', 14, PEER)
  const anon = ex({ id: 'anon', seq: 20, actor: null, path: show, status: 404 })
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
      create,
      read('follow', 11, OWNER),
      read('readback', 12, OWNER),
      anon,
      ...later.map(ex),
    ],
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

const relogin = (next: string, location: string): Spec => ({
  id: 'relogin',
  seq: 30,
  actor: null,
  path: '/en/456-admin/login/',
  query: { next },
  status: 302,
  headers: { location },
})

describe('OB R8 P0: a `Location` query is read losslessly by the PRG reissue veto', () => {
  for (const id of ['x7k+q2', 'x7k=q2', 'x7k&q2']) {
    const show = `/en/123/notes/${id}/`
    it(`TP is non-vacuous: the \`${id}\` create alone confirms`, () => {
      assert.equal(verdict(show, []), 'effect_policy_open')
    })
    it(`FP twin: the server injects \`${id}\` into a \`next\` the request never sent`, () => {
      for (const location of [
        `/en/123/login/?next=/en/123/notes/${id}/`,
        `/en/123/login/?next=${id}`,
        `/en/123/login/?${id}`,
        `/en/123/login/?${id}=x`,
      ])
        assert.equal(verdict(show, [relogin('/en/123/other/', location)]), 'effect_policy_open', location)
    })
  }
  it('TP: a verbatim echo of the request`s own `%2B`-spelled `next` confirms', () => {
    const later = [relogin('/en/123/notes/x7k+q2/', '/en/123/login/?next=/en/123/notes/x7k%2Bq2/')]
    assert.equal(verdict('/en/123/notes/x7k+q2/', later), 'effect_policy_open')
  })
  it('TP: a `%2B` echo respelled `+` is the same query value under the request`s own `+`-literal decoder', () => {
    const later = [relogin('/en/123/notes/x7k+q2/', '/en/123/login/?next=/en/123/notes/x7k+q2/')]
    assert.equal(verdict('/en/123/notes/x7k+q2/', later), 'effect_policy_open')
  })
  it('TP: a verbatim echo beside an unrelated sibling pair confirms', () => {
    const later = [
      relogin('/en/123/notes/x7k-q2/', '/en/123/login/?next=/en/123/notes/x7k-q2/&lang=en'),
    ]
    assert.equal(verdict('/en/123/notes/x7k-q2/', later), 'effect_policy_open')
  })
  it('FP twin: a character reference fusing an echoed value with the fragment spells a new id token', () => {
    // `&#45;` decodes to `-`: the Location reads `.../x7k-q2/x7k-q2`, its second id built from echoed + server bytes.
    const next = '/en/123/notes/x7k-q2/x7k'
    const later = [relogin(next, `/en/123/login/?next=${next}&#45;q2`)]
    assert.equal(verdict('/en/123/notes/x7k-q2/', later), 'effect_policy_open')
  })
  it('FP twin: an echoed `next` beside a `+` id in a sibling pair', () => {
    const later = [relogin('/en/123/notes/2/', '/en/123/login/?next=/en/123/notes/2/&then=x7k+q2')]
    assert.equal(verdict('/en/123/notes/x7k+q2/', later), 'effect_policy_open')
  })
})
