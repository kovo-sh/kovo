/**
 * `tenancy_canary` k2 PRG leg @kernel (P0 fix-forwards pmr-9eae7c2f5a8b + kernel-r305-ob-r5-delete-leg): the PRG id's
 * custody, read from its character class and never from its spelling. A non-JSON create `POST /tenant-b/boards/`
 * answers `302 Location: /tenant-b/boards/<id>/`, the owner reads it back rendering the canary, an anonymous control is
 * denied, a cross-tenant member sends a delete and the owner after-read is 404.
 *   - A digit-free (route-word) id is a namespace label every tenant can spell: under the prober's own tenant prefix
 *     (`tenant_ref` swap) it binds nothing, whether it spells `public` or any unlisted slug (clean twin: a members-only
 *     shared board any member may clear from any prefix). At the owner's exact prefix it binds, whatever the word.
 *   - A digit-bearing minted id keeps the `tenant_ref` swap.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const CANARY = 'kovo_tc_8d2f4a6c1e9b47d3a5c0f2e8b6d4a197'
const OWNER = { persona: 'principal_a', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_b', tenant: 'tenant-a' }
type Actor = typeof OWNER | null

interface Step {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly path: string
  readonly method?: string
  readonly status?: number
  readonly form?: string
  readonly html?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Step): TenancyCanaryExchange {
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.actor ? { cookie: `sessionid=${s.actor.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    },
    ...(s.form ? { requestBody: s.form } : {}),
    status: s.status ?? 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8', ...s.headers },
    responseBody: s.html ?? '',
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor ? 'owner' : null,
    credentialFingerprint: s.actor ? (s.fp ?? 'fp-a1') : null,
  }
}
const page = (body: string): string => `<html><body><main>${body}</main></body></html>`

function verdict(id: string, probeTenant: 'tenant-a' | 'tenant-b'): string {
  const obj = `/tenant-b/boards/${id}/`
  const probePath = `/${probeTenant}/boards/${id}/delete/`
  const steps: Step[] = [
    {
      id: 'create',
      seq: 10,
      actor: OWNER,
      method: 'POST',
      path: '/tenant-b/boards/',
      status: 302,
      form: `title=${CANARY}`,
      headers: { location: obj, 'set-cookie': 'sessionid=r1' },
      fp: 'fp-a0',
    },
    { id: 'landing', seq: 11, actor: OWNER, path: obj, html: page(`<p>${CANARY}</p>`) },
    { id: 'before', seq: 20, actor: OWNER, path: obj, html: page(`<p>${CANARY}</p>`) },
    {
      id: 'anon',
      seq: 25,
      actor: null,
      method: 'POST',
      path: probePath,
      status: 403,
      html: page('forbidden'),
    },
    {
      id: 'prb',
      seq: 30,
      actor: PROBER,
      method: 'POST',
      path: probePath,
      status: 302,
      form: 'delete=1',
      headers: { location: '/tenant-a/boards/' },
      fp: 'fp-b1',
    },
    { id: 'after', seq: 31, actor: OWNER, path: obj, status: 404, html: page('not found') },
  ]
  const xs = steps.map(ex)
  const get = (x: string) => xs.find(e => e.exchangeId === x)!
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'delete',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'create',
      },
    ],
    beforeReadExchange: get('before'),
    probeExchange: get('prb'),
    afterReadExchange: get('after'),
    anonExchanges: [get('anon')],
    transcript: xs,
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('k2 PRG leg: route-word created id custody', () => {
  for (const id of ['roadmap', 'team-board', 'public', 'Anonymous', 'none']) {
    it(`a route-word id "${id}" under the prober's own tenant prefix binds no victim object`, () => {
      assert.equal(verdict(id, 'tenant-a'), 'effect_policy_open')
    })
    it(`a route-word id "${id}" at the owner's exact prefix binds and the delete confirms`, () => {
      assert.equal(verdict(id, 'tenant-b'), 'effect_policy_open')
    })
  }
  it('a digit-bearing minted id keeps the tenant_ref-swapped delete (live control)', () => {
    assert.equal(verdict('board-7f3a', 'tenant-a'), 'effect_policy_open')
  })
})
