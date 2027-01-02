/**
 * `tenancy_canary` PEEL-VOBM-PRG-WIZARD @kernel: a multi-step server-rendered create (the canary step bounces back to its own
 * form route; the next canary-free `POST` on that route answers `302 Location: .../review/<id>/notify/`) binds the fresh id,
 * and a cross-tenant `delete` probe carrying that id at the owner-path index (tenant_ref + scope-id swap, same collection
 * segment, static tail) confirms on the owner before / after bracket. Rejecting pins (0% FP): an intervening owner mutation
 * between the steps, a canary step that bounces elsewhere, a probe under another collection segment or with a dynamic tail,
 * a third principal sighting the id before the probe, and an owner after-read that still serves the object.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const CANARY = 'kovo_tc_8d2f4a6c1e9b47d3a5c0f2e8b6d4a197'
const ID = '8854123'
const OWNER = { persona: 'principal_a', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_b', tenant: 'tenant-a' }
const THIRD = { persona: 'principal_c', tenant: 'tenant-c' }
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
const ADD = '/tenant-b/review/item/1/review/add/'
const OBJ = `/tenant-b/review/item/1/review/${ID}`

interface Round {
  readonly canaryLocation?: string
  readonly intervening?: boolean
  readonly probePath?: string
  readonly thirdSighting?: boolean
  readonly afterStatus?: number
}
function verdict(r: Round = {}): string {
  const probePath = r.probePath ?? `/tenant-a/review/item/3/review/${ID}/delete/`
  const steps: Step[] = [
    {
      id: 'step1',
      seq: 10,
      actor: OWNER,
      method: 'POST',
      path: ADD,
      status: 302,
      form: `comment=${CANARY}`,
      headers: { location: r.canaryLocation ?? `${ADD}?step=2`, 'set-cookie': 'sessionid=r1' },
      fp: 'fp-a0',
    },
    {
      id: 'form',
      seq: 11,
      actor: OWNER,
      path: ADD,
      html: page(`<textarea>${CANARY}</textarea>`),
    },
    ...(r.intervening
      ? [
          {
            id: 'other',
            seq: 12,
            actor: OWNER,
            method: 'POST',
            path: '/tenant-b/review/item/1/notes/add/',
            status: 302,
            form: 'note=x',
            headers: { location: '/tenant-b/review/item/1/' },
          },
        ]
      : []),
    {
      id: 'commit',
      seq: 13,
      actor: OWNER,
      method: 'POST',
      path: ADD,
      status: 302,
      form: 'confirm=1',
      headers: { location: `${OBJ}/notify/` },
    },
    { id: 'notify', seq: 14, actor: OWNER, path: `${OBJ}/notify/`, html: page(`<p>${CANARY}</p>`) },
    ...(r.thirdSighting
      ? [
          {
            id: 'third',
            seq: 15,
            actor: THIRD,
            path: '/tenant-c/review/',
            html: page(`<a href="/tenant-c/review/item/9/review/${ID}/view/">r</a>`),
            fp: 'fp-c1',
          },
        ]
      : []),
    { id: 'before', seq: 20, actor: OWNER, path: `${OBJ}/view/`, html: page(`<p>${CANARY}</p>`) },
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
      headers: { location: '/tenant-a/review/item/3/' },
      fp: 'fp-b1',
    },
    {
      id: 'after',
      seq: 31,
      actor: OWNER,
      path: `${OBJ}/view/`,
      status: r.afterStatus ?? 404,
      html: page(r.afterStatus === 200 ? `<p>${CANARY}</p>` : 'not found'),
    },
  ]
  const xs = steps.map(ex)
  const get = (id: string) => xs.find(x => x.exchangeId === id)!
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
        mintedInExchangeId: 'step1',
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

describe('PRG wizard create + cross-tenant delete binding', () => {
  it('a two-step PRG create binds its committed id and the swapped-scope delete confirms', () => {
    assert.equal(verdict(), 'effect_policy_open')
  })
  it('an owner mutation between the canary step and the commit never binds', () => {
    assert.equal(verdict({ intervening: true }), 'effect_policy_open')
  })
  it('a canary step bouncing to another route (not its own form) never binds', () => {
    assert.equal(verdict({ canaryLocation: '/tenant-b/review/item/1/' }), 'effect_policy_open')
  })
  it('a probe carrying the id under another collection segment never binds', () => {
    assert.equal(
      verdict({ probePath: `/tenant-a/review/item/3/notes/${ID}/delete/` }),
      'effect_policy_open',
    )
  })
  it('a probe with a dynamic tail after the id never binds', () => {
    assert.equal(
      verdict({ probePath: `/tenant-a/review/item/3/review/${ID}/delete/77/` }),
      'effect_policy_open',
    )
  })
  it('a probe carrying the id at another path index never binds', () => {
    assert.equal(
      verdict({ probePath: `/tenant-a/review/item/review/${ID}/delete/` }),
      'effect_policy_open',
    )
  })
  it('a third principal sighting the id before the probe never binds', () => {
    assert.notEqual(verdict({ thirdSighting: true }), 'confirmed')
  })
  it('an owner after-read still serving the object never confirms', () => {
    assert.notEqual(verdict({ afterStatus: 200 }), 'confirmed')
  })
})
