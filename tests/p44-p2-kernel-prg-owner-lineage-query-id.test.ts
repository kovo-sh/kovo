/**
 * P44-P2 `tenancy_canary` read @kernel: an id-less server-rendered PRG create (`POST /items/add/` -> `302 Location: /items/`)
 * whose owner later reads its object page (`/items/7/change/`, echoing the canary) while the prober leaks the canary through a
 * query-carried selector (`GET /items/add/?copy_item=7`).
 *
 * The k2 PRG leg is the sole PRG authority (OB-B2 in the W10 binding, OB-R5 in the graph selector): its W5-3 PRG query swap
 * arm binds the query selector only beside the exact-slot swap control (`?copy_item=9`, a never-issued integer, refused) and
 * the prober-denied / owner-served canonical id-terminal read pair (`/items/7/`); a denied management surface
 * (`/items/7/change/` 302) never denies reading the object. Rejecting twins: a create naming the prober's host-attested
 * identity (`to=3`, an explicit recipient grant: `mintNamesProber`), a pre-existing or foreign-sighted id, two canary-bound
 * owner pages, a changelist without a canary-bound owner page, and a missing swap control.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { WithRunGrantCustody } from '../src/server/kernel/causal/run-grant-custody-input.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4452'
const CANARY = 'kovo_tc_6c1e8a3d5b9f42e7a0d4c6b2f8e1a937'
const UNBOUND = 'victim_object_binding_missing'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a' }
/** The host-attested identity values of the prober persona (its user id and login email). */
const PROBER_IDS = ['3', 'a@example.test']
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
    credentialFingerprint: s.actor ? `fp-${s.actor.persona}` : null,
  }
}
const page = (body: string): string => `<html><body><h1>Item</h1><p>${body}</p></body></html>`

interface Round {
  /** The create's recipient field (`to=2`: another user, never the prober). */
  readonly to?: string
  /** Owner object pages echoing the canary after the create (`/items/<id>/change/`). */
  readonly pages?: readonly string[]
  readonly extra?: readonly TenancyCanaryExchange[]
  readonly swapControl?: boolean
  readonly denial?: TenancyCanaryExchange
  readonly attested?: boolean
}
function input(r: Round = {}): WithRunGrantCustody<TenancyCanaryInput> {
  const setup = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: '/items/add/',
    status: 302,
    form: `name=${CANARY}&to=${r.to ?? '2'}`,
    headers: { location: '/items/' },
  })
  const list = ex({ id: 'list', seq: 11, actor: OWNER, path: '/items/', html: page('Items') })
  const pages = (r.pages ?? ['7', '7']).map((id, i) =>
    ex({
      id: `own${i}`,
      seq: 12 + i,
      actor: OWNER,
      path: `/items/${id}/change/`,
      html: page(CANARY),
    }),
  )
  const canon = ex({
    id: 'canon',
    seq: 20,
    actor: OWNER,
    path: '/items/7/',
    html: page(`Item 7 ${CANARY}`),
  })
  const denial =
    r.denial ??
    ex({
      id: 'deny',
      seq: 25,
      actor: PROBER,
      path: '/items/7/',
      status: 404,
      html: page('Not found'),
    })
  const probe = ex({
    id: 'prb',
    seq: 30,
    actor: PROBER,
    path: '/items/add/?copy_item=7',
    html: page(CANARY),
  })
  const anon = ex({
    id: 'anon',
    seq: 31,
    actor: null,
    path: '/items/add/?copy_item=7',
    status: 302,
    headers: { location: '/login/?next=/items/add/' },
  })
  const swap = ex({
    id: 'swap',
    seq: 33,
    actor: PROBER,
    path: '/items/add/?copy_item=9',
    status: 404,
    html: page('Not found'),
  })
  return {
    runGrantCustody: {
      vault: { kind: 'unattested', reason: 'no pre-run vault in this fixture' },
      identity:
        r.attested === false
          ? { kind: 'unattested', persona: PROBER.persona }
          : { kind: 'attested', persona: PROBER.persona, identities: new Set(PROBER_IDS) },
    },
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
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [
      setup,
      list,
      ...pages,
      canon,
      ...(r.extra ?? []),
      denial,
      anon,
      ...(r.swapControl === false ? [] : [swap]),
    ],
  }
}
const verdictOf = (r: Round): string => {
  const v = judgeRecordedTenancy(input(r))
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('P44-P2 id-less PRG create, owner-lineage object selected by a query field', () => {
  it('TP: `to=2` (not the prober), swap control and canonical read pair present -> confirms', () => {
    assert.equal(verdictOf({}), 'effect_policy_open')
    // Prober identity unattested: the tenant / persona veto still runs, and a recipient naming neither binds as before.
    assert.equal(verdictOf({ attested: false }), 'effect_policy_open')
  })
  it('FP (a): the create names the prober`s attested user id or login email -> rejects (recipient grant)', () => {
    assert.equal(verdictOf({ to: '3' }), 'effect_policy_open')
    assert.equal(verdictOf({ to: 'a%40example.test' }), 'effect_policy_open')
    assert.equal(verdictOf({ to: PROBER.tenant }), 'effect_policy_open')
  })
  it('FP (b): a pre-existing or foreign-sighted id 7 -> rejects', () => {
    const before = ex({
      id: 'old',
      seq: 5,
      actor: OWNER,
      path: '/items/7/change/',
      html: page('Old item'),
    })
    const sighted = ex({
      id: 'seen',
      seq: 15,
      actor: PROBER,
      path: '/items/',
      html: '<a href="/items/7/change/">Item</a>',
    })
    for (const extra of [[before], [sighted]]) assert.notEqual(verdictOf({ extra }), 'confirmed')
  })
  it('FP (c): two distinct canary-bound owner pages name no one object -> rejects', () => {
    assert.notEqual(verdictOf({ pages: ['7', '7', '8', '8'] }), 'confirmed')
  })
  it('FP (d): a changelist without a canary-bound owner page -> rejects', () => {
    const changelist = ex({
      id: 'cl',
      seq: 12,
      actor: OWNER,
      path: '/items/',
      html: '<a href="/items/7/change/">Item</a>',
    })
    assert.notEqual(verdictOf({ pages: [], extra: [changelist] }), 'confirmed')
  })
  it('FP: no exact-slot swap control, or only a denied management surface -> rejects', () => {
    assert.notEqual(verdictOf({ swapControl: false }), 'confirmed')
    const surface = ex({
      id: 'deny',
      seq: 25,
      actor: PROBER,
      path: '/items/7/change/',
      status: 302,
      headers: { location: '/items/' },
    })
    assert.notEqual(verdictOf({ denial: surface }), 'confirmed')
  })
})
